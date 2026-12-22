#!/usr/bin/env python3

import os
import base64
import re
import json
import uuid
import shlex
import logging
import subprocess
from remediation_engine import remediation_menu, assess_filesystem
from simulation_engine import dispatch as simulation_dispatch
from datetime import datetime, timezone
from typing import Optional

import requests
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel


# ============================================================
# CONFIGURATION
# ============================================================

APP_NAME = "QuantumX Agent Orchestrator"

ANSIBLE_BIN = os.environ.get(
    "ANSIBLE_BIN",
    "/opt/DeliveryTools/ansible/bin/ansible"
)

ANSIBLE_DIR = os.environ.get(
    "ANSIBLE_DIR",
    "/opt/DeliveryTools/ansible"
)

INVENTORY = os.environ.get(
    "ANSIBLE_INVENTORY",
    "/opt/DeliveryTools/ansible/inventory.ini"
)

ANSIBLE_USER = os.environ.get(
    "ANSIBLE_USER",
    "root"
)

SSH_KEY = os.environ.get(
    "ANSIBLE_SSH_KEY",
    "/opt/DeliveryTools/ansible/.ssh/ansible_key"
)


# ServiceNow
SERVICENOW_URL = os.environ.get(
    "SERVICENOW_URL",
    ""
).rstrip("/")

SERVICENOW_USER = os.environ.get(
    "SERVICENOW_USER",
    ""
)

SERVICENOW_PASSWORD = os.environ.get(
    "SERVICENOW_PASSWORD",
    ""
)

SERVICENOW_ASSIGNMENT_GROUP = os.environ.get(
    "SERVICENOW_ASSIGNMENT_GROUP",
    ""
)


# Existing monitoring API
MONITORING_API = os.environ.get(
    "MONITORING_API",
    "http://127.0.0.1:8001"
).rstrip("/")


# Grafana alert API (server03). Set URL and credentials in the backend service environment.
GRAFANA_URL = os.environ.get("GRAFANA_URL", "http://usplsgcalinl03:3000").rstrip("/")
GRAFANA_USER = os.environ.get("GRAFANA_USER", "admin")
GRAFANA_PASSWORD = os.environ.get("GRAFANA_PASSWORD", "")
GRAFANA_TOKEN = os.environ.get("GRAFANA_TOKEN", "")


# ============================================================
# LOGGING
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)

log = logging.getLogger("quantumx-agents")


# ============================================================
# APPLICATION
# ============================================================

import safe_remediation

app = FastAPI(
    title=APP_NAME,
    version="1.0.0"
)


# ============================================================
# MODELS
# ============================================================

class AgentRequest(BaseModel):
    agent: str
    message: str
    server: Optional[str] = None
    confirm: bool = False


class ActionRequest(BaseModel):
    agent: str
    action: str
    server: Optional[str] = None
    target: Optional[str] = None
    confirm: bool = False


# ============================================================
# AGENT CATALOG
# ============================================================

AGENTS = {
    "remediation": {
        "name": "Remediation",
        "description": "Safe fault simulation, investigation and remediation",
        "capabilities": [
            "filesystem dry-run",
            "CPU simulation planning",
            "memory simulation planning",
            "service simulation planning",
            "process simulation planning",
            "guardrail review"
        ]
    },

    "monitoring": {
        "name": "Monitoring",
        "description": "CPU, memory, disk, filesystem, processes, services and ports",
        "capabilities": [
            "cpu",
            "memory",
            "disk",
            "filesystem",
            "processes",
            "services",
            "ports",
            "server health"
        ]
    },

    "linux": {
        "name": "Linux",
        "description": "Linux infrastructure remediation through Ansible",
        "capabilities": [
            "free disk space",
            "free memory",
            "reduce CPU load",
            "kill process",
            "restart service",
            "clear package cache",
            "cleanup temporary files"
        ]
    },

    "patch": {
        "name": "Patch Management",
        "description": "Patch repository, change records with approval, deployment, validation evidence and rollback",
        "capabilities": [
            "patch repository",
            "linux and software patches",
            "change request with approval",
            "backup, apply and validate",
            "automatic rollback",
            "validation evidence"
        ]
    },

    "security": {
        "name": "Security",
        "description": "Read-only discovery of secrets, authentication, TLS and configuration lapses, with compliance scoring and reports",
        "capabilities": [
            "secrets discovery",
            "authentication review",
            "TLS and certificate posture",
            "configuration and code review",
            "compliance score",
            "scan history and reports"
        ]
    },

    "loadtest": {
        "name": "Load Test",
        "description": "Generates CPU, memory, disk and process events at 500, 1000 and 2000 events through Grafana, then measures incident creation, resolve and dashboard speed",
        "capabilities": [
            "synthetic alert load through Grafana or straight to the relay",
            "incident creation and resolve timings",
            "dashboard and system speed under load",
            "simulated or DEV ServiceNow",
            "reports and CSV"
        ]
    },

    "servicenow": {
        "name": "ServiceNow",
        "description": "Create and resolve ServiceNow incidents",
        "capabilities": [
            "create incident",
            "list grafana alerts",
            "resolve incident",
            "get incident",
            "update incident"
        ]
    }
}


# ============================================================
# AUDIT LOG
# ============================================================

AUDIT_LOG = "/opt/quantumx-agents/actions.log"


def audit(action, result, server=None, details=None):

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "server": server,
        "result": result,
        "details": details or {}
    }

    try:
        with open(AUDIT_LOG, "a") as f:
            f.write(json.dumps(record) + "\n")
    except Exception as exc:
        log.error("Unable to write audit log: %s", exc)


# ============================================================
# HEALTH
# ============================================================

@app.get("/health")
def health():

    return {
        "status": "ok",
        "service": APP_NAME,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


# ============================================================
# AGENTS
# ============================================================

@app.get("/api/agents")
def agents():

    return {
        "success": True,
        "agents": AGENTS
    }


# ============================================================
# MONITORING AGENT
# ============================================================

def monitoring_request(server, metric):

    if not server:
        raise HTTPException(
            status_code=400,
            detail="server is required"
        )

    allowed = {
        "summary",
        "cpu",
        "memory",
        "disk",
        "filesystems",
        "processes",
        "services",
        "ports"
    }

    if metric not in allowed:
        raise HTTPException(
            status_code=400,
            detail="Unsupported monitoring metric"
        )

    url = (
        f"{MONITORING_API}/servers/"
        f"{requests.utils.quote(server, safe='')}/"
        f"{metric}"
    )

    try:
        response = requests.get(
            url,
            timeout=30
        )

        return response.json()

    except Exception as exc:

        return {
            "success": False,
            "error": str(exc)
        }


# ============================================================
# ANSIBLE
# ============================================================

def run_ansible(server, command):

    if not server:
        return {
            "success": False,
            "error": "Server is required"
        }

    if not os.path.exists(ANSIBLE_BIN):

        return {
            "success": False,
            "error": (
                f"Ansible executable not found: "
                f"{ANSIBLE_BIN}"
            )
        }

    cmd = [
        ANSIBLE_BIN,
        server,
        "-i",
        INVENTORY,
        "-u",
        ANSIBLE_USER,
        "--private-key",
        SSH_KEY,
        "-m",
        "shell",
        "-a",
        ("echo " + base64.b64encode(command.encode()).decode() + " | base64 -d | bash") if "\n" in command else command
    ]

    log.info(
        "Running Ansible action on %s",
        server
    )

    try:

        result = subprocess.run(
            cmd,
            cwd=ANSIBLE_DIR,
            capture_output=True,
            text=True,
            timeout=120
        )

        success = result.returncode == 0

        audit(
            action="ansible",
            result="success" if success else "failed",
            server=server,
            details={
                "command": command,
                "return_code": result.returncode,
                "stdout": result.stdout[-3000:],
                "stderr": result.stderr[-3000:]
            }
        )

        return {
            "success": success,
            "server": server,
            "return_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr
        }

    except subprocess.TimeoutExpired:

        audit(
            action="ansible",
            result="timeout",
            server=server,
            details={"command": command}
        )

        return {
            "success": False,
            "server": server,
            "error": "Ansible execution timed out"
        }

    except Exception as exc:

        audit(
            action="ansible",
            result="error",
            server=server,
            details={
                "command": command,
                "error": str(exc)
            }
        )

        return {
            "success": False,
            "server": server,
            "error": str(exc)
        }


# ============================================================
# SAFE LINUX REMEDIATIONS
# ============================================================

def linux_remediation(action, server, target=None, confirm=False):

    if not server:
        return {
            "success": False,
            "error": "Server is required"
        }

    # Guarded remediation (see safe_remediation.py): spike/demo load auto, everything else
    # needs approval, certs/keys/.py/configs/protected dirs are never deleted.
    guarded = safe_remediation.handle(
        action, server, target, confirm,
        remote_python=_remote_python,
        run_ansible=run_ansible,
        audit=audit
    )
    if guarded is not None:
        return guarded

    # --------------------------------------------------------
    # DISK CLEANUP
    # --------------------------------------------------------

    if action == "free_disk":
        return {
            "success": True,
            "agent": "linux",
            "intent": "disk_cleanup_wizard",
            "message": "Select a filesystem and review files before deleting. Open the Disk Cleanup page.",
            "url": "/disk-cleanup.html",
            "server": server
        }


    # --------------------------------------------------------
    # FREE MEMORY
    # --------------------------------------------------------

    if action == "free_memory":

        if not confirm:
            return {
                "success": False,
                "confirmation_required": True,
                "action": "free_memory",
                "message": (
                    f"Memory cache cleanup will be executed on "
                    f"{server}. Set confirm=true to execute."
                )
            }

        command = r"""
set -e

echo '=== BEFORE ==='
free -h

sync

if [ -w /proc/sys/vm/drop_caches ]; then
    echo 3 > /proc/sys/vm/drop_caches
fi

echo '=== AFTER ==='
free -h
"""

        return run_ansible(server, command)


    # --------------------------------------------------------
    # CPU REMEDIATION
    # --------------------------------------------------------

    if action == "reduce_cpu":

        if not confirm:
            return {
                "success": False,
                "confirmation_required": True,
                "action": "reduce_cpu",
                "message": (
                    f"CPU remediation may terminate a high CPU "
                    f"process on {server}. Set confirm=true "
                    f"to execute."
                )
            }

        command = r"""
echo '=== TOP CPU PROCESSES ==='
ps -eo pid,ppid,comm,%cpu,%mem --sort=-%cpu | head -15
"""

        return run_ansible(server, command)


    # --------------------------------------------------------
    # KILL PROCESS
    # --------------------------------------------------------

    if action == "kill_process":

        if not target:
            return {
                "success": False,
                "error": (
                    "Process name or PID is required"
                )
            }

        if not confirm:
            return {
                "success": False,
                "confirmation_required": True,
                "action": "kill_process",
                "target": target,
                "message": (
                    f"Process '{target}' on {server} "
                    f"will be terminated. "
                    f"Set confirm=true to execute."
                )
            }

        # PID
        if target.isdigit():

            pid = int(target)

            if pid <= 1:
                return {
                    "success": False,
                    "error": "Refusing to terminate PID 1 or invalid PID"
                }

            command = (
                f"kill -TERM {pid} && "
                f"sleep 3 && "
                f"kill -0 {pid} 2>/dev/null && "
                f"kill -KILL {pid} 2>/dev/null || true"
            )

        else:

            safe_name = re.sub(
                r"[^A-Za-z0-9_.@:-]",
                "",
                target
            )

            if not safe_name:
                return {
                    "success": False,
                    "error": "Invalid process name"
                }

            command = (
                f"pkill -TERM -x {shlex.quote(safe_name)} "
                f"|| true; sleep 3; "
                f"pkill -KILL -x {shlex.quote(safe_name)} "
                f"|| true"
            )

        return run_ansible(server, command)


    # --------------------------------------------------------
    # RESTART SERVICE
    # --------------------------------------------------------

    if action == "restart_service":

        if not target:
            return {
                "success": False,
                "error": "Service name is required"
            }

        safe_service = re.sub(
            r"[^A-Za-z0-9_.@:-]",
            "",
            target
        )

        if not safe_service:
            return {
                "success": False,
                "error": "Invalid service name"
            }

        if not confirm:
            return {
                "success": False,
                "confirmation_required": True,
                "action": "restart_service",
                "target": safe_service,
                "message": (
                    f"Service '{safe_service}' on {server} "
                    f"will be restarted. "
                    f"Set confirm=true to execute."
                )
            }

        command = (
            f"systemctl restart {shlex.quote(safe_service)} && "
            f"systemctl is-active {shlex.quote(safe_service)}"
        )

        return run_ansible(server, command)


    # --------------------------------------------------------
    # TEMP CLEANUP
    # --------------------------------------------------------

    if action == "cleanup_temp":

        if not confirm:
            return {
                "success": False,
                "confirmation_required": True,
                "action": "cleanup_temp",
                "message": (
                    f"Temporary file cleanup on {server} "
                    f"requires confirmation."
                )
            }

        command = r"""
set -e

echo '=== BEFORE ==='
df -h /

find /tmp -xdev -type f -mtime +7 -delete 2>/dev/null || true

echo '=== AFTER ==='
df -h /
"""

        return run_ansible(server, command)


    return {
        "success": False,
        "error": f"Unknown Linux action: {action}"
    }


# ============================================================
# GRAFANA ALERT LISTING — READ ONLY
# ============================================================

def grafana_list_alerts(state="all", severity=None, host=None):
    if state not in ("all", "firing", "normal", "nodata"):
        return {"success": False, "error": "Invalid alert state filter"}
    if not (GRAFANA_TOKEN or GRAFANA_PASSWORD):
        return {"success": False, "error": "Grafana credentials are not configured on the QuantumX backend."}

    headers = {"Accept": "application/json"}
    auth = None
    if GRAFANA_TOKEN:
        headers["Authorization"] = "Bearer " + GRAFANA_TOKEN
    else:
        auth = (GRAFANA_USER, GRAFANA_PASSWORD)

    try:
        response = requests.get(
            GRAFANA_URL + "/api/prometheus/grafana/api/v1/alerts",
            headers=headers, auth=auth, timeout=20,
            proxies={"http": None, "https": None},
        )
        response.raise_for_status()
        body = response.json()
        raw = body.get("data", {}).get("alerts", [])
        if not isinstance(raw, list):
            raise ValueError("Unexpected Grafana alerts response")
    except (requests.RequestException, ValueError) as exc:
        log.warning("Grafana alert read failed: %s", type(exc).__name__)
        return {"success": False, "error": "Unable to retrieve Grafana alerts; check connectivity and authentication."}

    results = []
    for item in raw:
        labels = item.get("labels") or {}
        annotations = item.get("annotations") or {}
        current_state = str(item.get("state") or "Unknown")
        is_firing = current_state.lower() in ("alerting", "firing")
        if state == "firing" and not is_firing:
            continue
        if state == "normal" and current_state.lower() != "normal":
            continue
        if state == "nodata" and current_state.lower() not in ("nodata", "no data"):
            continue
        if severity and str(labels.get("severity", "")).lower() != severity.lower():
            continue
        ci = str(annotations.get("configuration_item") or labels.get("vm_name") or labels.get("instance") or "")
        if host and host.lower() not in ci.lower():
            continue
        results.append({
            "alertname": labels.get("alertname", "Unknown alert"),
            "host": ci,
            "severity": labels.get("severity", "unknown"),
            "state": current_state,
            "summary": annotations.get("summary", ""),
            "tenant": labels.get("tenant", ""),
            "category": annotations.get("servicenow_category") or labels.get("category", ""),
            "subcategory": annotations.get("servicenow_subcategory") or labels.get("subcategory", ""),
            "activeAt": item.get("activeAt", ""),
            "fingerprint": item.get("fingerprint", ""),
            "send_to_snow": str(labels.get("send_to_snow", "")).lower() == "true",
        })
    results.sort(key=lambda a: (a["state"].lower() not in ("alerting", "firing"), a["alertname"], a["host"]))
    shown = results[:100]
    lines = ["Grafana alerts: %d matching (%d shown)." % (len(results), len(shown))]
    for i, a in enumerate(shown, 1):
        lines.append("%d. [%s] %s | %s | %s" % (i, a["state"], a["alertname"], a["host"], a["severity"]))
    return {
        "success": True, "agent": "servicenow", "intent": "alerts",
        "count": len(results), "data": shown, "message": "\n".join(lines),
    }


@app.get("/api/alerts")
def alerts_api(state: str = "all", severity: Optional[str] = None, host: Optional[str] = None):
    return grafana_list_alerts(state=state.lower(), severity=severity, host=host)


# ============================================================
# SERVICENOW / DXC INCIDENT API
# ============================================================

def servicenow_enabled():
    return bool(
        SERVICENOW_URL
        and SERVICENOW_USER
        and SERVICENOW_PASSWORD
    )


def snow_request(method, path="", payload=None, params=None):
    if not servicenow_enabled():
        return {
            "success": False,
            "error": (
                "ServiceNow is not configured. "
                "Check SERVICENOW_URL, SERVICENOW_USER "
                "and SERVICENOW_PASSWORD."
            )
        }

    url = SERVICENOW_URL.rstrip("/")

    if path:
        url += "/" + str(path).lstrip("/")

    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "x-dxc-inf-route-key": (
            SERVICENOW_ASSIGNMENT_GROUP or "serviceNowDev"
        ),
        "x-dxc-inf-user": (
            "ravishekkumar.gaurav@dxc.com"
        )
    }

    try:
        response = requests.request(
            method,
            url,
            auth=(
                SERVICENOW_USER,
                SERVICENOW_PASSWORD
            ),
            headers=headers,
            json=payload,
            params=params,
            timeout=30,
            proxies={
                "http": "http://proxy-nasa.svcs.entsvcs.com:8088/",
                "https": "http://proxy-nasa.svcs.entsvcs.com:8088/"
            }
        )

        try:
            body = response.json()
        except Exception:
            body = response.text

        return {
            "success": 200 <= response.status_code < 300,
            "status_code": response.status_code,
            "data": body
        }

    except Exception as exc:
        return {
            "success": False,
            "error": str(exc)
        }


def snow_create_incident(
    short_description,
    description,
    caller=None,
    urgency="3",
    impact="3"
):
    inf_user = caller or "ravishekkumar.gaurav@dxc.com"

    payload = {
        "caller": inf_user,
        "callerEmail": inf_user,
        "company": "DXC Technology",
        "category": "Hardware",
        "subcategory": "Virtual",
        "shortDescription": short_description,
        "description": description,
        "impact": str(impact),
        "urgency": str(urgency),
        "contactType": "phone",
        "status": "open",
        "createdBy": inf_user,
        "workNote": "Incident created by QuantumX AIOps Agent."
    }

    result = snow_request(
        "POST",
        "",
        payload
    )

    audit(
        action="servicenow_create",
        result="success" if result.get("success") else "failed",
        details={
            "short_description": short_description,
            "response": result
        }
    )

    return result


def snow_get_incident(number):
    if not number:
        return {
            "success": False,
            "error": "Incident number is required."
        }

    return snow_request(
        "GET",
        requests.utils.quote(
            str(number).upper(),
            safe=""
        )
    )


def snow_list_incidents():
    # Retrieve incidents from the proven DXC API.
    result = snow_request(
        "GET",
        "",
        params={
            "caller": "ravishekkumar.gaurav@dxc.com",
            "_records": "200"
        }
    )

    if not result.get("success"):
        return result

    body = result.get("data", {})

    if isinstance(body, list):
        records = body
    elif isinstance(body, dict):
        records = body.get(
            "incidents",
            body.get("data", [])
        )
    else:
        records = []

    if not isinstance(records, list):
        records = []

    # ServiceNow list view: intentionally expose ONLY these fields.
    summary = []

    for inc in records:
        if not isinstance(inc, dict):
            continue

        summary.append({
            "incidentNumber": (
                inc.get("incidentNumber")
                or inc.get("number")
                or ""
            ),
            "priority": inc.get("priority", ""),
            "criticality": (
                inc.get("criticality")
                or inc.get("impact")
                or ""
            )
        })

    return {
        "success": True,
        "status_code": result.get("status_code"),
        "intent": "incidents",
        "data": summary,
        "count": len(summary)
    }


def snow_filter_incidents(field, value):
    result = snow_list_incidents()

    if not result.get("success"):
        return result

    records = result.get("data", [])

    value = str(value).lower().strip()

    filtered = []

    for inc in records:
        actual = inc.get(field, "")

        # API may return values like:
        # priority = "3 - Medium"
        # impact = "3 - Medium"
        # urgency = "3 - Medium"
        # Therefore compare both the full value and numeric prefix.
        actual_text = str(actual).lower().strip()

        if actual_text == value:
            filtered.append(inc)
            continue

        if actual_text.startswith(value + " -"):
            filtered.append(inc)
            continue

        if value in actual_text:
            filtered.append(inc)

    return {
        "success": True,
        "status_code": result.get("status_code"),
        "data": filtered,
        "count": len(filtered),
        "filter": {
            "field": field,
            "value": value
        }
    }


def snow_resolve_incident(number):
    if not number:
        return {
            "success": False,
            "error": "Incident number is required."
        }

    number = str(number).upper()

    result = snow_request(
        "PATCH",
        requests.utils.quote(number, safe=""),
        {
            "status": "Resolved",
            "workNote": (
                "Incident resolved by QuantumX AIOps Agent."
            )
        }
    )

    audit(
        action="servicenow_resolve",
        result="success" if result.get("success") else "failed",
        details={
            "incident": number,
            "response": result
        }
    )

    return result


def snow_close_incident(number):
    if not number:
        return {
            "success": False,
            "error": "Incident number is required."
        }

    number = str(number).upper()

    result = snow_request(
        "PATCH",
        requests.utils.quote(number, safe=""),
        {
            "status": "Closed",
            "workNote": (
                "Incident closed by QuantumX AIOps Agent."
            )
        }
    )

    audit(
        action="servicenow_close",
        result="success" if result.get("success") else "failed",
        details={
            "incident": number,
            "response": result
        }
    )

    return result


def snow_reopen_incident(number):
    if not number:
        return {
            "success": False,
            "error": "Incident number is required."
        }

    number = str(number).upper()

    result = snow_request(
        "PATCH",
        requests.utils.quote(number, safe=""),
        {
            "status": "New",
            "workNote": (
                "Incident reopened by QuantumX AIOps Agent."
            )
        }
    )

    audit(
        action="servicenow_reopen",
        result="success" if result.get("success") else "failed",
        details={
            "incident": number,
            "response": result
        }
    )

    return result


# ============================================================
# ACTION API
# ============================================================

@app.post("/api/action")
def action_api(req: ActionRequest):

    agent = req.agent.lower().strip()
    action = req.action.lower().strip()

    if agent in ("linux", "remediation"):

        return linux_remediation(
            action=action,
            server=req.server,
            target=req.target,
            confirm=req.confirm
        )

    if agent == "servicenow":

        if action == "create_incident":

            if not req.confirm:
                return {
                    "success": False,
                    "confirmation_required": True,
                    "message": (
                        "Creating a ServiceNow incident "
                        "requires confirmation."
                    )
                }

            return snow_create_incident(
                short_description=req.target or "QuantumX AIOps Incident",
                description=(
                    f"Incident created by QuantumX AIOps.\n"
                    f"Server: {req.server or 'N/A'}"
                )
            )

        if action == "resolve_incident":

            if not req.confirm:
                return {
                    "success": False,
                    "confirmation_required": True,
                    "message": (
                        f"Incident {req.target} will be resolved. "
                        f"Set confirm=true to execute."
                    )
                }

            return snow_resolve_incident(
                req.target
            )

        return {
            "success": False,
            "error": f"Unknown ServiceNow action: {action}"
        }

    return {
        "success": False,
        "error": f"Unknown agent: {agent}"
    }


# ============================================================
# CHAT ROUTER
# ============================================================

def route_chat(agent, message, server=None, confirm=False):

    agent = agent.lower().strip()
    q = message.lower().strip()

    # --------------------------------------------------------
    # MONITORING
    # --------------------------------------------------------

    if agent == "patch":
        import qx_patch_console
        return qx_patch_console.chat(message, server)

    if agent == "security":
        import qx_sec_console
        return qx_sec_console.chat(message, server)

    if agent == "loadtest":
        import qx_load_console
        return qx_load_console.chat(message, server)

    if agent == "remediation":
        if q in ("", "help", "hi", "hello", "menu"):
            return remediation_menu()

        result = simulation_dispatch(message)
        result["server"] = server
        return result

    if agent == "monitoring":

        if "cpu" in q:
            metric = "cpu"

        elif "memory" in q or "ram" in q:
            metric = "memory"

        elif "disk" in q:
            metric = "disk"

        elif "filesystem" in q or "file system" in q:
            metric = "filesystems"

        elif "process" in q:
            metric = "processes"

        elif "service" in q:
            metric = "services"

        elif "port" in q:
            metric = "ports"

        else:
            metric = "summary"

        return {
            "success": True,
            "agent": "monitoring",
            "metric": metric,
            "data": monitoring_request(
                server,
                metric
            )
        }


    # --------------------------------------------------------
    # LINUX
    # --------------------------------------------------------

    if agent == "linux":

        if (
            "free disk" in q
            or "disk cleanup" in q
            or "clean disk" in q
            or "disk space" in q
        ):
            action = "free_disk"

        elif (
            "free memory" in q
            or "clear memory" in q
            or "memory cleanup" in q
        ):
            action = "free_memory"

        elif (
            "kill process" in q
            or "terminate process" in q
        ):
            action = "kill_process"

        elif (
            "restart service" in q
            or "restart the service" in q
        ):
            action = "restart_service"

        elif (
            "cleanup temp" in q
            or "clean temp" in q
        ):
            action = "cleanup_temp"

        elif (
            "cpu" in q
            and (
                "high" in q
                or "reduce" in q
                or "remediate" in q
            )
        ):
            action = "reduce_cpu"

        else:

            return {
                "success": True,
                "agent": "linux",
                "message": (
                    "Linux Agent ready. Supported actions: "
                    "free disk, free memory, reduce CPU, "
                    "kill process, restart service and "
                    "cleanup temporary files."
                )
            }

        target = None

        m = re.search(
            r"(?:process|pid)\s+([A-Za-z0-9_.@:-]+)",
            q
        )

        if m:
            target = m.group(1)

        m = re.search(
            r"service\s+([A-Za-z0-9_.@:-]+)",
            q
        )

        if action == "restart_service" and m:
            target = m.group(1)

        return linux_remediation(
            action,
            server,
            target,
            confirm
        )


    # --------------------------------------------------------
    # --------------------------------------------------------
    # SERVICENOW
    # --------------------------------------------------------

    if agent == "servicenow":

        # Grafana alert queries must take precedence over incident queries.
        if "alert" in q and any(x in q for x in ("list", "show", "get", "find", "firing", "active")):
            state = "firing" if any(x in q for x in ("firing", "active")) else "all"
            if "normal" in q:
                state = "normal"
            elif "no data" in q or "nodata" in q:
                state = "nodata"
            severity = next((x for x in ("critical", "major", "minor", "warning") if x in q), None)
            host_match = re.search(r"(?:for|on|host)\s+(uspl[a-z0-9.-]+)", q)
            return grafana_list_alerts(state=state, severity=severity,
                                       host=host_match.group(1) if host_match else None)

        # -----------------------------------------------
        # HELP
        # -----------------------------------------------
        if q in (
            "",
            "hello",
            "hi",
            "help",
            "helo",
            "what can you do"
        ):
            return {
                "success": True,
                "agent": "servicenow",
                "intent": "help",
                "message": (
                    "ServiceNow Agent is ready.\n\n"
                    "I can help with:\n"
                    "• Create an incident\n"
                    "• Get incident details\n"
                    "• List incidents\n"
                    "• List alerts / List firing alerts\n"
                    "• Filter incidents by priority\n"
                    "• Filter incidents by impact\n"
                    "• Filter incidents by urgency / severity\n"
                    "• Filter incidents by status\n"
                    "• Resolve an incident\n"
                    "• Close an incident\n"
                    "• Reopen an incident\n\n"
                    "Examples:\n"
                    "• Create a ticket for server issue\n"
                    "• Create incident: application is down\n"
                    "• Get incident INC3635550\n"
                    "• List incidents\n"
                    "• List high priority incidents\n"
                    "• List critical incidents\n"
                    "• List new incidents\n"
                    "• Resolve INC3635550\n"
                    "• Close INC3635550\n"
                    "• Reopen INC3635550"
                )
            }

        # -----------------------------------------------
        # EXTRACT INCIDENT NUMBER
        # -----------------------------------------------
        m = re.search(
            r"\b(INC\d+)\b",
            message,
            re.IGNORECASE
        )

        number = m.group(1).upper() if m else None

        # -----------------------------------------------
        # GET INCIDENT
        # -----------------------------------------------
        if (
            number
            and (
                "get" in q
                or "details" in q
                or "detail" in q
                or "show" in q
                or "find" in q
                or "information" in q
            )
        ):
            return snow_get_incident(number)

        # -----------------------------------------------
        # RESOLVE INCIDENT
        # -----------------------------------------------
        if (
            number
            and (
                "resolve" in q
                or "resolved" in q
            )
        ):
            if not confirm:
                return {
                    "success": False,
                    "confirmation_required": True,
                    "agent": "servicenow",
                    "action": "resolve_incident",
                    "incident": number,
                    "message": (
                        f"Incident {number} will be resolved. "
                        "Please confirm."
                    )
                }

            return snow_resolve_incident(number)

        # -----------------------------------------------
        # CLOSE INCIDENT
        # -----------------------------------------------
        if (
            number
            and (
                "close" in q
                or "closed" in q
            )
        ):
            if not confirm:
                return {
                    "success": False,
                    "confirmation_required": True,
                    "agent": "servicenow",
                    "action": "close_incident",
                    "incident": number,
                    "message": (
                        f"Incident {number} will be closed. "
                        "Please confirm."
                    )
                }

            return snow_close_incident(number)

        # -----------------------------------------------
        # REOPEN INCIDENT
        # -----------------------------------------------
        if (
            number
            and (
                "reopen" in q
                or "re-open" in q
            )
        ):
            if not confirm:
                return {
                    "success": False,
                    "confirmation_required": True,
                    "agent": "servicenow",
                    "action": "reopen_incident",
                    "incident": number,
                    "message": (
                        f"Incident {number} will be reopened. "
                        "Please confirm."
                    )
                }

            return snow_reopen_incident(number)

        # -----------------------------------------------
        # CREATE INCIDENT
        # -----------------------------------------------
        if (
            "create" in q
            and (
                "ticket" in q
                or "incident" in q
            )
        ):
            if not confirm:
                return {
                    "success": False,
                    "confirmation_required": True,
                    "agent": "servicenow",
                    "action": "create_incident",
                    "message": (
                        "I can create a ServiceNow incident. "
                        "Please confirm."
                    )
                }

            return snow_create_incident(
                short_description=message[:160],
                description=(
                    f"QuantumX request:\n{message}\n"
                    f"Server: {server or 'N/A'}"
                )
            )

        # -----------------------------------------------
        # LIST INCIDENTS
        # -----------------------------------------------
        list_words = (
            "list",
            "show",
            "get",
            "find"
        )

        if (
            any(word in q for word in list_words)
            and (
                "incident" in q
                or "ticket" in q
            )
        ):

            # Status filters
            status_map = {
                "new": "status",
                "open": "status",
                "opened": "status",
                "resolved": "status",
                "closed": "status",
                "in progress": "status",
                "in-progress": "status"
            }

            for phrase, field in status_map.items():
                if phrase in q:
                    return snow_filter_incidents(
                        field,
                        phrase.title()
                    )

            # Priority filters
            if "critical priority" in q:
                return snow_filter_incidents(
                    "priority",
                    "1"
                )

            if "high priority" in q:
                return snow_filter_incidents(
                    "priority",
                    "2"
                )

            if "medium priority" in q:
                return snow_filter_incidents(
                    "priority",
                    "3"
                )

            if "low priority" in q:
                return snow_filter_incidents(
                    "priority",
                    "4"
                )

            # Severity / impact
            if "critical" in q:
                return snow_filter_incidents(
                    "impact",
                    "1"
                )

            if "high severity" in q:
                return snow_filter_incidents(
                    "impact",
                    "2"
                )

            if "medium severity" in q:
                return snow_filter_incidents(
                    "impact",
                    "3"
                )

            if "low severity" in q:
                return snow_filter_incidents(
                    "impact",
                    "4"
                )

            # Explicit impact
            if "impact 1" in q:
                return snow_filter_incidents("impact", "1")

            if "impact 2" in q:
                return snow_filter_incidents("impact", "2")

            if "impact 3" in q:
                return snow_filter_incidents("impact", "3")

            # Explicit urgency
            if "urgency 1" in q:
                return snow_filter_incidents("urgency", "1")

            if "urgency 2" in q:
                return snow_filter_incidents("urgency", "2")

            if "urgency 3" in q:
                return snow_filter_incidents("urgency", "3")

            # Default list
            return snow_list_incidents()

        # -----------------------------------------------
        # SHORT CREATE PHRASES
        # -----------------------------------------------
        if (
            "ticket" in q
            or "incident" in q
        ) and (
            "create" in q
            or "raise" in q
            or "open" in q
        ):
            if not confirm:
                return {
                    "success": False,
                    "confirmation_required": True,
                    "agent": "servicenow",
                    "action": "create_incident",
                    "message": (
                        "I can create a ServiceNow incident. "
                        "Please confirm."
                    )
                }

            return snow_create_incident(
                short_description=message[:160],
                description=(
                    f"QuantumX request:\n{message}\n"
                    f"Server: {server or 'N/A'}"
                )
            )

        return {
            "success": True,
            "agent": "servicenow",
            "intent": "help",
            "message": (
                "ServiceNow Agent is ready.\n\n"
                "Try:\n"
                "• Create incident: application is down\n"
                "• Get incident INC3635550\n"
                "• List incidents\n"
                "• List high priority incidents\n"
                "• List critical incidents\n"
                "• List new incidents\n"
                "• Resolve INC3635550\n"
                "• Close INC3635550\n"
                "• Reopen INC3635550"
            )
        }


    return {
        "success": False,
        "error": f"Unknown agent: {agent}"
    }


# ============================================================
# CHAT API
# ============================================================

@app.post("/api/chat")
def chat(req: AgentRequest):

    if req.agent not in AGENTS:

        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "error": (
                    f"Unknown agent '{req.agent}'. "
                    f"Available agents: "
                    f"{list(AGENTS.keys())}"
                )
            }
        )

    log.info(
        "Agent=%s Server=%s Message=%s Confirm=%s",
        req.agent,
        req.server,
        req.message,
        req.confirm
    )

    result = route_chat(
        req.agent,
        req.message,
        req.server,
        req.confirm
    )

    return {
        **result,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "request_id": str(uuid.uuid4())
    }


# ============================================================
# AUDIT
# ============================================================

@app.get("/api/audit")
def audit_api():

    if not os.path.exists(AUDIT_LOG):
        return {
            "success": True,
            "records": []
        }

    records = []

    with open(AUDIT_LOG) as f:

        for line in f.readlines()[-100:]:
            try:
                records.append(
                    json.loads(line)
                )
            except Exception:
                pass

    return {
        "success": True,
        "records": records
    }


# ============================================================
# MAIN
# ============================================================


# ============================================================
# GUIDED DISK CLEANUP - READ ONLY SCAN + EXPLICIT DELETE
# ============================================================
from pydantic import Field

# Only temporary directories are eligible for deletion in this initial safe release.
CLEANUP_ROOTS = ("/tmp", "/var/tmp")

class DiskDeleteRequest(BaseModel):
    server: str
    files: list = Field(default_factory=list)
    confirm: bool = False


def _remote_python(server, source, arguments):
    # Run fixed Python source via one-line Ansible shell argument.
    encoded = base64.b64encode(source.encode("utf-8")).decode("ascii")
    args = base64.b64encode(json.dumps(arguments).encode("utf-8")).decode("ascii")
    cmd = "python3 -c " + shlex.quote(
        "import base64,sys,json;sys.argv=['remote',json.loads(base64.b64decode('" + args + "'))];exec(compile(base64.b64decode('" + encoded + "'),'<quantumx>','exec'))"
    )
    result = run_ansible(server, cmd)
    if not result.get("success"):
        return {"success": False, "error": result.get("stderr") or result.get("error") or "Ansible failed"}
    out = result.get("stdout", "")
    marker = "QUANTUMX_JSON:"
    if marker not in out:
        return {"success": False, "error": "Remote response missing JSON marker", "stdout": out[-1000:]}
    try:
        return json.loads(out.rsplit(marker, 1)[-1].splitlines()[0])
    except (ValueError, IndexError):
        return {"success": False, "error": "Remote response JSON invalid"}


DISK_REMOTE = r'''
import os,sys,json,stat
arg=sys.argv[1]
mode=arg.get('mode')
roots=('/tmp','/var/tmp')
def emit(data): print('QUANTUMX_JSON:'+json.dumps(data))
def allowed(path):
    if not isinstance(path,str) or not os.path.isabs(path): return False
    if not any(path.startswith(r+'/') for r in roots): return False
    if any(part in ('.','..') for part in path.split('/')): return False
    return True
if mode=='filesystems':
    entries=[]
    for root in roots:
        try:
            v=os.statvfs(root)
            entries.append({'path':root,'filesystem':os.path.realpath(root),'total_bytes':v.f_blocks*v.f_frsize,'free_bytes':v.f_bavail*v.f_frsize})
        except OSError: pass
    emit({'success':True,'filesystems':entries})
elif mode=='scan':
    root=arg.get('root')
    if root not in roots: emit({'success':False,'error':'Unsupported cleanup directory'})
    else:
        items=[]
        rootdev=os.stat(root).st_dev
        for base,dirs,files in os.walk(root,followlinks=False):
            dirs[:]=[d for d in dirs if not os.path.islink(os.path.join(base,d)) and os.lstat(os.path.join(base,d)).st_dev==rootdev]
            for name in files:
                path=os.path.join(base,name)
                try:
                    st=os.lstat(path)
                    if stat.S_ISREG(st.st_mode) and st.st_dev==rootdev and st.st_nlink==1:
                        items.append({'path':path,'bytes':st.st_size,'mtime':int(st.st_mtime),'inode':st.st_ino})
                except OSError: pass
        items.sort(key=lambda f:f['bytes'],reverse=True)
        emit({'success':True,'files':items[:200], 'total_candidates':len(items),'truncated':len(items)>200})
elif mode=='delete':
    selected=arg.get('files',[])
    if not isinstance(selected,list) or len(selected)>50: emit({'success':False,'error':'Choose up to 50 files'})
    else:
        results=[]
        for f in selected:
            path=f.get('path') if isinstance(f,dict) else None
            if not allowed(path):
                results.append({'path':path,'deleted':False,'error':'Path not permitted'});continue
            try:
                # Refuse symlinks, hard links, and files modified since preview.
                st=os.lstat(path)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_ino!=f.get('inode') or st.st_size!=f.get('bytes') or int(st.st_mtime)!=f.get('mtime'):
                    raise ValueError('File changed or unsafe; rescan')
                # Also reject symlinked parent directories.
                parent=os.path.dirname(path)
                while parent not in roots:
                    if os.path.islink(parent): raise ValueError('Symlink parent')
                    parent=os.path.dirname(parent)
                    if parent=='/': raise ValueError('Invalid parent')
                os.unlink(path)
                results.append({'path':path,'deleted':True,'bytes':st.st_size})
            except (OSError,ValueError) as exc:
                results.append({'path':path,'deleted':False,'error':str(exc)})
        emit({'success':True,'results':results,'deleted_count':sum(bool(r['deleted']) for r in results)})
else: emit({'success':False,'error':'Invalid operation'})
'''


@app.get("/api/linux/filesystems")
def disk_filesystems(server: str):
    return _remote_python(server, DISK_REMOTE, {"mode": "filesystems"})


@app.get("/api/linux/files")
def disk_files(server: str, root: str = "/tmp"):
    if root not in CLEANUP_ROOTS:
        raise HTTPException(400, "Only /tmp and /var/tmp are supported")
    return _remote_python(server, DISK_REMOTE, {"mode": "scan", "root": root})


@app.post("/api/linux/delete-files")
def disk_delete(req: DiskDeleteRequest):
    if not req.confirm:
        return {"success": False, "confirmation_required": True, "message": "Explicit confirmation required"}
    if not req.files or len(req.files)>50:
        raise HTTPException(400, "Select 1 to 50 files")
    if any(not isinstance(f,dict) or not isinstance(f.get('path'),str) or not any(f['path'].startswith(r+'/') for r in CLEANUP_ROOTS) for f in req.files):
        raise HTTPException(400, "Invalid file selection")
    result = _remote_python(req.server, DISK_REMOTE, {"mode": "delete", "files": req.files})
    audit("disk_delete_selected", "success" if result.get("success") else "failed", req.server, {"paths": [f['path'] for f in req.files], "result": result})
    return result

# QX_METRICS_V1  (added by patch_backend_metrics.py - safe to remove this whole block)
try:
    import time as _qm_time
    import qx_metrics as _qm
    from fastapi import Response as _QmResponse
    from starlette.routing import Match as _QmMatch
    _qm.SERVICE = "backend"

    def _qm_template(request):
        try:
            for route in request.app.router.routes:
                match, _ = route.matches(request.scope)
                if match == _QmMatch.FULL:
                    return getattr(route, "path", None) or "unmatched"
        except Exception:
            pass
        return "unmatched"

    @app.middleware("http")
    async def _qm_http_middleware(request, call_next):
        if request.url.path == "/metrics":
            return await call_next(request)
        started = _qm_time.time()
        status = 500
        _qm.REGISTRY.gauge_add("qx_http_requests_in_flight", {"service": "backend"}, 1, "Requests being handled now.")
        try:
            response = await call_next(request)
            status = response.status_code
            return response
        finally:
            _qm.REGISTRY.gauge_add("qx_http_requests_in_flight", {"service": "backend"}, -1)
            _qm.REGISTRY.observe("qx_http_request_duration_seconds",
                                 {"service": "backend", "method": request.method,
                                  "path": _qm_template(request), "status": str(status)},
                                 _qm_time.time() - started, "HTTP request duration.")

    @app.get("/metrics", include_in_schema=False)
    def _qm_metrics_endpoint():
        return _QmResponse(content=_qm.render_all(), media_type="text/plain; version=0.0.4; charset=utf-8")

    for _qm_name in ("run_ansible", "_remote_python", "snow_request", "snow_list_incidents",
                     "grafana_list_alerts"):
        if _qm_name in globals():
            globals()[_qm_name] = _qm.timed(globals()[_qm_name], _qm_name)

    if "audit" in globals():
        _qm_orig_audit = globals()["audit"]

        def _qm_audit(*args, **kwargs):
            try:
                action = kwargs.get("action") or (args[0] if args else "unknown")
                result = kwargs.get("result") or (args[1] if len(args) > 1 else "unknown")
                _qm.REGISTRY.counter_inc("qx_audit_events_total",
                                         {"action": str(action)[:60], "result": str(result)[:20]},
                                         1, "Audited QuantumX actions.")
            except Exception:
                pass
            return _qm_orig_audit(*args, **kwargs)

        globals()["audit"] = _qm_audit
except Exception:          # never stop the backend because of monitoring
    try:
        import logging as _qm_logging
        _qm_logging.getLogger("uvicorn.error").exception("QuantumX metrics NOT enabled")
    except Exception:
        pass


# QX_RESOLVE_VERIFY_V1  (added by patch_backend_resolve_verify.py - safe to remove this whole block)
try:
    import re as _rv_re
    import json as _rv_json
    import time as _rv_time

    def _rv_read_status(number, attempts=3):
        state = None
        for i in range(attempts):
            try:
                reply = snow_get_incident(number)
                text = _rv_json.dumps(reply.get("data"), default=str) if isinstance(reply, dict) else ""
                found = [x.lower() for x in _rv_re.findall(r'"status"\s*:\s*"([^"]+)"', text)
                         if x.lower() not in ("success", "error", "ok")]
                if any(x in ("resolved", "closed") for x in found):
                    return next(x for x in found if x in ("resolved", "closed"))
                if found:
                    state = found[-1]
            except Exception:
                pass
            if i < attempts - 1:
                _rv_time.sleep(2)
        return state

    def snow_resolve_incident(number, _orig=snow_resolve_incident):
        res = _orig(number)
        try:
            if not isinstance(res, dict) or not res.get("success"):
                return res
            body = res.get("data")
            if isinstance(body, dict) and str(body.get("status", "success")).lower() not in ("success", "ok"):
                res["success"] = False
                res["error"] = "ServiceNow said: %s" % str(body.get("message") or body.get("status"))[:120]
                return res
            state = _rv_read_status(str(number).upper())
            res["confirmed_status"] = state
            if state in ("resolved", "closed"):
                res["message"] = "Incident %s is %s in ServiceNow (confirmed)." % (str(number).upper(), state)
            elif state is None:
                res["note"] = "Resolve request accepted, but the ticket could not be read back to confirm. Check it in ServiceNow."
            else:
                res["success"] = False
                res["error"] = "ServiceNow accepted the resolve but the ticket still shows status '%s'." % state
            try:
                audit(action="servicenow_resolve_verified", result="success" if res.get("success") else "failed",
                      details={"incident": str(number).upper(), "confirmed_status": state})
            except Exception:
                pass
        except Exception:
            pass
        return res
except Exception:          # never stop the backend because of this check
    pass


if __name__ == "__main__":

    import uvicorn

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8030,
        log_level="info"
    )


# QuantumX disk E2E dashboard: read-only observability, no alternate remediation engine.
@app.get("/api/quantumx/disk-e2e/status")
def quantumx_disk_e2e_status(host=None, mount=None):
    import subprocess
    host = host or "usplsgcalinl05.gtco.elb"
    mount = mount or "/tmp"
    result = {"success": True, "host": host, "mount": mount,
              "expected_alert": "QuantumX_Server05_Disk_Simulation",
              "relay_remediation_alert": "HighDiskUsage", "checks": {},
              "warnings": ["Test Grafana alert name differs from relay HighDiskUsage remediation mapping.",
                           "Existing relay cleanup policy may require >=85% usage and files aged >=1h.",
                           "No automatic remediation or incident creation is initiated by this read-only status endpoint."]}
    try:
        cmd = [ANSIBLE_BIN, host, "-i", INVENTORY, "-m", "command", "-a", "df -P " + mount]
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=25)
        match = re.search(r"(?m)^\S+\s+\d+\s+\d+\s+\d+\s+(\d+)%\s+" + re.escape(mount) + r"\s*$", p.stdout)
        result["checks"]["disk"] = {"ok": p.returncode == 0 and bool(match),
                                       "usage_percent": int(match.group(1)) if match else None,
                                       "mount": mount, "host": host,
                                       "error": "" if match else ("Unable to read " + mount + " utilization on " + host + " via Ansible")}
    except Exception as exc:
        result["checks"]["disk"] = {"ok": False, "error": type(exc).__name__}
    try:
        alerts = grafana_list_alerts()
        _short = host.split(".")[0]
        matching = [a for a in alerts.get("data", [])
                    if a.get("alertname") in (result["expected_alert"], "HighDiskUsage")
                    and (_short in str(a) or a.get("alertname") == result["expected_alert"])]
        result["checks"]["grafana"] = {"ok": alerts.get("success") is True,
             "alerts": matching, "error": alerts.get("error", "")}
    except Exception as exc:
        result["checks"]["grafana"] = {"ok": False, "error": type(exc).__name__}
    result["checks"]["servicenow"] = {"ok": servicenow_enabled(),
         "note": "Backend credentials configured only; incident creation not proven."}
    result["checks"]["remediation"] = {"ok": None,
         "note": "Existing incident relay owns disk remediation. No new remediation is installed."}
    result["timestamp"] = datetime.now(timezone.utc).isoformat()
    return result


# Disk E2E consolidated evidence endpoint: non-destructive and scoped to server05.
@app.get("/api/quantumx/disk-e2e/evidence")
def quantumx_disk_e2e_evidence(host=None, mount=None):
    import subprocess as _sp, urllib.request as _ur
    host = host or "usplsgcalinl05.gtco.elb"
    mount = mount or "/tmp"
    report = {"host":host, "mount":mount, "checks":{}, "ready":False}
    checks=report["checks"]
    try:
        status=quantumx_disk_e2e_status(host, mount)
        checks.update(status.get("checks",{}))
    except Exception as e:
        checks["backend_status"]={"ok":False,"error":type(e).__name__}
    try:
        policy_path='/opt/incident-relay/disk_remediation.json'
        with open(policy_path,encoding='utf-8') as f: policy=json.load(f)
        public={k:policy.get(k) for k in ('cleanup_policy_version','disk_threshold_percent','retention_age','dry_run','auto_resolve','approved_paths','playbook')}
        checks['relay_policy']={"ok":True,"policy":public}
    except Exception as e:
        checks['relay_policy']={"ok":False,"error":type(e).__name__}
    try:
        logpath='/opt/incident-relay/playbook_execution_log.jsonl'
        matches=[]
        with open(logpath,encoding='utf-8',errors='replace') as f:
            from collections import deque
            for line in deque(f,maxlen=400):
                try: item=json.loads(line)
                except ValueError: continue
                if str(item.get('host','')).split('.')[0]==host.split('.')[0] and item.get('alertname')=='HighDiskUsage':
                    matches.append({k:item.get(k) for k in ('timestamp','incident_number','host','alertname','success','applied','duration_seconds')})
        checks['remediation_audit']={"ok":bool(matches),"records":matches[-5:]}
    except Exception as e:
        checks['remediation_audit']={"ok":False,"error":type(e).__name__}
    try:
        # A read-only API request. Existing snow_list_incidents intentionally returns only limited fields.
        data=snow_list_incidents()
        checks['incident_api']={"ok":data.get('success') is True,"visible_count":data.get('count',0),
                                "note":"Incident list is reachable; host/alert correlation requires relay evidence."}
    except Exception as e:
        checks['incident_api']={"ok":False,"error":type(e).__name__}
    try:
        import requests as _requests
        url=os.environ.get('GRAFANA_URL','http://usplsgcalinl03.gtco.elb:3000').rstrip('/')
        headers={};auth=None
        token=os.environ.get('GRAFANA_TOKEN','')
        password=os.environ.get('GRAFANA_PASSWORD','')
        if token:headers['Authorization']='Bearer '+token
        elif password:auth=(os.environ.get('GRAFANA_USER','admin'),password)
        if token or password:
            r=_requests.get(url+'/api/v1/provisioning/alert-rules/quantumx-server05-disk-test',headers=headers,auth=auth,timeout=8)
            if r.status_code==200:
                rule=r.json();checks['grafana_rule']={"ok":True,"title":rule.get('title'),"paused":rule.get('isPaused'),"labels":rule.get('labels',{}),"for":rule.get('for')}
            else:checks['grafana_rule']={"ok":False,"http_status":r.status_code}
        else:
            # Probe unauthenticated endpoint without claiming alert status.
            r=_requests.get(url+'/api/health',timeout=6)
            checks['grafana_rule']={"ok":False,"reachable":r.status_code==200,"error":"Grafana rule authentication not configured"}
    except Exception as e:checks['grafana_rule']={"ok":False,"error":type(e).__name__}
    # Live firing alerts, not provisioned rule metadata. Match server and mount.
    try:
        import requests as _rq
        url=os.environ.get('GRAFANA_URL','http://usplsgcalinl03.gtco.elb:3000').rstrip('/')
        headers={}; auth=None
        token=os.environ.get('GRAFANA_TOKEN','')
        password=os.environ.get('GRAFANA_PASSWORD','')
        if token: headers['Authorization']='Bearer '+token
        elif password: auth=(os.environ.get('GRAFANA_USER','admin'),password)
        if token or password:
            response=_rq.get(url+'/api/alertmanager/grafana/api/v2/alerts',headers=headers,auth=auth,timeout=8)
            response.raise_for_status()
            observed=[]
            for a in response.json():
                labels=a.get('labels') or {}
                name=labels.get('alertname','')
                if name not in ('HighDiskUsage','QuantumX_Server05_Disk_Simulation'):continue
                if not any('server05' in str(v).lower() or 'usplsgcalinl05' in str(v).lower() for v in labels.values()):continue
                if labels.get('mountpoint',labels.get('mount','/tmp'))!='/tmp':continue
                observed.append({'alertname':name,'labels':labels,'startsAt':a.get('startsAt'),
                                 'status':a.get('status',{}),'fingerprint':a.get('fingerprint')})
            checks['grafana']={'ok':True,'alerts':observed,'count':len(observed)}
        else:checks['grafana']={'ok':False,'alerts':[],'error':'No Grafana credentials'}
    except Exception as e:
        checks['grafana']={'ok':False,'alerts':[],'error':type(e).__name__+': '+str(e)[:120]}
    report['ready']=all(checks.get(k,{}).get('ok') is True for k in ('disk','grafana_rule','incident_api','relay_policy'))
    report['e2e_proven']=False  # No evidence of the same alert -> incident -> cleanup -> recovery chain.
    report['next_action']='Reconcile alertname=HighDiskUsage, 85% threshold and >=1h eligible files before any live test.'
    report['timestamp']=datetime.now(timezone.utc).isoformat()
    return report

# Guarded six-scenario operator console; keeps existing agents and relay unchanged.
from simulation_console import register as _register_simulation_console
_register_simulation_console(app, ANSIBLE_BIN, INVENTORY, snow_create_incident, quantumx_disk_e2e_evidence)

import qx_load_console
qx_load_console.register(app, snow_resolve_incident, snow_close_incident, audit, snow_request)

import qx_sec_console
qx_sec_console.register(app, ANSIBLE_BIN, INVENTORY, ANSIBLE_USER, SSH_KEY, ANSIBLE_DIR, audit)

import qx_patch_console
qx_patch_console.register(app, ANSIBLE_BIN, INVENTORY, ANSIBLE_USER, SSH_KEY, ANSIBLE_DIR, audit)

from multi_monitor import register as _register_multi_monitor
_register_multi_monitor(app, ANSIBLE_BIN, INVENTORY, snow_create_incident)
