import json
import re
import os
import time
import logging
import subprocess
import socketserver
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from remediation_reporting import handle_request as handle_reporting_request

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("incident-relay")

INCIDENT_API_URL = "https://api.dev.platform.dxc.com/inc1-dev/dxc/incident/R2/incidents"
INCIDENT_API_USER = "usergra1"
INCIDENT_API_PASS = "]N<m0AjX~N(~]g)Ac0{Yp6g=RlvdFHbW"
ROUTE_KEY = "serviceNowDev"
INF_USER = "ravishekkumar.gaurav@dxc.com"

TICKET_DELAY_SECONDS = int(os.environ.get("TICKET_DELAY_SECONDS", "20"))
REMEDIATION_DELAY_SECONDS = int(os.environ.get("REMEDIATION_DELAY_SECONDS", "30"))
RESOLVED_LOOKBACK_MINUTES = int(os.environ.get("RESOLVED_LOOKBACK_MINUTES", "60"))

SEVERITY_MAP = {
    "critical": {"impact": "1", "urgency": "1"},
    "high": {"impact": "2", "urgency": "2"},
    "warning": {"impact": "3", "urgency": "3"},
    "info": {"impact": "4", "urgency": "4"},
}
DEFAULT_IU = {"impact": "3", "urgency": "4"}

REMEDIATION_HOST_MAP_FILE = "/opt/incident-relay/remediation_hosts.json"

def load_remediation_host_map():
    try:
        with open(REMEDIATION_HOST_MAP_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        if not isinstance(data, dict):
            raise ValueError("remediation_hosts.json must contain a JSON object")

        return data

    except Exception:
        log.exception(
            "Failed to load remediation host map from %s",
            REMEDIATION_HOST_MAP_FILE
        )
        raise


REMEDIATION_HOST_MAP = load_remediation_host_map()

PLAYBOOK_EXECUTION_LOG = "/opt/incident-relay/playbook_execution_log.jsonl"


def log_playbook_execution(entry):
    with open(PLAYBOOK_EXECUTION_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")


def read_playbook_executions():
    import os
    if not os.path.exists(PLAYBOOK_EXECUTION_LOG):
        return []
    with open(PLAYBOOK_EXECUTION_LOG) as f:
        return [json.loads(line) for line in f if line.strip()]


def automation_coverage():
    """Real coverage ratio: how many distinct alert types seen in ticket
    history actually have a remediation mapped, vs don't."""
    seen_alertnames = set()
    try:
        for inc in list_incidents():
            desc = inc.get("workNotesText", "") or inc.get("shortDescription", "")
            for name in list(REMEDIATION_ACTIONS.keys()) + list(ALERT_KEYWORDS.keys()):
                if name in desc:
                    seen_alertnames.add(name)
    except Exception:
        log.exception("Failed to compute automation coverage from incident history")

    mapped = [a for a in seen_alertnames if a in REMEDIATION_ACTIONS]
    unmapped = [a for a in seen_alertnames if a not in REMEDIATION_ACTIONS]
    total = len(seen_alertnames)
    return {
        "total_distinct_alert_types_seen": total,
        "mapped_count": len(mapped),
        "unmapped_count": len(unmapped),
        "coverage_percent": round((len(mapped) / total) * 100, 1) if total else 0,
        "mapped_alert_types": sorted(mapped),
        "unmapped_alert_types": sorted(unmapped),
        "all_configured_remediation_types": sorted(REMEDIATION_ACTIONS.keys()),
    }


DISK_REMEDIATION_CONFIG_FILE = "/opt/incident-relay/disk_remediation.json"


def load_disk_remediation_config():
    try:
        with open(DISK_REMEDIATION_CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        if not isinstance(data, dict):
            raise ValueError(
                "disk_remediation.json must contain a JSON object"
            )

        return data

    except Exception:
        log.exception(
            "Failed to load disk remediation config from %s",
            DISK_REMEDIATION_CONFIG_FILE
        )
        raise


DISK_REMEDIATION_CONFIG = load_disk_remediation_config()

ANSIBLE_INVENTORY = "/opt/DeliveryTools/ansible/inventory.ini"

ALERT_KEYWORDS = {
    "HighCPUUsage": "cpu",
    "HighMemoryUsage": "memory",
    "HighDiskUsage": "disk",
    "NodeExporterDown": "node exporter",
    "BlackboxExporterDown": "blackbox exporter",
    "SNMPExporterDown": "snmp exporter",
}

# Remediation policy:
# - exporter alerts: restart the corresponding systemd service
# - HighDiskUsage: execute the dedicated disk remediation playbook
# - HighDiskUsage NEVER resolves ServiceNow directly; Grafana resolved
#   webhook must confirm that the alert actually cleared.
REMEDIATION_ACTIONS = {
    "NodeExporterDown": {
        "type": "systemd",
        "unit": "node_exporter",
        "auto_resolve": True,
    },
    "BlackboxExporterDown": {
        "type": "systemd",
        "unit": "blackbox_exporter",
        "auto_resolve": True,
    },
    "SNMPExporterDown": {
        "type": "systemd",
        "unit": "snmp_exporter",
        "auto_resolve": True,
    },

    "HighDiskUsage": {
        "type": "playbook",
        "auto_resolve": False,
    },

    "HighCPUUsage": {
        "type": "playbook",
        "playbook": "/opt/incident-relay/remediation/playbooks/cpu_remediation.yml",
        "test_force_remediation": False,
        "auto_resolve": False,
    },
    "HighMemoryUsage": {
        "type": "playbook",
        "playbook": "/opt/incident-relay/remediation/playbooks/memory_remediation.yml",
        "test_force_remediation": False,
        "auto_resolve": False,
    },
}

def resolve_host_identifier(labels):
    """Returns the correct identifier for ticket deduplication/matching.
    Prefers 'vm_name' (present on tenant VM alerts, where 'instance' is
    just the exporter's own scrape address, not the actual VM) - falls
    back to instance-derived hostname for core infrastructure alerts
    (node_exporter, blackbox, snmp) where 'instance' IS the real host."""
    vm_name = labels.get("vm_name")
    if vm_name:
        return vm_name
    return (labels.get("instance") or "").split(":")[0]


def build_body(labels, annotations):
    sev = (labels.get("severity") or "warning").lower()
    iu = SEVERITY_MAP.get(sev, DEFAULT_IU)
    alertname = labels.get("alertname", "Grafana Alert")
    host_fqdn = resolve_host_identifier(labels) or "unknown host"
    opened_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    return {
        "caller": INF_USER,
        "callerEmail": INF_USER,
        "company": "DXC Technology",
        "configurationItem": host_fqdn,
        "category": labels.get("category", "Hardware"),
        "subcategory": labels.get("subcategory", labels.get("alertname", "Virtual")),
        "shortDescription": (annotations.get("summary") or alertname)[:160],
        "impact": iu["impact"],
        "urgency": iu["urgency"],
        "contactType": "phone",
        "status": "open",
        "createdBy": INF_USER,
        "workNote": (
            f"Incident auto-opened by Grafana alert '{alertname}' "
            f"on {host_fqdn} at {opened_at}. "
            f"[EVENT_HOST:{host_fqdn}] [EVENT_ALERT:{alertname}] [EVENT_SEVERITY:{sev}]"
        ),
    }


def curl_json(method, url, data=None):
    cmd = [
        "curl", "--compressed", "-s",
        "-X", method, url,
        "-u", f"{INCIDENT_API_USER}:{INCIDENT_API_PASS}",
        "-H", f"x-dxc-inf-route-key: {ROUTE_KEY}",
        "-H", f"x-dxc-inf-user: {INF_USER}",
        "-H", "Accept: application/json",
        "--max-time", "30",
        "--proxy", "http://proxy-nasa.svcs.entsvcs.com:8088/",
    ]

    if data is not None:
        cmd.extend([
            "-H", "Content-Type: application/json",
            "-d", json.dumps(data, separators=(",", ":")),
        ])

    result = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=35,
    )

    # Keep ServiceNow API logging concise. Never dump full response bodies.
    log.info(
        "ServiceNow API: method=%s exit=%s response_bytes=%s",
        method,
        result.returncode,
        len(result.stdout or "")
    )
    if result.stderr:
        log.warning("ServiceNow API stderr=%s", result.stderr[:500])

    if result.returncode != 0:
        raise RuntimeError(f"curl failed (exit {result.returncode}): {result.stderr}")

    return json.loads(result.stdout) if result.stdout else {}


def create_incident(body):
    log.info("Creating ServiceNow incident")
    return curl_json("POST", INCIDENT_API_URL, body)


def add_comment(incident_number, work_note):
    url = f"{INCIDENT_API_URL}/{incident_number}"
    return curl_json("PATCH", url, {"workNote": work_note})


def reopen_incident(incident_number, work_note):
    url = f"{INCIDENT_API_URL}/{incident_number}"
    return curl_json("PATCH", url, {"status": "New", "workNote": work_note})


def resolve_incident(incident_number, work_note):
    url = f"{INCIDENT_API_URL}/{incident_number}"
    return curl_json("PATCH", url, {"status": "Resolved", "workNote": work_note})


def _matches_alert_type(incident, alertname):
    """Checks whether this incident was created for THIS EXACT alertname,
    by searching its workNotes for the alertname string that build_body()
    always embeds at creation time. Needs no per-metric configuration."""
    if not alertname:
        return True
    return alertname in (incident.get("workNotesText") or "")


# RESOLUTION_CLASSIFICATION_V2_BEGIN
"""Read-only resolution classification for the incident-relay API (Python 3.6+).

This source is inserted into app.py by install_resolution_fix.py.
It never executes a playbook, writes an incident, or modifies an audit.
"""


def _resolution_time_v1(value):
    import re
    from datetime import datetime, timezone
    if not isinstance(value, str):
        return None
    value = value.strip()
    if value.endswith('Z'):
        value = value[:-1] + '+0000'
    value = re.sub(r'([+-][0-9]{2}):([0-9]{2})$', r'\1\2', value)
    for fmt in ('%Y-%m-%dT%H:%M:%S.%f%z', '%Y-%m-%dT%H:%M:%S%z'):
        try:
            return datetime.strptime(value, fmt).astimezone(timezone.utc)
        except ValueError:
            pass
    return None


def _resolution_audit_index_v1(records):
    """One bounded, read-only audit read per list request; errors are not success."""
    import json
    import os
    import stat
    wanted = {r.get('incidentNumber') for r in records if isinstance(r, dict)
              and isinstance(r.get('incidentNumber'), str)}
    result = {'records': {}, 'uncertain': False}
    fd = None
    try:
        fd = os.open('/opt/incident-relay/playbook_execution_log.jsonl',
                     os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            result['uncertain'] = True
            return result
        with os.fdopen(fd, 'rb') as stream:
            fd = None
            limit = 16 * 1024 * 1024
            offset = max(0, info.st_size - limit)
            stream.seek(offset)
            if offset:
                stream.readline(limit + 1)  # First retained row may have been cut in half.
            raw = stream.read(limit + 1)
        if len(raw) > limit or (raw and not raw.endswith(b'\n')):
            result['uncertain'] = True
        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line.decode('utf-8'))
            except (ValueError, UnicodeError):
                result['uncertain'] = True
                continue
            if not isinstance(row, dict):
                result['uncertain'] = True
                continue
            number = row.get('incident_number')
            if isinstance(number, str) and number in wanted:
                result['records'].setdefault(number, []).append(row)
    except (OSError, ValueError):
        result['uncertain'] = True
    finally:
        if fd is not None:
            os.close(fd)
    return result


def _resolution_disk_identity_v1(incident):
    import hashlib
    import json
    import posixpath
    import re
    text = incident.get('shortDescription') or ''
    if not isinstance(text, str):
        return None
    match = re.fullmatch(r'\[DISKKEY:([a-f0-9]{64})\] ([A-Za-z0-9_.-]+) '
                         r'mount=(/\S*) HighDiskUsage', text)
    if not match:
        return None
    key, host, mount = match.groups()
    if mount.startswith('//') or posixpath.normpath(mount) != mount:
        return None
    expected = hashlib.sha256(json.dumps([host, 'HighDiskUsage', mount],
                                        separators=(',', ':')).encode('utf-8')).hexdigest()
    if key != expected:
        return None
    return host, mount, '[DISKKEY:' + key + ']'


def _resolution_confirmation_v2(note):
    """Recognize the common prefix, with optional parsed scope and UTC time."""
    import re
    from datetime import datetime, timezone
    text = note.strip()
    if not re.match(r'^Auto-resolved: Grafana confirmed(?:\s|$)', text):
        return None
    result = {'host': None, 'alertname': None, 'mount': None, 'moment': None,
              'timestamp_present': False, 'text': text}
    match = re.match(r"^Auto-resolved: Grafana confirmed (?:alert '([^'\r\n]+)'|"
                     r'([^\s]+)) on ([A-Za-z0-9_.-]+)(?: mount (/\S*))? '
                     r'returned to normal(?: at |[.]|$)', text)
    if match:
        quoted, plain, host, mount = match.groups()
        result.update(host=host, alertname=quoted or plain, mount=mount)
    stamp = re.search(r' returned to normal at (.*?)\.(?:\s|$)', text)
    if stamp:
        result['timestamp_present'] = True
        try:
            result['moment'] = datetime.strptime(stamp.group(1), '%Y-%m-%d %H:%M:%S UTC').replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return result


def _resolution_applied_v1(row, host, mount, alertname='HighDiskUsage'):
    """Use the relay's applied-result evidence, not playbook exit zero alone."""
    if (row.get('success') is not True or row.get('applied') is not True
            or row.get('action_type') not in ('playbook', 'systemd')):
        return False
    if row.get('dry_run') is True or row.get('mode') in ('preview', 'plan', 'verify', 'check'):
        return False
    evidence = row.get('evidence')
    if alertname != 'HighDiskUsage':
        # Generic relay audits may have no nested evidence. Require explicit
        # root success/applied flags; missing legacy flags are never inferred.
        if evidence is None:
            evidence = {}
        if not isinstance(evidence, dict):
            return False
        request = evidence.get('request')
        request = request if isinstance(request, dict) else {}
        if ('applied' in evidence and evidence['applied'] is not True
                or request.get('host_fqdn', evidence.get('host', host)) != host
                or evidence.get('alertname', alertname) != alertname
                or evidence.get('dry_run') is True or request.get('dry_run') is True
                or evidence.get('errors')):
            return False
        mode = request.get('mode', evidence.get('mode'))
        if mode is not None and mode not in ('clean', 'restart', 'remediate', 'execute'):
            return False
        if evidence.get('outcome') not in (None, 'success', 'completed', 'executed', 'restarted'):
            return False
        if ('returncode' in evidence and
                (type(evidence['returncode']) is not int or evidence['returncode'] != 0)):
            return False
        return True
    # Disk audits still require the exact filesystem and richer applied evidence.
    if row.get('action_type') != 'playbook':
        return False
    if not isinstance(evidence, dict) or evidence.get('applied') is not True:
        return False
    request = evidence.get('request')
    request = request if isinstance(request, dict) else {}
    actual_mount = request.get('target_mount', evidence.get('mount', evidence.get('mountpoint')))
    actual_host = request.get('host_fqdn', evidence.get('host', host))
    mode = request.get('mode', evidence.get('mode'))
    if actual_host != host or actual_mount != mount:
        return False
    if mode is not None and mode != 'clean':
        return False
    if evidence.get('dry_run') is True or evidence.get('errors'):
        return False
    if evidence.get('outcome') not in ('success', 'completed', 'insufficient_cleanup'):
        return False
    if ('returncode' in evidence and
            (type(evidence['returncode']) is not int or evidence['returncode'] != 0)):
        return False
    return True


def _resolution_type_v1(incident, work_notes, audit_index):
    """Classify all Grafana-confirmed alerts; bind applied audits to the cycle."""
    import re
    if incident.get('status') not in ('Resolved', 'Closed'):
        return ''
    notes = [n.get('workNote', '') for n in work_notes if isinstance(n, dict)
             and isinstance(n.get('workNote', ''), str)]
    identity = _resolution_disk_identity_v1(incident)
    description = incident.get('shortDescription') or ''
    if isinstance(description, str) and '[DISKKEY:' in description and not identity:
        return 'Manual'  # A malformed/corrupted disk identity cannot be matched.
    resolved = _resolution_time_v1(incident.get('resolvedDate'))
    reopened = any(n.strip().startswith('Incident reopened') for n in notes)
    pairs = set()
    for note in notes:
        pairs.update(re.findall(r'\[EVENT_HOST:([^\]]+)\]\s*\[EVENT_ALERT:([^\]]+)\]', note))
    confirmations = []
    unbound_prefix = False
    for note in notes:
        event = _resolution_confirmation_v2(note)
        if event is None:
            continue
        if identity and event['host'] is not None:
            host, mount, tag = identity
            if (event['host'] != host or event['alertname'] != 'HighDiskUsage'
                    or event['mount'] not in (None, mount)):
                continue
            tags = re.findall(r'\[DISKKEY:[^\]]+\]', event['text'])
            if tags and tags != [tag]:
                continue
        elif event['host'] is not None and pairs and pairs != {(event['host'], event['alertname'])}:
            continue
        moment = event['moment']
        if moment is None:
            if not event['timestamp_present'] and not reopened:
                unbound_prefix = True
            continue
        confirmations.append(event)
    current = [e for e in confirmations if resolved and
               0 <= (resolved - e['moment']).total_seconds() <= 300]
    if current:
        newest_closure = max(e['moment'] for e in current)
        events = [e for e in current if e['moment'] == newest_closure]
        scopes = {(e['host'], e['alertname'], e['mount']) for e in events}
        if len(scopes) == 1:
            event = events[0]
            host, alertname, mount = event['host'], event['alertname'], event['mount']
            closure = event['moment']
            # A successful attempt from an earlier firing/resolution cycle is insufficient.
            earlier = [e['moment'] for e in confirmations if e['moment'] < closure
                       and (e['host'], e['alertname'], e['mount']) == (host, alertname, mount)]
            lower = max(earlier) if earlier else _resolution_time_v1(incident.get('createdDate'))
            eligible = []
            uncertain = audit_index.get('uncertain', True)
            for row in audit_index.get('records', {}).get(incident.get('incidentNumber'), []):
                if (not host or not alertname or not isinstance(row, dict)
                        or row.get('incident_number') != incident.get('incidentNumber')
                        or row.get('host') != host or row.get('alertname') != alertname):
                    continue
                moment = _resolution_time_v1(row.get('timestamp'))
                if moment is None:
                    uncertain = True
                    continue
                if (0 <= (closure - moment).total_seconds() <= 1800
                        and (lower is None or moment > lower)):
                    eligible.append((moment, row))
            if eligible and not uncertain:
                newest = max(t for t, unused in eligible)
                latest = [row for t, row in eligible if t == newest]
                scope_known = alertname != 'HighDiskUsage' or (identity is not None and mount is not None)
                if (scope_known and len(latest) == 1 and
                        _resolution_applied_v1(latest[0], host, mount, alertname)):
                    return 'Auto-Remediated'
        return 'Auto-Resolved'
    if unbound_prefix or (not resolved and confirmations and not reopened):
        # Prefix recognition is general, but an undated note cannot prove that
        # any audit belongs to the final resolution. Never upgrade it to applied.
        return 'Auto-Resolved'
    # Preserve the old explicit remediation marker for historical exporter incidents.
    # Do not carry a historical marker over a reopen or a newer Grafana resolution.
    newer_grafana_note = any(_resolution_confirmation_v2(n) is not None for n in notes)
    if (not reopened and not newer_grafana_note and
            any(n.strip().startswith('Auto-resolved using remediation') for n in notes)):
        return 'Auto-Remediated'
    return 'Manual'
# RESOLUTION_CLASSIFICATION_V2_END


# Dashboard-only cache; other incident operations remain uncached.
import threading

_dashboard_incidents_lock = threading.Lock()
_dashboard_incidents_cache = (0.0, None)

def list_incidents(strict=False):
    url = f"{INCIDENT_API_URL}?caller={INF_USER}&_records=200"
    raw = curl_json("GET", url)
    if strict and (not isinstance(raw, (dict, list)) or (isinstance(raw, dict) and
            (("incidents" not in raw and "data" not in raw) or raw.get("status") == "error"))):
        raise RuntimeError("Incident API response is not a confirmed incident list")
    records = raw if isinstance(raw, list) else raw.get("incidents", raw.get("data", []))
    if strict and (not isinstance(records, list) or any(not isinstance(i, dict) for i in records)):
        raise RuntimeError("Invalid incident records")
    # DISK_RECENT_200_WINDOW_V1
    # API returns only its latest 200 incidents, with no historical pagination.
    # Not found here does NOT prove absence from the older ServiceNow history.
    if strict and len(records) > 200:
        raise RuntimeError("Incident API returned more than the configured 200 records")

    flattened = []
    _resolution_audits_v1 = _resolution_audit_index_v1(records)
    now = datetime.now(timezone.utc)

    for inc in records:
        priority_raw = inc.get("priority", "") or ""
        priority_group = priority_raw.split(" ")[0] if priority_raw else ""

        created_raw = inc.get("createdDate", "")
        age_days = None

        if created_raw:
            try:
                created_dt = datetime.strptime(
                    created_raw, "%Y-%m-%dT%H:%M:%S.%fZ"
                ).replace(tzinfo=timezone.utc)
                age_days = (now - created_dt).days
            except ValueError:
                pass

        if age_days is None:
            age_bucket = "unknown"
        elif age_days < 30:
            age_bucket = "0-30d"
        elif age_days < 60:
            age_bucket = "30-60d"
        elif age_days < 120:
            age_bucket = "60-120d"
        else:
            age_bucket = "120d+"

        work_notes_list = (inc.get("workNotes") or {}).get("workNotes", [])

        is_auto_remediated = any(
            "Auto-resolved using remediation" in (wn.get("workNote") or "")
            for wn in work_notes_list
        )

        was_reopened = any(
            "Incident reopened automatically" in (wn.get("workNote") or "")
            for wn in work_notes_list
        )

        resolution_type = _resolution_type_v1(
            inc, work_notes_list, _resolution_audits_v1
        )

        flattened.append({
            "incidentNumber": inc.get("incidentNumber", ""),
            "status": inc.get("status", ""),
            "resolutionType": resolution_type,
            "wasReopened": was_reopened,
            "priority": priority_raw,
            "priorityGroup": priority_group,
            "impact": inc.get("impact", ""),
            "urgency": inc.get("urgency", ""),
            "assignedToPerson": inc.get("assignedToPerson", ""),
            "assignedToGroup": inc.get("assignedToGroup", ""),
            "shortDescription": inc.get("shortDescription", ""),
            "description": (inc.get("description") or "").strip(),
            "category": inc.get("category", ""),
            "subcategory": inc.get("subcategory", ""),
            "createdDate": created_raw,
            "resolvedDate": inc.get("resolvedDate", ""),
            "closedDate": inc.get("closedDate", ""),
            "lastUpdatedDate": inc.get("lastUpdatedDate", ""),
            "caller": inc.get("caller", ""),
            "ageDays": age_days if age_days is not None else -1,
            "ageBucket": age_bucket,
            "workNotesText": " ".join((wn.get("workNote") or "") for wn in work_notes_list),
        })

    return flattened



_EVENT_TAG_RE = re.compile(r"\[EVENT_HOST:([^\]]+)\]\s*\[EVENT_ALERT:([^\]]+)\]\s*\[EVENT_SEVERITY:([^\]]+)\]")


def get_events():
    """Aggregates raw tickets into one logical event per (alertname, host)
    combination, with an occurrence count."""
    incidents = list_incidents()
    groups = {}

    for inc in incidents:
        text = inc.get("workNotesText", "") or inc.get("description", "")
        match = _EVENT_TAG_RE.search(text)
        if match:
            host, alertname, severity = match.groups()
            data_quality = "tagged"
        else:
            host, alertname, severity = "unknown", "unknown", ""
            data_quality = "legacy_untagged"

        key = (alertname, host)
        if key not in groups:
            groups[key] = {
                "event_title": inc.get("shortDescription", alertname),
                "hostname": host,
                "alertname": alertname,
                "severity": severity,
                "priority": inc.get("priority", ""),
                "incident_status": inc.get("status", ""),
                "remediation_status": inc.get("resolutionType", "") or "Not Attempted",
                "occurrence_count": 0,
                "latest_incident_number": inc.get("incidentNumber", ""),
                "latest_created_date": inc.get("createdDate", ""),
                "data_quality": data_quality,
                "all_incident_numbers": [],
            }

        g = groups[key]
        g["occurrence_count"] += 1
        g["all_incident_numbers"].append(inc.get("incidentNumber", ""))

        if inc.get("createdDate", "") >= g["latest_created_date"]:
            g["priority"] = inc.get("priority", "")
            g["incident_status"] = inc.get("status", "")
            g["remediation_status"] = inc.get("resolutionType", "") or "Not Attempted"
            g["latest_incident_number"] = inc.get("incidentNumber", "")
            g["latest_created_date"] = inc.get("createdDate", "")
            if match:
                g["severity"] = severity

    return list(groups.values())


def find_open_incident_for_host(host_fqdn, alertname=None):
    try:
        incidents = list_incidents()
    except Exception:
        log.exception("Could not check existing incidents")
        return None

    for inc in incidents:
        if inc.get("status") in ("Resolved", "Closed"):
            continue
        if host_fqdn not in (inc.get("shortDescription") or ""):
            continue
        if alertname and not _matches_alert_type(inc, alertname):
            continue
        return inc.get("incidentNumber")

    return None


def find_recently_resolved_incident_for_host(
    host_fqdn, alertname=None, lookback_minutes=None
):
    if lookback_minutes is None:
        lookback_minutes = RESOLVED_LOOKBACK_MINUTES

    try:
        incidents = list_incidents()
    except Exception:
        log.exception("Could not check recently resolved incidents")
        return None

    now = datetime.now(timezone.utc)
    candidates = []

    for inc in incidents:
        if inc.get("status") != "Resolved":
            continue
        if host_fqdn not in (inc.get("shortDescription") or ""):
            continue
        if alertname and not _matches_alert_type(inc, alertname):
            continue

        updated_raw = inc.get("lastUpdatedDate", "")
        if not updated_raw:
            continue

        try:
            updated_dt = datetime.strptime(
                updated_raw, "%Y-%m-%dT%H:%M:%S.%fZ"
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

        age_minutes = (now - updated_dt).total_seconds() / 60.0

        if age_minutes <= lookback_minutes:
            candidates.append((updated_dt, inc.get("incidentNumber")))

    if not candidates:
        return None

    candidates.sort(key=lambda x: x[0], reverse=True)
    return candidates[0][1]


# DISK_HOURLY_UPDATE_V3_E2E
class RemediationMessage(str):
    """Human-readable message with structured evidence for logs/webhook results."""
    def __new__(cls, text, evidence=None):
        instance = str.__new__(cls, text)
        instance.evidence = evidence or {}
        return instance


def _disk_extra_vars(config, alias, incident_number=None, mountpoint=None):
    age = config.get("retention_age")
    if age is None:
        days = config.get("retention_days", 7)
        if isinstance(days, bool) or not re.fullmatch(r"[1-9][0-9]*", str(days)):
            raise ValueError("retention_days must be a positive integer")
        age = str(days) + "d"
    if not isinstance(age, str) or not re.fullmatch(r"[1-9][0-9]*[smhdw]", age):
        raise ValueError("retention_age must include a unit, e.g. 1h or 7d")
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    if int(age[:-1]) * units[age[-1]] < 3600:
        raise ValueError("Disk retention must be at least one hour")
    dry_run = config.get("dry_run", True)
    dnf = config.get("enable_dnf_cache_cleanup", False)
    if type(dry_run) is not bool or type(dnf) is not bool:
        raise ValueError("dry_run and enable_dnf_cache_cleanup must be JSON booleans")
    if dnf:
        raise ValueError("DNF cleanup is disabled in the filesystem-aware policy")
    target_mount = '' if mountpoint is None else mountpoint
    import posixpath
    if (not isinstance(target_mount, str) or (target_mount and (
            not target_mount.startswith('/') or target_mount.startswith('//')
            or re.search(r'\s', target_mount)
            or posixpath.normpath(target_mount) != target_mount))):
        raise ValueError("Alert mountpoint must be an exact absolute normalized mount path")
    if not dry_run and not target_mount:
        raise ValueError("Live disk remediation requires the alert's mountpoint label")
    threshold = config.get("disk_threshold_percent", 85)
    if type(threshold) is not int or not 1 <= threshold <= 100:
        raise ValueError("disk_threshold_percent must be an integer from 1 to 100")
    paths = config.get("approved_paths", ["/tmp", "/var/tmp"])
    if (not isinstance(paths, list) or not paths
            or any(p not in ("/tmp", "/var/tmp") for p in paths)):
        raise ValueError("Only /tmp and /var/tmp are approved file paths")
    return {"dry_run": dry_run, "retention_age": age,
            "preview_below_threshold": False, "target_mount": target_mount,
            "disk_threshold_percent": threshold,
            "approved_file_paths": paths,
            "enable_dnf_cache_cleanup": dnf,
            "expected_inventory_host": alias,
            "incident_number": incident_number or "unspecified"}


def _disk_execution_result(result, alias, variables):
    import base64
    markers = set(re.findall(r"DISK_REMEDIATION_RESULT=([A-Za-z0-9+/]+={0,2})",
                             result.stdout or ""))
    if len(markers) != 1:
        return False, RemediationMessage(
            "Disk playbook did not return one unambiguous audit result; "
            "do not assume it ran or that no partial changes occurred",
            {"outcome": "missing_audit", "applied": None,
             "ansible_exit_code": result.returncode})
    try:
        audit = json.loads(base64.b64decode(markers.pop(), validate=True))
        if not isinstance(audit, dict) or audit.get('schema_version') != 2:
            raise ValueError("filesystem-aware audit schema 2 required")
        if audit["inventory_hostname"] != alias:
            raise ValueError("audit host differs from target")
        if audit["incident_number"] != variables["incident_number"]:
            raise ValueError("audit incident differs from request")
        if audit["retention_age"] != variables["retention_age"]:
            raise ValueError("audit retention differs from request")
        if audit["approved_paths"] != variables["approved_file_paths"]:
            raise ValueError("audit paths differ from request")
        if audit["target_mount"] != variables["target_mount"]:
            raise ValueError("audit mount differs from alert")
        if audit["preview_below_threshold"] != variables["preview_below_threshold"]:
            raise ValueError("audit preview differs from request")
        if int(audit["disk_threshold_percent"]) != variables["disk_threshold_percent"]:
            raise ValueError("audit threshold differs from policy")
        for field in ("dry_run", "dnf_cache_cleanup_ran", "preview_below_threshold"):
            if type(audit[field]) is not bool:
                raise ValueError("invalid audit boolean: " + field)
        deleted = int(audit["files_deleted_count"])
        if deleted < 0 or deleted != len(audit["files_deleted"]):
            raise ValueError("invalid deletion count")
        if audit["dry_run"] != variables["dry_run"]:
            raise ValueError("audit dry_run differs from request")
        applied = deleted > 0 or audit["dnf_cache_cleanup_ran"]
        unknown_application = audit["applied"] is None and audit["outcome"] == "error" and not applied
        if (not unknown_application and (type(audit["applied"]) is not bool or applied != audit["applied"])) or (audit["dry_run"] and applied):
            raise ValueError("inconsistent applied flag")
        if audit["dnf_cache_cleanup_ran"] and not variables["enable_dnf_cache_cleanup"]:
            raise ValueError("unexpected DNF cleanup")
        if audit["outcome"] not in ("error", "dry_run", "below_threshold", "executed", "no_eligible_files", "no_approved_path_for_target_mount"):
            raise ValueError("unknown audit outcome")
        filesystems = audit["filesystem_results"]
        if not isinstance(filesystems, list):
            raise ValueError("missing per-filesystem evidence")
        paths = [f["cleanup_path"] for f in filesystems]
        if len(set(paths)) != len(paths) or set(paths) != set(variables["approved_file_paths"]):
            raise ValueError("audit filesystem paths differ from policy")
        for filesystem in filesystems:
            for field in ("target_matches", "remediation_required", "scan_requested"):
                if type(filesystem[field]) is not bool:
                    raise ValueError("invalid per-filesystem boolean")
            before = int(filesystem["usage_before_percent"])
            after = int(filesystem["usage_after_percent"])
            if audit['outcome'] != 'error' and (not 0 <= before <= 100 or not 0 <= after <= 100):
                raise ValueError("invalid filesystem usage")
            matches = not variables['target_mount'] or filesystem['mountpoint'] == variables['target_mount']
            required = matches and before >= variables['disk_threshold_percent']
            scan = matches and (required or (variables['dry_run'] and variables['preview_below_threshold']))
            if audit['outcome'] != 'error' and (filesystem['target_matches'] != matches
                    or filesystem['remediation_required'] != required or filesystem['scan_requested'] != scan):
                raise ValueError("filesystem decision contradicts policy")
            count = int(filesystem['deleted_count'])
            if count < 0 or (count and (not matches or not required or audit['dry_run'])):
                raise ValueError("deletion outside selected filesystem policy")
            if filesystem.get('error') and audit['outcome'] != 'error':
                raise ValueError("filesystem error hidden by outcome")
        if sum(int(f['deleted_count']) for f in filesystems) != deleted:
            raise ValueError("filesystem deletion counts do not match total")
        for entry in audit['files_deleted']:
            if not any(entry['path'].startswith(f['cleanup_path'] + '/')
                       and int(f['deleted_count']) > 0 for f in filesystems):
                raise ValueError("deleted file outside approved cleanup scope")
    except (ValueError, TypeError, KeyError) as exc:
        return False, RemediationMessage("Invalid disk audit: " + str(exc),
                                        {"outcome": "invalid_audit", "applied": None})
    audit["ansible_exit_code"] = result.returncode
    usage = "; ".join("{} [mount {}] {}% -> {}%".format(
        f['cleanup_path'], f['mountpoint'], f['usage_before_percent'], f['usage_after_percent'])
        for f in filesystems)
    message = (
        "Disk outcome={outcome} on {host}; dry_run={dry}; retention={age}; "
        "files_deleted={deleted}; filesystems: {usage}; "
        "audit={path}; incident remains open until Grafana confirms recovery"
    ).format(outcome=audit["outcome"], host=alias, dry=audit["dry_run"],
             age=audit["retention_age"], deleted=deleted,
             usage=usage, path=audit["audit_path"])
    return (result.returncode == 0 and audit["outcome"] not in ("error", "no_approved_path_for_target_mount"),
            RemediationMessage(message, audit))


# DISK_SCOPED_CLEANUP_V4
"""Definitions inserted into the existing relay; contains no credentials."""


def _cleanup_v4_request(host, mount, incident, mode):
    import posixpath
    config = DISK_REMEDIATION_CONFIG
    if (config.get('cleanup_policy_version') != 4 or config.get('hosts_from_remediation_allowlist') is not True
            or config.get('approved_paths') != ['/tmp', '/var/tmp']
            or config.get('retention_age') != '1h' or type(config.get('disk_threshold_percent')) is not int
            or config['disk_threshold_percent'] != 85 or config.get('enable_dnf_cache_cleanup') is not False
            or config.get('auto_resolve') is not False or type(config.get('dry_run')) is not bool
            or config.get('playbook') != '/opt/incident-relay/disk-cleanup-v4/disk_remediation.yml'):
        raise ValueError('Invalid disk cleanup v4 policy; no expanded paths, cache cleanup or direct auto-resolve permitted')
    alias = REMEDIATION_HOST_MAP.get(host)
    if (not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', host)
            or not isinstance(alias, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', alias)):
        raise ValueError('Disk host is not in remediation_hosts.json')
    if (not isinstance(mount, str) or not mount.startswith('/') or mount.startswith('//')
            or posixpath.normpath(mount) != mount or re.search(r'\s|[\x00-\x1f\x7f]', mount)):
        raise ValueError('An exact normalized alert mountpoint is required')
    if mode not in ('clean', 'preview', 'verify'):
        raise ValueError('Invalid disk operation')
    if mode == 'clean' and not re.fullmatch(r'INC[0-9]+', str(incident)):
        raise ValueError('Cleanup requires a confirmed incident number')
    paths = config.get('excluded_paths')
    if (not isinstance(paths, list) or len(paths) > 100 or any(not isinstance(p, str)
            or posixpath.normpath(p) != p or re.search(r'\s|[\x00-\x1f\x7f]', p)
            or not any(p == root or p.startswith(root + '/') for root in ('/tmp', '/var/tmp')) for p in paths)):
        raise ValueError('Invalid application exclusion paths')
    return dict(schema_version=4, mode=mode, host_fqdn=host, inventory_host=alias,
                target_mount=mount, incident_number=incident, approved_paths=['/tmp', '/var/tmp'],
                threshold_percent=85, minimum_age_seconds=3600, excluded_paths=paths)


def _cleanup_v4_audit(output, request):
    import base64
    tokens = set(re.findall(r'DISK_CLEANUP_V4_RESULT=([A-Za-z0-9+/]+={0,2})', output or ''))
    if len(tokens) != 1:
        raise ValueError('Missing unique cleanup audit; partial changes cannot be excluded')
    decoded = json.loads(base64.b64decode(tokens.pop(), validate=True).decode('utf-8'))
    if not isinstance(decoded, dict):
        raise ValueError('Invalid helper response object')
    if decoded.get('ok') is not True:
        raise ValueError('Target helper failed: ' + str(decoded.get('error', 'unknown'))[:1000])
    audit = decoded.get('audit')
    if not isinstance(audit, dict) or audit.get('schema_version') != 4 or audit.get('request') != request:
        raise ValueError('Audit does not match the exact requested host, incident and cleanup policy')
    if type(audit.get('recovered')) is not bool or (audit.get('applied') is not None and type(audit.get('applied')) is not bool):
        raise ValueError('Invalid recovery/application evidence')
    if not isinstance(audit.get('errors'), list) or not isinstance(audit.get('files_deleted'), list):
        raise ValueError('Missing audit outcomes')
    if audit.get('outcome') not in ('verified', 'error', 'preview', 'below_threshold', 'at_threshold_no_scan',
                                   'completed', 'insufficient_cleanup', 'no_approved_path_for_target_mount'):
        raise ValueError('Unknown cleanup outcome')

    def measurement(value):
        if not isinstance(value, dict) or value.get('mountpoint') != request['target_mount']:
            raise ValueError('Recovery measurement is for a different mount')
        total, available, free = (value.get(key) for key in ('total_bytes', 'available_bytes', 'free_bytes'))
        if not all(type(v) is int for v in (total, available, free)) or not 0 <= available <= free <= total or total <= 0:
            raise ValueError('Invalid recovery counters')
        low, high = 100 * (total - available) < 85 * total, 100 * (total - available) > 85 * total
        if value.get('below_threshold') is not low or value.get('above_threshold') is not high:
            raise ValueError('Recovery flags contradict exact filesystem counters')
        return low, high

    _, before_high = measurement(audit['before'])
    recovered = False
    if audit.get('after') is not None:
        recovered, _ = measurement(audit['after'])
        if audit['after'].get('mount_identity') != audit['before'].get('mount_identity'):
            raise ValueError('Audit filesystem identity changed')
    if audit['recovered'] != recovered:
        raise ValueError('Recovery claim contradicts current filesystem usage')
    if request['mode'] != 'clean' and (audit['files_deleted'] or audit['applied'] is True):
        raise ValueError('Unexpected deletion in non-cleaning mode')
    if request['mode'] == 'verify' and (audit.get('candidates_scanned') is not False or audit['outcome'] != 'verified'):
        raise ValueError('Recovery verification must be read-only without candidate scanning')
    if audit['files_deleted'] and (audit['applied'] is not True or not before_high):
        raise ValueError('Deletion contradicts threshold/application evidence')
    import posixpath
    for entry in audit['files_deleted']:
        path = entry.get('path')
        if (entry.get('action') != 'deleted' or not isinstance(path, str) or posixpath.normpath(path) != path
                or not any(path.startswith(root + '/') for root in request['approved_paths'])):
            raise ValueError('Deleted path outside the exact cleanup roots')
    return audit


def _cleanup_v4_execute(request):
    import base64
    alias = request['inventory_host']
    variables = dict(expected_inventory_host=alias,
                     cleanup_request_b64=base64.b64encode(json.dumps(request).encode('utf-8')).decode('ascii'))
    cmd = ['/opt/DeliveryTools/ansible/bin/ansible-playbook', '-i', ANSIBLE_INVENTORY,
           '/opt/incident-relay/disk-cleanup-v4/disk_remediation.yml', '--limit', alias,
           '--extra-vars', json.dumps(variables)]
    # Preserve the UTF-8 environment that passed the live service preflight.
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=180)
    audit = _cleanup_v4_audit(result.stdout, request)
    if result.returncode != 0:
        raise ValueError('Ansible returned nonzero after audit; inspect target audit before retrying')
    return audit


def _run_cleanup_v4(host, mount, incident):
    """Run guarded disk-remediation-v2 cleanup for the exact mapped host/mount."""
    action = REMEDIATION_ACTIONS.get("HighDiskUsage")
    if not isinstance(action, dict) or action.get("type") != "playbook":
        raise ValueError("HighDiskUsage must retain its explicit playbook mapping")

    alias = REMEDIATION_HOST_MAP.get(host)
    if not alias:
        raise ValueError("Host '{}' not in remediation allowlist".format(host))
    if not isinstance(alias, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", alias):
        raise ValueError("Remediation target must be one literal inventory alias")

    if mount not in ("/tmp", "/var/tmp", "/root"):
        return False, RemediationMessage(
            "Disk remediation blocked: mount {} is not approved".format(mount),
            {"outcome": "blocked_mount", "applied": False, "mount": mount}
        )

    playbook = "/opt/incident-relay/disk-remediation-v2/disk_remediation.yml"
    if not os.path.isfile(playbook):
        raise ValueError("Disk remediation V2 playbook is missing")

    cmd = [
        "/opt/DeliveryTools/ansible/bin/ansible-playbook",
        "-i", ANSIBLE_INVENTORY,
        playbook,
        "--limit", alias,
        "--private-key", "/opt/DeliveryTools/ansible/.ssh/ansible_key",
        "--extra-vars", json.dumps({"remediation_mount": mount, "qx_incident_number": incident}),
    ]

    started = time.monotonic()
    result = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=180,
    )
    duration = time.monotonic() - started

    # Only an explicit marker from the guarded playbook proves deletion.
    qx_applied = result.returncode == 0 and "QX_DISK_DELETED_APPROVED_ARTIFACT" in result.stdout
    qx_escalated = "QX_DISK_PROTECTED_ESCALATE" in result.stdout
    evidence = {
        "outcome": "escalated" if qx_escalated else ("remediated" if qx_applied else "no_action"),
        "applied": qx_applied,
        "escalated": qx_escalated,
        "host": host,
        "inventory_host": alias,
        "mount": mount,
        "playbook": playbook,
        "duration_seconds": round(duration, 2),
        "returncode": result.returncode,
    }

    if result.returncode != 0:
        msg = (result.stderr or result.stdout or "unknown Ansible failure")[-2000:]
        return False, RemediationMessage(
            "Disk remediation V2 failed: {}".format(msg), evidence
        )

    # Do not confuse an Ansible 0 exit code with actual remediation.
    # A blocked/critical or no-action result is not eligible for auto-resolution.
    if not qx_applied:
        return False, RemediationMessage(
            "Protected artifact escalated to Linux engineer; incident remains OPEN" if qx_escalated
            else "No approved QuantumX simulation artifact removed; incident remains OPEN",
            evidence)
    return True, RemediationMessage(
        "Disk remediation V2 completed on {} mount {}. "
        "Awaiting Grafana RESOLVED and fresh filesystem verification; "
        "no direct incident closure.".format(host, mount),
        evidence,
    )


def _verify_disk_recovery_v4(host, mount, incident):
    """Fresh READ-ONLY disk measurement. Never performs cleanup."""
    try:
        alias = REMEDIATION_HOST_MAP.get(host)
        if not alias:
            return False, "Host is not in remediation allowlist."

        if not isinstance(alias, str) or not re.fullmatch(
                r"[A-Za-z0-9_][A-Za-z0-9_.-]*", alias):
            return False, "Invalid remediation inventory alias."

        if mount not in ("/tmp", "/var/tmp", "/root"):
            return False, "Mount {} is not approved for disk verification.".format(mount)

        # Pass mount as an Ansible variable rather than interpolating it into
        # the remote shell command.
        cmd = [
            "/opt/DeliveryTools/ansible/bin/ansible",
            alias,
            "-i", ANSIBLE_INVENTORY,
            "-m", "shell",
            "-a",
            "df -P -- {} | tail -1 | awk '{{print $5}}'".format(mount),
        ]

        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=30,
        )

        if result.returncode != 0:
            log.error(
                "Disk recovery measurement failed host=%s mount=%s rc=%s stderr=%s",
                host, mount, result.returncode, result.stderr[-1000:]
            )
            return False, "Fresh filesystem measurement failed; incident remains open."

        matches = re.findall(r"(?m)^\s*([0-9]{1,3})%\s*$", result.stdout)
        if len(matches) != 1:
            log.error(
                "Could not uniquely parse disk usage host=%s mount=%s output=%r",
                host, mount, result.stdout[-2000:]
            )
            return False, "Fresh filesystem utilization could not be parsed; incident remains open."

        usage = int(matches[0])

        if usage < 80:
            return True, (
                "Fresh read-only measurement confirms {} is below "
                "80% ({}%).".format(mount, usage)
            )

        return False, (
            "Fresh read-only measurement shows {} at {}%; "
            "recovery requires <80%. Incident remains open.".format(mount, usage)
        )

    except Exception as exc:
        log.exception(
            "Disk recovery verification failed for %s on %s",
            incident, host
        )
        return False, (
            "Fresh filesystem measurement unavailable; incident remains open. "
            + type(exc).__name__
        )


def _attempt_remediation_inner(alertname, host_fqdn, incident_number=None, mountpoint=None):
    """Execute one mapped action. Disk uses its config, not action['playbook']."""
    if alertname == "HighDiskUsage":
        return _run_cleanup_v4(host_fqdn, mountpoint, incident_number)
    action = REMEDIATION_ACTIONS.get(alertname)
    if not action:
        return False, "No remediation mapped for alert '{}'".format(alertname)
    alias = REMEDIATION_HOST_MAP.get(host_fqdn)
    if not alias:
        return False, "Host '{}' not in remediation allowlist".format(host_fqdn)
    if not isinstance(alias, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", alias):
        return False, "Remediation target must be one literal inventory alias"

    disk_variables = None
    timeout_seconds = 120
    if action["type"] == "playbook":
        if alertname == "HighDiskUsage":
            if (DISK_REMEDIATION_CONFIG.get('e2e_only') is not True
                    or host_fqdn != 'usplsgcalinl06.gtco.elb'
                    or alias != 'chatbot' or mountpoint != '/tmp'):
                return False, RemediationMessage('Disk cleanup blocked: this deployment permits only the chatbot /tmp E2E fixture',
                    {'outcome': 'outside_e2e_scope', 'applied': False})
            playbook = DISK_REMEDIATION_CONFIG["playbook"]
            if playbook != '/opt/incident-relay/disk-e2e-update/disk_remediation.yml':
                raise ValueError('E2E mode requires its dedicated guarded playbook')
            disk_variables = _disk_extra_vars(DISK_REMEDIATION_CONFIG, alias, incident_number, mountpoint)
            if (disk_variables['approved_file_paths'] != ['/tmp'] or disk_variables['retention_age'] != '1h'
                    or disk_variables['disk_threshold_percent'] != 85):
                raise ValueError('E2E policy requires /tmp only, 1h retention and threshold 85')
            timeout_seconds = int(os.environ.get("DISK_REMEDIATION_TIMEOUT_SECONDS", "1800"))
            if timeout_seconds < 120:
                raise ValueError("DISK_REMEDIATION_TIMEOUT_SECONDS must be at least 120")
        else:
            playbook = action["playbook"]
        if not isinstance(playbook, str) or not os.path.isabs(playbook):
            raise ValueError("Remediation playbook must be an absolute path")
        cmd = ["/opt/DeliveryTools/ansible/bin/ansible-playbook",
               "-i", ANSIBLE_INVENTORY, playbook, "--limit", alias]
        if disk_variables is not None:
            # JSON preserves booleans, arrays and the age unit as their real types.
            cmd.extend(["--extra-vars", json.dumps(disk_variables)])
        elif alertname in ("HighCPUUsage", "HighMemoryUsage"):
            test_force = bool(action.get("test_force_remediation", False))
            cmd.extend(["-e", "test_force_remediation={}".format(str(test_force).lower())])
    elif action["type"] == "systemd":
        cmd = ["/opt/DeliveryTools/ansible/bin/ansible", "-i", ANSIBLE_INVENTORY,
               alias, "-m", "systemd", "-a", "name={} state=restarted".format(action["unit"]),
               "--become"]
    else:
        return False, "Unsupported remediation type for '{}'".format(alertname)

    log.info("Running remediation: %s", " ".join(cmd))
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=timeout_seconds)
    log.info("Remediation exit=%s stdout=%s stderr=%s",
             result.returncode, result.stdout, result.stderr)
    if disk_variables is not None:
        return _disk_execution_result(result, alias, disk_variables)
    if result.returncode != 0:
        return False, "Ansible remediation failed (exit {}): {}".format(
            result.returncode, result.stderr[:500])
    if alertname in ("HighCPUUsage", "HighMemoryUsage"):
        return _resource_execution_result(result, alias, "cpu" if alertname == "HighCPUUsage" else "memory")
    if action["type"] == "playbook":
        return True, ("{} remediation playbook completed on {} ({}); "
                      "ServiceNow remains open until Grafana confirms recovery").format(
                          alertname, alias, host_fqdn)
    return True, "{} restarted on {} ({}) via Ansible".format(action["unit"], alias, host_fqdn)


def attempt_remediation(alertname, host_fqdn, incident_number=None, mountpoint=None):
    """Audit returned failures AND exceptions; keep actual application separate."""
    start = time.monotonic()
    action = REMEDIATION_ACTIONS.get(alertname, {})
    try:
        ok, message = _attempt_remediation_inner(alertname, host_fqdn, incident_number, mountpoint)
    except Exception as exc:
        log.exception("Remediation raised for %s on %s", alertname, host_fqdn)
        message = RemediationMessage(
            "Remediation exception: {}: {}; inspect target before retrying".format(
                type(exc).__name__, str(exc)[:500]),
            {"outcome": "exception", "applied": None})
        ok = False
    evidence = getattr(message, "evidence", {})
    action_detail = (DISK_REMEDIATION_CONFIG.get("playbook", "")
                     if alertname == "HighDiskUsage" else
                     action.get("playbook") or action.get("unit") or "")
    entry = {"timestamp": datetime.now(timezone.utc).isoformat(),
             "incident_number": incident_number, "alertname": alertname,
             "host": host_fqdn, "action_type": action.get("type", "none"),
             "action_detail": action_detail, "success": ok,
             "applied": evidence.get("applied", ok),
             "duration_seconds": round(time.monotonic() - start, 2),
             "message": str(message), "evidence": evidence}
    try:
        log_playbook_execution(entry)
    except Exception:
        log.exception("Could not persist remediation execution audit")
        # Preserve evidence of actual changes even when the relay audit write fails.
        message = RemediationMessage(str(message) + "; RELAY AUDIT WRITE FAILED",
                                     dict(evidence, applied=evidence.get("applied", ok)))
        ok = False
    return ok, message


def resolution_breakdown(from_ts=None, to_ts=None):
    incidents = list_incidents()

    def parse_ts(value):
        if not value:
            return None
        try:
            return datetime.strptime(
                value, "%Y-%m-%dT%H:%M:%S.%fZ"
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    from_dt = parse_ts(from_ts)
    to_dt = parse_ts(to_ts)
    counts = {}

    for inc in incidents:
        if inc.get("status") != "Closed":
            continue

        closed_dt = parse_ts(inc.get("closedDate", ""))

        if from_dt and (closed_dt is None or closed_dt < from_dt):
            continue
        if to_dt and (closed_dt is None or closed_dt > to_dt):
            continue

        resolution_type = inc.get("resolutionType", "")
        if resolution_type:
            counts[resolution_type] = counts.get(resolution_type, 0) + 1

    return [
        {"resolutionType": key, "count": value}
        for key, value in sorted(counts.items())
    ]


def usecase_breakdown(from_ts=None, to_ts=None):
    incidents = list_incidents()

    def parse_ts(value):
        if not value:
            return None
        try:
            return datetime.strptime(
                value, "%Y-%m-%dT%H:%M:%S.%fZ"
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    from_dt = parse_ts(from_ts)
    to_dt = parse_ts(to_ts)
    counts = {}

    for inc in incidents:
        status = inc.get("status") or "Unknown"

        if status == "Closed":
            event_date = (
                inc.get("closedDate")
                or inc.get("lastUpdatedDate")
                or inc.get("createdDate")
            )
        elif status == "Resolved":
            event_date = (
                inc.get("resolvedDate")
                or inc.get("lastUpdatedDate")
                or inc.get("createdDate")
            )
        else:
            event_date = inc.get("createdDate") or inc.get("lastUpdatedDate")

        event_dt = parse_ts(event_date)

        if from_dt and (event_dt is None or event_dt < from_dt):
            continue
        if to_dt and (event_dt is None or event_dt > to_dt):
            continue

        short_description = (inc.get("shortDescription") or "").lower()

        for alertname, keyword in ALERT_KEYWORDS.items():
            if keyword in short_description:
                key = (keyword, status)
                counts[key] = counts.get(key, 0) + 1
                break

    display_names = {
        "node exporter": "node down",
        "snmp exporter": "snmp down",
        "blackbox exporter": "blackbox down",
    }

    totals = {}
    for (use_case, _status), count in counts.items():
        totals[use_case] = totals.get(use_case, 0) + count

    return [
        {
            "useCase": display_names.get(use_case, use_case),
            "status": status,
            "count": count,
            "total": totals.get(use_case, count),
        }
        for (use_case, status), count in sorted(counts.items())
    ]


# Maximum simultaneous long-running webhook processors.
# Additional requests receive 503 so Grafana can retry safely.
_webhook_worker_slots = threading.BoundedSemaphore(4)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True


"""Inserted into app.py by the updater. Dedicated mount-aware disk path."""
import hashlib
import posixpath

_disk_locks_guard = threading.Lock()
_disk_locks = {}
_disk_recent_creations = {}
# Conservative per-process disk decision; after restart, unresolved tickets stay open.
_qx_disk_decisions = {}


def _disk_identity(labels):
    host = resolve_host_identifier(labels)
    mount = labels.get('mountpoint')
    if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', host):
        raise ValueError('HighDiskUsage requires an unambiguous host label')
    if (not isinstance(mount, str) or not mount.startswith('/') or mount.startswith('//')
            or re.search(r'\s', mount) or posixpath.normpath(mount) != mount):
        raise ValueError('HighDiskUsage requires an exact normalized mountpoint label')
    key = hashlib.sha256(json.dumps([host, 'HighDiskUsage', mount],
                                    separators=(',', ':')).encode('utf-8')).hexdigest()
    return host, mount, '[DISKKEY:' + key + ']'


def _disk_recently_resolved(incident):
    if incident.get('status') != 'Resolved':
        return False
    raw = incident.get('lastUpdatedDate') or ''
    for fmt in ('%Y-%m-%dT%H:%M:%S.%fZ', '%Y-%m-%dT%H:%M:%SZ'):
        try:
            updated = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - updated).total_seconds()
            return 0 <= age <= RESOLVED_LOOKBACK_MINUTES * 60
        except ValueError:
            pass
    # Do not create another ticket when a resolved ticket's timestamp is unknown.
    raise ValueError('Cannot determine resolved incident age: ' + str(incident.get('incidentNumber')))


def _disk_lookup(host, tag):
    incidents = list_incidents(strict=True)  # Failure must NOT mean no incidents.
    if not isinstance(incidents, list) or any(not isinstance(i, dict) for i in incidents):
        raise ValueError('Incident API returned an invalid list')
    open_matches, recent_matches, legacy = [], [], []
    for incident in incidents:
        description = incident.get('shortDescription') or ''
        if tag in description:
            if not isinstance(incident.get('status'), str) or not incident['status']:
                raise ValueError('Matching incident has unknown status')
            if incident.get('status') not in ('Resolved', 'Closed'):
                open_matches.append(incident)
            elif _disk_recently_resolved(incident):
                recent_matches.append(incident)
        elif '[DISKKEY:' not in description:
            notes = incident.get('workNotesText') or ''
            same_host = host in description or ('[EVENT_HOST:' + host + ']') in notes
            same_alert = 'HighDiskUsage' in description or '[EVENT_ALERT:HighDiskUsage]' in notes
            if same_host and same_alert and incident.get('status') != 'Closed':
                if incident.get('status') != 'Resolved' or _disk_recently_resolved(incident):
                    legacy.append(incident.get('incidentNumber'))
    if len(open_matches) > 1 or len(recent_matches) > 1:
        raise ValueError('Multiple disk incidents match one host/mount; manual review required')
    if legacy:
        raise ValueError('Unscoped legacy disk incident requires review, not automatic reuse/closure: ' + ', '.join(map(str, legacy)))
    if open_matches:
        return open_matches[0], False
    if recent_matches:
        return recent_matches[0], True
    return None, False


def _process_disk_alert(alert, labels, annotations):
    result = {'alert': 'HighDiskUsage', 'lookup_scope': 'latest_200',
              'older_incidents_visible': False, 'remediation': {'applied': False, 'skipped': True}}
    try:
        host, mount, tag = _disk_identity(labels)
        result.update(host=host, mountpoint=mount)
        status = alert.get('status')
        if status not in ('firing', 'resolved'):
            result['status'] = 'ignored_alert_status'
            return result
        with _disk_locks_guard:
            lock = _disk_locks.setdefault(tag, threading.Lock())
        with lock:
            if status == 'firing':
                time.sleep(TICKET_DELAY_SECONDS)
            incident, recent = _disk_lookup(host, tag)
            if incident:
                number = incident.get('incidentNumber')
                if not isinstance(number, str) or not re.fullmatch(r'INC[0-9]+', number):
                    raise ValueError('Incident API returned an invalid incident number')
                result['incidentNumber'] = number
            if status == 'resolved':
                if incident and not recent:
                    # Disk-only gate: a RESOLVED alert is not proof of safe cleanup.
                    # The last known disk decision for this incident must be successful.
                    qx_decision = _qx_disk_decisions.get(number)
                    if qx_decision != "remediated":
                        result.update(status="disk_incident_kept_open_no_verified_remediation",
                                      remediation_decision=qx_decision or "unknown")
                        return result
                    recovered, reason = _verify_disk_recovery_v4(host, mount, number)
                    if not recovered:
                        response = add_comment(number, 'Disk recovery verification: ' + reason + ' ' + tag)
                        _disk_require_write_success(response, 'blocked-recovery work note')
                        result.update(status='recovery_not_confirmed_incident_kept_open', recovery=reason)
                        return result
                    cleared_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
                    response = resolve_incident(number, "Auto-resolved: Grafana confirmed HighDiskUsage on {} mount {} returned to normal at {}. {}".format(host, mount, cleared_at, tag))
                    _disk_require_write_success(response, 'incident resolution')
                    _disk_recent_creations.pop(tag, None)
                    result['status'] = 'auto_resolved_on_grafana_resolved'
                else:
                    result['status'] = 'no_matching_open_disk_incident'
                return result
            if incident:
                if recent:
                    response = reopen_incident(
                        number,
                        'Incident reopened: new HighDiskUsage firing cycle detected on {} mount {}. '
                        'Automatic remediation will be attempted. {}'.format(host, mount, tag)
                    )
                    _disk_require_write_success(response, 'incident reopening')

                    result['status'] = 'reopened_incident_remediation_started'

                    log.info(
                        'Reopened disk incident %s for new firing cycle; waiting %ss before remediation host=%s mount=%s',
                        number,
                        REMEDIATION_DELAY_SECONDS,
                        host,
                        mount
                    )

                    time.sleep(REMEDIATION_DELAY_SECONDS)

                    ok, message = attempt_remediation(
                        'HighDiskUsage',
                        host,
                        number,
                        mount
                    )

                    evidence = getattr(message, 'evidence', {})
                    _qx_disk_decisions[number] = ("remediated" if ok and evidence.get("applied") is True else "escalated" if evidence.get("escalated") else "not_remediated")

                    result['remediation'] = {
                        'success': ok,
                        'applied': evidence.get('applied', None),
                        'auto_resolved': False,
                        'message': str(message),
                        'evidence': evidence
                    }

                    log.info(
                        'Disk remediation result for reopened incident %s: ok=%s message=%s',
                        number,
                        ok,
                        message
                    )

                    try:
                        response = add_comment(
                            number,
                            'Disk remediation audit after incident reopen: ' + str(message)
                        )
                        _disk_require_write_success(
                            response,
                            'reopened incident remediation audit work note'
                        )
                        result['remediation']['audit_note_written'] = True
                    except Exception:
                        log.exception(
                            'Could not add reopened disk remediation audit note to %s',
                            number
                        )
                        result['remediation']['audit_note_written'] = False

                    return result

                response = add_comment(
                    number,
                    'HighDiskUsage still firing on {} mount {}. Existing incident reused; '
                    'remediation is not repeated. {}'.format(host, mount, tag)
                )
                _disk_require_write_success(response, 'work note')
                result['status'] = 'existing_ticket_reused'
                return result
            # Avoid duplicates while a newly created ticket is not yet visible in
            # the list API. This cache does not authorize closure or another run.
            cached = _disk_recent_creations.get(tag)
            if cached and time.monotonic() - cached[1] < 600:
                result.update(status='awaiting_created_incident_visibility', incidentNumber=cached[0])
                return result
            body = build_body(labels, annotations)
            body['shortDescription'] = (tag + ' ' + host + ' mount=' + mount + ' HighDiskUsage')[:160]
            body['workNote'] += ' [EVENT_MOUNT:{}] {}'.format(mount, tag)
            response = create_incident(body)
            message = response.get('message', '') if isinstance(response, dict) else ''
            numbers = re.findall(r'\bINC[0-9]+\b', message)
            if not isinstance(response, dict) or response.get('status') != 'success' or len(set(numbers)) != 1:
                raise ValueError('New incident creation was not confirmed; no remediation executed')
            number = numbers[0]
            _disk_recent_creations[tag] = (number, time.monotonic())
            result.update(status='created', incidentNumber=number)
            time.sleep(REMEDIATION_DELAY_SECONDS)
            ok, message = attempt_remediation('HighDiskUsage', host, number, mount)
            evidence = getattr(message, 'evidence', {})
            _qx_disk_decisions[number] = ("remediated" if ok and evidence.get("applied") is True else "escalated" if evidence.get("escalated") else "not_remediated")
            result['remediation'] = {'success': ok, 'applied': evidence.get('applied', None),
                                     'auto_resolved': False, 'message': str(message), 'evidence': evidence}
            try:
                response = add_comment(number, 'Disk remediation audit: ' + str(message))
                _disk_require_write_success(response, 'audit work note')
                result['remediation']['audit_note_written'] = True
            except Exception:
                log.exception('Could not add disk audit note to %s', number)
                result['remediation']['audit_note_written'] = False
            return result
    except Exception as exc:
        log.exception('Disk event blocked or failed')
        result.update(status='disk_event_error', error=str(exc))
        return result


def _disk_require_write_success(response, action):
    if not isinstance(response, dict) or response.get('status') != 'success':
        raise RuntimeError(action + ' was not confirmed by the incident API')


class Handler(BaseHTTPRequestHandler):

    def _send(self, code, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if handle_reporting_request(self, PLAYBOOK_EXECUTION_LOG, list_incidents):
            return
        if self.path == "/healthz":
            self._send(200, {"status": "ok"})
            return

        if self.path.startswith("/resolve/"):
            incident_number = self.path.split("/resolve/", 1)[1]
            try:
                resp = resolve_incident(
                    incident_number,
                    "Auto-resolved using remediation",
                )
                self._send(
                    200,
                    {
                        "incident": incident_number,
                        "status": "resolved",
                        "response": resp,
                    },
                )
            except Exception as exc:
                log.exception("Failed to resolve %s", incident_number)
                self._send(500, {"error": repr(exc)})
            return

        if self.path.startswith("/resolution-breakdown"):
            try:
                parsed = urlparse(self.path)
                params = parse_qs(parsed.query)
                self._send(
                    200,
                    resolution_breakdown(
                        params.get("from", [None])[0],
                        params.get("to", [None])[0],
                    ),
                )
            except Exception as exc:
                log.exception("Failed resolution breakdown")
                self._send(500, {"error": repr(exc)})
            return

        if self.path.startswith("/usecase-breakdown"):
            try:
                parsed = urlparse(self.path)
                params = parse_qs(parsed.query)
                self._send(
                    200,
                    usecase_breakdown(
                        params.get("from", [None])[0],
                        params.get("to", [None])[0],
                    ),
                )
            except Exception as exc:
                log.exception("Failed use case breakdown")
                self._send(500, {"error": repr(exc)})
            return

        if self.path == "/incidents":
            try:
                global _dashboard_incidents_cache
                now = time.monotonic()

                with _dashboard_incidents_lock:
                    cached_at, cached_data = _dashboard_incidents_cache

                    if cached_data is not None and now - cached_at < 60:
                        log.info("Incident dashboard cache HIT")
                        data = cached_data
                    else:
                        log.info("Incident dashboard cache MISS")
                        data = list_incidents()
                        _dashboard_incidents_cache = (
                            time.monotonic(), data
                        )

                self._send(200, data)
            except Exception as exc:
                log.exception("Failed to list incidents")
                self._send(500, {"error": repr(exc)})
            return

        if self.path == "/events":
            try:
                self._send(200, get_events())
            except Exception as exc:
                log.exception("Failed to aggregate events")
                self._send(500, {"error": repr(exc)})
            return

        if self.path == "/playbook-executions":
            try:
                self._send(200, read_playbook_executions())
            except Exception as exc:
                log.exception("Failed to read playbook execution log")
                self._send(500, {"error": repr(exc)})
            return

        if self.path == "/automation-coverage":
            try:
                self._send(200, automation_coverage())
            except Exception as exc:
                log.exception("Failed to compute automation coverage")
                self._send(500, {"error": repr(exc)})
            return

        self._send(404, {"error": "not found"})

    def do_POST(self):
        # Fast ACK for external Grafana webhook calls.
        #
        # The actual existing webhook logic is executed by an internal
        # background request carrying X-QuantumX-Background: 1.
        # This prevents Grafana from timing out while ServiceNow lookup,
        # ticket delay, remediation delay and Ansible execution complete.
        if (
            self.path == "/grafana-webhook"
            and self.headers.get("X-QuantumX-Background") != "1"
        ):
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"

            # Reject malformed JSON before accepting the webhook.
            try:
                json.loads(raw)
            except Exception:
                self._send(400, {"error": "invalid json"})
                return

            # Bound concurrent background processing.
            if not _webhook_worker_slots.acquire(blocking=False):
                log.warning("Webhook worker capacity reached; returning 503")
                self._send(503, {"error": "webhook worker capacity reached"})
                return

            def _background_webhook(body):
                try:
                    from urllib.request import Request, urlopen

                    req = Request(
                        "http://127.0.0.1:5055/grafana-webhook",
                        data=body,
                        headers={
                            "Content-Type": "application/json",
                            "X-QuantumX-Background": "1",
                        },
                        method="POST",
                    )

                    with urlopen(req, timeout=300) as response:
                        response.read()

                except Exception:
                    log.exception("Background Grafana webhook processing failed")

                finally:
                    _webhook_worker_slots.release()

            threading.Thread(
                target=_background_webhook,
                args=(raw,),
                name="grafana-webhook-worker",
                daemon=True,
            ).start()

            self._send(202, {
                "status": "accepted",
                "processing": "background"
            })
            return

        if self.path != "/grafana-webhook":
            self._send(404, {"error": "not found"})
            return

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"

        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {}

        results = []
        log.info(
            "Grafana webhook: status=%s alerts=%s",
            payload.get("status", "unknown"),
            len(payload.get("alerts", []))
        )

        for alert in payload.get("alerts", []):
            labels = alert.get("labels", {})
            annotations = alert.get("annotations", {})
            alert_status = alert.get("status")
            alertname = labels.get("alertname")
            instance = labels.get("instance")
            if alertname == "HighDiskUsage":
                results.append(_process_disk_alert(alert, labels, annotations))
                continue

            log.info(
                "ALERT ITEM: status=%s alertname=%s instance=%s",
                alert_status,
                alertname,
                instance,
            )

            # Grafana RESOLVED is the authoritative recovery signal.
            if alert_status == "resolved":
                host_fqdn = resolve_host_identifier(labels)
                open_ticket = (
                    find_open_incident_for_host(host_fqdn, alertname)
                    if host_fqdn
                    else None
                )

                if open_ticket:
                    cleared_at = datetime.now(timezone.utc).strftime(
                        "%Y-%m-%d %H:%M:%S UTC"
                    )

                    try:
                        resolve_incident(
                            open_ticket,
                            (
                                f"Auto-resolved: Grafana confirmed alert "
                                f"'{alertname}' on {host_fqdn} returned to "
                                f"normal at {cleared_at}."
                            ),
                        )
                        results.append({
                            "alert": alertname,
                            "status": "auto_closed_on_grafana_resolved",
                            "incidentNumber": open_ticket,
                        })
                    except Exception:
                        log.exception(
                            "Failed to auto-close %s after Grafana resolved",
                            open_ticket,
                        )
                        results.append({
                            "alert": alertname,
                            "status": "error_closing_on_resolve",
                            "incidentNumber": open_ticket,
                        })

                continue

            if alert_status != "firing":
                continue

            body = build_body(labels, annotations)
            host_fqdn = resolve_host_identifier(labels)

            log.info(
                "Waiting %ss before ticket processing for %s",
                TICKET_DELAY_SECONDS,
                host_fqdn,
            )
            time.sleep(TICKET_DELAY_SECONDS)

            existing_incident = (
                find_open_incident_for_host(host_fqdn, alertname)
                if host_fqdn
                else None
            )

            incident_number = None

            try:
                if existing_incident:
                    incident_number = existing_incident
                    seen_at = datetime.now(timezone.utc).strftime(
                        "%Y-%m-%d %H:%M:%S UTC"
                    )

                    try:
                        add_comment(
                            existing_incident,
                            (
                                f"Still firing as of {seen_at} - alert "
                                f"'{alertname}' re-evaluated, reusing existing "
                                f"ticket; remediation is not repeated for an existing incident."
                            ),
                        )
                    except Exception:
                        log.exception(
                            "Failed to add still-firing comment to %s",
                            existing_incident,
                        )

                    results.append({
                        "alert": alertname,
                        "status": "existing_ticket_reused",
                        "incidentNumber": incident_number,
                    })

                else:
                    recently_resolved = (
                        find_recently_resolved_incident_for_host(
                            host_fqdn, alertname
                        )
                        if host_fqdn
                        else None
                    )

                    if recently_resolved:
                        incident_number = recently_resolved
                        seen_at = datetime.now(timezone.utc).strftime(
                            "%Y-%m-%d %H:%M:%S UTC"
                        )

                        reopen_note = (
                            f"Incident reopened automatically: alert "
                            f"'{alertname}' is still firing in Grafana as of "
                            f"{seen_at}. The incident had been marked Resolved, "
                            f"but the underlying issue was not actually fixed."
                        )

                        try:
                            reopen_incident(recently_resolved, reopen_note)
                        except Exception:
                            log.exception(
                                "Failed to reopen %s",
                                recently_resolved,
                            )

                        results.append({
                            "alert": alertname,
                            "status": "reopened_incident",
                            "incidentNumber": incident_number,
                        })

                    else:
                        resp = create_incident(body)

                        if (
                            isinstance(resp, dict)
                            and resp.get("status") == "success"
                        ):
                            msg = resp.get("message", "")
                            if "INC" in msg:
                                incident_number = (
                                    msg.split("incident created")[-1].strip()
                                )

                        results.append({
                            "alert": alertname,
                            "status": "created",
                            "response": resp,
                            "incidentNumber": incident_number,
                        })

                # ========================================================
                # REMEDIATION
                #
                # IMPORTANT:
                # Remediation is executed ONLY when a NEW ServiceNow
                # incident was created.
                #
                # Existing firing alerts reuse the existing incident
                # but MUST NOT execute remediation again.
                #
                # Recently resolved incidents are reopened when the
                # alert is still firing, but remediation is also NOT
                # automatically repeated.
                # ========================================================

                if incident_number and not existing_incident and not recently_resolved:

                    log.info(
                        "Waiting %ss before remediation for NEW incident %s",
                        REMEDIATION_DELAY_SECONDS,
                        incident_number,
                    )
                    time.sleep(REMEDIATION_DELAY_SECONDS)

                    ok, remediation_msg = attempt_remediation(
                        alertname,
                        host_fqdn,
                        incident_number,
                        labels.get("mountpoint"),
                    )
                    remediation_evidence = getattr(remediation_msg, "evidence", {})
                    remediation_applied = remediation_evidence.get("applied", ok)

                    log.info(
                        "Remediation result for %s: ok=%s msg=%s",
                        incident_number,
                        ok,
                        remediation_msg,
                    )

                    action = REMEDIATION_ACTIONS.get(alertname, {})
                    auto_resolve = (
                        action.get("auto_resolve", True)
                        if isinstance(action, dict)
                        else True
                    )

                    if ok and auto_resolve:
                        try:
                            resolved_at = datetime.now(timezone.utc).strftime(
                                "%Y-%m-%d %H:%M:%S UTC"
                            )

                            resolve_note = (
                                f"Auto-resolved using remediation at "
                                f"{resolved_at}: {remediation_msg}"
                            )

                            resolve_resp = resolve_incident(
                                incident_number,
                                resolve_note,
                            )

                            results[-1]["remediation"] = {
                                "applied": True,
                                "message": remediation_msg,
                                "auto_resolved": True,
                                "resolve_response": resolve_resp,
                            }

                        except Exception as exc:
                            log.exception(
                                "Remediation succeeded but resolve failed "
                                "for %s",
                                incident_number,
                            )

                            results[-1]["remediation"] = {
                                "applied": True,
                                "message": remediation_msg,
                                "auto_resolved": False,
                                "resolve_error": repr(exc),
                            }

                    elif ok:
                        # HighDiskUsage and other actions with
                        # auto_resolve=False remain OPEN.
                        #
                        # Grafana RESOLVED is the authoritative signal
                        # that closes the ServiceNow incident.
                        results[-1]["remediation"] = {
                            "applied": True,
                            "message": remediation_msg,
                            "auto_resolved": False,
                            "waiting_for_grafana_resolved": True,
                        }

                    else:
                        results[-1]["remediation"] = {
                            "applied": False,
                            "message": remediation_msg,
                        }

                    # Completed dry runs are not reported as applied remediation.
                    # None means an exception left the actual outcome unknown.
                    results[-1]["remediation"]["applied"] = remediation_applied
                    if remediation_evidence:
                        results[-1]["remediation"]["evidence"] = remediation_evidence
                    if alertname == "HighDiskUsage":
                        try:
                            add_comment(incident_number, "Disk remediation audit: " + str(remediation_msg))
                        except Exception:
                            log.exception("Failed to add disk remediation audit note to %s", incident_number)
                            results[-1]["remediation"]["audit_note_written"] = False
                        else:
                            results[-1]["remediation"]["audit_note_written"] = True

                elif incident_number and existing_incident:

                    log.info(
                        "Skipping remediation for existing incident %s "
                        "(alert=%s host=%s)",
                        incident_number,
                        alertname,
                        host_fqdn,
                    )

                    results[-1]["remediation"] = {
                        "applied": False,
                        "skipped": True,
                        "reason": "existing_incident_already_processed",
                    }

                elif incident_number and recently_resolved:

                    log.info(
                        "Skipping remediation for reopened incident %s "
                        "(alert=%s host=%s)",
                        incident_number,
                        alertname,
                        host_fqdn,
                    )

                    results[-1]["remediation"] = {
                        "applied": False,
                        "skipped": True,
                        "reason": "recently_resolved_incident_reopened",
                    }

            except Exception as exc:
                log.exception(
                    "Failed to process incident for %s",
                    alertname,
                )
                results.append({
                    "alert": alertname,
                    "status": "error",
                    "error": repr(exc),
                })

        self._send(200, {"results": results})

    def log_message(self, fmt, *args):
        log.info("%s - %s", self.address_string(), fmt % args)


# QX_REOPEN48_TIMELINE_V1  (added by patch_relay_reopen48.py - safe to remove this whole block)
# What this block does (all settings are environment variables with the defaults below):
#   1. REOPEN_WINDOW_HOURS=48: an alert that fires again reopens the incident only if it was RESOLVED less than 48 hours ago
#      (measured from the real resolvedDate). Older, or Closed: a NEW incident is created and its first note says which previous
#      incident it replaces and why it could not be reopened. A previous incident that is still Resolved is then closed.
#   2. DISK_AUTO_RESOLVE_AFTER_SECONDS=30: for HighDiskUsage, after remediation was applied and a fresh read-only check shows the
#      disk recovered, the incident is resolved (never earlier than this many seconds after the ticket was created).
#      0 turns it off and restores "only Grafana RESOLVED closes a disk incident".
#   3. Timeline: disk incidents get machine-readable stamps in their work notes ([TL:alert_fired=..] [TL:ticket_created=..]
#      [TL:remediation_finished=..] [TL:auto_resolved=..]) and GET /incident-timeline/INC1234567 returns them with elapsed seconds.
#   4. NO_HOST_ALERT_POLICY=skip: alerts that carry no host/instance label (NoData alerts) no longer create tickets.
#   5. AUTO_CLOSE_STALE_RESOLVED=1: incidents this relay opened that stay Resolved longer than the window are closed (checked every
#      AUTO_CLOSE_INTERVAL_SECONDS=900, at most 25 per round, at most 3 attempts per incident).
REOPEN_WINDOW_HOURS = float(os.environ.get("REOPEN_WINDOW_HOURS", "48"))
DISK_AUTO_RESOLVE_AFTER_SECONDS = int(os.environ.get("DISK_AUTO_RESOLVE_AFTER_SECONDS", "30"))
NO_HOST_ALERT_POLICY = os.environ.get("NO_HOST_ALERT_POLICY", "skip").strip().lower()
AUTO_CLOSE_STALE_RESOLVED = os.environ.get("AUTO_CLOSE_STALE_RESOLVED", "1") == "1"
AUTO_CLOSE_INTERVAL_SECONDS = int(os.environ.get("AUTO_CLOSE_INTERVAL_SECONDS", "900"))
CLOSE_STATUS_VALUE = os.environ.get("CLOSE_STATUS_VALUE", "Closed")
RESOLVED_LOOKBACK_MINUTES = int(REOPEN_WINDOW_HOURS * 60)      # the original functions read this name too
_QX48 = threading.local()
_QX48_UNKNOWN_HOSTS = ("", "unknown host", "unknown", "[no value]")


def _qx48_parse(value):
    """ISO / Grafana RFC3339 / '2026-11-05 10:01:12 UTC' -> aware UTC datetime, or None."""
    from datetime import timedelta
    if not isinstance(value, str) or not value.strip():
        return None
    m = re.match(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d+))?\s*(Z|UTC|[+-]\d\d:?\d\d)?$", value.strip())
    if not m:
        return None
    frac = (m.group(3) or "0")[:6].ljust(6, "0")
    dt = datetime.strptime(m.group(1) + " " + m.group(2) + "." + frac, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
    tz = m.group(4)
    if tz and tz not in ("Z", "UTC"):
        sign = 1 if tz[0] == "+" else -1
        dt = dt - sign * timedelta(hours=int(tz[1:3]), minutes=int(tz[-2:]))
    return dt


def _qx48_now():
    return datetime.now(timezone.utc)


def _qx48_iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _qx48_resolved_time(inc):
    return _qx48_parse(inc.get("resolvedDate")) or _qx48_parse(inc.get("lastUpdatedDate"))


def _qx48_closed_time(inc):
    return _qx48_parse(inc.get("closedDate")) or _qx48_parse(inc.get("lastUpdatedDate"))


def _qx48_find_recently_resolved(host_fqdn, alertname=None, lookback_minutes=None):
    """Replaces find_recently_resolved_incident_for_host: same matching, but the age is measured from resolvedDate."""
    if lookback_minutes is None:
        lookback_minutes = RESOLVED_LOOKBACK_MINUTES
    try:
        incidents = list_incidents()
    except Exception:
        log.exception("Could not check recently resolved incidents")
        return None
    best = None
    for inc in incidents:
        if inc.get("status") != "Resolved":
            continue
        if host_fqdn not in (inc.get("shortDescription") or ""):
            continue
        if alertname and not _matches_alert_type(inc, alertname):
            continue
        t = _qx48_resolved_time(inc)
        if t is None:
            continue
        if (_qx48_now() - t).total_seconds() / 60.0 <= lookback_minutes and (best is None or t > best[0]):
            best = (t, inc.get("incidentNumber"))
    return best[1] if best else None


def _qx48_disk_recently_resolved(incident):
    """Replaces _disk_recently_resolved: same contract (raises when the age is unknown), measured from resolvedDate."""
    if incident.get("status") != "Resolved":
        return False
    t = _qx48_resolved_time(incident)
    if t is None:
        raise ValueError("Cannot determine resolved incident age: " + str(incident.get("incidentNumber")))
    return 0 <= (_qx48_now() - t).total_seconds() <= RESOLVED_LOOKBACK_MINUTES * 60


def _qx48_previous_incident(body):
    """The most recent Resolved/Closed incident for the same alert on the same host (or the same disk key)."""
    sd, wn = body.get("shortDescription") or "", body.get("workNote") or ""
    key = re.search(r"\[DISKKEY:[a-f0-9]{64}\]", sd)
    pair = re.search(r"\[EVENT_HOST:([^\]]+)\]\s*\[EVENT_ALERT:([^\]]+)\]", wn)
    if not key and not pair:
        return None
    best = None
    for inc in list_incidents():
        if inc.get("status") not in ("Resolved", "Closed"):
            continue
        s = inc.get("shortDescription") or ""
        if key:
            match = key.group(0) in s
        else:
            match = pair.group(1) in s and _matches_alert_type(inc, pair.group(2))
        if not match:
            continue
        t = (_qx48_closed_time(inc) if inc.get("status") == "Closed" else _qx48_resolved_time(inc)) or datetime.min.replace(tzinfo=timezone.utc)
        if best is None or t > best[0]:
            best = (t, inc)
    return best[1] if best else None


def _qx48_previous_note(prev, host):
    number, status = prev.get("incidentNumber"), prev.get("status")
    if status == "Closed":
        t = _qx48_closed_time(prev)
        return "Previous incident {} for this alert on {} is Closed{} and cannot be reopened. Creating a new incident. [PREV_INCIDENT:{}]".format(
            number, host, (" (since " + _qx48_iso(t) + ")") if t else "", number)
    t = _qx48_resolved_time(prev)
    hours = (_qx48_now() - t).total_seconds() / 3600.0 if t else None
    if hours is not None and hours >= REOPEN_WINDOW_HOURS:
        return ("Previous incident {} for this alert on {} was resolved on {} ({:.0f} hours ago, more than {:g} hours) and cannot be reopened; "
                "it is being closed. Creating a new incident. [PREV_INCIDENT:{}]").format(number, host, _qx48_iso(t), hours, REOPEN_WINDOW_HOURS, number)
    return "Previous incident {} for this alert on {} was resolved{} but could not be reopened automatically. Creating a new incident. [PREV_INCIDENT:{}]".format(
        number, host, (" on " + _qx48_iso(t)) if t else "", number)


def _qx48_close(number, work_note):
    return curl_json("PATCH", "{}/{}".format(INCIDENT_API_URL, number), {"status": CLOSE_STATUS_VALUE, "workNote": work_note})


def _qx48_ok(resp):
    return isinstance(resp, dict) and resp.get("status") == "success"


def _qx48_tl_created(fired, created):
    parts = []
    if fired:
        parts.append("[TL:alert_fired={}]".format(_qx48_iso(fired)))
    parts.append("[TL:ticket_created={}]".format(_qx48_iso(created)))
    text = "Timeline: "
    if fired:
        text += "alert fired in Grafana at {}; ".format(_qx48_iso(fired))
    text += "ticket created at {}".format(_qx48_iso(created))
    if fired:
        text += " ({:d} seconds after the alert)".format(int(round((created - fired).total_seconds())))
    return " ".join(parts) + " " + text + "."


def _qx48_after_disk(result):
    """After the original disk flow: verify recovery, then auto-resolve (never earlier than N seconds after the ticket)."""
    rem = result.get("remediation") if isinstance(result, dict) else None
    number = result.get("incidentNumber") if isinstance(result, dict) else None
    if not number or not isinstance(rem, dict) or rem.get("skipped"):
        return
    if rem.get("applied") is not True or rem.get("success") is not True:
        return
    created, fired = getattr(_QX48, "created_at", None), getattr(_QX48, "fired", None)
    done = getattr(_QX48, "rem_done", None) or _qx48_now()
    if DISK_AUTO_RESOLVE_AFTER_SECONDS <= 0:
        return
    host, mount = result.get("host"), result.get("mountpoint")
    recovered, reason = _verify_disk_recovery_v4(host, mount, number)
    if not recovered:
        add_comment(number, "[TL:remediation_finished={}] Timeline: remediation finished at {}. Auto-resolve skipped: the fresh check did not confirm recovery ({}). "
                            "The incident stays open until Grafana confirms recovery.".format(_qx48_iso(done), _qx48_iso(done), reason))
        result["auto_resolve"] = {"done": False, "reason": reason}
        return
    started = getattr(_QX48, "created_mono", None)
    if started is not None:
        wait = DISK_AUTO_RESOLVE_AFTER_SECONDS - (time.monotonic() - started)
        if wait > 0:
            time.sleep(wait)
    now = _qx48_now()
    since = int(round((now - created).total_seconds())) if created else None
    note = ("Auto-resolved using remediation at {t}: disk cleanup was applied and a fresh read-only check confirmed recovery ({reason}). "
            "[TL:remediation_finished={d}] [TL:auto_resolved={t}] Timeline: remediation finished at {d}; auto-resolved at {t}{s}.").format(
        t=_qx48_iso(now), d=_qx48_iso(done), reason=reason, s=(" ({:d} seconds after the ticket was created)".format(since) if since is not None else ""))
    resp = resolve_incident(number, note)
    ok = _qx48_ok(resp)
    result["auto_resolve"] = {"done": ok, "at": _qx48_iso(now), "seconds_after_ticket": since, "reason": reason, "response_status": (resp or {}).get("status") if isinstance(resp, dict) else None}
    if ok:
        rem["auto_resolved"] = True
        rem.pop("waiting_for_grafana_resolved", None)


def _qx48_timeline(number):
    for inc in list_incidents():
        if inc.get("incidentNumber") != number:
            continue
        events, seen = [], set()
        for key, value in re.findall(r"\[TL:([a-z_]+)=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\]", inc.get("workNotesText") or ""):
            if (key, value) not in seen:
                seen.add((key, value))
                events.append({"step": key, "time": value})
        events.sort(key=lambda e: e["time"])
        alert_at = ticket_at = None
        for e in events:
            t = _qx48_parse(e["time"])
            if e["step"] == "alert_fired":
                alert_at = t
            if e["step"] in ("ticket_created", "ticket_reopened"):
                ticket_at = t
            e["seconds_since_alert"] = int((t - alert_at).total_seconds()) if alert_at else None
            e["seconds_since_ticket"] = int((t - ticket_at).total_seconds()) if ticket_at else None
        return {"incident": number, "status": inc.get("status"), "created": inc.get("createdDate"), "resolved": inc.get("resolvedDate") or None, "events": events}
    raise LookupError(number)


_qx48_close_attempts = {}


def _qx48_close_stale_once(max_close=25):
    closed, now = 0, _qx48_now()
    for inc in list_incidents():
        if closed >= max_close:
            break
        number = inc.get("incidentNumber")
        if inc.get("status") != "Resolved" or not number or "[EVENT_ALERT:" not in (inc.get("workNotesText") or ""):
            continue
        t = _qx48_resolved_time(inc)
        if t is None or (now - t).total_seconds() < REOPEN_WINDOW_HOURS * 3600 or _qx48_close_attempts.get(number, 0) >= 3:
            continue
        _qx48_close_attempts[number] = _qx48_close_attempts.get(number, 0) + 1
        resp = _qx48_close(number, "Closed automatically: this incident has been Resolved for more than {:g} hours, so it can no longer be reopened. "
                                   "A new incident is created if the alert fires again.".format(REOPEN_WINDOW_HOURS))
        if _qx48_ok(resp):
            closed += 1
        else:
            log.warning("Closing %s was not confirmed by the incident API (attempt %s)", number, _qx48_close_attempts[number])
    return closed


def _qx48_closer_loop():
    time.sleep(60)
    while True:
        try:
            n = _qx48_close_stale_once()
            if n:
                log.info("Closed %s stale resolved incident(s)", n)
        except Exception:
            log.exception("Stale incident closer failed")
        time.sleep(max(60, AUTO_CLOSE_INTERVAL_SECONDS))


def _qx48_install():
    g = globals()
    orig_create, orig_reopen, orig_attempt, orig_disk, orig_get = (g["create_incident"], g["reopen_incident"], g["attempt_remediation"], g["_process_disk_alert"], g["Handler"].do_GET)

    def create_incident_v(body):
        host = body.get("configurationItem")
        if NO_HOST_ALERT_POLICY == "skip" and str(host or "").strip().lower() in _QX48_UNKNOWN_HOSTS:
            msg = "No ticket created: the alert has no host/instance label (it fired without data). Fix the alert rule or its labels."
            log.warning("%s summary=%r", msg, body.get("shortDescription"))
            try:
                g["log_playbook_execution"]({"timestamp": _qx48_now().isoformat(), "incident_number": None, "alertname": (re.search(r"\[EVENT_ALERT:([^\]]+)\]", body.get("workNote") or "") or [None, "unknown"])[1],
                                             "host": "unknown host", "action_type": "none", "action_detail": "", "success": False, "applied": False, "duration_seconds": 0, "message": msg, "evidence": {"outcome": "skipped_no_host"}})
            except Exception:
                log.exception("Could not audit the skipped no-host alert")
            return {"status": "skipped", "message": msg}
        body, prev = dict(body), None
        try:
            prev = _qx48_previous_incident(body)
        except Exception:
            log.exception("Previous incident lookup failed; creating the incident without the comment")
        if prev:
            body["workNote"] = (body.get("workNote") or "") + " " + _qx48_previous_note(prev, host)
        created = _qx48_now()
        if getattr(_QX48, "disk", False):
            body["workNote"] = (body.get("workNote") or "") + " " + _qx48_tl_created(getattr(_QX48, "fired", None), created)
            _QX48.created_at, _QX48.created_mono = created, time.monotonic()
        resp = orig_create(body)
        if prev and prev.get("status") == "Resolved" and _qx48_ok(resp):
            number = (re.findall(r"\bINC[0-9]+\b", str(resp.get("message", ""))) or ["the new incident"])[0]
            try:
                r = _qx48_close(prev["incidentNumber"], "Closed automatically: resolved more than {:g} hours ago. {} was created because the alert fired again.".format(REOPEN_WINDOW_HOURS, number))
                if not _qx48_ok(r):
                    log.warning("Closing %s was not confirmed by the incident API", prev["incidentNumber"])
            except Exception:
                log.exception("Could not close the previous incident %s", prev.get("incidentNumber"))
        return resp

    def reopen_incident_v(number, work_note):
        if getattr(_QX48, "disk", False):
            now = _qx48_now()
            fired = getattr(_QX48, "fired", None)
            work_note = "{} {}[TL:ticket_reopened={}] Timeline: {}reopened at {}.".format(
                work_note, ("[TL:alert_fired={}] ".format(_qx48_iso(fired)) if fired else ""), _qx48_iso(now), ("alert fired in Grafana at {}; ".format(_qx48_iso(fired)) if fired else ""), _qx48_iso(now))
            _QX48.created_at, _QX48.created_mono = now, time.monotonic()
        return orig_reopen(number, work_note)

    def attempt_remediation_v(alertname, host_fqdn, incident_number=None, mountpoint=None):
        try:
            return orig_attempt(alertname, host_fqdn, incident_number, mountpoint)
        finally:
            _QX48.rem_done = _qx48_now()

    def process_disk_v(alert, labels, annotations):
        _QX48.disk, _QX48.fired = True, _qx48_parse((alert or {}).get("startsAt") if isinstance(alert, dict) else None)
        _QX48.created_at = _QX48.created_mono = _QX48.rem_done = None
        try:
            result = orig_disk(alert, labels, annotations)
            try:
                _qx48_after_disk(result)
            except Exception:
                log.exception("Disk auto-resolve step failed; the incident is left as the original flow left it")
            return result
        finally:
            _QX48.disk, _QX48.fired = False, None

    def do_get_v(self):
        path = self.path.split("?")[0]
        if path.startswith("/incident-timeline/"):
            number = path.rsplit("/", 1)[-1]
            if not re.fullmatch(r"INC[0-9]+", number):
                return self._send(400, {"error": "use /incident-timeline/INC1234567"})
            try:
                self._send(200, _qx48_timeline(number))
            except LookupError:
                self._send(404, {"error": "incident not found in the latest 200 incidents", "incident": number})
            except Exception as exc:  # noqa: BLE001
                log.exception("Failed to build the incident timeline")
                self._send(500, {"error": repr(exc)})
            return
        return orig_get(self)

    g["find_recently_resolved_incident_for_host"] = _qx48_find_recently_resolved
    g["_disk_recently_resolved"] = _qx48_disk_recently_resolved
    g["create_incident"], g["reopen_incident"], g["attempt_remediation"], g["_process_disk_alert"] = create_incident_v, reopen_incident_v, attempt_remediation_v, process_disk_v
    g["Handler"].do_GET = do_get_v
    if AUTO_CLOSE_STALE_RESOLVED:
        threading.Thread(target=_qx48_closer_loop, name="qx-stale-closer", daemon=True).start()


try:
    _qx48_install()
    log.info("Reopen window %gh, disk auto-resolve after %ss, no-host policy '%s', stale closer %s. GET /incident-timeline/INC...",
             REOPEN_WINDOW_HOURS, DISK_AUTO_RESOLVE_AFTER_SECONDS, NO_HOST_ALERT_POLICY, "on" if AUTO_CLOSE_STALE_RESOLVED else "off")
except Exception:          # never stop the relay because of this block
    try:
        log.exception("Reopen/timeline block NOT enabled")
    except Exception:
        pass
# QX_REOPEN48_TIMELINE_V1_END


# QX_LOADTEST_V1  (added by patch_relay_loadtest.py - safe to remove this whole block)  QX_LOADTEST_REV2
# Load-test support for the relay. It only reacts to alerts that carry the label qx_loadtest=<run> AND whose host starts with "lt-"; every other alert is untouched.
#   * records, per test alert: when the relay started on it, when its incident was created (number, how long the ServiceNow call took), when it was resolved
#   * GET /loadtest/config  /loadtest/<run>  /loadtest/<run>/records   (summary with percentiles, and the raw records)
#   * test alerts NEVER run remediation (no Ansible, no audit rows)
#   * qx_lt_sn=sim: ServiceNow is SIMULATED for that alert (no ticket is created); qx_lt_sn=real only if the relay talks to a DEV ServiceNow
#   * qx_lt_fast=1: skips the relay's own waiting (TICKET_DELAY_SECONDS / REMEDIATION_DELAY_SECONDS) for that alert only
#   * incidents made for test alerts are tagged  [LOADTEST <run>]  so they can be found and cleaned up
#   * the test hosts (lt-...) are not in any CMDB: their incidents are created WITHOUT a configurationItem (or with LOADTEST_CI=<an existing CI>)
#   * GET /loadtest/<run>/cancel drops every not-yet-started alert of that run at once (the load-test agent calls it on Stop and when ServiceNow keeps failing)
#   * PIPELINE (label qx_lt_parallel=1): every test alert of a webhook is processed AT THE SAME TIME, each by the relay's own unchanged logic (up to LOADTEST_PARALLEL=300 at once)
#   * qx_lt_auto_resolve=<seconds>: each incident is resolved that many seconds after ITS OWN creation (a timer per incident), recorded as via=auto
#   * qx_lt_lookup=0: the relay's two 600 KB 'is there already an incident?' list reads are skipped for test alerts (every test host is unique)
#   * ALERT BOARD (all alerts, test or real): GET /alerts lists every alert the moment its webhook arrives, then fills in its incident number and its resolve time
# Settings (environment, all optional):  LOADTEST_ENABLED=1  LOADTEST_WORKERS=0 (0 = leave the webhook worker limit alone)  LOADTEST_SIM_LATENCY_MS=300  LOADTEST_ALLOW_PROD=0  LOADTEST_DIR=/opt/incident-relay/loadtest
import hashlib as _lt_hashlib
import io as _lt_io
import urllib.request as _lt_urlreq
LOADTEST_PARALLEL = int(os.environ.get("LOADTEST_PARALLEL", "300"))
LOADTEST_ENABLED = os.environ.get("LOADTEST_ENABLED", "1") == "1"
LOADTEST_WORKERS = int(os.environ.get("LOADTEST_WORKERS", "0"))
LOADTEST_SIM_LATENCY_MS = int(os.environ.get("LOADTEST_SIM_LATENCY_MS", "300"))
LOADTEST_ALLOW_PROD = os.environ.get("LOADTEST_ALLOW_PROD", "0") == "1"
_LT_DIR = os.environ.get("LOADTEST_DIR", "/opt/incident-relay/loadtest")
_LT = threading.local()
_LT_LOCK = threading.Lock()
_LT_RUNS = {}
_LT_NUM = {}
_LT_SIM_OPEN = {}
_LT_SEQ = [0]
_LT_CANCELLED = set()
_LT_PAR = threading.BoundedSemaphore(max(1, LOADTEST_PARALLEL))
_BOARD = {}
_BOARD_KEY = {}
_BOARD_NUM = {}
_BOARD_LOCK = threading.Lock()
_BOARD_TTL = 48 * 3600
_BOARD_MAX = 20000
_LT_RUN_RE = re.compile(r"^lt[0-9a-z]{6,24}$")
_LT_REAL_TIME = time


def _board_key(labels):
    host = str((labels or {}).get("vm_name") or (labels or {}).get("instance") or "").split(":")[0]
    return "%s|%s|%s" % ((labels or {}).get("alertname", ""), host, (labels or {}).get("mountpoint", ""))


def _board_prune(now):
    if len(_BOARD) <= _BOARD_MAX // 2 and not any(now - max(e["last_seen"], e.get("resolved_at") or 0) > _BOARD_TTL for e in list(_BOARD.values())[:50]):
        return
    for eid in [i for i, e in _BOARD.items() if now - max(e["last_seen"], e.get("resolved_at") or 0) > _BOARD_TTL]:
        e = _BOARD.pop(eid)
        _BOARD_KEY.pop(e["key"], None) if _BOARD_KEY.get(e["key"]) == eid else None
        _BOARD_NUM.pop(e.get("incident"), None)


def _board_ingest(payload):
    """Called the moment a webhook ARRIVES (before any waiting): the alert is on the board at once, with no incident yet."""
    now = _LT_REAL_TIME.time()
    for a in payload.get("alerts") or []:
        if not isinstance(a, dict):
            continue
        labels, ann = a.get("labels") or {}, a.get("annotations") or {}
        key, status = _board_key(labels), a.get("status") or payload.get("status") or "firing"
        with _BOARD_LOCK:
            eid = _BOARD_KEY.get(key)
            e = _BOARD.get(eid) if eid else None
            if status == "resolved":
                if e and e["state"] != "resolved":
                    e["state"], e["resolved_at"] = "resolved", now
                continue
            if e is None or e["state"] == "resolved":
                eid = "ALT-" + _lt_hashlib.sha1(("%s|%s" % (key, now)).encode("utf-8")).hexdigest()[:10]
                _BOARD[eid] = {"id": eid, "key": key, "alertname": labels.get("alertname", ""), "host": key.split("|")[1], "mount": labels.get("mountpoint", ""), "severity": str(labels.get("severity", "")).lower(),
                               "summary": str(ann.get("summary") or labels.get("alertname", ""))[:300], "category": labels.get("category", ""), "state": "firing", "first_seen": now, "last_seen": now,
                               "incident": None, "incident_at": None, "resolved_at": None, "run": labels.get("qx_loadtest") or None, "n": labels.get("qx_lt_n")}
                _BOARD_KEY[key] = eid
            else:
                e["last_seen"] = now
            _board_prune(now)
            if len(_BOARD) > _BOARD_MAX:
                for old in sorted(_BOARD, key=lambda i: _BOARD[i]["first_seen"])[: len(_BOARD) - _BOARD_MAX]:
                    _BOARD.pop(old, None)


def _board_link(key, number):
    with _BOARD_LOCK:
        eid = _BOARD_KEY.get(key)
        e = _BOARD.get(eid) if eid else None
        if e is not None and not e.get("incident"):
            e["incident"], e["incident_at"] = number, _LT_REAL_TIME.time()
            _BOARD_NUM[number] = eid


def _board_resolved(number):
    with _BOARD_LOCK:
        e = _BOARD.get(_BOARD_NUM.get(number))
        if e is not None:
            e["state"], e["resolved_at"] = "resolved", _LT_REAL_TIME.time()


def _board_list(limit=3000):
    with _BOARD_LOCK:
        rows = sorted(_BOARD.values(), key=lambda e: e["first_seen"], reverse=True)[:limit]
        return [dict(e) for e in rows]


def _lt_is_dev():
    return "dev" in str(INCIDENT_API_URL).lower() or "dev" in str(ROUTE_KEY).lower()


def _lt_marker(labels):
    """The load-test marker of an alert, or None. Needs the run label AND a host that starts with 'lt-' (a real host can never be tested by mistake)."""
    if not LOADTEST_ENABLED or not isinstance(labels, dict) or not labels.get("qx_loadtest"):
        return None
    run = str(labels.get("qx_loadtest"))
    host = str(labels.get("vm_name") or labels.get("instance") or "").split(":")[0]
    if not _LT_RUN_RE.match(run) or not host.startswith("lt-"):
        return None
    try:
        n, sent = int(labels.get("qx_lt_n", 0)), float(labels.get("qx_lt_sent", 0)) / 1000.0
    except (TypeError, ValueError):
        n, sent = 0, 0.0
    sim = labels.get("qx_lt_sn") == "sim" or not (_lt_is_dev() or LOADTEST_ALLOW_PROD)       # real tickets only on a DEV ServiceNow
    try:
        auto = max(0.0, float(labels.get("qx_lt_auto_resolve") or 0))
    except (TypeError, ValueError):
        auto = 0.0
    return {"run": run, "n": n, "sent": sent, "fast": labels.get("qx_lt_fast") == "1", "sn": "sim" if sim else "real", "host": host, "alert": str(labels.get("alertname", "")),
            "par": labels.get("qx_lt_parallel") == "1", "auto": auto, "lookup": labels.get("qx_lt_lookup", "1") != "0"}


def _lt_rec(m, kind, **kw):
    ev = dict(kw, kind=kind, t=_LT_REAL_TIME.time(), n=m["n"], alert=m["alert"], host=m["host"], sn=m["sn"])
    with _LT_LOCK:
        _LT_RUNS.setdefault(m["run"], {"events": []})["events"].append(ev)
    try:
        os.makedirs(_LT_DIR, exist_ok=True)
        with open(os.path.join(_LT_DIR, m["run"] + ".jsonl"), "a") as f:
            f.write(json.dumps(ev) + "\n")
    except OSError:
        pass


def _lt_events(run):
    with _LT_LOCK:
        got = _LT_RUNS.get(run)
        if got is not None:
            return list(got["events"])
    path = os.path.join(_LT_DIR, run + ".jsonl")
    out = []
    try:
        for line in open(path):
            if line.strip():
                out.append(json.loads(line))
    except (OSError, ValueError):
        pass
    if out:
        with _LT_LOCK:
            _LT_RUNS.setdefault(run, {"events": out})
    return out


def _lt_sim(kind):
    _LT_REAL_TIME.sleep(LOADTEST_SIM_LATENCY_MS / 1000.0)
    if kind == "POST":
        with _LT_LOCK:
            _LT_SEQ[0] += 1
            return {"status": "success", "message": "Successfully incident created INC9%07d" % _LT_SEQ[0]}
    return [] if kind == "GET" else {"status": "success"}


def _lt_pct(vals, p):
    return round(vals[min(len(vals) - 1, int(len(vals) * p))], 1) if vals else None


def _lt_stats(vals):
    v = sorted(vals)
    return {"n": len(v), "min": round(v[0], 1) if v else None, "avg": round(sum(v) / len(v), 1) if v else None, "p50": _lt_pct(v, 0.5), "p95": _lt_pct(v, 0.95), "p99": _lt_pct(v, 0.99), "max": round(v[-1], 1) if v else None}


def _lt_merge(ev):
    rows = {}
    for e in ev:
        r = rows.setdefault(e.get("n"), {"n": e.get("n"), "alert": e.get("alert"), "host": e.get("host")})
        k = e["kind"]
        if k == "build":
            r.update(sent=e.get("sent"), built=e["t"])
        elif k == "created":
            r.update(created=e["t"], number=e.get("number"), create_ms=round(e.get("dur", 0) * 1000, 1))
        elif k == "resolved":
            r.update(resolved=e["t"], resolved_via=e.get("via"), resolve_ms=round(e.get("dur", 0) * 1000, 1))
        elif k == "error":
            r.setdefault("errors", []).append({"op": e.get("op"), "error": e.get("error")})
    return [rows[k] for k in sorted(rows, key=lambda x: (x is None, x))]


def _lt_error_samples(run):
    out = []
    for e in _lt_events(run):
        if e["kind"] == "error" and e.get("error") and e["error"] not in out:
            out.append(e["error"])
        if len(out) >= 5:
            break
    return out


def _lt_summary(run):
    rows = _lt_merge(_lt_events(run))
    if not rows:
        return {"run": run, "known": False}
    ms = lambda a, b: (b - a) * 1000.0
    built = [r for r in rows if r.get("built")]
    created = [r for r in rows if r.get("created")]
    resolved = [r for r in rows if r.get("resolved")]
    sn = next((e.get("sn") for e in _lt_events(run) if e.get("sn")), None)
    t_first, t_last_c = min([r["built"] for r in built] or [0]), max([r["created"] for r in created] or [0])
    by_alert = {}
    for r in rows:
        a = by_alert.setdefault(r["alert"], {"received": 0, "created": 0, "resolved": 0})
        a["received"] += 1 if r.get("built") else 0
        a["created"] += 1 if r.get("created") else 0
        a["resolved"] += 1 if r.get("resolved") else 0
    return {"run": run, "known": True, "servicenow": sn, "received": len(built), "created": len(created), "resolved": len(resolved), "resolved_by_grafana_path": sum(1 for r in resolved if r.get("resolved_via") == "grafana"),
            "errors": sum(len(r.get("errors", [])) for r in rows), "create_failed": sum(1 for r in rows if not r.get("created") and any(x.get("op") == "create" for x in r.get("errors", []))), "error_samples": _lt_error_samples(run), "cancelled": run in _LT_CANCELLED, "first_received": t_first or None, "last_created": t_last_c or None,
            "queue_ms": _lt_stats([ms(r["sent"], r["built"]) for r in built if r.get("sent")]),
            "create_call_ms": _lt_stats([r["create_ms"] for r in created]),
            "relay_to_created_ms": _lt_stats([ms(r["built"], r["created"]) for r in created if r.get("built")]),
            "end_to_end_ms": _lt_stats([ms(r["sent"], r["created"]) for r in created if r.get("sent")]),
            "created_to_resolved_ms": _lt_stats([ms(r["created"], r["resolved"]) for r in resolved if r.get("created")]),
            "alert_to_resolved_ms": _lt_stats([ms(r["sent"], r["resolved"]) for r in resolved if r.get("sent")]),
            "resolved_by": {v: sum(1 for r in resolved if r.get("resolved_via") == v) for v in {r.get("resolved_via") for r in resolved}},
            "resolve_call_ms": _lt_stats([r["resolve_ms"] for r in resolved]),
            "created_per_minute": round(len(created) / ((t_last_c - t_first) / 60.0), 1) if created and t_last_c > t_first else None, "by_alert": by_alert,
            "open_incidents": [r["number"] for r in created if not r.get("resolved")][:5000]}


def _lt_config():
    return {"enabled": LOADTEST_ENABLED, "version": 2, "ticket_delay_seconds": TICKET_DELAY_SECONDS, "remediation_delay_seconds": REMEDIATION_DELAY_SECONDS,
            "webhook_workers": LOADTEST_WORKERS or getattr(globals().get("_webhook_worker_slots"), "_initial_value", 4), "servicenow_host": urlparse(INCIDENT_API_URL).hostname,
            "servicenow_dev": _lt_is_dev(), "parallel_limit": LOADTEST_PARALLEL, "alert_board": True, "real_tickets_allowed": bool(_lt_is_dev() or LOADTEST_ALLOW_PROD), "sim_latency_ms": LOADTEST_SIM_LATENCY_MS, "incident_list_limit": 200,
            "remediation_for_test_alerts": "never run", "ledger_dir": _LT_DIR}


class _LtTime(object):
    """The relay's own 'time', except that sleep() returns at once for a fast load-test alert (and only for that alert's thread)."""

    def __init__(self, real):
        self._r = real

    def __getattr__(self, name):
        return getattr(self._r, name)

    def sleep(self, seconds):
        m = getattr(_LT, "cur", None)
        if m and m["fast"]:
            return None
        return self._r.sleep(seconds)


def _lt_install():
    if not LOADTEST_ENABLED:
        return False
    g = globals()
    o_build, o_host, o_create, o_resolve, o_remed, o_curl, o_get = (g["build_body"], g["resolve_host_identifier"], g["create_incident"], g["resolve_incident"], g["attempt_remediation"], g["curl_json"], g["Handler"].do_GET)
    o_find_open, o_find_recent = g.get("find_open_incident_for_host"), g.get("find_recently_resolved_incident_for_host")
    o_post = g["Handler"].do_POST

    def build_body_v(labels, annotations):
        m = _lt_marker(labels)
        _LT.cur, _LT.key = m, _board_key(labels)
        if m and m["run"] in _LT_CANCELLED:
            raise RuntimeError("load test run %s was cancelled" % m["run"])
        body = o_build(labels, annotations)
        if m:
            _lt_rec(m, "build", sent=m["sent"])
            if not str(labels.get("subcategory") or "").strip():
                body["subcategory"] = "Virtual"          # the relay would otherwise use the alert name, which ServiceNow rejects as an invalid Sub Category
            if not str(labels.get("category") or "").strip():
                body["category"] = "Hardware"
            body["shortDescription"] = ("[LOADTEST %s] " % m["run"] + str(body.get("shortDescription", "")))[:160]
            body["workNote"] = str(body.get("workNote", "")) + " [LOADTEST:%s:%d]" % (m["run"], m["n"])
        return body

    def host_v(labels):
        _LT.cur, _LT.key = _lt_marker(labels), _board_key(labels)
        return o_host(labels)

    def curl_v(method, url, data=None):
        m = getattr(_LT, "cur", None)
        if m and m["sn"] == "sim":
            return _lt_sim(method)
        if m and method == "POST" and isinstance(data, dict):        # only on the way out to ServiceNow, so other patches still see the CI
            data = dict(data)
            ci = os.environ.get("LOADTEST_CI", "").strip()
            if ci:
                data["configurationItem"] = ci
            else:
                data.pop("configurationItem", None)
        return o_curl(method, url, data)

    def create_v(body):
        m = getattr(_LT, "cur", None)
        if not m:
            resp = o_create(body)
            nums0 = re.findall(r"\bINC[0-9]+\b", str(resp.get("message", ""))) if isinstance(resp, dict) else []
            if nums0 and isinstance(resp, dict) and resp.get("status") == "success":
                _board_link(getattr(_LT, "key", None), nums0[0])
            return resp
        if m["run"] in _LT_CANCELLED:
            raise RuntimeError("load test run %s was cancelled" % m["run"])
        t0 = _LT_REAL_TIME.time()
        try:
            resp = _lt_sim("POST") if m["sn"] == "sim" else o_create(body)
        except Exception as exc:  # noqa: BLE001
            _lt_rec(m, "error", op="create", error=repr(exc)[:200], dur=_LT_REAL_TIME.time() - t0)
            raise
        nums = re.findall(r"\bINC[0-9]+\b", str(resp.get("message", ""))) if isinstance(resp, dict) else []
        if isinstance(resp, dict) and resp.get("status") == "success" and nums:
            _lt_rec(m, "created", number=nums[0], dur=_LT_REAL_TIME.time() - t0)
            _LT_NUM[nums[0]] = m
            _board_link(getattr(_LT, "key", None), nums[0])
            if m["sn"] == "sim":
                _LT_SIM_OPEN[(m["host"], m["alert"])] = nums[0]
            if m["auto"] > 0:                                   # the pipeline: THIS incident is resolved N seconds after ITS OWN creation
                tm = threading.Timer(m["auto"], auto_resolve, args=(m, nums[0]))
                tm.daemon = True
                tm.start()
        else:
            _lt_rec(m, "error", op="create", error=str(resp)[:200], dur=_LT_REAL_TIME.time() - t0)
        return resp

    def do_resolve(m, number, note, via):
        t0 = _LT_REAL_TIME.time()
        try:
            resp = _lt_sim("PATCH") if m["sn"] == "sim" else o_resolve(number, note)
        except Exception as exc:  # noqa: BLE001
            _lt_rec(m, "error", op="resolve", error=repr(exc)[:200], dur=_LT_REAL_TIME.time() - t0)
            raise
        if isinstance(resp, dict) and resp.get("status") == "success":
            _lt_rec(m, "resolved", number=number, via=via, dur=_LT_REAL_TIME.time() - t0)
            _LT_SIM_OPEN.pop((m["host"], m["alert"]), None)
            _board_resolved(number)
        else:
            _lt_rec(m, "error", op="resolve", error=str(resp)[:200], dur=_LT_REAL_TIME.time() - t0)
        return resp

    def auto_resolve(m, number):
        _LT.cur = m
        for attempt in range(3):                               # a refused resolve is tried again
            try:
                r = do_resolve(m, number, "Load test %s: resolved automatically %g s after its incident was created." % (m["run"], m["auto"]), "auto")
                if isinstance(r, dict) and r.get("status") == "success":
                    return
            except Exception:  # noqa: BLE001
                pass
            _LT_REAL_TIME.sleep(5)

    def resolve_v(number, note):
        m = getattr(_LT, "cur", None) or _LT_NUM.get(number)
        if not m:
            resp = o_resolve(number, note)
            if isinstance(resp, dict) and resp.get("status") == "success":
                _board_resolved(number)
            return resp
        return do_resolve(m, number, note, "grafana")

    def remed_v(alertname, host_fqdn, incident_number=None, mountpoint=None):
        if getattr(_LT, "cur", None):
            return False, RemediationMessage("Load test event: no remediation is run", {"applied": False, "outcome": "loadtest_skipped"}) if "RemediationMessage" in globals() else "Load test event: no remediation is run"
        return o_remed(alertname, host_fqdn, incident_number, mountpoint)

    def find_open_v(host_fqdn, alertname=None):
        m = getattr(_LT, "cur", None)
        if m and not m["lookup"]:
            return None
        if m and m["sn"] == "sim":
            _LT_REAL_TIME.sleep(LOADTEST_SIM_LATENCY_MS / 1000.0)
            return _LT_SIM_OPEN.get((host_fqdn, alertname))
        return o_find_open(host_fqdn, alertname)

    def find_recent_v(host_fqdn, alertname=None, lookback_minutes=None):
        m = getattr(_LT, "cur", None)
        if m and not m["lookup"]:
            return None
        if m and m["sn"] == "sim":
            _LT_REAL_TIME.sleep(LOADTEST_SIM_LATENCY_MS / 1000.0)
            return None
        return o_find_recent(host_fqdn, alertname, lookback_minutes) if lookback_minutes is not None else o_find_recent(host_fqdn, alertname)

    def dispatch(port, payload, alert):
        mk = _lt_marker(alert.get("labels") or {})
        if mk and mk["run"] in _LT_CANCELLED:
            return
        with _LT_PAR:
            try:
                rq = _lt_urlreq.Request("http://127.0.0.1:%d/grafana-webhook" % port, data=json.dumps(dict(payload, alerts=[alert])).encode("utf-8"), method="POST",
                                        headers={"Content-Type": "application/json", "X-QuantumX-Background": "1"})
                _lt_urlreq.urlopen(rq, timeout=900).read()
            except Exception:  # noqa: BLE001
                log.exception("parallel load-test alert failed")

    def do_post_v(self):
        if self.path == "/grafana-webhook" and self.headers.get("X-QuantumX-Background") != "1":
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                n = 0
            raw = self.rfile.read(n) if n else b"{}"
            try:
                payload = json.loads(raw)
            except Exception:  # noqa: BLE001
                payload = None
            if isinstance(payload, dict):
                try:
                    _board_ingest(payload)                     # on the board THIS moment, before any waiting or ServiceNow call
                except Exception:  # noqa: BLE001
                    log.exception("alert board failed")
                alerts = [a for a in (payload.get("alerts") or []) if isinstance(a, dict)]
                marks = [_lt_marker(a.get("labels") or {}) for a in alerts]
                if alerts and all(marks) and all(x["par"] for x in marks):
                    port = self.server.server_address[1]
                    for a in alerts:
                        threading.Thread(target=dispatch, args=(port, payload, a), daemon=True).start()
                    return self._send(202, {"status": "accepted", "processing": "parallel", "alerts": len(alerts)})
            self.rfile = _lt_io.BytesIO(raw)                   # give the relay's own handler its body back
        return o_post(self)

    def do_get_v(self):
        path = self.path.split("?")[0]
        if path == "/alerts":
            try:
                q = parse_qs(urlparse(self.path).query)
                return self._send(200, {"now": _LT_REAL_TIME.time(), "alerts": _board_list(min(5000, int((q.get("limit") or ["3000"])[0])))})
            except Exception as exc:  # noqa: BLE001
                return self._send(500, {"error": repr(exc)})
        if path.startswith("/loadtest"):
            parts = path.strip("/").split("/")
            try:
                if parts == ["loadtest", "config"]:
                    return self._send(200, _lt_config())
                if len(parts) in (2, 3) and _LT_RUN_RE.match(parts[1]):
                    if len(parts) == 3 and parts[2] == "cancel":
                        _LT_CANCELLED.add(parts[1])
                        return self._send(200, {"cancelled": parts[1]})
                    if len(parts) == 2:
                        return self._send(200, _lt_summary(parts[1]))
                    if parts[2] == "records":
                        q = parse_qs(urlparse(self.path).query)
                        off, lim = int((q.get("offset") or ["0"])[0]), min(1000, int((q.get("limit") or ["500"])[0]))
                        rows = _lt_merge(_lt_events(parts[1]))
                        return self._send(200, {"run": parts[1], "total": len(rows), "offset": off, "records": rows[off:off + lim]})
                return self._send(404, {"error": "use /loadtest/config, /loadtest/<run> or /loadtest/<run>/records"})
            except Exception as exc:  # noqa: BLE001
                log.exception("load test view failed")
                return self._send(500, {"error": repr(exc)})
        return o_get(self)

    g["build_body"], g["resolve_host_identifier"], g["create_incident"], g["resolve_incident"], g["attempt_remediation"], g["curl_json"] = build_body_v, host_v, create_v, resolve_v, remed_v, curl_v
    if o_find_open:
        g["find_open_incident_for_host"] = find_open_v
    if o_find_recent:
        g["find_recently_resolved_incident_for_host"] = find_recent_v
    g["Handler"].do_GET = do_get_v
    g["Handler"].do_POST = do_post_v
    g["time"] = _LtTime(time)
    if LOADTEST_WORKERS > 0 and "_webhook_worker_slots" in g:
        g["_webhook_worker_slots"] = threading.BoundedSemaphore(LOADTEST_WORKERS)
    return True


try:
    if _lt_install():
        log.info("Load-test support enabled (GET /loadtest/config); remediation never runs for test alerts; real tickets %s",
                 "allowed (DEV ServiceNow)" if (_lt_is_dev() or LOADTEST_ALLOW_PROD) else "NOT allowed (simulated only)")
except Exception:          # never stop the relay because of this block
    try:
        log.exception("Load-test support NOT enabled")
    except Exception:
        pass
# QX_LOADTEST_V1_END

# QX_TRACING_V1  (added by patch_relay_tracing.py - safe to remove this whole block)  QX_TRACING_REV1
# Distributed tracing for the relay, sent straight to Tempo (OTLP over HTTP, JSON). Standard library only, Python 3.6 compatible, no proxy is ever used.
#   * every request to the relay is a SERVER span (health, metrics and the busy /alerts poll are left out); a W3C 'traceparent' header from the caller (the chatbot) is honoured
#   * a Grafana webhook becomes   grafana (CLIENT, observed by the relay)  ->  incident-relay (SERVER)  ->  'process alerts'  ->  'alert <name>'  ->  ServiceNow / Ansible calls
#   * every ServiceNow call is a CLIENT span (peer.service=servicenow); a refused call ("Incident not created due to invalid Sub Category value.") turns the span red with ServiceNow's own words
#   * every remediation is a CLIENT span (peer.service=ansible)
#   * the trace id is written into the incident's work note as [TRACE:<id>], so an incident can be opened as a trace
#   * GET /trace/status shows the exporter's counters. Tracing can never change what the relay does: any tracer error is swallowed.
# Settings (environment, all optional):  QX_TRACE_ENABLED=1  QX_TRACE_ENDPOINT=http://205.239.18.27:4318/v1/traces  QX_TRACE_SERVICE=incident-relay  QX_TRACE_SAMPLE=1.0
#   QX_TRACE_LOADTEST_SAMPLE=0.05 (load-test alerts are traced at this rate)  QX_TRACE_FLUSH_SECONDS=2  QX_TRACE_QUEUE=20000
import atexit as _tr_atexit
import collections as _tr_coll
import io as _tr_io
import random as _tr_random
import urllib.request as _tr_urlreq

TRACE_ENABLED = os.environ.get("QX_TRACE_ENABLED", "1") == "1"
TRACE_ENDPOINT = os.environ.get("QX_TRACE_ENDPOINT", "http://205.239.18.27:4318/v1/traces")
TRACE_SERVICE = os.environ.get("QX_TRACE_SERVICE", "incident-relay")
TRACE_SAMPLE = float(os.environ.get("QX_TRACE_SAMPLE", "1.0"))
TRACE_LOADTEST_SAMPLE = float(os.environ.get("QX_TRACE_LOADTEST_SAMPLE", "0.05"))
TRACE_FLUSH_SECONDS = float(os.environ.get("QX_TRACE_FLUSH_SECONDS", "2"))
_TR = threading.local()
_TR_Q = _tr_coll.deque(maxlen=int(os.environ.get("QX_TRACE_QUEUE", "20000")))
_TR_CTX = {}
_TR_CTX_LOCK = threading.Lock()
_TR_STATS = {"queued": 0, "sent": 0, "dropped": 0, "posts": 0, "last_error": None, "last_ok": None}
_TR_WAKE = threading.Event()
_TR_SKIP = ("/metrics", "/healthz", "/alerts", "/trace/status")
_TR_TP = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_TR_OPENER = []


def _tr_id(n):
    return os.urandom(n).hex()


def _tr_ns():
    return int(time.time() * 1e9)


class _TrSpan(object):
    def __init__(self, name, kind, svc, tid, pid, sampled, attrs=None):
        self.name, self.kind, self.svc, self.tid, self.pid, self.sampled = name, kind, svc, tid, pid, sampled
        self.sid, self.t0, self.t1, self.attrs, self.status, self.msg = _tr_id(8), _tr_ns(), None, dict(attrs or {}), 0, ""

    def set(self, **kw):
        self.attrs.update(kw)

    def error(self, msg):
        self.status, self.msg = 2, str(msg)[:300]

    def end(self):
        if self.t1 is not None:
            return
        self.t1 = _tr_ns()
        if self.sampled:
            _TR_Q.append(self)
            _TR_STATS["queued"] += 1
            if len(_TR_Q) >= 200:
                _TR_WAKE.set()


def _tr_stack():
    s = getattr(_TR, "stack", None)
    if s is None:
        s = _TR.stack = []
    return s


def _tr_cur():
    s = _tr_stack()
    return s[-1] if s else None


def _tr_begin(name, kind, svc=None, attrs=None, parent=None, tid=None, pid=None, sampled=None, push=True):
    par = parent if parent is not None else _tr_cur()
    if par is not None:
        tid, pid, smp = par.tid, par.sid, par.sampled
    else:
        tid, smp = tid or _tr_id(16), (sampled if sampled is not None else _tr_random.random() < TRACE_SAMPLE)
        if tid and pid is not None and sampled is not None:
            smp = sampled
    sp = _TrSpan(name, kind, svc or TRACE_SERVICE, tid, pid, smp, attrs)
    if push:
        _tr_stack().append(sp)
    return sp


def _tr_finish(sp, error=None):
    if sp is None:
        return
    if error:
        sp.error(error)
    sp.end()
    s = _tr_stack()
    if sp in s:
        while s and s[-1] is not sp:
            s.pop()
        s.pop()


def _tr_attr(k, v):
    if isinstance(v, bool):
        val = {"boolValue": v}
    elif isinstance(v, int):
        val = {"intValue": str(v)}
    elif isinstance(v, float):
        val = {"doubleValue": v}
    else:
        val = {"stringValue": str(v)[:500]}
    return {"key": k, "value": val}


def _tr_encode(spans):
    by = {}
    for sp in spans:
        by.setdefault(sp.svc, []).append(sp)
    out = []
    for svc, items in by.items():
        rows = []
        for sp in items:
            d = {"traceId": sp.tid, "spanId": sp.sid, "name": sp.name, "kind": sp.kind, "startTimeUnixNano": str(sp.t0), "endTimeUnixNano": str(sp.t1 or sp.t0),
                 "attributes": [_tr_attr(k, v) for k, v in sp.attrs.items()]}
            if sp.pid:
                d["parentSpanId"] = sp.pid
            if sp.status:
                d["status"] = {"code": sp.status, "message": sp.msg}
            rows.append(d)
        out.append({"resource": {"attributes": [_tr_attr("service.name", svc)]}, "scopeSpans": [{"scope": {"name": "qx-relay-tracer"}, "spans": rows}]})
    return json.dumps({"resourceSpans": out}).encode("utf-8")


def _tr_post(spans):
    if not _TR_OPENER:
        _TR_OPENER.append(_tr_urlreq.build_opener(_tr_urlreq.ProxyHandler({})))     # direct: the relay's proxy settings must never apply to Tempo
    rq = _tr_urlreq.Request(TRACE_ENDPOINT, data=_tr_encode(spans), headers={"Content-Type": "application/json"}, method="POST")
    with _TR_OPENER[0].open(rq, timeout=5) as r:
        r.read()


def _tr_flush(max_batches=50):
    batches = 0
    while _TR_Q and batches < max_batches:
        chunk = []
        while _TR_Q and len(chunk) < 500:
            try:
                chunk.append(_TR_Q.popleft())
            except IndexError:
                break
        if not chunk:
            break
        try:
            _tr_post(chunk)
            _TR_STATS["sent"] += len(chunk)
            _TR_STATS["posts"] += 1
            _TR_STATS["last_ok"] = time.time()
        except Exception as exc:  # noqa: BLE001
            _TR_STATS["dropped"] += len(chunk)           # Tempo is away: these spans are lost, the queue never grows without bound
            _TR_STATS["last_error"] = str(exc)[:200]
            break
        batches += 1


def _tr_loop():
    while True:
        _TR_WAKE.wait(TRACE_FLUSH_SECONDS)
        _TR_WAKE.clear()
        try:
            _tr_flush()
        except Exception:  # noqa: BLE001
            pass


def _tr_fp(labels, alert):
    host = str(labels.get("vm_name") or labels.get("instance") or "").split(":")[0]
    return "%s|%s|%s|%s" % (labels.get("alertname", ""), host, labels.get("mountpoint", ""), (alert or {}).get("startsAt", ""))


def _tr_ctx_put(fp, sp):
    with _TR_CTX_LOCK:
        _TR_CTX[fp] = (sp.tid, sp.sid, sp.sampled, time.time())
        if len(_TR_CTX) > 5000:
            for k in [k for k, v in _TR_CTX.items() if time.time() - v[3] > 600]:
                _TR_CTX.pop(k, None)


def _tr_ctx_get(fp):
    with _TR_CTX_LOCK:
        return _TR_CTX.get(fp)


def _tr_route(path):
    if path.startswith("/resolve/"):
        return "/resolve/{incident}"
    return path[:60]


def _tr_alert_end():
    sp = getattr(_TR, "alert_span", None)
    if sp is not None:
        _tr_finish(sp)
    _TR.alert_span, _TR.alert_key = None, None


def _tr_alert_begin(labels):
    batch = getattr(_TR, "batch", None)
    if batch is None or not isinstance(labels, dict):
        return
    host = str(labels.get("vm_name") or labels.get("instance") or "").split(":")[0]
    key = "%s|%s" % (labels.get("alertname", ""), host)
    if getattr(_TR, "alert_key", None) == key and getattr(_TR, "alert_span", None) is not None:
        return
    _tr_alert_end()
    status = (getattr(_TR, "statuses", None) or {}).get(key, "")
    attrs = {"alert.name": labels.get("alertname", ""), "host.name": host, "alert.severity": labels.get("severity", ""), "alert.status": status}
    if labels.get("qx_loadtest"):
        attrs["qx.loadtest"] = labels.get("qx_loadtest")
    _TR.alert_span, _TR.alert_key = _tr_begin("alert " + str(labels.get("alertname", "")), 1, attrs=attrs, parent=batch, push=True), key


def _tr_resp_error(resp):
    if isinstance(resp, dict) and str(resp.get("status", "")).lower() in ("failure", "error", "fail"):
        return resp.get("message") or "ServiceNow refused the request"
    return None


def _tr_install():
    g = globals()
    if not TRACE_ENABLED:
        return False
    H = g["Handler"]
    o_get, o_post, o_send = H.do_GET, H.do_POST, H.send_response
    o_curl, o_build, o_host, o_remed = g["curl_json"], g["build_body"], g["resolve_host_identifier"], g["attempt_remediation"]

    def send_response_tr(self, code, message=None):
        _TR.status = code
        return o_send(self, code, message)

    def server(self, method, path, fn):
        _TR.stack, _TR.batch, _TR.alert_span, _TR.alert_key = [], None, None, None
        tp = _TR_TP.match(str(self.headers.get("traceparent", "") or ""))
        sampled = (int(tp.group(3), 16) & 1 == 1) if tp else None
        sp = _tr_begin("%s %s" % (method, _tr_route(path)), 2, attrs={"http.method": method, "http.route": _tr_route(path), "net.peer.ip": self.client_address[0]},
                       tid=tp.group(1) if tp else None, pid=tp.group(2) if tp else None, sampled=sampled)
        _TR.status, err = 0, None
        try:
            return fn(self)
        except Exception as exc:  # noqa: BLE001
            err = exc
            raise
        finally:
            try:
                code = getattr(_TR, "status", 0)
                sp.set(**{"http.status_code": code})
                _tr_finish(sp, error=(repr(err) if err else ("HTTP %d" % code if code >= 500 else None)))
            except Exception:  # noqa: BLE001
                pass

    def do_get_tr(self):
        path = self.path.split("?")[0]
        if path == "/trace/status":
            return self._send(200, dict(_TR_STATS, endpoint=TRACE_ENDPOINT, service=TRACE_SERVICE, queue=len(_TR_Q), sample=TRACE_SAMPLE))
        if path in _TR_SKIP or path.startswith("/loadtest"):
            return o_get(self)
        return server(self, "GET", path, o_get)

    def do_post_tr(self):
        path = self.path.split("?")[0]
        if path != "/grafana-webhook":
            return server(self, "POST", path, o_post)
        try:
            n = int(self.headers.get("Content-Length", 0))
        except ValueError:
            n = 0
        raw = self.rfile.read(n) if n else b"{}"
        self.rfile = _tr_io.BytesIO(raw)                                   # the relay's own handler gets its body back untouched
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            payload = None
        alerts = [a for a in ((payload or {}).get("alerts") or []) if isinstance(a, dict)] if isinstance(payload, dict) else []
        info = [(_tr_fp(a.get("labels") or {}, a), a.get("labels") or {}, a.get("status") or (payload or {}).get("status") or "") for a in alerts]
        _TR.stack, _TR.batch, _TR.alert_span, _TR.alert_key = [], None, None, None
        _TR.statuses = {"%s|%s" % (lb.get("alertname", ""), str(lb.get("vm_name") or lb.get("instance") or "").split(":")[0]): st for fp, lb, st in info}
        background = self.headers.get("X-QuantumX-Background") == "1"
        rate = TRACE_LOADTEST_SAMPLE if any(lb.get("qx_loadtest") for fp, lb, st in info) else TRACE_SAMPLE
        first = info[0][1] if info else {}
        if not background:
            sampled = _tr_random.random() < rate
            client = _tr_begin("notify %s" % (first.get("alertname") or "alerts"), 3, svc="grafana", attrs={"peer.service": TRACE_SERVICE, "alert.count": len(alerts), "qx.synthetic": True,
                                                                                                          "qx.note": "Grafana sends no trace context: this span is observed by the relay"}, sampled=sampled, push=False)
            client.t0 -= 1000000
            srv = _tr_begin("POST /grafana-webhook", 2, attrs={"http.method": "POST", "http.route": "/grafana-webhook", "alert.count": len(alerts), "net.peer.ip": self.client_address[0]}, parent=client, push=True)
            for fp, lb, st in info:
                _tr_ctx_put(fp, srv)
            _TR.status = 0
            try:
                return o_post(self)
            finally:
                try:
                    srv.set(**{"http.status_code": getattr(_TR, "status", 0)})
                    _tr_finish(srv, error=("HTTP %d" % _TR.status) if getattr(_TR, "status", 0) >= 500 else None)
                    client.end()
                except Exception:  # noqa: BLE001
                    pass
        ctx = next((c for c in (_tr_ctx_get(fp) for fp, lb, st in info) if c), None)
        if ctx:
            batch = _tr_begin("process alerts", 1, attrs={"alert.count": len(alerts)}, tid=ctx[0], pid=ctx[1], sampled=ctx[2])
        else:
            batch = _tr_begin("process alerts", 1, attrs={"alert.count": len(alerts)}, sampled=_tr_random.random() < rate)
        _TR.batch = batch
        try:
            return o_post(self)
        finally:
            try:
                _tr_alert_end()
                _tr_finish(batch)
            except Exception:  # noqa: BLE001
                pass

    def build_tr(labels, annotations):
        try:
            _tr_alert_begin(labels)
        except Exception:  # noqa: BLE001
            pass
        body = o_build(labels, annotations)
        try:
            sp = _tr_cur()
            if sp is not None and sp.sampled and isinstance(body, dict) and isinstance(body.get("workNote"), str):
                body["workNote"] += " [TRACE:%s]" % sp.tid
        except Exception:  # noqa: BLE001
            pass
        return body

    def host_tr(labels):
        try:
            _tr_alert_begin(labels)
        except Exception:  # noqa: BLE001
            pass
        return o_host(labels)

    def curl_tr(method, url, data=None):
        par = _tr_cur()
        if par is None or not par.sampled:
            return o_curl(method, url, data)
        try:
            u = urlparse(url)
            tail = u.path.rstrip("/").rsplit("/", 1)[-1]
            what = "incident" if tail.startswith("INC") else "incidents"
            sim = bool(getattr(g.get("_LT"), "cur", None) and g["_LT"].cur.get("sn") == "sim")
            sp = _tr_begin("servicenow %s %s" % (method, what), 3, attrs={"peer.service": "servicenow", "http.method": method, "net.peer.name": u.hostname or "", "http.url": "%s://%s/.../%s" % (u.scheme, u.hostname, what),
                                                                          "qx.simulated": sim})
        except Exception:  # noqa: BLE001
            return o_curl(method, url, data)
        try:
            resp = o_curl(method, url, data)
        except Exception as exc:  # noqa: BLE001
            _tr_finish(sp, error=repr(exc))
            cur = getattr(_TR, "alert_span", None)
            if cur is not None:
                cur.error("ServiceNow call failed: %s" % str(exc)[:150])
            raise
        err = _tr_resp_error(resp)
        _tr_finish(sp, error=err)
        if err and getattr(_TR, "alert_span", None) is not None:
            _TR.alert_span.error("ServiceNow refused: %s" % str(err)[:200])
        return resp

    def remed_tr(*args, **kwargs):
        par = _tr_cur()
        if par is None or not par.sampled or getattr(g.get("_LT"), "cur", None):          # a load-test alert never runs remediation: no span for a call that does not happen
            return o_remed(*args, **kwargs)
        alertname = args[0] if args else kwargs.get("alertname", "")
        host_fqdn = args[1] if len(args) > 1 else kwargs.get("host_fqdn", "")
        number = args[2] if len(args) > 2 else kwargs.get("incident_number", "")
        sp = _tr_begin("remediate %s" % alertname, 3, attrs={"peer.service": "ansible", "host.name": str(host_fqdn), "incident": str(number or "")})
        try:
            res = o_remed(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            _tr_finish(sp, error=repr(exc))
            raise
        try:
            ok, msg = res[0], str(res[1])
            sp.set(**{"qx.remediation.ok": bool(ok), "qx.remediation.message": msg[:200]})
            _tr_finish(sp, error=msg[:200] if (not ok and ("failed" in msg.lower() or "exception" in msg.lower())) else None)
        except Exception:  # noqa: BLE001
            _tr_finish(sp)
        return res

    H.send_response, H.do_GET, H.do_POST = send_response_tr, do_get_tr, do_post_tr
    g["curl_json"], g["build_body"], g["resolve_host_identifier"], g["attempt_remediation"] = curl_tr, build_tr, host_tr, remed_tr
    threading.Thread(target=_tr_loop, name="qx-trace-exporter", daemon=True).start()
    _tr_atexit.register(lambda: _tr_flush())
    return True


try:
    if _tr_install():
        log.info("Tracing enabled: spans go to %s as service '%s' (sample %g); GET /trace/status", TRACE_ENDPOINT, TRACE_SERVICE, TRACE_SAMPLE)
except Exception:          # never stop the relay because of this block
    try:
        log.exception("Tracing NOT enabled")
    except Exception:
        pass
# QX_TRACING_V1_END



# QX_METRICS_V1  (added by patch_relay_metrics.py - safe to remove this whole block)
try:
    import qx_metrics as _qm
    _qm.SERVICE = "relay"
    _QM_TL = threading.local()

    def _qm_install():
        reg = _qm.REGISTRY
        _orig_send_response = Handler.send_response
        _orig_send_header = Handler.send_header

        def _send_response(self, code, message=None):
            _QM_TL.status = code
            return _orig_send_response(self, code, message)

        def _send_header(self, keyword, value):
            if str(keyword).lower() == "content-length":
                try:
                    _QM_TL.bytes = int(value)
                except ValueError:
                    pass
            return _orig_send_header(self, keyword, value)

        Handler.send_response = _send_response
        Handler.send_header = _send_header

        def _wrap_http(method_name, verb):
            orig = getattr(Handler, method_name)

            def wrapper(self):
                path = _qm.normalize_path(self.path)
                if verb == "GET" and path == "/metrics":
                    body = _qm.render_all().encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.headers.get("X-QuantumX-Background") == "1":
                    path += " (background)"        # the sleeping internal worker request, not user traffic
                _QM_TL.status = 0
                _QM_TL.bytes = 0
                reg.gauge_add("qx_http_requests_in_flight", {"service": "relay"}, 1, "Requests being handled now.")
                started = time.time()
                try:
                    return orig(self)
                finally:
                    elapsed = time.time() - started
                    reg.gauge_add("qx_http_requests_in_flight", {"service": "relay"}, -1)
                    reg.observe("qx_http_request_duration_seconds",
                                {"service": "relay", "method": verb, "path": path,
                                 "status": str(getattr(_QM_TL, "status", 0) or 0)},
                                elapsed, "HTTP request duration.")
                    reg.counter_inc("qx_http_response_bytes_total", {"service": "relay", "path": path},
                                    getattr(_QM_TL, "bytes", 0), "Response bytes sent.")

            setattr(Handler, method_name, wrapper)

        _wrap_http("do_GET", "GET")
        _wrap_http("do_POST", "POST")

        # outbound ServiceNow calls (every one is a curl subprocess through the proxy)
        _orig_curl = globals().get("curl_json")
        if _orig_curl:
            def _curl_json(method, url, data=None):
                started = time.time()
                outcome = "ok"
                try:
                    return _orig_curl(method, url, data)
                except Exception:
                    outcome = "error"
                    raise
                finally:
                    reg.observe("qx_servicenow_call_duration_seconds", {"method": method, "outcome": outcome},
                                time.time() - started, "Duration of one ServiceNow API call.")
            globals()["curl_json"] = _curl_json

        # slow internals
        for _name in ("list_incidents", "read_playbook_executions", "_resolution_audit_index_v1",
                      "find_open_incident_for_host", "find_recently_resolved_incident_for_host",
                      "get_events", "resolution_breakdown", "usecase_breakdown"):
            if _name in globals():
                globals()[_name] = _qm.timed(globals()[_name], _name)

        # events: ServiceNow writes
        def _count_writes(fn, op):
            def wrapper(*a, **kw):
                result = fn(*a, **kw)
                reg.counter_inc("qx_servicenow_writes_total", {"op": op}, 1, "ServiceNow write calls that succeeded.")
                return result
            return wrapper
        for _name, _op in (("create_incident", "create"), ("resolve_incident", "resolve"),
                           ("reopen_incident", "reopen"), ("add_comment", "comment")):
            if _name in globals():
                globals()[_name] = _count_writes(globals()[_name], _op)

        # events: remediation outcome + duration
        _orig_attempt = globals().get("attempt_remediation")
        if _orig_attempt:
            def _attempt(alertname, host_fqdn, incident_number=None, mountpoint=None):
                started = time.time()
                res = None
                try:
                    res = _orig_attempt(alertname, host_fqdn, incident_number, mountpoint)
                    return res
                finally:
                    ok = bool(res and res[0])
                    reg.counter_inc("qx_remediation_total",
                                    {"alertname": str(alertname)[:50], "result": "success" if ok else "failed"},
                                    1, "Remediation attempts by outcome.")
                    reg.observe("qx_remediation_duration_seconds", {"alertname": str(alertname)[:50]},
                                time.time() - started, "Remediation run duration.")
            globals()["attempt_remediation"] = _attempt

        # growth of the audit log is what makes /playbook-executions slower over time
        _log_path = globals().get("PLAYBOOK_EXECUTION_LOG")
        if _log_path:
            reg.gauge_fn("qx_audit_log_bytes", "Size of the remediation audit log file.",
                         lambda: os.path.getsize(_log_path))

    _qm_install()
    log.info("QuantumX metrics enabled: GET /metrics")
except Exception:          # never stop the relay because of monitoring
    try:
        log.exception("QuantumX metrics NOT enabled")
    except Exception:
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 5055), Handler)
    log.info("Incident relay listening on 0.0.0.0:5055")
    server.serve_forever()
