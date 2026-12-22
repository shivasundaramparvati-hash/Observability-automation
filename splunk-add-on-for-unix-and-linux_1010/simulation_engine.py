import os
import shutil
import subprocess
import uuid
from pathlib import Path

ALLOWED_PATHS = ("/tmp", "/var/tmp")
PROTECTED_PATHS = (
    "/bin", "/sbin", "/boot", "/etc", "/usr",
    "/lib", "/lib64", "/proc", "/sys", "/dev",
    "/root", "/opt/bin"
)

TEST_SERVICE = "quantumx-remediation-demo.service"
TEST_PROCESS = "quantumx-remediation-demo"

MAX_DISK_MB = 128
MAX_CPU_SECONDS = 120
MAX_MEMORY_MB = 2048


def response(category, steps, allowed=True):
    return {
        "success": True,
        "agent": "remediation",
        "simulation_id": str(uuid.uuid4()),
        "category": category,
        "mode": "dry_run",
        "execution_performed": False,
        "allowed": allowed,
        "steps": steps
    }


def filesystem_test(path="/var/tmp"):
    if path not in ALLOWED_PATHS:
        return response("filesystem", [
            "Requested path: " + path,
            "Guardrail blocked: filesystem is not approved.",
            "No files created or deleted.",
            "Escalate for infrastructure review."
        ], False)

    real_path = os.path.realpath(path)
    usage = shutil.disk_usage(path)
    used_pct = round(100 * usage.used / usage.total, 2)

    return response("filesystem", [
        "Target directory: " + path,
        "Resolved path: " + real_path,
        "Current utilization: " + str(used_pct) + "%",
        "Maximum permitted test allocation: 128 MB",
        "Simulation will use a dedicated QuantumX test artifact.",
        "Automatic cleanup and rollback required.",
        "Grafana alert must be verified before incident creation.",
        "ServiceNow incident will be created only after real alert confirmation."
    ])


def cpu_test():
    return response("cpu", [
        "Validate approved host, CPU baseline and process guardrails.",
        "Prepare an isolated, bounded CPU workload on the approved lab host.",
        "Maximum duration: 120 seconds; dedicated QuantumX test workload only.",
        "Use isolated execution with CPU resource limits.",
        "Check Prometheus CPU metrics and Grafana alerts.",
        "Stop the owned test workload automatically; verify actual resource recovery and alert evidence."
    ])


def memory_test():
    return response("memory", [
        "Validate approved host, available memory, swap and safety reserve.",
        "Prepare a cgroup-limited memory workload.",
        "Maximum memory allocation: 2048 MB, subject to available-memory safety reserve.",
        "Maximum duration: 120 seconds; dedicated QuantumX test workload only.",
        "Check Prometheus memory metrics.",
        "Release only the owned test allocation and verify recovery; do not terminate protected services."
    ])


def service_test():
    return response("service", [
        "Only dedicated test service is eligible.",
        "Allowed service: " + TEST_SERVICE,
        "Verify service ownership and rollback mechanism.",
        "Stop service only after explicit approval.",
        "Verify monitoring alert.",
        "Restart service automatically and verify active state."
    ])


def process_test():
    return response("process", [
        "Only dedicated QuantumX test process is eligible.",
        "Allowed process: " + TEST_PROCESS,
        "Verify PID belongs to the simulation job.",
        "Terminate only the owned test process.",
        "Verify monitoring and restart the test process.",
        "Never terminate arbitrary production processes."
    ])


def guardrails():
    return {
        "success": True,
        "agent": "remediation",
        "mode": "policy_review",
        "protected_paths": list(PROTECTED_PATHS),
        "approved_simulation_directories": list(ALLOWED_PATHS),
        "max_disk_mb": MAX_DISK_MB,
        "max_cpu_seconds": MAX_CPU_SECONDS,
        "max_memory_mb": MAX_MEMORY_MB,
        "execution_enabled": True,
        "message": "This is a policy preview. Live execution requires host validation, a short-lived approval token and explicit confirmation."
    }


SCENARIO_PHRASES = (
    # non-critical FIRST: "non-critical demo" contains the text "critical demo"
    ("spike", ("non-critical", "non critical", "noncritical", "spike demo", "spike96", "auto remediation demo",
               "auto-remediation demo", "auto remediate demo", "remediation demo")),
    ("orchestrator", ("orchestrator", "critical process", "critical demo", "critical test", "protected process demo")),
)


def scenario_from(q):
    for scenario, phrases in SCENARIO_PHRASES:
        if any(p in q for p in phrases):
            return scenario
    return None


def scenario_test(kind, scenario):
    resource = "CPU" if kind == "cpu" else "memory"
    if scenario == "orchestrator":
        steps = [
            "Critical process demo on the selected server: the %s load runs under the name agent_orchestrator.py." % resource,
            "QuantumX opens a ServiceNow ticket for the %s problem." % resource,
            "Process check: agent_orchestrator.py is on the CRITICAL list, so QuantumX will NOT stop it.",
            "The ticket is updated: cannot remediate, assigned for manual action, with the process and a note.",
            "The load keeps running until its hold ends or you stop it: pkill -f agent_orchestrator.py on that server.",
        ]
    else:
        steps = [
            "Auto-remediation demo on the selected server: spike96.py drives %s to about 96%% for the configured hold." % resource,
            "QuantumX opens a ServiceNow ticket for the %s problem." % resource,
            "Process check: spike96.py is a non-critical test process, so it passes policy validation.",
            "QuantumX stops it, confirms %s is back to normal, then resolves the ticket (read back from ServiceNow)." % resource,
        ]
    out = response(kind, steps)
    out["scenario"] = scenario
    return out


def dispatch(message):
    q = message.lower()

    scenario = scenario_from(q)
    if scenario:
        return scenario_test("cpu" if "cpu" in q else "memory", scenario)

    if "guardrail" in q or "protect" in q:
        return guardrails()
    if "filesystem" in q or "disk" in q:
        return filesystem_test(
            "/tmp" if "/tmp" in q and "/var/tmp" not in q else "/var/tmp"
        )
    if "cpu" in q:
        return cpu_test()
    if "memory" in q or "ram" in q:
        return memory_test()
    if "service" in q:
        return service_test()
    if "process" in q:
        return process_test()

    return response("menu", [
        "Filesystem simulation",
        "CPU simulation",
        "Memory simulation",
        "Service interruption test",
        "Process interruption test",
        "Review remediation guardrails"
    ])


# QX_DEMO_CARDS_V1  (added by patch_demo_engine.py - safe to remove this whole block)
def _qx_card_scenarios(category):
    if category in ("cpu", "memory"):
        res = "CPU" if category == "cpu" else "memory"
        return {
            "noncritical": {
                "label": "Non-critical",
                "summary": "spike96.py: QuantumX stops it and resolves the ticket",
                "steps": [
                    "Starts /opt/quantumx-lab/spike96.py on the selected server through Ansible (about 96%% %s for the configured hold)." % res,
                    "QuantumX opens a ServiceNow ticket for the %s problem." % res,
                    "Process check: spike96.py is a non-critical test process, so it passes policy validation.",
                    "QuantumX stops it, confirms %s is back to normal, then resolves the ticket (confirmed by reading it back)." % res,
                ]},
            "critical": {
                "label": "Critical",
                "summary": "agent_orchestrator.py: QuantumX will not stop it; the ticket is updated for a person",
                "steps": [
                    "Starts /opt/quantumx-lab/agent_orchestrator.py (the same load under a protected name) on the selected server through Ansible.",
                    "QuantumX opens a ServiceNow ticket for the %s problem." % res,
                    "Process check: agent_orchestrator.py is on the CRITICAL list, so QuantumX will NOT stop it.",
                    "The ticket is updated (cannot remediate, assigned for manual action). The load keeps running until you stop it: pkill -f agent_orchestrator.py",
                ]},
        }
    if category == "filesystem":
        return {
            "noncritical": {
                "label": "Non-critical",
                "summary": "junk files in /tmp, filled to 95%: deleted automatically, ticket resolved",
                "steps": [
                    "Starts /opt/quantumx-lab/qx_disk_fill.py through Ansible: fills /tmp with junk (.tmp .log .dat .cache) into "
                    "/tmp/quantumx-demo until /tmp is 95% full (never leaving less than 256 MB free).",
                    "QuantumX opens a ServiceNow ticket for the disk problem.",
                    "Disk check: these are temporary file types, so they pass policy validation.",
                    "QuantumX deletes them, confirms the space is back, then resolves the ticket (confirmed by reading it back).",
                ]},
            "critical": {
                "label": "Critical",
                "summary": ".pem / .crt / .py files in /root and /opt: never deleted, escalated to a person",
                "steps": [
                    "Starts /opt/quantumx-lab/qx_disk_fill.py through Ansible: writes about 2 GB of files named .pem .crt .py .key into "
                    "/root/quantumx-demo and /opt/quantumx-demo, never leaving less than 1 GB free.",
                    "QuantumX opens a ServiceNow ticket for the disk problem.",
                    "Disk check: these are protected file types in protected locations, so QuantumX will NOT delete them.",
                    "The ticket is updated and assigned for manual action. The files stay until you remove them "
                    "(python3 /opt/quantumx-lab/qx_disk_fill.py clean --profile critical), and are removed automatically after 20 minutes.",
                ]},
        }
    return None


_qx_dispatch_plain = dispatch


def dispatch(message):
    out = _qx_dispatch_plain(message)
    try:
        if isinstance(out, dict) and out.get("mode") == "dry_run" and out.get("allowed"):
            scenarios = _qx_card_scenarios(out.get("category"))
            if scenarios:
                out["scenarios"] = scenarios
                out["default_scenario"] = {"orchestrator": "critical"}.get(out.get("scenario"), "noncritical")
    except Exception:
        pass
    return out
