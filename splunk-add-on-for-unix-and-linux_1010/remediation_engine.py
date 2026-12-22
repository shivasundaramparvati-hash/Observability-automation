import os
import shutil
import uuid
from datetime import datetime, timezone

PROTECTED = (
    "/bin", "/sbin", "/boot", "/etc", "/usr",
    "/lib", "/lib64", "/proc", "/sys", "/dev",
    "/root", "/opt/bin"
)

ALLOWED = ("/tmp", "/var/tmp")


def assess_filesystem(path="/var/tmp", threshold=85):
    if path not in ALLOWED:
        return {
            "success": False,
            "blocked": True,
            "reason": "Filesystem not approved for simulation",
            "protected_paths": list(PROTECTED)
        }

    usage = shutil.disk_usage(path)
    total = usage.total
    used = usage.used
    current_pct = round(100 * used / total, 2)

    target_used = int(total * threshold / 100)
    required = max(0, target_used - used)

    return {
        "success": True,
        "mode": "dry_run",
        "simulation_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "filesystem": path,
        "mount_point": os.path.realpath(path),
        "threshold_percent": threshold,
        "current_usage_percent": current_pct,
        "required_bytes": required,
        "required_gb": round(required / (1024 ** 3), 3),
        "protected_paths": list(PROTECTED),
        "execution_performed": False,
        "next_step": "Review capacity, mount boundaries and simulation limits before approval."
    }


def remediation_menu():
    return {
        "success": True,
        "agent": "remediation",
        "message": "QuantumX Remediation Agent ready",
        "options": [
            "View current remediations",
            "Filesystem simulation",
            "CPU simulation",
            "Memory simulation",
            "Service interruption test",
            "Process interruption test",
            "Review remediation guardrails",
            "Review incidents"
        ]
    }
