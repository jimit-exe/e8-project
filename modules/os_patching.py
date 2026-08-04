"""
OS Patching module — Essential Eight: Patch Operating Systems (ML1-3)
Live mode: inspects the local operating system version and support status.
Demo mode: loads data/mock/os_patches.json (a small fleet of servers).

Note: enumerating a whole fleet requires an agent/management plane. In live
mode on a single host we report that host only; demo mode illustrates the
fleet-wide view an MSP would see.
"""
from __future__ import annotations
import json
import logging
import os
import platform
import subprocess
from datetime import datetime, timezone

from config import DEMO_MODE, IS_WINDOWS, IS_LINUX, IS_MACOS, OS_INFO

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "os_patches.json")

# Operating systems past (or near) end-of-support. Substring match, lowercased.
UNSUPPORTED_MARKERS = (
    "windows server 2012", "windows server 2008", "windows 7", "windows 8",
    "windows xp", "windows server 2003", "ubuntu 16.04", "ubuntu 18.04",
    "centos 6", "centos 7", "debian 9", "debian 10",
    # macOS: Apple provides security updates for roughly the three latest
    # releases. Anything 10.x–13.x is past end-of-support as of 2025.
    "mac os x", "macos 10", "macos 11", "macos 12", "macos 13",
)


def _days_between(a: str, b: str) -> int | None:
    try:
        da = datetime.strptime(a, "%Y-%m-%d")
        db = datetime.strptime(b, "%Y-%m-%d")
        return (db - da).days
    except Exception:
        return None


def _assess_system(sys: dict) -> dict:
    """Enrich a raw system record with compliance signals."""
    supported = sys.get("supported", True)
    critical = sys.get("critical_missing", 0)
    high = sys.get("high_missing", 0)
    missing = sys.get("missing_patches", 0)
    internet = sys.get("internet_facing", False)

    patch_lag = _days_between(sys.get("last_patched", ""), sys.get("latest_patch_available", ""))

    findings = []
    if not supported:
        findings.append(f"{sys['hostname']} runs {sys['os_name']} — past end-of-support, no security updates")
    if critical > 0:
        findings.append(f"{sys['hostname']}: {critical} critical OS patch(es) missing")
    if high > 0:
        findings.append(f"{sys['hostname']}: {high} high-severity OS patch(es) missing")
    if internet and missing > 0:
        findings.append(f"{sys['hostname']} is internet-facing with {missing} missing patch(es) — tighter SLA applies")

    # Per-system status band
    if not supported or critical > 0:
        status = "critical"
    elif high > 0 or (internet and missing > 0):
        status = "warning"
    elif missing > 0:
        status = "warning"
    else:
        status = "ok"

    compliant = status == "ok"

    return {
        **sys,
        "patch_lag_days": patch_lag,
        "findings": findings,
        "status": status,
        "compliant": compliant,
    }


def run() -> dict:
    scan_time = datetime.now(timezone.utc).isoformat()
    mode_used = "demo"

    if not DEMO_MODE:
        try:
            systems = _run_live()
            mode_used = "live"
        except Exception as exc:
            logger.warning("Live OS patch scan failed, falling back to demo: %s", exc)
            systems = _load_demo()
    else:
        systems = _load_demo()

    systems = [_assess_system(s) for s in systems]

    total = len(systems)
    compliant_count = sum(1 for s in systems if s["compliant"])
    unsupported = [s for s in systems if not s.get("supported", True)]
    critical_systems = [s for s in systems if s["status"] == "critical"]
    score = round((compliant_count / total) * 100) if total else 0

    findings = []
    for s in systems:
        findings.extend(s["findings"])

    return {
        "module": "os_patching",
        "title": "Patch Operating Systems",
        "score": score,
        "total": total,
        "compliant": compliant_count,
        "non_compliant": total - compliant_count,
        "unsupported_count": len(unsupported),
        "critical_count": len(critical_systems),
        "systems": systems,
        "findings": findings,
        "scan_time": scan_time,
        "demo": mode_used == "demo",
    }


def _run_live() -> list[dict]:
    """Inspect the local host's OS and support status."""
    name = OS_INFO
    version = platform.version()
    supported = not any(m in name.lower() for m in UNSUPPORTED_MARKERS)

    missing = 0
    high_missing = 0
    if IS_LINUX:
        # Count upgradable packages via apt (best-effort)
        try:
            result = subprocess.run(
                ["apt-get", "-s", "upgrade"],
                capture_output=True, text=True, shell=False, timeout=30,
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if line.startswith("Inst "):
                        missing += 1
        except Exception:
            pass
    elif IS_MACOS:
        version = platform.mac_ver()[0] or version
        missing, high_missing = _macos_pending_updates()

    today = datetime.now().strftime("%Y-%m-%d")
    system = {
        "hostname": platform.node() or "localhost",
        "os_name": name,
        "os_version": version,
        "role": "This host",
        "internet_facing": False,
        "supported": supported,
        "last_patched": today,
        "latest_patch_available": today,
        "missing_patches": missing,
        "critical_missing": 0,
        "high_missing": high_missing,
    }
    return [system]


def _macos_pending_updates() -> tuple[int, int]:
    """Return (total pending updates, recommended/security updates) via softwareupdate."""
    try:
        result = subprocess.run(
            ["softwareupdate", "-l"],
            capture_output=True, text=True, shell=False, timeout=120,
        )
    except Exception as exc:
        logger.warning("softwareupdate -l failed: %s", exc)
        return 0, 0

    # softwareupdate writes the listing to stdout on newer macOS, stderr on older.
    output = (result.stdout or "") + "\n" + (result.stderr or "")
    total = 0
    recommended = 0
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("* Label:") or stripped.startswith("*"):
            total += 1
        elif stripped.startswith("Title:") and "recommended: yes" in stripped.lower():
            recommended += 1
    return total, recommended


def _load_demo() -> list[dict]:
    with open(MOCK_PATH) as f:
        data = json.load(f)
    return data["systems"]
