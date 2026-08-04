"""
User Application Hardening — Essential Eight: User Application Hardening (ML1-3)
Live mode (Windows): reads a handful of hardening-related registry keys.
Demo mode: loads data/mock/user_hardening.json.

Checks are grouped into tiers that roughly map to maturity levels:
  tier 1 -> browser hardening (Flash/ads/Java, IE11, locked settings)  ~ML1
  tier 2 -> Office/PDF hardening + PowerShell & command-line logging    ~ML2
  tier 3 -> Constrained Language Mode, legacy .NET removal, central logs ~ML3
"""
from __future__ import annotations
import json
import logging
import os
from datetime import datetime, timezone

import subprocess

from config import DEMO_MODE, IS_WINDOWS, IS_MACOS

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "user_hardening.json")


def run() -> dict:
    scan_time = datetime.now(timezone.utc).isoformat()
    mode_used = "demo"

    if not DEMO_MODE:
        try:
            if IS_WINDOWS:
                checks = _run_live_windows()
            elif IS_MACOS:
                checks = _run_live_macos()
            else:
                _raise_unsupported()
            mode_used = "live"
        except Exception as exc:
            logger.warning("Live user-hardening check failed, falling back to demo: %s", exc)
            checks = _load_demo()
    else:
        checks = _load_demo()

    total = len(checks)
    compliant_count = sum(1 for c in checks if c["compliant"])
    score = round((compliant_count / total) * 100) if total else 0

    tier_summary = {}
    for c in checks:
        t = c.get("tier", 1)
        bucket = tier_summary.setdefault(t, {"total": 0, "compliant": 0})
        bucket["total"] += 1
        if c["compliant"]:
            bucket["compliant"] += 1

    findings = []
    for c in checks:
        if not c["compliant"]:
            findings.append(f"{c['label']}: {c.get('detail', 'not hardened')}")

    return {
        "module": "user_hardening",
        "title": "User Application Hardening",
        "score": score,
        "total": total,
        "compliant": compliant_count,
        "non_compliant": total - compliant_count,
        "tier_summary": tier_summary,
        "checks": checks,
        "findings": findings,
        "scan_time": scan_time,
        "demo": mode_used == "demo",
    }


def _raise_unsupported():
    raise RuntimeError("User-hardening live checks are Windows/macOS-only")


def _run_live_macos() -> list[dict]:
    """Assess macOS user-application hardening posture (best-effort, no admin needed)."""
    checks = []

    def _cmd(args, timeout=30):
        try:
            r = subprocess.run(args, capture_output=True, text=True,
                               shell=False, timeout=timeout)
            return (r.stdout + r.stderr)
        except Exception as exc:
            logger.warning("%s failed: %s", args[0], exc)
            return ""

    # Tier 1 — baseline endpoint hardening
    gk = "assessments enabled" in _cmd(["spctl", "--status"]).lower()
    checks.append({
        "id": "gatekeeper",
        "label": "Gatekeeper enabled",
        "tier": 1,
        "compliant": gk,
        "detail": "Gatekeeper enforced" if gk else "Gatekeeper disabled",
        "remediation": "Enable Gatekeeper: sudo spctl --master-enable",
    })

    fw_state = _cmd(["/usr/libexec/ApplicationFirewall/socketfilterfw",
                     "--getglobalstate"]).lower()
    fw_on = "enabled" in fw_state or "state = 1" in fw_state or "state = 2" in fw_state
    checks.append({
        "id": "app_firewall",
        "label": "Application firewall enabled",
        "tier": 1,
        "compliant": fw_on,
        "detail": "Firewall enabled" if fw_on else "Firewall disabled",
        "remediation": "Enable the application firewall in System Settings › Network › Firewall",
    })

    fv_on = "filevault is on" in _cmd(["fdesetup", "status"]).lower()
    checks.append({
        "id": "filevault",
        "label": "FileVault full-disk encryption enabled",
        "tier": 1,
        "compliant": fv_on,
        "detail": "FileVault on" if fv_on else "FileVault off — disk not encrypted",
        "remediation": "Turn on FileVault in System Settings › Privacy & Security",
    })

    # Tier 2 — system integrity
    sip_on = "enabled" in _cmd(["csrutil", "status"]).lower()
    checks.append({
        "id": "sip",
        "label": "System Integrity Protection enabled",
        "tier": 2,
        "compliant": sip_on,
        "detail": "SIP enabled" if sip_on else "SIP disabled",
        "remediation": "Enable SIP from Recovery: csrutil enable",
    })

    return checks


def _run_live_windows() -> list[dict]:
    """Read a subset of hardening-related registry keys (best-effort)."""
    import winreg

    checks = []

    def _read(hive, path, name):
        try:
            key = winreg.OpenKey(hive, path)
            val, _ = winreg.QueryValueEx(key, name)
            winreg.CloseKey(key)
            return val
        except OSError:
            return None

    # PowerShell script block logging
    sbl = _read(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
        "EnableScriptBlockLogging",
    )
    checks.append({
        "id": "ps_scriptblock_logging",
        "label": "PowerShell script block logging enabled",
        "tier": 2,
        "compliant": sbl == 1,
        "detail": "Enabled via policy" if sbl == 1 else "Not enabled",
        "remediation": "Enable PowerShell script block logging via GPO",
    })

    # PowerShell module logging
    ml = _read(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging",
        "EnableModuleLogging",
    )
    checks.append({
        "id": "ps_module_logging",
        "label": "PowerShell module logging enabled",
        "tier": 2,
        "compliant": ml == 1,
        "detail": "Enabled via policy" if ml == 1 else "Not enabled",
        "remediation": "Enable PowerShell module logging via GPO",
    })

    if not checks:
        raise RuntimeError("No hardening registry keys readable")
    return checks


def _load_demo() -> list[dict]:
    with open(MOCK_PATH) as f:
        data = json.load(f)
    return data["checks"]
