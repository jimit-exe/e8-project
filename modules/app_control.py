"""
Application Control module — Essential Eight: Application Control (ML1-3)
Live mode (Windows): checks for AppLocker / WDAC policy presence via registry
           and PowerShell. Degrades to demo elsewhere.
Demo mode: loads data/mock/app_control.json.
"""
from __future__ import annotations
import json
import logging
import os
import subprocess
from datetime import datetime, timezone

from config import DEMO_MODE, IS_WINDOWS, IS_MACOS

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "app_control.json")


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
            logger.warning("Live application control check failed, falling back to demo: %s", exc)
            checks = _load_demo()
    else:
        checks = _load_demo()

    total = len(checks)
    compliant_count = sum(1 for c in checks if c["compliant"])
    enforced = sum(1 for c in checks if c.get("enforcement") == "enforce")
    audit_only = [c for c in checks if c.get("enforcement") == "audit"]
    score = round((compliant_count / total) * 100) if total else 0

    findings = []
    for c in checks:
        if not c["compliant"]:
            findings.append(f"{c['label']}: {c.get('detail', 'not compliant')}")

    return {
        "module": "app_control",
        "title": "Application Control",
        "score": score,
        "total": total,
        "compliant": compliant_count,
        "non_compliant": total - compliant_count,
        "enforced_count": enforced,
        "audit_only_count": len(audit_only),
        "checks": checks,
        "findings": findings,
        "scan_time": scan_time,
        "demo": mode_used == "demo",
    }


def _raise_unsupported():
    raise RuntimeError("Application control live checks are Windows/macOS-only")


def _run_live_macos() -> list[dict]:
    """Assess macOS application-execution control: Gatekeeper + System Integrity Protection."""
    checks = []

    # Gatekeeper — only signed/notarised apps may execute.
    gk_enabled = False
    try:
        result = subprocess.run(
            ["spctl", "--status"],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        gk_enabled = "assessments enabled" in (result.stdout + result.stderr).lower()
    except Exception as exc:
        raise RuntimeError(f"spctl status failed: {exc}")

    checks.append({
        "id": "ws_user_profiles",
        "label": "Gatekeeper application control",
        "scope": "workstations",
        "solution": "macOS Gatekeeper",
        "enabled": gk_enabled,
        "enforcement": "enforce" if gk_enabled else "none",
        "file_types": ["executable", "app"],
        "compliant": gk_enabled,
        "detail": ("Gatekeeper enforced — only signed/notarised apps run"
                   if gk_enabled else "Gatekeeper disabled — unsigned apps may execute"),
    })

    # System Integrity Protection — protects system binaries from tampering.
    sip_enabled = False
    try:
        result = subprocess.run(
            ["csrutil", "status"],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        sip_enabled = "enabled" in result.stdout.lower()
    except Exception as exc:
        logger.warning("csrutil status failed: %s", exc)

    checks.append({
        "id": "ws_temp",
        "label": "System Integrity Protection (SIP)",
        "scope": "workstations",
        "solution": "macOS SIP",
        "enabled": sip_enabled,
        "enforcement": "enforce" if sip_enabled else "none",
        "file_types": ["system"],
        "compliant": sip_enabled,
        "detail": ("SIP enabled — protected system paths are read-only"
                   if sip_enabled else "SIP disabled — system binaries can be modified"),
    })

    return checks


def _run_live_windows() -> list[dict]:
    """Best-effort AppLocker enforcement detection via PowerShell."""
    checks = []
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-AppLockerPolicy -Effective).RuleCollections | "
             "Select-Object -Property RuleCollectionType,EnforcementMode | ConvertTo-Json"],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if result.returncode != 0 or not result.stdout.strip():
            raise RuntimeError("AppLocker policy not readable")

        data = json.loads(result.stdout)
        if isinstance(data, dict):
            data = [data]
        for coll in data:
            mode = str(coll.get("EnforcementMode", "NotConfigured"))
            enforcement = "enforce" if mode == "Enabled" else ("audit" if mode == "AuditOnly" else "none")
            checks.append({
                "id": f"applocker_{coll.get('RuleCollectionType', 'unknown')}".lower(),
                "label": f"AppLocker {coll.get('RuleCollectionType', 'rules')}",
                "scope": "workstations",
                "solution": "Microsoft AppLocker",
                "enabled": enforcement != "none",
                "enforcement": enforcement,
                "file_types": [str(coll.get("RuleCollectionType", "")).lower()],
                "compliant": enforcement == "enforce",
                "detail": f"Enforcement mode: {mode}",
            })
    except Exception as exc:
        raise RuntimeError(f"AppLocker enumeration failed: {exc}")

    if not checks:
        raise RuntimeError("No AppLocker rule collections found")
    return checks


def _load_demo() -> list[dict]:
    with open(MOCK_PATH) as f:
        data = json.load(f)
    return data["checks"]
