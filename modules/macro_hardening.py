"""
Macro Hardening module — Essential Eight: Restrict Microsoft Office Macros (ML1-3)
Live mode: reads Office macro registry keys on Windows; LibreOffice config on Linux.
Demo mode: loads data/mock/macros.json.
"""
from __future__ import annotations
import json
import logging
import os
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from config import DEMO_MODE, IS_WINDOWS, IS_LINUX, IS_MACOS

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "macros.json")

VBA_WARNINGS_LABELS = {
    1: "Enable all macros (DANGEROUS)",
    2: "Disable with notification",
    3: "Disable except digitally signed",
    4: "Disable all macros",
}

OFFICE_APPS = ["Word", "Excel", "PowerPoint"]
OFFICE_VERSIONS = ["14.0", "15.0", "16.0"]  # 2010, 2013, 2016/365


# ---------------------------------------------------------------------------
# Windows registry checks
# ---------------------------------------------------------------------------

def _read_office_registry() -> list[dict]:
    """Scan Office macro settings from the Windows registry."""
    results = []
    try:
        import winreg
    except ImportError:
        raise RuntimeError("winreg not available — not on this machine or not running Windows")

    for app in OFFICE_APPS:
        for version in OFFICE_VERSIONS:
            # Check per-user setting
            user_path = rf"Software\Microsoft\Office\{version}\{app}\Security"
            # Check Group Policy setting
            policy_path = rf"Software\Policies\Microsoft\Office\{version}\{app}\Security"

            vba_val = None
            source = None

            # Policy takes precedence
            for hive, path, label in [
                (winreg.HKEY_LOCAL_MACHINE, policy_path, "Group Policy"),
                (winreg.HKEY_CURRENT_USER, user_path, "Per-user"),
            ]:
                try:
                    key = winreg.OpenKey(hive, path)
                    val, _ = winreg.QueryValueEx(key, "VBAWarnings")
                    winreg.CloseKey(key)
                    vba_val = val
                    source = label
                    break
                except OSError:
                    continue

            if vba_val is None:
                continue  # This Office version/app not installed

            # BlockContentExecutionFromInternet
            block_internet = None
            for hive, path in [
                (winreg.HKEY_LOCAL_MACHINE, policy_path),
                (winreg.HKEY_CURRENT_USER, user_path),
            ]:
                try:
                    key = winreg.OpenKey(hive, path)
                    val, _ = winreg.QueryValueEx(key, "blockcontentexecutionfrominternet")
                    winreg.CloseKey(key)
                    block_internet = bool(val)
                    break
                except OSError:
                    continue

            # Trusted locations
            trusted_locations = _get_trusted_locations(app, version)

            compliant = vba_val in (3, 4)
            findings = []
            if vba_val == 1:
                findings.append("All macros are enabled — extremely dangerous")
            elif vba_val == 2:
                findings.append("Macros disabled with notification — users can still enable")
            if block_internet is not True:
                findings.append("Internet macros not blocked (BlockContentExecutionFromInternet != 1)")
                compliant = False

            risky_locations = [
                loc for loc in trusted_locations
                if loc.get("is_network") or loc.get("is_user_writable")
            ]
            if risky_locations:
                findings.append(f"{len(risky_locations)} trusted location(s) on network shares or user-writable paths")

            results.append({
                "application": app,
                "version": version,
                "vba_warnings_value": vba_val,
                "vba_warnings_label": VBA_WARNINGS_LABELS.get(vba_val, f"Unknown ({vba_val})"),
                "block_internet_macros": block_internet if block_internet is not None else False,
                "trusted_locations": trusted_locations,
                "compliant": compliant,
                "findings": findings,
                "source": source,
                # Legacy fields for template compatibility
                "id": f"macro_{app.lower()}_{version.replace('.', '')}",
                "label": f"{app} {version} macros",
                "registry_key": f"HKCU\\Software\\Microsoft\\Office\\{version}\\{app}\\Security\\VBAWarnings",
                "expected": "3 or 4",
                "actual": vba_val,
            })

    if not results:
        raise RuntimeError("No Microsoft Office installations detected in registry")

    return results


def _get_trusted_locations(app: str, version: str) -> list[dict]:
    """Read trusted locations for a given Office app/version."""
    locations = []
    try:
        import winreg
        trust_path = rf"Software\Microsoft\Office\{version}\{app}\Security\Trusted Locations"
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, trust_path)
            for i in range(winreg.QueryInfoKey(key)[0]):
                try:
                    subkey_name = winreg.EnumKey(key, i)
                    subkey = winreg.OpenKey(key, subkey_name)
                    try:
                        path_val = winreg.QueryValueEx(subkey, "Path")[0]
                        is_network = path_val.startswith("\\\\") or ":" not in path_val[:3]
                        # Heuristic: user-writable if under user profile
                        user_profile = os.environ.get("USERPROFILE", "C:\\Users")
                        is_user_writable = path_val.lower().startswith(user_profile.lower())
                        locations.append({
                            "path": path_val,
                            "is_network": is_network,
                            "is_user_writable": is_user_writable,
                        })
                    except OSError:
                        pass
                    finally:
                        winreg.CloseKey(subkey)
                except OSError:
                    pass
            winreg.CloseKey(key)
        except OSError:
            pass
    except ImportError:
        pass
    return locations


# ---------------------------------------------------------------------------
# LibreOffice check (Linux + macOS)
# ---------------------------------------------------------------------------

def _libreoffice_config_path() -> Path | None:
    """Return the first existing LibreOffice user config, across platforms."""
    candidates = [
        # Linux
        Path.home() / ".config" / "libreoffice" / "4" / "user" / "registrymodifications.xcu",
        # macOS
        Path.home() / "Library" / "Application Support" / "LibreOffice" / "4" / "user" / "registrymodifications.xcu",
    ]
    for path in candidates:
        if path.exists():
            return path
    return None


def _read_libreoffice_config() -> list[dict]:
    """Check LibreOffice macro security (Linux and macOS)."""
    results = []
    config_path = _libreoffice_config_path()

    if config_path is None:
        raise RuntimeError("LibreOffice user config not found")

    try:
        content = config_path.read_text()

        # Look for MacroSecurityLevel
        security_level = None
        for line in content.splitlines():
            if "MacroSecurityLevel" in line:
                # Extract value — format: <item ...>VALUE</item>
                try:
                    root = ET.fromstring(f"<root>{line}</root>")
                    for elem in root.iter():
                        if elem.text and elem.text.strip().isdigit():
                            security_level = int(elem.text.strip())
                except ET.ParseError:
                    # Try regex fallback
                    import re
                    match = re.search(r">(\d+)<", line)
                    if match:
                        security_level = int(match.group(1))

        level_labels = {0: "Low", 1: "Medium", 2: "High", 3: "Very High"}
        compliant = security_level in (2, 3) if security_level is not None else False

        findings = []
        if security_level is None:
            findings.append("MacroSecurityLevel not found in config")
        elif security_level < 2:
            findings.append(f"Macro security level is {level_labels.get(security_level, security_level)} — should be High or Very High")

        results.append({
            "application": "LibreOffice",
            "version": "4.x",
            "vba_warnings_value": security_level,
            "vba_warnings_label": level_labels.get(security_level, "Unknown") if security_level is not None else "Not set",
            "block_internet_macros": False,
            "trusted_locations": [],
            "compliant": compliant,
            "findings": findings,
            "source": "User config",
            "id": "macro_libreoffice",
            "label": "LibreOffice macro security",
            "registry_key": str(config_path),
            "expected": "2 or 3",
            "actual": security_level,
        })
    except Exception as exc:
        raise RuntimeError(f"Failed to parse LibreOffice config: {exc}")

    return results


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run() -> dict:
    scan_time = datetime.now(timezone.utc).isoformat()
    mode_used = "demo"

    if not DEMO_MODE:
        try:
            if IS_WINDOWS:
                checks = _read_office_registry()
            elif IS_LINUX or IS_MACOS:
                checks = _read_libreoffice_config()
            else:
                raise RuntimeError(f"No macro check available for {os.name}")
            mode_used = "live"
        except Exception as exc:
            logger.warning("Live macro scan failed, falling back to demo: %s", exc)
            checks = _load_demo_checks()
    else:
        checks = _load_demo_checks()

    total = len(checks)
    compliant_count = sum(1 for c in checks if c["compliant"])
    score = round((compliant_count / total) * 100) if total else 0

    return {
        "module": "macro_hardening",
        "title": "Office Macro Hardening",
        "score": score,
        "total": total,
        "compliant": compliant_count,
        "non_compliant": total - compliant_count,
        "checks": checks,
        "scan_time": scan_time,
        "demo": mode_used == "demo",
    }


def _load_demo_checks() -> list[dict]:
    """Load mock data and normalise to the live output structure."""
    with open(MOCK_PATH) as f:
        data = json.load(f)

    checks = []
    for c in data["checks"]:
        checks.append({
            "application": c.get("application", c["id"].replace("macro_", "").title()),
            "version": c.get("version", "16.0"),
            "vba_warnings_value": c.get("actual"),
            "vba_warnings_label": VBA_WARNINGS_LABELS.get(c.get("actual"), str(c.get("actual"))),
            "block_internet_macros": c.get("block_internet_macros", c["id"] != "amsi_word"),
            "trusted_locations": c.get("trusted_locations", []),
            "compliant": c["compliant"],
            "findings": c.get("findings", [] if c["compliant"] else [f"{c['label']} — expected {c['expected']}, got {c.get('actual')}"]),
            "source": c.get("source", "Demo"),
            # Legacy fields
            "id": c["id"],
            "label": c["label"],
            "registry_key": c.get("registry_key", ""),
            "expected": c.get("expected"),
            "actual": c.get("actual"),
        })
    return checks
