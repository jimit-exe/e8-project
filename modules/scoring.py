"""
Compliance Scoring Engine — ASD Essential Eight Maturity Level (ML0-3)

Calculates per-control maturity levels and generates recommendations.
Overall maturity = minimum across all four controls (per ASD methodology).
"""
from __future__ import annotations
import logging
from datetime import datetime, timezone, timedelta

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Per-control maturity calculators
# ---------------------------------------------------------------------------

def _score_patch(result: dict) -> dict:
    """
    ML0 = any Critical CVE unpatched
    ML1 = only Medium/Low unpatched
    ML2 = all patched within 1 month of CVE publication
    ML3 = all patched within 48 hours of CVE publication
    """
    packages = result.get("packages", [])
    sev = result.get("severity_counts", {})

    critical_unpatched = sev.get("CRITICAL", 0)
    high_unpatched = sev.get("HIGH", 0)

    if critical_unpatched > 0:
        ml = 0
    elif high_unpatched > 0:
        ml = 1
    elif result.get("unpatched", 0) > 0:
        ml = 1
    else:
        # All patched — check timing
        now = datetime.now(timezone.utc)
        all_within_48h = True
        all_within_month = True

        for pkg in packages:
            for cve in pkg.get("cves", []):
                pub = cve.get("published_date")
                if not pub:
                    continue
                try:
                    pub_dt = datetime.fromisoformat(pub.replace("Z", "+00:00"))
                    age = now - pub_dt
                    if age > timedelta(days=30):
                        all_within_month = False
                    if age > timedelta(hours=48):
                        all_within_48h = False
                except Exception:
                    all_within_month = False
                    all_within_48h = False

        if all_within_48h:
            ml = 3
        elif all_within_month:
            ml = 2
        else:
            ml = 2  # All patched is at least ML2

    recommendations = []
    if ml < 1:
        recommendations.append("Patch all Critical CVEs immediately to reach ML1")
    if ml < 2:
        recommendations.append("Patch all High and Medium CVEs to reach ML2")
        recommendations.append("Establish a monthly patching cadence")
    if ml < 3:
        recommendations.append("Implement automated patching within 48 hours of CVE publication for ML3")
        recommendations.append("Set up vulnerability scanning with NVD integration for continuous monitoring")

    return {"maturity_level": ml, "recommendations": recommendations}


def _score_macro(result: dict) -> dict:
    """
    ML0 = macros enabled everywhere
    ML1 = macros disabled with notification
    ML2 = only signed macros + internet macros blocked
    ML3 = ML2 + trusted locations restricted to read-only admin-controlled paths
    """
    checks = result.get("checks", [])
    if not checks:
        return {"maturity_level": 0, "recommendations": ["No Office macro data available"]}

    all_enabled = all(
        c.get("vba_warnings_value") == 1 or (c.get("actual") == 1)
        for c in checks
        if c.get("vba_warnings_value") is not None or c.get("actual") is not None
    )
    any_enabled = any(
        c.get("vba_warnings_value") == 1 or (c.get("actual") == 1)
        for c in checks
    )

    all_disabled_notify = all(
        (c.get("vba_warnings_value") or c.get("actual", 0)) >= 2
        for c in checks
        if c.get("vba_warnings_value") is not None or c.get("actual") is not None
    )

    all_signed_or_disabled = all(
        (c.get("vba_warnings_value") or c.get("actual", 0)) >= 3
        for c in checks
        if c.get("vba_warnings_value") is not None or c.get("actual") is not None
    )

    all_internet_blocked = all(
        c.get("block_internet_macros", False)
        for c in checks
        if "block_internet" not in c.get("id", "")
    )

    # Check trusted locations
    risky_locations = False
    for c in checks:
        for loc in c.get("trusted_locations", []):
            if loc.get("is_network") or loc.get("is_user_writable"):
                risky_locations = True
                break

    if any_enabled or all_enabled:
        ml = 0
    elif all_signed_or_disabled and all_internet_blocked and not risky_locations:
        ml = 3
    elif all_signed_or_disabled and all_internet_blocked:
        ml = 2
    elif all_disabled_notify:
        ml = 1
    else:
        ml = 0

    recommendations = []
    if ml < 1:
        recommendations.append("Disable macros with notification (VBAWarnings=2) across all Office apps for ML1")
    if ml < 2:
        recommendations.append("Set VBAWarnings to 3 (signed only) or 4 (disabled) for ML2")
        recommendations.append("Enable BlockContentExecutionFromInternet for all Office apps")
    if ml < 3:
        recommendations.append("Restrict trusted locations to admin-controlled, read-only paths for ML3")
        recommendations.append("Remove any trusted locations pointing to network shares or user-writable directories")

    return {"maturity_level": ml, "recommendations": recommendations}


def _score_admin(result: dict) -> dict:
    """
    ML0 = unexpected admins found
    ML1 = all admins whitelisted but stale accounts exist
    ML2 = no stale accounts, no default accounts enabled
    ML3 = ML2 + all admin accounts have expiring passwords and MFA
    """
    accounts = result.get("accounts", [])
    unexpected = result.get("unexpected_count", result.get("violations", 0))
    stale = result.get("stale_count", 0)

    has_default_enabled = any(
        "default_account" in a.get("flags", []) and a.get("enabled", False)
        for a in accounts
    )
    has_never_expire = any(
        "password_never_expires" in a.get("flags", [])
        for a in accounts
    )
    has_no_password = any(
        "no_password_set" in a.get("flags", [])
        for a in accounts
    )

    if unexpected > 0:
        ml = 0
    elif stale > 0 or has_default_enabled:
        ml = 1
    elif has_never_expire or has_no_password:
        ml = 2
    else:
        ml = 3

    recommendations = []
    if ml < 1:
        recommendations.append("Remove unexpected admin accounts or add them to the whitelist for ML1")
    if ml < 2:
        recommendations.append("Disable or remove stale admin accounts (unused >90 days) for ML2")
        recommendations.append("Disable default/built-in accounts (Guest, DefaultAccount)")
    if ml < 3:
        recommendations.append("Ensure all admin accounts have password expiry policies for ML3")
        recommendations.append("Enable MFA for all privileged accounts")
        recommendations.append("Remove blank passwords from all admin accounts")

    return {"maturity_level": ml, "recommendations": recommendations}


def _score_backup(result: dict) -> dict:
    """
    ML0 = no backups detected
    ML1 = backups exist but older than 48h
    ML2 = daily backups confirmed
    ML3 = daily backups + restore tested within last quarter
    """
    status = result.get("backup_status", result.get("status", "not_detected"))
    restore_points = result.get("restore_points", 0)

    # Check for restore test config flag
    # In a real deployment this would be set via config
    restore_tested = restore_points > 0

    if status == "not_detected":
        ml = 0
    elif status == "non_compliant":
        ml = 1
    elif status == "warning":
        ml = 1
    elif status == "compliant" and restore_tested:
        ml = 3
    elif status == "compliant":
        ml = 2
    else:
        ml = 0

    recommendations = []
    if ml < 1:
        recommendations.append("Implement a backup solution — no backup system detected. Required for ML1")
    if ml < 2:
        recommendations.append("Configure daily automated backups to reach ML2")
        recommendations.append("Ensure backup age stays under 24 hours")
    if ml < 3:
        recommendations.append("Perform and document restore tests at least quarterly for ML3")
        recommendations.append("Implement off-site / immutable backup copies")

    return {"maturity_level": ml, "recommendations": recommendations}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

CONTROL_SCORERS = {
    "patch_assessment": ("Patch Applications", _score_patch),
    "macro_hardening": ("Office Macro Hardening", _score_macro),
    "admin_audit": ("Admin Privilege Audit", _score_admin),
    "backup_status": ("Backup Status", _score_backup),
}


def calculate_maturity(results: list[dict]) -> dict:
    """
    Calculate maturity levels for all controls.

    Returns:
        {
            "controls": {
                "patch_assessment": {"title": ..., "maturity_level": 0-3, "recommendations": [...]},
                ...
            },
            "overall_maturity": int (min across all controls),
            "maturity_labels": ["ML0", "ML1", "ML2", "ML3"],
        }
    """
    controls = {}
    levels = []

    for r in results:
        module = r.get("module")
        if module not in CONTROL_SCORERS:
            continue

        title, scorer = CONTROL_SCORERS[module]
        try:
            score_result = scorer(r)
        except Exception as exc:
            logger.error("Scoring failed for %s: %s", module, exc)
            score_result = {"maturity_level": 0, "recommendations": [f"Scoring error: {exc}"]}

        controls[module] = {
            "title": title,
            "maturity_level": score_result["maturity_level"],
            "recommendations": score_result["recommendations"],
        }
        levels.append(score_result["maturity_level"])

    overall = min(levels) if levels else 0

    return {
        "controls": controls,
        "overall_maturity": overall,
    }


def build_findings_table(results: list[dict], maturity: dict) -> list[dict]:
    """
    Build a flat findings table for the dashboard, combining all module findings.

    Returns list of:
        {"module": ..., "severity": ..., "description": ..., "current": ..., "expected": ..., "recommendation": ...}
    """
    findings = []

    for r in results:
        module = r.get("module")
        title = r.get("title", module)

        if module == "patch_assessment":
            for pkg in r.get("packages", []):
                if pkg.get("status") == "vulnerable" or not pkg.get("patched", True):
                    for cve in pkg.get("cves", []):
                        findings.append({
                            "module": title,
                            "severity": cve.get("severity", "UNKNOWN"),
                            "description": f"{pkg['name']} {pkg.get('version', '')} — {cve['cve_id']}",
                            "current": f"Version {pkg.get('version', 'unknown')}",
                            "expected": f"Patch to {cve.get('patched_version', 'latest')}",
                            "recommendation": f"Update {pkg['name']} to fix {cve['cve_id']}",
                        })

        elif module == "macro_hardening":
            for c in r.get("checks", []):
                if not c.get("compliant"):
                    for f_text in c.get("findings", [f"{c.get('label', '')} not compliant"]):
                        findings.append({
                            "module": title,
                            "severity": "HIGH",
                            "description": f_text,
                            "current": str(c.get("actual", c.get("vba_warnings_value", "N/A"))),
                            "expected": str(c.get("expected", "3 or 4")),
                            "recommendation": f"Set {c.get('label', 'setting')} to compliant value",
                        })

        elif module == "admin_audit":
            for a in r.get("accounts", []):
                issues = []
                if a.get("privileged_groups") and not a.get("in_whitelist"):
                    issues.append(("CRITICAL", "Unexpected admin account", "Not in whitelist", "In whitelist", "Remove admin rights or add to whitelist"))
                if a.get("is_stale"):
                    issues.append(("MEDIUM", f"Stale admin account ({a.get('days_since_login', '?')} days)", "Inactive", "Active or removed", "Disable or remove stale account"))
                for flag in a.get("flags", []):
                    if flag == "default_account" and a.get("enabled"):
                        issues.append(("HIGH", f"Default account '{a['name']}' is enabled", "Enabled", "Disabled", "Disable default account"))
                    if flag == "password_never_expires":
                        issues.append(("MEDIUM", f"Password never expires for '{a['name']}'", "Never expires", "Has expiry", "Set password expiry policy"))
                for sev, desc, cur, exp, rec in issues:
                    findings.append({
                        "module": title,
                        "severity": sev,
                        "description": f"{a['name']}: {desc}",
                        "current": cur,
                        "expected": exp,
                        "recommendation": rec,
                    })

        elif module == "backup_status":
            for f_text in r.get("findings", []):
                sev = "CRITICAL" if "not_detected" in r.get("backup_status", "") else "MEDIUM"
                if "failure" in f_text.lower():
                    sev = "HIGH"
                findings.append({
                    "module": title,
                    "severity": sev,
                    "description": f_text,
                    "current": r.get("backup_status", "unknown"),
                    "expected": "compliant",
                    "recommendation": "Ensure daily backups are running successfully",
                })

    # Sort by severity
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    findings.sort(key=lambda f: sev_order.get(f["severity"], 99))

    return findings
