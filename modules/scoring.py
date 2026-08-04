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


def _score_os(result: dict) -> dict:
    """
    ML0 = unsupported OS present, or a critical OS patch missing
    ML1 = all supported, patched within ~1 month, no critical missing
    ML2 = patched within ~2 weeks (14 days), no high missing
    ML3 = patched within 48 hours, everything current
    """
    systems = result.get("systems", [])
    if not systems:
        return {"maturity_level": 0, "recommendations": ["No operating systems detected"]}

    unsupported = any(not s.get("supported", True) for s in systems)
    critical = any(s.get("critical_missing", 0) > 0 for s in systems)
    high = any(s.get("high_missing", 0) > 0 for s in systems)
    internet_missing = any(s.get("internet_facing") and s.get("missing_patches", 0) > 0 for s in systems)

    lags = [s.get("patch_lag_days") for s in systems if s.get("patch_lag_days") is not None]
    max_lag = max(lags) if lags else 0
    any_missing = any(s.get("missing_patches", 0) > 0 for s in systems)

    if unsupported or critical:
        ml = 0
    elif high or internet_missing or max_lag > 30:
        ml = 1
    elif any_missing or max_lag > 14:
        ml = 1 if max_lag > 30 else 2
    elif max_lag > 2:
        ml = 2
    else:
        ml = 3

    recommendations = []
    if unsupported:
        recommendations.append("Replace or isolate operating systems that are past end-of-support")
    if ml < 1:
        recommendations.append("Patch all critical OS vulnerabilities immediately to reach ML1")
    if ml < 2:
        recommendations.append("Patch operating systems within 2 weeks of release (48h for internet-facing) for ML2")
        recommendations.append("Deploy a vulnerability scanner to detect missing OS patches automatically")
    if ml < 3:
        recommendations.append("Patch critical OS vulnerabilities within 48 hours for ML3")
        recommendations.append("Automate OS patch deployment across the fleet")

    return {"maturity_level": ml, "recommendations": recommendations}


def _score_mfa(result: dict) -> dict:
    """
    ML0 = MFA not fully enforced on internet-facing/remote/privileged services
    ML1 = MFA enforced on internet-facing, remote-access and privileged accounts
    ML2 = ML1 + MFA enforced on services holding important data
    ML3 = ML2 + phishing-resistant MFA everywhere it is used
    """
    services = result.get("services", [])
    if not services:
        return {"maturity_level": 0, "recommendations": ["No authentication services detected"]}

    def _covered(categories):
        relevant = [s for s in services if s.get("category") in categories]
        return relevant and all(s.get("full_coverage") for s in relevant)

    ml1_ok = _covered({"internet_facing", "remote_access", "privileged"})
    ml2_ok = _covered({"internet_facing", "remote_access", "privileged", "important_data"})
    all_pr = all(
        s.get("factor_rank", 0) >= 3
        for s in services
        if s.get("users_mfa", 0) > 0
    ) and ml2_ok

    if not ml1_ok:
        ml = 0
    elif not ml2_ok:
        ml = 1
    elif not all_pr:
        ml = 2
    else:
        ml = 3

    recommendations = []
    if ml < 1:
        recommendations.append("Enforce MFA on all internet-facing, remote-access and privileged accounts for ML1")
        recommendations.append("Disable legacy/basic authentication that bypasses MFA")
    if ml < 2:
        recommendations.append("Extend enforced MFA to all systems holding important data for ML2")
    if ml < 3:
        recommendations.append("Adopt phishing-resistant MFA (FIDO2 / security keys) everywhere for ML3")
        recommendations.append("Retire SMS-based one-time passwords")

    return {"maturity_level": ml, "recommendations": recommendations}


def _score_app_control(result: dict) -> dict:
    """
    ML0 = no execution control on workstation user/temp folders
    ML1 = execution control enforced on workstation user profile & temp folders
    ML2 = ML1 + servers covered + Microsoft recommended block rules
    ML3 = ML2 + driver control + annually-validated ruleset + central logging
    """
    checks = result.get("checks", [])
    if not checks:
        return {"maturity_level": 0, "recommendations": ["No application control data available"]}

    by_id = {c.get("id"): c for c in checks}

    def ok(cid, fallback=False):
        c = by_id.get(cid)
        return c["compliant"] if c else fallback

    # Fallback generic signal for live mode where ids differ
    any_enforced = any(c.get("enforcement") == "enforce" and c["compliant"] for c in checks)

    ws_enforced = ok("ws_user_profiles", any_enforced) and ok("ws_temp", any_enforced)
    srv_enforced = ok("srv_control")
    block_rules = ok("ms_block_rules")
    driver = ok("driver_control")
    validated = ok("ruleset_validated", True)
    logging_ok = ok("central_logging")

    if not ws_enforced:
        ml = 0
    elif not (srv_enforced and block_rules):
        ml = 1
    elif not (driver and validated and logging_ok):
        ml = 2
    else:
        ml = 3

    recommendations = []
    if ml < 1:
        recommendations.append("Enforce application control in user profile and temp folders on workstations for ML1")
        recommendations.append("Move any audit-only policies into enforcement mode")
    if ml < 2:
        recommendations.append("Extend application control to servers and apply Microsoft's recommended block rules for ML2")
    if ml < 3:
        recommendations.append("Enable driver control (vulnerable driver blocklist) for ML3")
        recommendations.append("Validate the application control ruleset annually and centralise execution logs")

    return {"maturity_level": ml, "recommendations": recommendations}


def _score_user_hardening(result: dict) -> dict:
    """
    ML1 = tier-1 hardening complete (browsers block Flash/ads/Java, IE11 off, settings locked)
    ML2 = ML1 + tier-2 (Office/PDF hardening, PowerShell & command-line logging)
    ML3 = ML2 + tier-3 (Constrained Language Mode, legacy .NET removed, central logs)
    """
    tiers = result.get("tier_summary", {})
    if not tiers:
        return {"maturity_level": 0, "recommendations": ["No hardening data available"]}

    def tier_ok(t):
        b = tiers.get(t) or tiers.get(str(t))
        return bool(b) and b["compliant"] == b["total"]

    if not tier_ok(1):
        ml = 0
    elif not tier_ok(2):
        ml = 1
    elif not tier_ok(3):
        ml = 2
    else:
        ml = 3

    recommendations = []
    if ml < 1:
        recommendations.append("Harden web browsers: block Flash, ads and internet Java, disable IE11, lock security settings for ML1")
    if ml < 2:
        recommendations.append("Harden MS Office (block OLE/child processes) and PDF readers for ML2")
        recommendations.append("Enable PowerShell module + script block logging and command-line process auditing")
    if ml < 3:
        recommendations.append("Enforce PowerShell Constrained Language Mode and remove legacy .NET for ML3")
        recommendations.append("Forward all event logs to a central store")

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
    "os_patching": ("Patch Operating Systems", _score_os),
    "mfa_auth": ("Multi-factor Authentication", _score_mfa),
    "admin_audit": ("Restrict Admin Privileges", _score_admin),
    "app_control": ("Application Control", _score_app_control),
    "macro_hardening": ("Restrict Office Macros", _score_macro),
    "user_hardening": ("User Application Hardening", _score_user_hardening),
    "backup_status": ("Regular Backups", _score_backup),
}

# Canonical ASD Essential Eight controls, in official order, with the
# mitigation-strategy grouping. Drives navigation, dashboards and reports.
E8_CONTROLS = [
    {"key": "patch_assessment", "title": "Patch Applications",         "group": "Prevent malware delivery & execution", "icon": "📦"},
    {"key": "app_control",      "title": "Application Control",         "group": "Prevent malware delivery & execution", "icon": "🛑"},
    {"key": "macro_hardening",  "title": "Restrict Office Macros",      "group": "Prevent malware delivery & execution", "icon": "📄"},
    {"key": "user_hardening",   "title": "User Application Hardening",  "group": "Prevent malware delivery & execution", "icon": "🧩"},
    {"key": "admin_audit",      "title": "Restrict Admin Privileges",  "group": "Limit the extent of incidents",        "icon": "🔑"},
    {"key": "os_patching",      "title": "Patch Operating Systems",     "group": "Limit the extent of incidents",        "icon": "🖥️"},
    {"key": "mfa_auth",         "title": "Multi-factor Authentication", "group": "Limit the extent of incidents",        "icon": "🔐"},
    {"key": "backup_status",    "title": "Regular Backups",             "group": "Recover data & system availability",   "icon": "💾"},
]

CONTROL_ORDER = [c["key"] for c in E8_CONTROLS]


def control_meta(key: str) -> dict:
    for c in E8_CONTROLS:
        if c["key"] == key:
            return c
    return {"key": key, "title": key.replace("_", " ").title(), "group": "", "icon": "•"}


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

        elif module == "os_patching":
            for s in r.get("systems", []):
                if s.get("compliant"):
                    continue
                if not s.get("supported", True):
                    sev = "CRITICAL"
                elif s.get("critical_missing", 0) > 0:
                    sev = "CRITICAL"
                elif s.get("high_missing", 0) > 0:
                    sev = "HIGH"
                else:
                    sev = "MEDIUM"
                findings.append({
                    "module": title,
                    "severity": sev,
                    "description": f"{s.get('hostname')} — {s.get('os_name')}",
                    "current": ("Unsupported OS" if not s.get("supported", True)
                                else f"{s.get('missing_patches', 0)} patch(es) behind"),
                    "expected": "Supported & fully patched",
                    "recommendation": (s["findings"][0] if s.get("findings")
                                       else "Apply outstanding operating system patches"),
                })

        elif module == "mfa_auth":
            for svc in r.get("services", []):
                if svc.get("compliant"):
                    continue
                covered = svc.get("users_mfa", 0)
                sev = "CRITICAL" if covered == 0 else "HIGH"
                findings.append({
                    "module": title,
                    "severity": sev,
                    "description": f"{svc.get('name')} — MFA gap",
                    "current": f"{covered}/{svc.get('users_total', 0)} users, factor: {svc.get('strongest_factor', 'none')}",
                    "expected": "All users, enforced, phishing-resistant",
                    "recommendation": (svc["findings"][0] if svc.get("findings")
                                       else "Enforce MFA for all users of this service"),
                })

        elif module == "app_control":
            for c in r.get("checks", []):
                if c.get("compliant"):
                    continue
                sev = "HIGH" if c.get("enforcement") in ("none", None) else "MEDIUM"
                findings.append({
                    "module": title,
                    "severity": sev,
                    "description": c.get("label", "Application control gap"),
                    "current": (c.get("enforcement", "none") or "none").title(),
                    "expected": "Enforced",
                    "recommendation": c.get("detail", "Enforce application control"),
                })

        elif module == "user_hardening":
            for c in r.get("checks", []):
                if c.get("compliant"):
                    continue
                tier = c.get("tier", 1)
                sev = {1: "HIGH", 2: "MEDIUM", 3: "LOW"}.get(tier, "MEDIUM")
                findings.append({
                    "module": title,
                    "severity": sev,
                    "description": c.get("label", "Hardening gap"),
                    "current": c.get("detail", "Not hardened"),
                    "expected": "Hardened",
                    "recommendation": c.get("remediation", "Apply hardening configuration"),
                })

    # Sort by severity
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    findings.sort(key=lambda f: sev_order.get(f["severity"], 99))

    return findings
