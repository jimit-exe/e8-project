"""
MFA module — Essential Eight: Multi-factor Authentication (ML1-3)
Live mode: MFA posture generally lives in an IdP (Entra ID, Okta, Google).
           Without configured API credentials we cannot enumerate it, so live
           mode degrades to demo and flags that an integration is required.
Demo mode: loads data/mock/mfa.json.
"""
from __future__ import annotations
import json
import logging
import os
from datetime import datetime, timezone

from config import DEMO_MODE

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "mfa.json")

# Ranking of authentication factor strength
FACTOR_RANK = {"none": 0, "sms": 1, "email": 1, "totp": 2, "push": 2, "phishing_resistant": 3}

# Which service categories MFA must cover at each maturity level
ML1_CATEGORIES = {"internet_facing", "remote_access", "privileged"}
ML2_CATEGORIES = ML1_CATEGORIES | {"important_data"}


def _assess_service(svc: dict) -> dict:
    total = svc.get("users_total", 0)
    covered = svc.get("users_mfa", 0)
    enforced = svc.get("mfa_enforced", False)
    factor = svc.get("strongest_factor", "none")
    coverage = round((covered / total) * 100) if total else 0

    findings = []
    if covered == 0 and total > 0:
        findings.append(f"{svc['name']}: no MFA — {total} account(s) rely on passwords only")
    elif covered < total:
        findings.append(f"{svc['name']}: MFA covers {covered}/{total} users ({coverage}%)")
    if covered > 0 and not enforced:
        findings.append(f"{svc['name']}: MFA available but not enforced for all users")
    if FACTOR_RANK.get(factor, 0) < 3 and covered > 0:
        findings.append(f"{svc['name']}: strongest factor is {factor} — phishing-resistant MFA recommended")

    full_coverage = total > 0 and covered == total and enforced
    return {
        **svc,
        "coverage_pct": coverage,
        "factor_rank": FACTOR_RANK.get(factor, 0),
        "full_coverage": full_coverage,
        "findings": findings,
        "compliant": full_coverage,
    }


def run() -> dict:
    scan_time = datetime.now(timezone.utc).isoformat()
    mode_used = "demo"

    if not DEMO_MODE:
        # Real MFA enumeration requires IdP API integration (Entra/Okta/Google).
        logger.info("MFA live mode requires an IdP integration — using demo dataset.")
        services = _load_demo()
    else:
        services = _load_demo()

    services = [_assess_service(s) for s in services]

    total = len(services)
    compliant_count = sum(1 for s in services if s["compliant"])
    score = round((compliant_count / total) * 100) if total else 0

    findings = []
    for s in services:
        findings.extend(s["findings"])

    return {
        "module": "mfa_auth",
        "title": "Multi-factor Authentication",
        "score": score,
        "total": total,
        "compliant": compliant_count,
        "non_compliant": total - compliant_count,
        "services": services,
        "findings": findings,
        "scan_time": scan_time,
        "demo": mode_used == "demo",
    }


def _load_demo() -> list[dict]:
    with open(MOCK_PATH) as f:
        data = json.load(f)
    return data["services"]
