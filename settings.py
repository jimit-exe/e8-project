"""
Runtime settings — DB-backed configuration editable from the web UI, with
config.py / environment values as the fallback defaults.

Keeping this in one place means the modules and the app read live settings
(org name, admin whitelist, thresholds, theme) without importing the DB layer
directly or caring whether a value came from the database or the environment.
"""
from __future__ import annotations

import config
import db

DEFAULTS = {
    "org_name": config.ORG_NAME,
    "admin_whitelist": ",".join(config.ADMIN_WHITELIST),
    "stale_days": "90",
    "restore_tested_days": str(config.RESTORE_TESTED_DAYS),
    "theme": "dark",
    "auto_save_scans": "true",
}


def get(key: str) -> str:
    return db.get_setting(key, DEFAULTS.get(key, ""))


def all_settings() -> dict:
    merged = dict(DEFAULTS)
    merged.update(db.get_all_settings())
    return merged


def save(mapping: dict) -> None:
    db.set_settings({k: v for k, v in mapping.items() if k in DEFAULTS})


# Typed convenience accessors ------------------------------------------------

def org_name() -> str:
    return get("org_name") or config.ORG_NAME


def admin_whitelist() -> list[str]:
    raw = get("admin_whitelist")
    return [w.strip() for w in raw.split(",") if w.strip()]


def stale_days() -> int:
    try:
        return int(get("stale_days"))
    except (TypeError, ValueError):
        return 90


def theme() -> str:
    return get("theme") or "dark"


def auto_save_scans() -> bool:
    return str(get("auto_save_scans")).lower() == "true"
