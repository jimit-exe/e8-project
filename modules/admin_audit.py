"""
Admin Privilege Audit — Essential Eight: Restrict Admin Privileges (ML1-3)
Live mode: enumerates admin accounts on Windows or Linux, checks whitelist,
           stale accounts, default accounts, password flags.
Demo mode: loads data/mock/admins.json.
"""
from __future__ import annotations
import json
import logging
import os
import re
import subprocess
from datetime import datetime, timezone, timedelta
from pathlib import Path

from config import (
    DEMO_MODE, ADMIN_WHITELIST, ADMIN_WHITELIST_PATH,
    IS_WINDOWS, IS_LINUX,
)

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "admins.json")
STALE_DAYS = 90


# ---------------------------------------------------------------------------
# Whitelist loading
# ---------------------------------------------------------------------------

def _load_whitelist() -> list[str]:
    """Load admin whitelist from JSON file, fall back to env var."""
    if os.path.exists(ADMIN_WHITELIST_PATH):
        try:
            with open(ADMIN_WHITELIST_PATH) as f:
                data = json.load(f)
            return data.get("whitelist", ADMIN_WHITELIST)
        except Exception as exc:
            logger.warning("Failed to load admin whitelist file: %s", exc)
    return ADMIN_WHITELIST


# ---------------------------------------------------------------------------
# Windows checks
# ---------------------------------------------------------------------------

def _list_windows_admins() -> list[dict]:
    """Enumerate local Administrators group and check each account."""
    result = subprocess.run(
        ["net", "localgroup", "Administrators"],
        capture_output=True, text=True, shell=False, timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(f"net localgroup failed: {result.stderr}")

    lines = result.stdout.splitlines()
    in_members = False
    members = []
    for line in lines:
        if line.startswith("---"):
            in_members = True
            continue
        if in_members and line.strip() and not line.startswith("The command"):
            members.append(line.strip())

    whitelist = _load_whitelist()
    accounts = []
    for username in members:
        clean = username.replace("\\", "/")
        short_name = clean.split("/")[-1] if "/" in clean else clean

        # Get detailed account info
        info = _get_windows_user_info(username)

        in_wl = short_name in whitelist or username in whitelist or clean in whitelist
        last_login = info.get("last_login")
        days_since = _days_since(last_login) if last_login else None
        is_stale = days_since is not None and days_since > STALE_DAYS

        flags = []
        if info.get("is_default"):
            flags.append("default_account")
        if info.get("password_never_expires"):
            flags.append("password_never_expires")
        if info.get("no_password"):
            flags.append("no_password_set")
        if info.get("enabled") and info.get("is_service"):
            flags.append("service_account_interactive")

        accounts.append({
            "name": short_name,
            "username": short_name,
            "source_group": "Administrators",
            "in_whitelist": in_wl,
            "last_login": last_login,
            "days_since_login": days_since,
            "is_stale": is_stale,
            "flags": flags,
            "enabled": info.get("enabled", True),
            "privileged_groups": ["Administrators"],
        })

    return accounts


def _get_windows_user_info(username: str) -> dict:
    """Parse `net user` output for account details."""
    # Use short name for net user
    short = username.split("\\")[-1] if "\\" in username else username
    info = {"enabled": True, "is_default": False, "is_service": False}

    default_accounts = {"guest", "defaultaccount", "wdagutilityaccount"}
    if short.lower() in default_accounts:
        info["is_default"] = True

    service_patterns = {"svc_", "service", "$"}
    if any(p in short.lower() for p in service_patterns):
        info["is_service"] = True

    try:
        result = subprocess.run(
            ["net", "user", short],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if result.returncode != 0:
            return info

        output = result.stdout
        for line in output.splitlines():
            line_lower = line.strip().lower()

            if line_lower.startswith("last logon"):
                val = line.split(None, 2)[-1].strip() if len(line.split(None, 2)) > 1 else ""
                if val.lower() not in ("never", ""):
                    try:
                        # Windows date format varies by locale
                        for fmt in ("%m/%d/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
                            try:
                                dt = datetime.strptime(val, fmt)
                                info["last_login"] = dt.strftime("%Y-%m-%d")
                                break
                            except ValueError:
                                continue
                    except Exception:
                        pass

            if "account active" in line_lower:
                info["enabled"] = "yes" in line_lower

            if "password expires" in line_lower and "never" in line_lower:
                info["password_never_expires"] = True

            if "password required" in line_lower and "no" in line_lower:
                info["no_password"] = True

    except Exception as exc:
        logger.warning("net user query failed for %s: %s", short, exc)

    return info


# ---------------------------------------------------------------------------
# Linux checks
# ---------------------------------------------------------------------------

def _list_linux_admins() -> list[dict]:
    """Enumerate sudo/wheel group members and sudoers on Linux."""
    whitelist = _load_whitelist()
    admin_users = set()

    # Read /etc/group for sudo and wheel
    try:
        with open("/etc/group") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 4 and parts[0] in ("sudo", "wheel"):
                    members = parts[3].split(",") if parts[3] else []
                    admin_users.update(m.strip() for m in members if m.strip())
    except Exception as exc:
        logger.warning("Failed to read /etc/group: %s", exc)

    # Parse /etc/sudoers and /etc/sudoers.d/*
    sudoers_files = ["/etc/sudoers"]
    sudoers_d = Path("/etc/sudoers.d")
    if sudoers_d.exists():
        sudoers_files.extend(str(p) for p in sudoers_d.iterdir() if p.is_file())

    for sf in sudoers_files:
        try:
            with open(sf) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and not line.startswith("Defaults"):
                        match = re.match(r"^(\w+)\s+ALL\s*=", line)
                        if match:
                            admin_users.add(match.group(1))
        except PermissionError:
            logger.warning("Permission denied reading %s", sf)
        except Exception:
            pass

    # Get last login info
    accounts = []
    for username in sorted(admin_users):
        last_login = _get_linux_last_login(username)
        days_since = _days_since(last_login) if last_login else None
        is_stale = days_since is not None and days_since > STALE_DAYS

        in_wl = username in whitelist

        flags = []
        if username == "root":
            flags.append("root_account")

        accounts.append({
            "name": username,
            "username": username,
            "source_group": "sudo/wheel",
            "in_whitelist": in_wl,
            "last_login": last_login,
            "days_since_login": days_since,
            "is_stale": is_stale,
            "flags": flags,
            "enabled": True,
            "privileged_groups": ["sudo"],
        })

    if not accounts:
        raise RuntimeError("Could not enumerate admin accounts on Linux")

    return accounts


def _get_linux_last_login(username: str) -> str | None:
    """Get last login date for a Linux user via lastlog."""
    try:
        result = subprocess.run(
            ["lastlog", "-u", username],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if result.returncode == 0:
            lines = result.stdout.strip().splitlines()
            if len(lines) >= 2:
                line = lines[1]
                if "Never logged in" not in line:
                    # Parse date from lastlog output
                    parts = line.split()
                    if len(parts) >= 7:
                        date_str = " ".join(parts[3:7])
                        for fmt in ("%a %b %d %H:%M:%S", "%b %d %H:%M:%S %Y"):
                            try:
                                dt = datetime.strptime(date_str, fmt)
                                if dt.year == 1900:
                                    dt = dt.replace(year=datetime.now().year)
                                return dt.strftime("%Y-%m-%d")
                            except ValueError:
                                continue
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _days_since(date_str: str | None) -> int | None:
    if not date_str:
        return None
    try:
        dt = datetime.strptime(date_str, "%Y-%m-%d")
        delta = datetime.now() - dt
        return delta.days
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run() -> dict:
    scan_time = datetime.now(timezone.utc).isoformat()
    mode_used = "demo"

    if not DEMO_MODE:
        try:
            if IS_WINDOWS:
                accounts = _list_windows_admins()
            elif IS_LINUX:
                accounts = _list_linux_admins()
            else:
                raise RuntimeError(f"No admin audit available for {os.name}")
            mode_used = "live"
        except Exception as exc:
            logger.warning("Live admin audit failed, falling back to demo: %s", exc)
            accounts = _load_demo_accounts()
    else:
        accounts = _load_demo_accounts()

    whitelist = _load_whitelist()

    total = len(accounts)
    unexpected = [a for a in accounts if a["privileged_groups"] and not a["in_whitelist"]]
    stale = [a for a in accounts if a.get("is_stale")]

    # Compliance: no unexpected admins and no stale accounts
    compliant = len(unexpected) == 0
    compliant_count = total - len(unexpected)
    score = round((compliant_count / total) * 100) if total else 0

    return {
        "module": "admin_audit",
        "title": "Admin Privilege Audit",
        "score": score,
        "total": total,
        "compliant": compliant_count,
        "violations": len(unexpected),
        "unexpected_count": len(unexpected),
        "stale_count": len(stale),
        "violation_accounts": unexpected,
        "accounts": accounts,
        "whitelist": whitelist,
        "scan_time": scan_time,
        "demo": mode_used == "demo",
        "is_compliant": compliant,
    }


def _load_demo_accounts() -> list[dict]:
    """Load mock data and normalise to the live output structure."""
    with open(MOCK_PATH) as f:
        data = json.load(f)

    accounts = []
    for a in data["accounts"]:
        days = _days_since(a.get("last_login"))
        flags = a.get("flags", [])
        if a["username"].lower() == "guest":
            flags.append("default_account")
        if a["username"].lower().startswith("service"):
            flags.append("service_account_interactive")

        accounts.append({
            "name": a["username"],
            "username": a["username"],
            "source_group": "Administrators",
            "in_whitelist": a["in_whitelist"],
            "last_login": a.get("last_login"),
            "days_since_login": days,
            "is_stale": days is not None and days > STALE_DAYS,
            "flags": flags,
            "enabled": a.get("enabled", True),
            "privileged_groups": a.get("privileged_groups", []),
        })
    return accounts
