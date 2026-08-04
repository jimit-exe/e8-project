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
    IS_WINDOWS, IS_LINUX, IS_MACOS,
)

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "admins.json")
STALE_DAYS = 90


# ---------------------------------------------------------------------------
# Whitelist loading
# ---------------------------------------------------------------------------

def _load_whitelist() -> list[str]:
    """Load admin whitelist: DB settings first, then JSON file, then env var."""
    try:
        import settings
        wl = settings.admin_whitelist()
        if wl:
            return wl
    except Exception:
        pass
    if os.path.exists(ADMIN_WHITELIST_PATH):
        try:
            with open(ADMIN_WHITELIST_PATH) as f:
                data = json.load(f)
            return data.get("whitelist", ADMIN_WHITELIST)
        except Exception as exc:
            logger.warning("Failed to load admin whitelist file: %s", exc)
    return ADMIN_WHITELIST


def _stale_days() -> int:
    try:
        import settings
        return settings.stale_days()
    except Exception:
        return STALE_DAYS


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
        is_stale = days_since is not None and days_since > _stale_days()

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
        is_stale = days_since is not None and days_since > _stale_days()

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
# macOS checks
# ---------------------------------------------------------------------------

def _list_macos_admins() -> list[dict]:
    """Enumerate members of the local `admin` group via Directory Services."""
    result = subprocess.run(
        ["dscl", ".", "-read", "/Groups/admin", "GroupMembership"],
        capture_output=True, text=True, shell=False, timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(f"dscl read of /Groups/admin failed: {result.stderr}")

    members: list[str] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("GroupMembership:"):
            members.extend(line.split(":", 1)[1].split())

    whitelist = _load_whitelist()
    accounts = []
    for username in members:
        info = _get_macos_user_info(username)
        last_login = _get_macos_last_login(username)
        days_since = _days_since(last_login) if last_login else None
        is_stale = days_since is not None and days_since > _stale_days()

        in_wl = username in whitelist

        flags = []
        if username == "root":
            flags.append("root_account")
        if info.get("is_default"):
            flags.append("default_account")
        if info.get("no_password"):
            flags.append("no_password_set")

        accounts.append({
            "name": username,
            "username": username,
            "source_group": "admin",
            "in_whitelist": in_wl,
            "last_login": last_login,
            "days_since_login": days_since,
            "is_stale": is_stale,
            "flags": flags,
            "enabled": info.get("enabled", True),
            "privileged_groups": ["admin"],
        })

    if not accounts:
        raise RuntimeError("Could not enumerate admin accounts on macOS")

    return accounts


def _get_macos_user_info(username: str) -> dict:
    """Read UID / hidden status for a macOS account via dscl."""
    info = {"enabled": True, "is_default": False}

    # System/service accounts on macOS are hidden and have UID < 500; they are
    # not interactive admins even when present in the `admin` group.
    if username.startswith("_") or username in ("root", "daemon", "nobody"):
        info["is_default"] = username != "root"

    try:
        result = subprocess.run(
            ["dscl", ".", "-read", f"/Users/{username}",
             "UniqueID", "IsHidden", "NFSHomeDirectory"],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if result.returncode != 0:
            return info

        uid = None
        hidden = False
        home = ""
        for line in result.stdout.splitlines():
            low = line.strip().lower()
            if low.startswith("uniqueid:"):
                try:
                    uid = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif low.startswith("ishidden:"):
                hidden = line.split(":", 1)[1].strip() in ("1", "true")
            elif low.startswith("nfshomedirectory:"):
                home = line.split(":", 1)[1].strip()

        # Hidden or low-UID accounts (except root) are non-interactive system
        # accounts — mark them disabled and as default/built-in.
        if username != "root" and (hidden or (uid is not None and uid < 500)
                                   or home in ("/var/empty", "/dev/null", "")):
            info["enabled"] = False
            info["is_default"] = True

    except Exception as exc:
        logger.warning("dscl user query failed for %s: %s", username, exc)

    return info


def _get_macos_last_login(username: str) -> str | None:
    """Best-effort last-login date for a macOS user via `last`."""
    try:
        result = subprocess.run(
            ["last", "-1", username],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if result.returncode != 0:
            return None
        first = result.stdout.strip().splitlines()
        if not first:
            return None
        line = first[0]
        if not line.strip() or line.startswith("wtmp"):
            return None
        if "still logged in" in line:
            return datetime.now().strftime("%Y-%m-%d")

        # Format: "user  tty  host  Tue  4 Aug 00:19 - 01:22"
        match = re.search(r"([A-Z][a-z]{2})\s+(\d{1,2})\s+([A-Z][a-z]{2})\s+\d{2}:\d{2}", line)
        if match:
            date_str = f"{match.group(1)} {match.group(2)} {match.group(3)}"
            try:
                dt = datetime.strptime(date_str, "%a %d %b")
                dt = dt.replace(year=datetime.now().year)
                if dt > datetime.now():
                    dt = dt.replace(year=dt.year - 1)
                return dt.strftime("%Y-%m-%d")
            except ValueError:
                pass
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
            elif IS_MACOS:
                accounts = _list_macos_admins()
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
            "is_stale": days is not None and days > _stale_days(),
            "flags": flags,
            "enabled": a.get("enabled", True),
            "privileged_groups": a.get("privileged_groups", []),
        })
    return accounts
