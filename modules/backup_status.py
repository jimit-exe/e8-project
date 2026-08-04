"""
Backup Status module — Essential Eight: Regular Backups (ML1-3)
Live mode: queries Windows Event Log or Linux backup logs.
Demo mode: loads data/mock/backups.json.
"""
from __future__ import annotations
import json
import logging
import os
import re
import subprocess
from datetime import datetime, timezone, timedelta
from pathlib import Path

from config import DEMO_MODE, IS_WINDOWS, IS_LINUX, IS_MACOS, RESTORE_TESTED_DAYS

logger = logging.getLogger(__name__)

MOCK_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "mock", "backups.json")


# ---------------------------------------------------------------------------
# Windows checks
# ---------------------------------------------------------------------------

def _check_windows_backup() -> dict:
    """Query Windows event log for backup events and VSS snapshots."""
    last_success = None
    last_failure = None
    restore_points = 0

    # Check Windows Backup events (Event ID 4 = success, 5 = failure)
    for event_id, label in [(4, "success"), (5, "failure")]:
        try:
            result = subprocess.run(
                [
                    "wevtutil", "qe", "Microsoft-Windows-Backup",
                    f"/q:*[System[EventID={event_id}]]",
                    "/count:1", "/rd:true", "/format:text",
                ],
                capture_output=True, text=True, shell=False, timeout=30,
            )
            if result.returncode == 0 and result.stdout.strip():
                ts = _extract_event_timestamp(result.stdout)
                if label == "success":
                    last_success = ts
                else:
                    last_failure = ts
        except Exception as exc:
            logger.warning("wevtutil query for Event ID %d failed: %s", event_id, exc)

    # Secondary: check Volume Shadow Copy events (8193, 8194)
    if last_success is None:
        for eid in (8193, 8194):
            try:
                result = subprocess.run(
                    [
                        "wevtutil", "qe", "Application",
                        f"/q:*[System[Provider[@Name='VSS'] and EventID={eid}]]",
                        "/count:1", "/rd:true", "/format:text",
                    ],
                    capture_output=True, text=True, shell=False, timeout=30,
                )
                if result.returncode == 0 and result.stdout.strip():
                    ts = _extract_event_timestamp(result.stdout)
                    if ts:
                        last_success = ts
                        break
            except Exception as exc:
                logger.warning("VSS event query failed: %s", exc)

    # Count restore points via vssadmin
    try:
        result = subprocess.run(
            ["vssadmin", "list", "shadows"],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if result.returncode == 0:
            restore_points = result.stdout.lower().count("shadow copy id")
    except Exception as exc:
        logger.warning("vssadmin list shadows failed: %s", exc)

    return _build_result(last_success, last_failure, restore_points)


def _extract_event_timestamp(text: str) -> str | None:
    """Extract a timestamp from wevtutil text output."""
    for line in text.splitlines():
        if "Date:" in line or "TimeCreated" in line:
            # Try to find an ISO-ish date
            match = re.search(r"(\d{4}-\d{2}-\d{2}T[\d:]+)", line)
            if match:
                return match.group(1)
            # Try Windows date format
            match = re.search(r"(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2})", line)
            if match:
                try:
                    dt = datetime.strptime(match.group(1), "%m/%d/%Y %H:%M:%S")
                    return dt.isoformat()
                except ValueError:
                    pass
    return None


# ---------------------------------------------------------------------------
# Linux checks
# ---------------------------------------------------------------------------

def _check_linux_backup() -> dict:
    """Check common backup tool logs on Linux."""
    last_success = None
    last_failure = None
    restore_points = 0

    # Check for timestamp files left by backup scripts
    backup_markers = [
        "/var/backups/.last_backup",
        "/var/backups/last_backup",
        "/tmp/.last_backup",
    ]
    for marker in backup_markers:
        if os.path.exists(marker):
            try:
                mtime = os.path.getmtime(marker)
                last_success = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
                break
            except Exception:
                pass

    # Check syslog for rsync/borg/duplicity entries
    log_files = ["/var/log/syslog", "/var/log/messages"]
    backup_patterns = [
        (r"rsync.*completed", "success"),
        (r"rsync.*error", "failure"),
        (r"borgbackup.*Archive created", "success"),
        (r"borg.*creating archive", "success"),
        (r"duplicity.*Backup Statistics", "success"),
        (r"duplicity.*Error", "failure"),
    ]

    for log_file in log_files:
        if not os.path.exists(log_file):
            continue
        try:
            # Read last 1000 lines for performance
            result = subprocess.run(
                ["tail", "-n", "1000", log_file],
                capture_output=True, text=True, shell=False, timeout=30,
            )
            if result.returncode != 0:
                continue

            for line in reversed(result.stdout.splitlines()):
                for pattern, ptype in backup_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        ts = _extract_syslog_timestamp(line)
                        if ptype == "success" and last_success is None:
                            last_success = ts
                        elif ptype == "failure" and last_failure is None:
                            last_failure = ts

                if last_success and last_failure:
                    break
        except Exception as exc:
            logger.warning("Failed to read %s: %s", log_file, exc)

    # Check cron logs for backup jobs
    if last_success is None:
        cron_log = "/var/log/cron"
        if os.path.exists(cron_log):
            try:
                result = subprocess.run(
                    ["tail", "-n", "500", cron_log],
                    capture_output=True, text=True, shell=False, timeout=30,
                )
                if result.returncode == 0:
                    for line in reversed(result.stdout.splitlines()):
                        if any(kw in line.lower() for kw in ("backup", "rsync", "borg", "duplicity")):
                            ts = _extract_syslog_timestamp(line)
                            if ts:
                                last_success = ts
                                break
            except Exception:
                pass

    # Count snapshots (btrfs or LVM)
    for cmd in (
        ["btrfs", "subvolume", "list", "-s", "/"],
        ["lvs", "--noheadings", "-o", "lv_name", "--select", "lv_attr=~[V]"],
    ):
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, shell=False, timeout=30,
            )
            if result.returncode == 0 and result.stdout.strip():
                restore_points = len(result.stdout.strip().splitlines())
                break
        except FileNotFoundError:
            pass
        except Exception:
            pass

    return _build_result(last_success, last_failure, restore_points)


def _extract_syslog_timestamp(line: str) -> str | None:
    """Extract timestamp from a syslog line (e.g., 'Apr 10 02:00:01 ...')."""
    match = re.match(r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
    if match:
        try:
            dt = datetime.strptime(match.group(1), "%b %d %H:%M:%S")
            dt = dt.replace(year=datetime.now().year)
            return dt.isoformat()
        except ValueError:
            pass
    return None


# ---------------------------------------------------------------------------
# macOS checks — Time Machine
# ---------------------------------------------------------------------------

def _check_macos_backup() -> dict:
    """Query Time Machine state via tmutil."""
    last_success = None
    restore_points = 0

    # Is Time Machine configured at all? (No Full Disk Access needed for this.)
    try:
        dest = subprocess.run(
            ["tmutil", "destinationinfo"],
            capture_output=True, text=True, shell=False, timeout=30,
        )
        if "no destinations configured" in (dest.stdout + dest.stderr).lower():
            # Genuinely no backups configured — report as not detected.
            return _build_result(None, None, 0)
    except Exception as exc:
        logger.warning("tmutil destinationinfo failed: %s", exc)

    # Most recent completed backup (requires Full Disk Access to read).
    try:
        result = subprocess.run(
            ["tmutil", "latestbackup"],
            capture_output=True, text=True, shell=False, timeout=60,
        )
        if result.returncode == 0 and result.stdout.strip():
            last_success = _parse_tm_backup_date(result.stdout.strip())
    except Exception as exc:
        logger.warning("tmutil latestbackup failed: %s", exc)

    # Count available restore points.
    try:
        result = subprocess.run(
            ["tmutil", "listbackups"],
            capture_output=True, text=True, shell=False, timeout=60,
        )
        if result.returncode == 0:
            restore_points = sum(1 for ln in result.stdout.splitlines() if ln.strip())
    except Exception as exc:
        logger.warning("tmutil listbackups failed: %s", exc)

    return _build_result(last_success, None, restore_points)


def _parse_tm_backup_date(path: str) -> str | None:
    """Extract the ISO timestamp from a Time Machine backup path.

    Paths end in a component like `2024-06-01-120000` (or `...-120000.backup`).
    """
    match = re.search(r"(\d{4}-\d{2}-\d{2})-(\d{2})(\d{2})(\d{2})", path)
    if match:
        try:
            dt = datetime.strptime(
                f"{match.group(1)} {match.group(2)}:{match.group(3)}:{match.group(4)}",
                "%Y-%m-%d %H:%M:%S",
            )
            return dt.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            pass
    return None


# ---------------------------------------------------------------------------
# Common result builder
# ---------------------------------------------------------------------------

def _build_result(last_success: str | None, last_failure: str | None, restore_points: int) -> dict:
    """Build the standardised backup result dict."""
    now = datetime.now(timezone.utc)

    backup_age_hours = None
    if last_success:
        try:
            success_dt = datetime.fromisoformat(last_success.replace("Z", "+00:00"))
            if success_dt.tzinfo is None:
                success_dt = success_dt.replace(tzinfo=timezone.utc)
            backup_age_hours = int((now - success_dt).total_seconds() / 3600)
        except Exception:
            pass

    if last_success is None and last_failure is None:
        status = "not_detected"
    elif backup_age_hours is None:
        status = "non_compliant"
    elif backup_age_hours > 48:
        status = "non_compliant"
    elif backup_age_hours > 24:
        status = "warning"
    else:
        status = "compliant"

    findings = []
    if status == "not_detected":
        findings.append("No backup system detected — no backup events or logs found")
    elif status == "non_compliant":
        findings.append(f"Last successful backup was {backup_age_hours}h ago — exceeds 48h threshold")
    elif status == "warning":
        findings.append(f"Last successful backup was {backup_age_hours}h ago — exceeds 24h ideal threshold")

    if last_failure:
        findings.append(f"Most recent backup failure detected: {last_failure}")

    if restore_points == 0:
        findings.append("No restore points / snapshots found")

    return {
        "last_backup_success": last_success,
        "last_backup_failure": last_failure,
        "backup_age_hours": backup_age_hours,
        "restore_points": restore_points,
        "status": status,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run() -> dict:
    scan_time = datetime.now(timezone.utc).isoformat()
    mode_used = "demo"

    if not DEMO_MODE:
        try:
            if IS_WINDOWS:
                backup_data = _check_windows_backup()
            elif IS_LINUX:
                backup_data = _check_linux_backup()
            elif IS_MACOS:
                backup_data = _check_macos_backup()
            else:
                raise RuntimeError(f"No backup check available for {os.name}")
            mode_used = "live"
        except Exception as exc:
            logger.warning("Live backup check failed, falling back to demo: %s", exc)
            backup_data = _load_demo_data()
    else:
        backup_data = _load_demo_data()

    # Build legacy-compatible checks list for template compatibility
    checks = _build_checks_list(backup_data)

    total = len(checks)
    compliant_count = sum(1 for c in checks if c["compliant"])
    score = round((compliant_count / total) * 100) if total else 0

    return {
        "module": "backup_status",
        "title": "Backup Status",
        "score": score,
        "total": total,
        "compliant": compliant_count,
        "non_compliant": total - compliant_count,
        "checks": checks,
        "scan_time": scan_time,
        "demo": mode_used == "demo",
        # New structured fields
        "last_backup_success": backup_data.get("last_backup_success"),
        "last_backup_failure": backup_data.get("last_backup_failure"),
        "backup_age_hours": backup_data.get("backup_age_hours"),
        "restore_points": backup_data.get("restore_points", 0),
        "backup_status": backup_data.get("status", "not_detected"),
        "findings": backup_data.get("findings", []),
    }


def _build_checks_list(data: dict) -> list[dict]:
    """Convert structured backup data into the checks list format for templates."""
    checks = []
    age = data.get("backup_age_hours")
    status = data.get("status", "not_detected")

    checks.append({
        "id": "last_backup",
        "label": "Last successful backup",
        "value": data.get("last_backup_success"),
        "threshold_hours": 24,
        "hours_since": age,
        "compliant": status in ("compliant",),
        "detail": (
            f"Last backup {age}h ago" if age is not None
            else "No backup events found"
        ),
    })

    checks.append({
        "id": "backup_frequency",
        "label": "Backup frequency (daily)",
        "value": "daily" if status in ("compliant", "warning") else "unknown",
        "expected": "daily",
        "compliant": status in ("compliant", "warning"),
        "detail": (
            f"Backup age {age}h — within acceptable range" if status == "compliant"
            else f"Backup age {age}h — warning" if status == "warning"
            else "Cannot determine backup frequency"
        ),
    })

    rp = data.get("restore_points", 0)
    checks.append({
        "id": "restore_points",
        "label": "Restore points / snapshots available",
        "value": rp,
        "expected": ">0",
        "compliant": rp > 0,
        "detail": f"{rp} restore point(s) found" if rp > 0 else "No restore points found",
    })

    if data.get("last_backup_failure"):
        checks.append({
            "id": "backup_failure",
            "label": "Recent backup failure detected",
            "value": data["last_backup_failure"],
            "compliant": False,
            "detail": f"Backup failure at {data['last_backup_failure']}",
        })

    return checks


def _load_demo_data() -> dict:
    """Load mock data and produce a demo scenario: backup 36h ago (warning)."""
    now = datetime.now(timezone.utc)
    # Simulate backup 36 hours ago for a meaningful warning state
    backup_time = now - timedelta(hours=36)

    return {
        "last_backup_success": backup_time.isoformat(),
        "last_backup_failure": None,
        "backup_age_hours": 36,
        "restore_points": 3,
        "status": "warning",
        "findings": [
            "Last successful backup was 36h ago — exceeds 24h ideal threshold",
        ],
    }
