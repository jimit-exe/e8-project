"""
Persistence layer for E8 Audit.

A thin, dependency-free wrapper around SQLite (stdlib) that stores:
  * scans          — every completed assessment (results + maturity snapshot)
  * remediation     — findings promoted to trackable tasks (POA&M)
  * settings        — runtime configuration editable from the web UI
  * assets          — the systems/environments being assessed

Each finding is given a stable *fingerprint* so that re-scans update the same
remediation task instead of creating duplicates — that's what turns a one-shot
scanner into an ongoing compliance-management tool.
"""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from datetime import datetime, timezone

from config import DB_PATH

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Connection helpers
# ---------------------------------------------------------------------------

def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _finding_fingerprint(f: dict) -> str:
    basis = f"{f.get('module')}|{f.get('description')}|{f.get('expected')}"
    return hashlib.sha256(basis.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

def init_db() -> None:
    with _conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp         TEXT NOT NULL,
                mode              TEXT,
                org_name          TEXT,
                asset             TEXT,
                overall_maturity  INTEGER,
                overall_score     INTEGER,
                findings_count    INTEGER,
                results_json      TEXT,
                maturity_json     TEXT,
                findings_json     TEXT
            );

            CREATE TABLE IF NOT EXISTS remediation (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint    TEXT UNIQUE NOT NULL,
                module         TEXT,
                module_title   TEXT,
                severity       TEXT,
                title          TEXT,
                description    TEXT,
                current_state  TEXT,
                expected_state TEXT,
                recommendation TEXT,
                status         TEXT DEFAULT 'open',
                owner          TEXT DEFAULT '',
                due_date       TEXT DEFAULT '',
                notes          TEXT DEFAULT '',
                first_seen     TEXT,
                last_seen      TEXT,
                resolved_at    TEXT
            );

            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT
            );

            CREATE TABLE IF NOT EXISTS assets (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL,
                asset_type  TEXT DEFAULT 'Workstation',
                environment TEXT DEFAULT 'Production',
                os_name     TEXT DEFAULT '',
                owner       TEXT DEFAULT '',
                notes       TEXT DEFAULT '',
                created_at  TEXT
            );
            """
        )
    logger.info("Database initialised at %s", DB_PATH)


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------

def save_scan(results, maturity, findings, mode, org_name, asset="All systems") -> int:
    """Persist a scan and reconcile the remediation register."""
    scores = [r["score"] for r in results] if results else []
    overall_score = round(sum(scores) / len(scores)) if scores else 0
    overall_maturity = maturity.get("overall_maturity", 0)
    ts = _now()

    with _conn() as c:
        cur = c.execute(
            """INSERT INTO scans
               (timestamp, mode, org_name, asset, overall_maturity, overall_score,
                findings_count, results_json, maturity_json, findings_json)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (ts, mode, org_name, asset, overall_maturity, overall_score,
             len(findings), json.dumps(results), json.dumps(maturity), json.dumps(findings)),
        )
        scan_id = cur.lastrowid
        _reconcile_remediation(c, findings, results, ts)

    logger.info("Saved scan #%s (ML%s, %s%%)", scan_id, overall_maturity, overall_score)
    return scan_id


def _reconcile_remediation(c, findings, results, ts) -> None:
    """Upsert current findings; auto-resolve fixed ones for scanned modules."""
    modules_scanned = {r.get("module") for r in results}
    current_fps = set()

    for f in findings:
        fp = _finding_fingerprint(f)
        current_fps.add(fp)
        row = c.execute("SELECT id, status FROM remediation WHERE fingerprint=?", (fp,)).fetchone()
        if row:
            # Reopen if it had been resolved but the finding is back (regression)
            new_status = "open" if row["status"] == "resolved" else row["status"]
            c.execute(
                """UPDATE remediation
                   SET severity=?, recommendation=?, current_state=?, last_seen=?,
                       status=?, resolved_at=CASE WHEN ?='open' THEN NULL ELSE resolved_at END
                   WHERE fingerprint=?""",
                (f.get("severity"), f.get("recommendation"), f.get("current"), ts,
                 new_status, new_status, fp),
            )
        else:
            c.execute(
                """INSERT INTO remediation
                   (fingerprint, module, module_title, severity, title, description,
                    current_state, expected_state, recommendation,
                    status, first_seen, last_seen)
                   VALUES (?,?,?,?,?,?,?,?,?, 'open', ?, ?)""",
                (fp, _module_key(f, results), f.get("module"), f.get("severity"),
                 f.get("description"), f.get("description"), f.get("current"),
                 f.get("expected"), f.get("recommendation"), ts, ts),
            )

    # Auto-resolve open items whose module was scanned but finding no longer present
    open_rows = c.execute(
        "SELECT id, fingerprint, module_title FROM remediation WHERE status IN ('open','in_progress')"
    ).fetchall()
    for row in open_rows:
        if row["fingerprint"] in current_fps:
            continue
        # Only auto-resolve if the owning module actually ran this scan
        if row["module_title"] in {r.get("title") for r in results}:
            c.execute(
                "UPDATE remediation SET status='resolved', resolved_at=? WHERE id=?",
                (ts, row["id"]),
            )


def _module_key(finding, results) -> str:
    title = finding.get("module")
    for r in results:
        if r.get("title") == title:
            return r.get("module")
    return ""


def get_scan(scan_id: int) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    return _hydrate_scan(row) if row else None


def get_latest_scan() -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    return _hydrate_scan(row) if row else None


def list_scans(limit: int = 50) -> list[dict]:
    with _conn() as c:
        rows = c.execute(
            "SELECT id, timestamp, mode, org_name, asset, overall_maturity, "
            "overall_score, findings_count FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_trend(limit: int = 30) -> list[dict]:
    """Oldest→newest maturity/score points for trend charts."""
    with _conn() as c:
        rows = c.execute(
            "SELECT id, timestamp, overall_maturity, overall_score, findings_count "
            "FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]


def scan_count() -> int:
    with _conn() as c:
        return c.execute("SELECT COUNT(*) n FROM scans").fetchone()["n"]


def _hydrate_scan(row) -> dict:
    d = dict(row)
    d["results"] = json.loads(d.pop("results_json") or "[]")
    d["maturity"] = json.loads(d.pop("maturity_json") or "{}")
    d["findings"] = json.loads(d.pop("findings_json") or "[]")
    return d


# ---------------------------------------------------------------------------
# Remediation register (POA&M)
# ---------------------------------------------------------------------------

_VALID_STATUS = {"open", "in_progress", "resolved", "accepted_risk"}


def list_remediation(status=None, severity=None) -> list[dict]:
    q = "SELECT * FROM remediation"
    where, args = [], []
    if status:
        where.append("status=?")
        args.append(status)
    if severity:
        where.append("severity=?")
        args.append(severity)
    if where:
        q += " WHERE " + " AND ".join(where)
    q += (
        " ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 "
        "WHEN 'accepted_risk' THEN 2 ELSE 3 END, "
        "CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 "
        "WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END"
    )
    with _conn() as c:
        return [dict(r) for r in c.execute(q, args).fetchall()]


def get_remediation(item_id: int) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT * FROM remediation WHERE id=?", (item_id,)).fetchone()
    return dict(row) if row else None


def update_remediation(item_id: int, **fields) -> bool:
    allowed = {"status", "owner", "due_date", "notes"}
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return False
    if "status" in updates and updates["status"] not in _VALID_STATUS:
        return False

    sets = ", ".join(f"{k}=?" for k in updates)
    args = list(updates.values())
    if updates.get("status") == "resolved":
        sets += ", resolved_at=?"
        args.append(_now())
    args.append(item_id)

    with _conn() as c:
        cur = c.execute(f"UPDATE remediation SET {sets} WHERE id=?", args)
        return cur.rowcount > 0


def remediation_stats() -> dict:
    with _conn() as c:
        rows = c.execute(
            "SELECT status, COUNT(*) n FROM remediation GROUP BY status"
        ).fetchall()
        by_sev = c.execute(
            "SELECT severity, COUNT(*) n FROM remediation "
            "WHERE status IN ('open','in_progress') GROUP BY severity"
        ).fetchall()
    stats = {"open": 0, "in_progress": 0, "resolved": 0, "accepted_risk": 0}
    for r in rows:
        stats[r["status"]] = r["n"]
    stats["total"] = sum(v for k, v in stats.items() if k != "total")
    stats["outstanding"] = stats["open"] + stats["in_progress"]
    stats["open_by_severity"] = {r["severity"]: r["n"] for r in by_sev}
    return stats


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def get_setting(key: str, default=None):
    with _conn() as c:
        row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def get_all_settings() -> dict:
    with _conn() as c:
        rows = c.execute("SELECT key, value FROM settings").fetchall()
    return {r["key"]: r["value"] for r in rows}


def set_setting(key: str, value) -> None:
    with _conn() as c:
        c.execute(
            "INSERT INTO settings (key, value) VALUES (?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )


def set_settings(mapping: dict) -> None:
    with _conn() as c:
        for key, value in mapping.items():
            c.execute(
                "INSERT INTO settings (key, value) VALUES (?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, str(value)),
            )


# ---------------------------------------------------------------------------
# Assets
# ---------------------------------------------------------------------------

def list_assets() -> list[dict]:
    with _conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM assets ORDER BY name"
        ).fetchall()]


def add_asset(name, asset_type="Workstation", environment="Production",
              os_name="", owner="", notes="") -> int:
    with _conn() as c:
        cur = c.execute(
            """INSERT INTO assets (name, asset_type, environment, os_name, owner, notes, created_at)
               VALUES (?,?,?,?,?,?,?)""",
            (name, asset_type, environment, os_name, owner, notes, _now()),
        )
        return cur.lastrowid


def delete_asset(asset_id: int) -> bool:
    with _conn() as c:
        cur = c.execute("DELETE FROM assets WHERE id=?", (asset_id,))
        return cur.rowcount > 0
