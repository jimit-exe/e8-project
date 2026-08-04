"""Persistence layer: scans persist, remediation reconciles idempotently."""
import importlib

import db
from modules.scoring import calculate_maturity, build_findings_table, CONTROL_ORDER

MODS = {name: importlib.import_module(f"modules.{name}") for name in CONTROL_ORDER}


def _scan():
    results = [MODS[k].run() for k in CONTROL_ORDER]
    maturity = calculate_maturity(results)
    findings = build_findings_table(results, maturity)
    return results, maturity, findings


def test_save_and_retrieve_scan():
    db.init_db()
    results, maturity, findings = _scan()
    before = db.scan_count()
    sid = db.save_scan(results, maturity, findings, "demo", "TestCo")

    assert sid > 0
    assert db.scan_count() == before + 1

    scan = db.get_scan(sid)
    assert scan["org_name"] == "TestCo"
    assert len(scan["results"]) == 8
    assert scan["findings_count"] == len(findings)


def test_remediation_is_idempotent():
    db.init_db()
    results, maturity, findings = _scan()

    db.save_scan(results, maturity, findings, "demo", "TestCo")
    total_after_first = db.remediation_stats()["total"]

    db.save_scan(results, maturity, findings, "demo", "TestCo")
    total_after_second = db.remediation_stats()["total"]

    # Same findings must not create duplicate remediation items.
    assert total_after_first == total_after_second


def test_remediation_status_update_persists_through_rescan():
    db.init_db()
    results, maturity, findings = _scan()
    db.save_scan(results, maturity, findings, "demo", "TestCo")

    item = db.list_remediation()[0]
    assert db.update_remediation(item["id"], status="in_progress", owner="Alex")

    # A re-scan with the same findings must preserve the manual status/owner.
    db.save_scan(results, maturity, findings, "demo", "TestCo")
    refreshed = db.get_remediation(item["id"])
    assert refreshed["status"] == "in_progress"
    assert refreshed["owner"] == "Alex"


def test_settings_roundtrip():
    db.init_db()
    db.set_setting("org_name", "Roundtrip Ltd")
    assert db.get_setting("org_name") == "Roundtrip Ltd"


def test_assets_crud():
    db.init_db()
    aid = db.add_asset("HOST-X", asset_type="Server")
    names = [a["name"] for a in db.list_assets()]
    assert "HOST-X" in names
    assert db.delete_asset(aid) is True
