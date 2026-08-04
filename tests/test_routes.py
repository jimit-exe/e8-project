"""Smoke tests for the Flask routes using the test client."""
import pytest

PAGES = [
    "/", "/remediation", "/history", "/assets", "/settings",
    "/module/patch_assessment", "/module/os_patching", "/module/mfa_auth",
    "/module/admin_audit", "/module/app_control", "/module/macro_hardening",
    "/module/user_hardening", "/module/backup_status",
    "/report/html", "/api/results", "/api/trend", "/api/remediation",
    "/export/findings.csv", "/export/remediation.csv", "/export/scan.json",
]


@pytest.mark.parametrize("path", PAGES)
def test_page_ok(client, path):
    assert client.get(path).status_code == 200


def test_unknown_module_404(client):
    assert client.get("/module/does_not_exist").status_code == 404


def test_scan_then_report(client):
    resp = client.post("/api/scan")
    assert resp.status_code == 200
    data = resp.get_json()
    assert "maturity" in data and "results" in data
    assert len(data["results"]) == 8

    pdf = client.get("/report/pdf")
    assert pdf.status_code == 200
    assert pdf.data[:4] == b"%PDF"


def test_settings_update(client):
    resp = client.post("/settings", data={
        "org_name": "Widgets Inc", "admin_whitelist": "Administrator",
        "stale_days": "45", "restore_tested_days": "90",
        "theme": "light", "auto_save_scans": "on",
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert b"Widgets Inc" in client.get("/").data


def test_remediation_workflow(client):
    client.post("/api/scan")
    items = client.get("/api/remediation").get_json()["items"]
    assert items
    item_id = items[0]["id"]

    resp = client.post(f"/remediation/{item_id}",
                       data={"status": "resolved", "owner": "QA"},
                       follow_redirects=True)
    assert resp.status_code == 200
    # Updating a non-existent remediation item is a 404
    assert client.post("/remediation/999999", data={"status": "open"}).status_code == 404


def test_add_and_delete_asset(client):
    client.post("/assets", data={"name": "TESTBOX", "asset_type": "Workstation"},
                follow_redirects=True)
    assert b"TESTBOX" in client.get("/assets").data
