"""
E8 Audit — Essential Eight Compliance Checker
Flask application entry point.

Covers all eight ASD Essential Eight mitigation strategies, persists every
scan to SQLite, tracks findings as a remediation register (POA&M), and exposes
history/trend, settings and asset-inventory features on top of the original
dashboard + reporting.
"""
import csv
import io
import logging
from datetime import datetime, timezone

from flask import (
    Flask, render_template, jsonify, make_response, request, redirect,
    url_for, flash, abort,
)

from config import SECRET_KEY, DEMO_MODE, E8_MODE, HOST, PORT

import db
import jobs
import settings

import modules.patch_assessment as patch_mod
import modules.os_patching       as os_mod
import modules.mfa_auth          as mfa_mod
import modules.admin_audit       as admin_mod
import modules.app_control       as appctl_mod
import modules.macro_hardening   as macro_mod
import modules.user_hardening    as hardening_mod
import modules.backup_status     as backup_mod
from modules.scoring import (
    calculate_maturity, build_findings_table, E8_CONTROLS, CONTROL_ORDER,
    control_meta,
)
from reports.generator import generate_html, generate_pdf

logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = SECRET_KEY

# All eight controls, in canonical ASD order.
_MODULES = {
    "patch_assessment": patch_mod,
    "os_patching":       os_mod,
    "mfa_auth":          mfa_mod,
    "admin_audit":       admin_mod,
    "app_control":       appctl_mod,
    "macro_hardening":   macro_mod,
    "user_hardening":    hardening_mod,
    "backup_status":     backup_mod,
}

_TEMPLATE_MAP = {
    "patch_assessment": "modules/patch.html",
    "os_patching":       "modules/os.html",
    "mfa_auth":          "modules/mfa.html",
    "admin_audit":       "modules/admin.html",
    "app_control":       "modules/appcontrol.html",
    "macro_hardening":   "modules/macro.html",
    "user_hardening":    "modules/hardening.html",
    "backup_status":     "modules/backup.html",
}

# In-memory cache of the most recent scan (mirrors what's in the DB).
_last_scan = {"results": None, "maturity": None, "findings": None, "timestamp": None}


# ---------------------------------------------------------------------------
# Scan orchestration
# ---------------------------------------------------------------------------

def _empty_result(name: str, exc: str) -> dict:
    meta = control_meta(name)
    return {
        "module": name, "title": meta["title"], "score": 0, "error": exc,
        "demo": True, "packages": [], "checks": [], "accounts": [],
        "systems": [], "services": [],
        "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0},
        "total": 0, "patched": 0, "unpatched": 0, "compliant": 0,
        "non_compliant": 0, "violations": 0, "findings": [],
    }


def _run_all() -> list[dict]:
    results = []
    for name in CONTROL_ORDER:
        mod = _MODULES[name]
        try:
            results.append(mod.run())
        except Exception as exc:  # noqa: BLE001
            logger.error("Module %s failed: %s", name, exc)
            results.append(_empty_result(name, str(exc)))
    return results


def _run_scan(persist: bool = True):
    results = _run_all()
    maturity = calculate_maturity(results)
    findings = build_findings_table(results, maturity)
    ts = datetime.now(timezone.utc).isoformat()

    _last_scan.update(results=results, maturity=maturity, findings=findings, timestamp=ts)

    if persist and settings.auto_save_scans():
        try:
            db.save_scan(results, maturity, findings, E8_MODE, settings.org_name())
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to persist scan: %s", exc)

    return results, maturity, findings


def _get_or_run():
    """Return the in-memory scan, or hydrate from the DB, or run a fresh one."""
    if _last_scan["results"] is not None:
        return _last_scan["results"], _last_scan["maturity"], _last_scan["findings"]

    latest = db.get_latest_scan()
    if latest:
        _last_scan.update(
            results=latest["results"], maturity=latest["maturity"],
            findings=latest["findings"], timestamp=latest["timestamp"],
        )
        return latest["results"], latest["maturity"], latest["findings"]

    return _run_scan()


def _run_one(module_name: str) -> dict:
    mod = _MODULES.get(module_name)
    if mod is None:
        return {"error": f"Unknown module: {module_name}"}
    try:
        return mod.run()
    except Exception as exc:  # noqa: BLE001
        return _empty_result(module_name, str(exc))


def _overall_score(results):
    scores = [r["score"] for r in results]
    return round(sum(scores) / len(scores)) if scores else 0


@app.context_processor
def _inject_globals():
    """Values available to every template."""
    return {
        "e8_mode": E8_MODE,
        "org_name": settings.org_name(),
        "theme": settings.theme(),
        "e8_controls": E8_CONTROLS,
        "rem_stats": db.remediation_stats(),
        "now_year": datetime.now().year,
    }


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

@app.route("/")
def dashboard():
    results, maturity, findings = _get_or_run()
    ordered = _order(results)
    return render_template(
        "dashboard.html",
        results=ordered,
        overall=_overall_score(results),
        maturity=maturity,
        findings=findings,
        scan_timestamp=_last_scan["timestamp"],
        trend=db.get_trend(30),
        rem_stats=db.remediation_stats(),
    )


@app.route("/module/<module_name>")
def module_detail(module_name):
    """Render the module page shell immediately.

    The actual assessment (which for Patch Applications means slow NVD lookups)
    runs as a background job kicked off by the page's Vue controller, which polls
    for progress and then pulls the rendered results from ``/module/<name>/fragment``.
    This keeps the request from blocking for minutes.
    """
    if module_name not in _TEMPLATE_MAP:
        abort(404)
    return render_template(
        "module_async.html",
        module_name=module_name,
        meta=control_meta(module_name),
    )


def _render_module_fragment(module_name: str, result: dict):
    """Render a module's bespoke results template as a standalone HTML fragment."""
    maturity = calculate_maturity([result])
    control_maturity = maturity["controls"].get(module_name, {})
    return render_template(
        _TEMPLATE_MAP[module_name],
        layout="fragment_base.html",
        result=result,
        maturity=control_maturity,
        meta=control_meta(module_name),
        demo=result.get("demo", DEMO_MODE),
    )


@app.route("/module/<module_name>/fragment")
def module_fragment(module_name):
    """Return just the rendered results for a module.

    Prefers a completed background job's result (via ?job=<id>); falls back to
    running the scan synchronously if no fresh job result is available.
    """
    if module_name not in _TEMPLATE_MAP:
        abort(404)

    result = None
    job_id = request.args.get("job")
    if job_id:
        job = jobs.get_job(job_id)
        if job and job["status"] == "done" and job.get("result"):
            result = job["result"]

    if result is None:
        result = _run_one(module_name)

    return _render_module_fragment(module_name, result)


@app.route("/history")
def history():
    return render_template(
        "history.html",
        scans=db.list_scans(100),
        trend=db.get_trend(60),
    )


@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        abort(404)
    return render_template(
        "dashboard.html",
        results=_order(scan["results"]),
        overall=scan["overall_score"],
        maturity=scan["maturity"],
        findings=scan["findings"],
        scan_timestamp=scan["timestamp"],
        trend=db.get_trend(30),
        rem_stats=db.remediation_stats(),
        historical=scan,
    )


@app.route("/remediation")
def remediation():
    status = request.args.get("status") or None
    severity = request.args.get("severity") or None
    return render_template(
        "remediation.html",
        items=db.list_remediation(status=status, severity=severity),
        stats=db.remediation_stats(),
        active_status=status,
        active_severity=severity,
    )


@app.route("/remediation/<int:item_id>", methods=["POST"])
def remediation_update(item_id):
    if not db.get_remediation(item_id):
        abort(404)
    fields = {k: request.form[k] for k in ("status", "owner", "due_date", "notes")
              if k in request.form}
    if db.update_remediation(item_id, **fields):
        flash("Remediation task updated.", "success")
    else:
        flash("No changes applied.", "warning")
    return redirect(request.referrer or url_for("remediation"))


@app.route("/assets", methods=["GET", "POST"])
def assets():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if name:
            db.add_asset(
                name=name,
                asset_type=request.form.get("asset_type", "Workstation"),
                environment=request.form.get("environment", "Production"),
                os_name=request.form.get("os_name", ""),
                owner=request.form.get("owner", ""),
                notes=request.form.get("notes", ""),
            )
            flash(f"Asset '{name}' added.", "success")
        return redirect(url_for("assets"))
    return render_template("assets.html", assets=db.list_assets())


@app.route("/assets/<int:asset_id>/delete", methods=["POST"])
def asset_delete(asset_id):
    db.delete_asset(asset_id)
    flash("Asset removed.", "success")
    return redirect(url_for("assets"))


@app.route("/settings", methods=["GET", "POST"])
def settings_page():
    if request.method == "POST":
        settings.save({
            "org_name": request.form.get("org_name", ""),
            "admin_whitelist": request.form.get("admin_whitelist", ""),
            "stale_days": request.form.get("stale_days", "90"),
            "restore_tested_days": request.form.get("restore_tested_days", "90"),
            "theme": request.form.get("theme", "dark"),
            "auto_save_scans": "true" if request.form.get("auto_save_scans") else "false",
        })
        flash("Settings saved.", "success")
        return redirect(url_for("settings_page"))
    return render_template("settings.html", settings=settings.all_settings())


@app.route("/settings/theme", methods=["POST"])
def settings_theme():
    data = request.get_json(silent=True) or {}
    theme = data.get("theme")
    if theme in ("dark", "light"):
        settings.save({"theme": theme})
        return jsonify({"ok": True, "theme": theme})
    return jsonify({"ok": False}), 400


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

@app.route("/api/scan", methods=["POST"])
def api_scan():
    results, maturity, findings = _run_scan()
    return jsonify({
        "results": results, "maturity": maturity, "findings": findings,
        "overall_score": _overall_score(results),
        "scan_timestamp": _last_scan["timestamp"], "mode": E8_MODE,
    })


# ---------------------------------------------------------------------------
# Background scan jobs (non-blocking) — the frontend polls these for progress
# ---------------------------------------------------------------------------

def _job_run_module(progress, module_name: str) -> dict:
    """Job target: assess a single module, reporting progress where supported."""
    mod = _MODULES.get(module_name)
    if mod is None:
        raise ValueError(f"Unknown module: {module_name}")

    title = control_meta(module_name)["title"]
    progress(phase="scan", message=f"Assessing {title}…", done=0, total=0)
    try:
        if module_name == "patch_assessment":
            return mod.run(progress_cb=lambda done, total, name: progress(
                done=done, total=total,
                message=f"Checking {name} against NVD…" if name != "done" else "Scoring results…",
            ))
        return mod.run()
    except Exception as exc:  # noqa: BLE001
        logger.error("Module %s failed: %s", module_name, exc)
        return _empty_result(module_name, str(exc))


def _job_run_scan(progress) -> dict:
    """Job target: run all eight controls, persist, and return the full payload."""
    results = []
    total = len(CONTROL_ORDER)
    for i, name in enumerate(CONTROL_ORDER):
        title = control_meta(name)["title"]
        progress(done=i, total=total, phase="module", message=f"Assessing {title}…")
        mod = _MODULES[name]
        try:
            if name == "patch_assessment":
                results.append(mod.run(progress_cb=lambda done, tot, pkg, _i=i: progress(
                    done=_i, total=total,
                    message=(f"Patch Applications — checking {pkg}…"
                             if pkg != "done" else f"Assessing {title}…"),
                )))
            else:
                results.append(mod.run())
        except Exception as exc:  # noqa: BLE001
            logger.error("Module %s failed: %s", name, exc)
            results.append(_empty_result(name, str(exc)))

    progress(done=total, total=total, phase="finalize", message="Scoring results…")
    maturity = calculate_maturity(results)
    findings = build_findings_table(results, maturity)
    ts = datetime.now(timezone.utc).isoformat()
    _last_scan.update(results=results, maturity=maturity, findings=findings, timestamp=ts)

    if settings.auto_save_scans():
        try:
            db.save_scan(results, maturity, findings, E8_MODE, settings.org_name())
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to persist scan: %s", exc)

    return {
        "results": _order(results), "maturity": maturity, "findings": findings,
        "overall_score": _overall_score(results),
        "scan_timestamp": ts, "mode": E8_MODE,
    }


@app.route("/api/jobs/scan", methods=["POST"])
def api_job_scan():
    job_id = jobs.create_job("scan:all")
    jobs.run(job_id, _job_run_scan)
    return jsonify({"job_id": job_id})


@app.route("/api/jobs/module/<module_name>", methods=["POST"])
def api_job_module(module_name):
    if module_name not in _TEMPLATE_MAP:
        abort(404)
    job_id = jobs.create_job(f"module:{module_name}")
    jobs.run(job_id, _job_run_module, module_name)
    return jsonify({"job_id": job_id})


@app.route("/api/jobs/<job_id>")
def api_job_status(job_id):
    job = jobs.get_job(job_id)
    if not job:
        abort(404)
    # Keep status polls small — the (potentially large) result blob is fetched
    # separately (module fragment, or /api/results after a full scan).
    return jsonify({
        "id": job["id"],
        "kind": job["kind"],
        "status": job["status"],
        "progress": job["progress"],
        "error": job["error"],
        "has_result": job["result"] is not None,
    })


@app.route("/api/results")
def api_results():
    results, maturity, findings = _get_or_run()
    return jsonify({
        "results": results, "maturity": maturity, "findings": findings,
        "scan_timestamp": _last_scan["timestamp"],
    })


@app.route("/api/results/<module_name>")
def api_module(module_name):
    return jsonify(_run_one(module_name))


@app.route("/api/trend")
def api_trend():
    return jsonify(db.get_trend(int(request.args.get("limit", 60))))


@app.route("/api/remediation")
def api_remediation():
    return jsonify({
        "stats": db.remediation_stats(),
        "items": db.list_remediation(
            status=request.args.get("status") or None,
            severity=request.args.get("severity") or None,
        ),
    })


# ---------------------------------------------------------------------------
# Exports & reports
# ---------------------------------------------------------------------------

@app.route("/api/report")
@app.route("/report/html")
def report_html():
    results, maturity, findings = _get_or_run()
    html = generate_html(_order(results), maturity, findings)
    return make_response(html, 200, {"Content-Type": "text/html"})


@app.route("/report/pdf")
def report_pdf():
    results, maturity, findings = _get_or_run()
    pdf_bytes = generate_pdf(_order(results), maturity, findings)
    resp = make_response(pdf_bytes)
    resp.headers["Content-Type"] = "application/pdf"
    resp.headers["Content-Disposition"] = "attachment; filename=e8_audit_report.pdf"
    return resp


@app.route("/export/findings.csv")
def export_findings_csv():
    _, _, findings = _get_or_run()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Severity", "Control", "Description", "Current", "Expected", "Recommendation"])
    for f in findings:
        writer.writerow([f.get("severity"), f.get("module"), f.get("description"),
                         f.get("current"), f.get("expected"), f.get("recommendation")])
    resp = make_response(buf.getvalue())
    resp.headers["Content-Type"] = "text/csv"
    resp.headers["Content-Disposition"] = "attachment; filename=e8_findings.csv"
    return resp


@app.route("/export/remediation.csv")
def export_remediation_csv():
    items = db.list_remediation()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Status", "Severity", "Control", "Task", "Owner",
                     "Due", "First seen", "Last seen", "Notes"])
    for it in items:
        writer.writerow([it["id"], it["status"], it["severity"], it["module_title"],
                         it["title"], it["owner"], it["due_date"],
                         (it["first_seen"] or "")[:10], (it["last_seen"] or "")[:10],
                         it["notes"]])
    resp = make_response(buf.getvalue())
    resp.headers["Content-Type"] = "text/csv"
    resp.headers["Content-Disposition"] = "attachment; filename=e8_remediation.csv"
    return resp


@app.route("/export/scan.json")
def export_scan_json():
    results, maturity, findings = _get_or_run()
    return jsonify({
        "org": settings.org_name(),
        "generated_at": _last_scan["timestamp"],
        "mode": E8_MODE,
        "overall_score": _overall_score(results),
        "overall_maturity": maturity.get("overall_maturity"),
        "maturity": maturity,
        "results": results,
        "findings": findings,
    })


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _order(results):
    """Return results in canonical Essential Eight order."""
    by_key = {r.get("module"): r for r in results}
    return [by_key[k] for k in CONTROL_ORDER if k in by_key]


@app.errorhandler(404)
def _not_found(_e):
    return render_template("404.html"), 404


# ---------------------------------------------------------------------------

def create_app():
    db.init_db()
    return app


if __name__ == "__main__":
    db.init_db()
    logger.info("Starting E8 Audit in %s mode", E8_MODE.upper())
    logger.info("Open http://%s:%d", "localhost" if HOST in ("127.0.0.1", "0.0.0.0") else HOST, PORT)
    app.run(debug=True, host=HOST, port=PORT)
