"""
E8 Audit — Essential Eight Compliance Checker
Flask application entry point.
"""
import logging
from datetime import datetime, timezone

from flask import Flask, render_template, jsonify, make_response, request

from config import SECRET_KEY, DEMO_MODE, E8_MODE, ORG_NAME

import modules.patch_assessment as patch_mod
import modules.macro_hardening  as macro_mod
import modules.admin_audit      as admin_mod
import modules.backup_status    as backup_mod
from modules.scoring import calculate_maturity, build_findings_table
from reports.generator import generate_html, generate_pdf

logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = SECRET_KEY

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_MODULES = [
    ("patch_assessment", patch_mod),
    ("macro_hardening",  macro_mod),
    ("admin_audit",      admin_mod),
    ("backup_status",    backup_mod),
]

# Cache last scan results so the dashboard can display them without re-running
_last_scan = {
    "results": None,
    "maturity": None,
    "findings": None,
    "timestamp": None,
}


def _run_all() -> list[dict]:
    results = []
    for _name, mod in _MODULES:
        try:
            results.append(mod.run())
        except Exception as exc:
            logger.error("Module %s failed: %s", _name, exc)
            results.append({
                "module": _name,
                "title": _name.replace("_", " ").title(),
                "score": 0,
                "error": str(exc),
                "demo": True,
                "packages": [],
                "checks": [],
                "accounts": [],
                "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "NONE": 0},
                "total": 0, "patched": 0, "unpatched": 0,
                "compliant": 0, "non_compliant": 0,
                "violations": 0,
                "findings": [],
            })
    return results


def _run_scan():
    """Run all modules and compute maturity scores."""
    results = _run_all()
    maturity = calculate_maturity(results)
    findings = build_findings_table(results, maturity)

    _last_scan["results"] = results
    _last_scan["maturity"] = maturity
    _last_scan["findings"] = findings
    _last_scan["timestamp"] = datetime.now(timezone.utc).isoformat()

    return results, maturity, findings


def _get_or_run():
    """Return cached scan or run a new one."""
    if _last_scan["results"] is None:
        return _run_scan()
    return _last_scan["results"], _last_scan["maturity"], _last_scan["findings"]


def _run_one(module_name: str) -> dict:
    mapping = {name: mod for name, mod in _MODULES}
    mod = mapping.get(module_name)
    if mod is None:
        return {"error": f"Unknown module: {module_name}"}
    try:
        return mod.run()
    except Exception as exc:
        return {"module": module_name, "score": 0, "error": str(exc)}


# ---------------------------------------------------------------------------
# Routes — pages
# ---------------------------------------------------------------------------

@app.route("/")
def dashboard():
    results, maturity, findings = _get_or_run()
    scores = [r["score"] for r in results]
    overall = round(sum(scores) / len(scores)) if scores else 0

    return render_template(
        "dashboard.html",
        results=results,
        overall=overall,
        maturity=maturity,
        findings=findings,
        scan_timestamp=_last_scan["timestamp"],
        demo=DEMO_MODE,
        e8_mode=E8_MODE,
        org_name=ORG_NAME,
    )


@app.route("/module/<module_name>")
def module_detail(module_name):
    result = _run_one(module_name)
    template_map = {
        "patch_assessment": "modules/patch.html",
        "macro_hardening":  "modules/macro.html",
        "admin_audit":      "modules/admin.html",
        "backup_status":    "modules/backup.html",
    }
    template = template_map.get(module_name)
    if template is None:
        return "Module not found", 404

    # Calculate maturity for this single module
    maturity = calculate_maturity([result])
    control_maturity = maturity["controls"].get(module_name, {})

    return render_template(
        template,
        result=result,
        maturity=control_maturity,
        demo=DEMO_MODE,
        e8_mode=E8_MODE,
    )


# ---------------------------------------------------------------------------
# Routes — API
# ---------------------------------------------------------------------------

@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Trigger a fresh scan of all modules."""
    results, maturity, findings = _run_scan()
    scores = [r["score"] for r in results]
    overall = round(sum(scores) / len(scores)) if scores else 0

    return jsonify({
        "results": results,
        "maturity": maturity,
        "findings": findings,
        "overall_score": overall,
        "scan_timestamp": _last_scan["timestamp"],
        "mode": E8_MODE,
    })


@app.route("/api/results")
def api_results():
    results, maturity, findings = _get_or_run()
    return jsonify({
        "results": results,
        "maturity": maturity,
        "findings": findings,
        "scan_timestamp": _last_scan["timestamp"],
    })


@app.route("/api/results/<module_name>")
def api_module(module_name):
    return jsonify(_run_one(module_name))


# ---------------------------------------------------------------------------
# Routes — Reports
# ---------------------------------------------------------------------------

@app.route("/api/report")
@app.route("/report/html")
def report_html():
    results, maturity, findings = _get_or_run()
    html = generate_html(results, maturity, findings)
    return make_response(html, 200, {"Content-Type": "text/html"})


@app.route("/report/pdf")
def report_pdf():
    results, maturity, findings = _get_or_run()
    pdf_bytes = generate_pdf(results, maturity, findings)
    response = make_response(pdf_bytes)
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = "attachment; filename=e8_audit_report.pdf"
    return response


# ---------------------------------------------------------------------------

if __name__ == "__main__":
    logger.info("Starting E8 Audit in %s mode", E8_MODE.upper())
    app.run(debug=True, port=5000)
