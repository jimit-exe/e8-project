"""
Report generator — produces HTML and PDF compliance reports.
PDF uses ReportLab; HTML is rendered from a Jinja2 template.
"""
from __future__ import annotations
import io
from datetime import datetime, timezone
from flask import render_template

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable,
    PageBreak,
)

from config import REPORT_OUTPUT_DIR, ORG_NAME


def _org_name() -> str:
    try:
        import settings
        return settings.org_name()
    except Exception:
        return ORG_NAME

_SEVERITY_COLOUR = {
    "CRITICAL": colors.HexColor("#dc2626"),
    "HIGH":     colors.HexColor("#ea580c"),
    "MEDIUM":   colors.HexColor("#d97706"),
    "LOW":      colors.HexColor("#65a30d"),
    "NONE":     colors.HexColor("#6b7280"),
}

_SCORE_COLOUR = {
    "good":    colors.HexColor("#16a34a"),
    "warning": colors.HexColor("#d97706"),
    "bad":     colors.HexColor("#dc2626"),
}

_ML_COLOUR = {
    0: colors.HexColor("#dc2626"),
    1: colors.HexColor("#d97706"),
    2: colors.HexColor("#3b82f6"),
    3: colors.HexColor("#16a34a"),
}


def _score_band(score: int) -> str:
    if score >= 80:
        return "good"
    if score >= 50:
        return "warning"
    return "bad"


def generate_html(results: list[dict], maturity: dict = None, findings: list[dict] = None) -> str:
    """Render the report as an HTML string."""
    scores = [r["score"] for r in results]
    overall_score = round(sum(scores) / len(scores)) if scores else 0

    return render_template(
        "report/report.html",
        results=results,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        overall=_overall(results),
        maturity=maturity or {},
        findings=findings or [],
        org_name=_org_name(),
        overall_score=overall_score,
    )


def generate_pdf(results: list[dict], maturity: dict = None, findings: list[dict] = None) -> bytes:
    """Return PDF bytes for the compliance report."""
    maturity = maturity or {}
    findings = findings or []

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2*cm, bottomMargin=2*cm,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("Title2", parent=styles["Title"], fontSize=22, spaceAfter=6)
    h2_style = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13, spaceBefore=14, spaceAfter=4)
    h3_style = ParagraphStyle("H3", parent=styles["Heading3"], fontSize=11, spaceBefore=10, spaceAfter=4)
    normal = styles["Normal"]
    small = ParagraphStyle("Small", parent=normal, fontSize=8, textColor=colors.grey)

    overall = _overall(results)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    overall_ml = maturity.get("overall_maturity", "N/A")

    story = []

    # Cover page
    story.append(Spacer(1, 4*cm))
    story.append(Paragraph("E8 Audit", ParagraphStyle("CoverTitle", parent=styles["Title"], fontSize=36)))
    story.append(Paragraph("Essential Eight Compliance Report", ParagraphStyle("CoverSub", parent=styles["Heading1"], fontSize=18, textColor=colors.HexColor("#3b82f6"))))
    story.append(Spacer(1, 2*cm))
    story.append(Paragraph(f"Organisation: <b>{_org_name()}</b>", normal))
    story.append(Paragraph(f"Scan Date: {generated_at}", normal))
    story.append(Paragraph(f"Overall Maturity Level: <b>ML{overall_ml}</b>", normal))
    story.append(Paragraph(f"Overall Compliance Score: <b>{overall['score']}%</b>", normal))
    story.append(Spacer(1, 1*cm))

    is_demo = any(r.get("demo") for r in results)
    if is_demo:
        story.append(Paragraph('<font color="#d97706"><b>DEMO DATA</b> — results based on mock data</font>', normal))

    story.append(PageBreak())

    # Summary table
    story.append(Paragraph("Executive Summary", title_style))
    story.append(Spacer(1, 0.3*cm))

    score_colour = _SCORE_COLOUR[_score_band(overall["score"])]
    overview_data = [
        ["Overall Score", "Maturity Level", "Modules Passing", "Generated"],
        [
            Paragraph(f'<font color="{score_colour.hexval()}">{overall["score"]}%</font>', styles["Heading1"]),
            Paragraph(f'<font color="{_ML_COLOUR.get(overall_ml, colors.grey).hexval() if isinstance(overall_ml, int) else "#6b7280"}">ML{overall_ml}</font>', styles["Heading2"]),
            f'{overall["passing"]} / {overall["total"]}',
            generated_at,
        ],
    ]
    overview_table = Table(overview_data, colWidths=[4*cm, 3.5*cm, 4*cm, 4.5*cm])
    overview_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
    ]))
    story.append(overview_table)
    story.append(Spacer(1, 0.5*cm))

    # Maturity per control
    controls = maturity.get("controls", {})
    if controls:
        story.append(Paragraph("Maturity Levels by Control", h2_style))
        ml_data = [["Control", "Maturity Level", "Score"]]
        for r in results:
            mod = r.get("module")
            ctrl = controls.get(mod, {})
            ml = ctrl.get("maturity_level", "N/A")
            ml_data.append([r.get("title", mod), f"ML{ml}", f"{r['score']}%"])
        ml_table = Table(ml_data, colWidths=[6*cm, 4*cm, 4*cm])
        ml_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
        ]))
        story.append(ml_table)
        story.append(Spacer(1, 0.5*cm))

    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0")))

    # Per-module details
    for r in results:
        story.append(PageBreak())
        story.append(Paragraph(r["title"], h2_style))

        band = _score_band(r["score"])
        score_c = _SCORE_COLOUR[band]
        mod = r.get("module")
        ctrl = controls.get(mod, {})
        ml = ctrl.get("maturity_level", "?")

        story.append(Paragraph(
            f'Score: <font color="{score_c.hexval()}"><b>{r["score"]}%</b></font> &nbsp; '
            f'Maturity Level: <b>ML{ml}</b>',
            normal
        ))
        story.append(Spacer(1, 0.2*cm))

        if mod == "patch_assessment":
            _pdf_patch_section(story, r, styles, small)
        elif mod == "macro_hardening":
            _pdf_macro_section(story, r, styles, small)
        elif mod == "admin_audit":
            _pdf_admin_section(story, r, styles, small)
        elif mod == "backup_status":
            _pdf_backup_section(story, r, styles, small)
        elif mod == "os_patching":
            _pdf_os_section(story, r, styles, small)
        elif mod == "mfa_auth":
            _pdf_mfa_section(story, r, styles, small)
        elif mod == "app_control":
            _pdf_appcontrol_section(story, r, styles, small)
        elif mod == "user_hardening":
            _pdf_hardening_section(story, r, styles, small)

        # Recommendations
        recs = ctrl.get("recommendations", [])
        if recs:
            story.append(Spacer(1, 0.3*cm))
            story.append(Paragraph("Recommendations", h3_style))
            for rec in recs:
                story.append(Paragraph(f"&bull; {rec}", small))

    # Findings appendix
    if findings:
        story.append(PageBreak())
        story.append(Paragraph("All Findings", h2_style))
        f_data = [["Severity", "Module", "Description", "Recommendation"]]
        for f in findings[:50]:
            f_data.append([
                f.get("severity", ""),
                f.get("module", ""),
                f.get("description", "")[:60],
                f.get("recommendation", "")[:60],
            ])
        f_table = Table(f_data, colWidths=[2*cm, 3*cm, 5.5*cm, 5.5*cm])
        _apply_findings_style(f_table, findings[:50])
        story.append(f_table)

    doc.build(story)
    return buf.getvalue()


def _pdf_patch_section(story, r, styles, small):
    headers = ["Package", "Version", "CVEs", "Severity", "Status"]
    rows = [headers]
    for p in r.get("packages", []):
        sev = p.get("severity", "NONE")
        status = "Patched" if p.get("patched") else "Unpatched"
        cve_ids = [c["cve_id"] for c in p.get("cves", [])] if p.get("cves") else p.get("cve_ids", [])
        rows.append([
            p["name"],
            p.get("version", ""),
            ", ".join(cve_ids) or "\u2014",
            sev,
            status,
        ])
    t = Table(rows, colWidths=[3.5*cm, 2.5*cm, 4*cm, 2.5*cm, 2.5*cm])
    _apply_table_style(t, r.get("packages", []), key="patched", inverse=True)
    story.append(t)


def _pdf_macro_section(story, r, styles, small):
    headers = ["Application", "VBAWarnings", "Internet Blocked", "Status"]
    rows = [headers]
    for c in r.get("checks", []):
        app = c.get("application", c.get("label", ""))
        ver = c.get("version", "")
        vba = c.get("vba_warnings_label", str(c.get("actual", "")))
        blocked = "Yes" if c.get("block_internet_macros") else "No"
        status = "Compliant" if c["compliant"] else "Non-compliant"
        rows.append([f"{app} {ver}", vba, blocked, status])
    t = Table(rows, colWidths=[4*cm, 5*cm, 3*cm, 3*cm])
    _apply_checks_style(t, r.get("checks", []))
    story.append(t)


def _pdf_admin_section(story, r, styles, small):
    headers = ["Username", "Whitelisted", "Last Login", "Stale", "Flags"]
    rows = [headers]
    for a in r.get("accounts", []):
        name = a.get("name", a.get("username", ""))
        wl = "Yes" if a["in_whitelist"] else "NO"
        login = a.get("last_login") or "Never"
        stale = "Yes" if a.get("is_stale") else "No"
        flags = ", ".join(a.get("flags", [])) or "\u2014"
        rows.append([name, wl, login, stale, flags[:40]])
    t = Table(rows, colWidths=[3.5*cm, 2.5*cm, 3*cm, 2*cm, 5*cm])
    _apply_admin_style(t, r.get("accounts", []))
    story.append(t)


def _pdf_backup_section(story, r, styles, small):
    headers = ["Check", "Status", "Detail"]
    rows = [headers]
    for c in r.get("checks", []):
        detail = c.get("detail", "\u2014")
        rows.append([
            c["label"],
            "Pass" if c["compliant"] else "Fail",
            detail[:80],
        ])
    t = Table(rows, colWidths=[5*cm, 2*cm, 9*cm])
    _apply_checks_style(t, r.get("checks", []))
    story.append(t)


def _pdf_os_section(story, r, styles, small):
    headers = ["Host", "Operating System", "Supported", "Missing", "Status"]
    rows = [headers]
    for s in r.get("systems", []):
        rows.append([
            s.get("hostname", ""),
            s.get("os_name", ""),
            "Yes" if s.get("supported", True) else "EOL",
            f"{s.get('missing_patches', 0)} ({s.get('critical_missing', 0)} crit)",
            s.get("status", "").upper(),
        ])
    t = Table(rows, colWidths=[2.5*cm, 5.5*cm, 2*cm, 3*cm, 2.5*cm])
    _apply_checks_style(t, r.get("systems", []))
    story.append(t)


def _pdf_mfa_section(story, r, styles, small):
    headers = ["Service", "Category", "Coverage", "Enforced", "Factor", "Status"]
    rows = [headers]
    for s in r.get("services", []):
        rows.append([
            s.get("name", ""),
            s.get("category", ""),
            f"{s.get('users_mfa', 0)}/{s.get('users_total', 0)}",
            "Yes" if s.get("mfa_enforced") else "No",
            s.get("strongest_factor", ""),
            "OK" if s.get("compliant") else "Gap",
        ])
    t = Table(rows, colWidths=[3.5*cm, 2.8*cm, 2*cm, 2*cm, 3*cm, 2*cm])
    _apply_checks_style(t, r.get("services", []))
    story.append(t)


def _pdf_appcontrol_section(story, r, styles, small):
    headers = ["Control", "Scope", "Enforcement", "Status"]
    rows = [headers]
    for c in r.get("checks", []):
        rows.append([
            c.get("label", ""),
            c.get("scope", ""),
            c.get("enforcement", ""),
            "Compliant" if c.get("compliant") else "Gap",
        ])
    t = Table(rows, colWidths=[7*cm, 3*cm, 3*cm, 2.5*cm])
    _apply_checks_style(t, r.get("checks", []))
    story.append(t)


def _pdf_hardening_section(story, r, styles, small):
    headers = ["Check", "Tier", "Status", "Detail"]
    rows = [headers]
    for c in r.get("checks", []):
        rows.append([
            c.get("label", ""),
            str(c.get("tier", "")),
            "Hardened" if c.get("compliant") else "Gap",
            (c.get("detail", "") or "")[:48],
        ])
    t = Table(rows, colWidths=[5.5*cm, 1.2*cm, 2*cm, 6.8*cm])
    _apply_checks_style(t, r.get("checks", []))
    story.append(t)


def _apply_table_style(table, items, key, inverse=False):
    base = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
    ]
    for i, item in enumerate(items, start=1):
        val = item.get(key, False)
        bad = (not val) if not inverse else val
        if bad:
            base.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fef2f2")))
    table.setStyle(TableStyle(base))


def _apply_checks_style(table, checks):
    base = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
    ]
    for i, c in enumerate(checks, start=1):
        if not c["compliant"]:
            base.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fef2f2")))
    table.setStyle(TableStyle(base))


def _apply_admin_style(table, accounts):
    base = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
    ]
    for i, a in enumerate(accounts, start=1):
        if a.get("privileged_groups") and not a["in_whitelist"]:
            base.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fef2f2")))
    table.setStyle(TableStyle(base))


def _apply_findings_style(table, findings):
    base = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f8fafc"), colors.white]),
    ]
    for i, f in enumerate(findings, start=1):
        if f.get("severity") == "CRITICAL":
            base.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#fef2f2")))
    table.setStyle(TableStyle(base))


def _overall(results: list[dict]) -> dict:
    if not results:
        return {"score": 0, "passing": 0, "total": 0}
    scores = [r["score"] for r in results]
    avg = round(sum(scores) / len(scores))
    passing = sum(1 for s in scores if s >= 80)
    return {"score": avg, "passing": passing, "total": len(results)}
