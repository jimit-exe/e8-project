"""Scoring engine: maturity levels are in range and overall = minimum."""
import importlib

from modules.scoring import (
    calculate_maturity, build_findings_table, CONTROL_ORDER,
)

MODS = {name: importlib.import_module(f"modules.{name}") for name in CONTROL_ORDER}


def _run_all():
    return [MODS[k].run() for k in CONTROL_ORDER]


def test_maturity_in_range_and_minimum():
    results = _run_all()
    maturity = calculate_maturity(results)

    levels = []
    for key, ctrl in maturity["controls"].items():
        assert 0 <= ctrl["maturity_level"] <= 3
        levels.append(ctrl["maturity_level"])

    assert maturity["overall_maturity"] == min(levels)


def test_findings_sorted_by_severity():
    results = _run_all()
    maturity = calculate_maturity(results)
    findings = build_findings_table(results, maturity)

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    ranks = [order.get(f["severity"], 99) for f in findings]
    assert ranks == sorted(ranks)
    # demo data is intentionally imperfect, so there should be findings
    assert len(findings) > 0


def test_demo_overall_is_ml0():
    # The demo fixtures are designed to sit at ML0 overall (weakest link).
    results = _run_all()
    assert calculate_maturity(results)["overall_maturity"] == 0
