"""Every control module runs in demo mode and returns a well-formed result."""
import importlib

import pytest

MODULES = [
    "patch_assessment", "os_patching", "mfa_auth", "admin_audit",
    "app_control", "macro_hardening", "user_hardening", "backup_status",
]


@pytest.mark.parametrize("name", MODULES)
def test_module_runs(name):
    mod = importlib.import_module(f"modules.{name}")
    result = mod.run()

    assert result["module"] == name
    assert "title" in result
    assert isinstance(result["score"], int)
    assert 0 <= result["score"] <= 100
    assert result["demo"] is True  # demo mode forced by conftest


def test_all_eight_controls_present():
    from modules.scoring import CONTROL_ORDER, E8_CONTROLS
    assert len(CONTROL_ORDER) == 8
    assert len(E8_CONTROLS) == 8
    # canonical order has no duplicates
    assert len(set(CONTROL_ORDER)) == 8
