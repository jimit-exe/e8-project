"""Shared pytest fixtures — isolated DB and Flask test client per session."""
import os
import tempfile

import pytest

# Force demo mode and an isolated DB *before* importing the app/config.
os.environ["E8_MODE"] = "demo"
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["DB_PATH"] = _tmp_db.name


@pytest.fixture(scope="session")
def flask_app():
    import app as app_module
    application = app_module.create_app()
    application.config.update(TESTING=True)
    return application


@pytest.fixture
def client(flask_app):
    return flask_app.test_client()


def pytest_sessionfinish(session, exitstatus):
    try:
        os.unlink(_tmp_db.name)
    except OSError:
        pass
