import os
import pytest
from fastapi.testclient import TestClient
import backend.app.database as db_module
from backend.app.auth import AuthenticatedUser, get_current_user
from backend.app.main import app

TEST_PERMISSIONS = frozenset({
    "ingest:write",
    "events:read",
    "detection:run",
    "detection:read",
    "cicids2017:predict",
    "analytics:run",
    "analytics:read",
    "risk:run",
    "graph:write",
    "graph:read",
    "explain:read",
    "alerts:read",
    "alerts:manage",
    "incidents:read",
    "incidents:write",
    "copilot:query",
    "response:manage",
    "response:read",
    "reports:write",
    "reports:read",
})


@pytest.fixture(autouse=True)
def test_db_environment(monkeypatch, tmp_path):
    """Sets up an isolated temporary SQLite database for each test run."""
    test_db_file = str(tmp_path / "test_sentinelai.db")
    monkeypatch.setattr(db_module, "DEFAULT_DB_PATH", test_db_file)
    monkeypatch.setenv("SENTINEL_DB_PATH", test_db_file)
    monkeypatch.setenv("SENTINEL_ENV", "development")
    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "10")
    monkeypatch.delenv("CICIDS2017_MODEL_PATH", raising=False)
    monkeypatch.delenv("CICIDS2017_MODEL_SHA256", raising=False)
    monkeypatch.delenv("CICIDS2017_MODEL_URL", raising=False)
    monkeypatch.delenv("CICIDS2017_MODEL_TOKEN", raising=False)
    monkeypatch.delenv("CICIDS2017_MODEL_HOSTED_USE_APPROVED", raising=False)
    db_module.init_db(test_db_file)
    previous_overrides = app.dependency_overrides.copy()
    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        "test|operator",
        TEST_PERMISSIONS,
    )
    yield test_db_file
    app.dependency_overrides.clear()
    app.dependency_overrides.update(previous_overrides)


@pytest.fixture
def client():
    """Provides a TestClient connected to the FastAPI app."""
    return TestClient(app)
