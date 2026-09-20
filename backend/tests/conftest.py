import os
import tempfile
import pytest
from fastapi.testclient import TestClient
import backend.app.database as db_module
from backend.app.main import app


@pytest.fixture(autouse=True)
def test_db_environment(monkeypatch, tmp_path):
    """Sets up an isolated temporary SQLite database for each test run."""
    test_db_file = str(tmp_path / "test_sentinelai.db")
    monkeypatch.setattr(db_module, "DEFAULT_DB_PATH", test_db_file)
    monkeypatch.setenv("SENTINEL_DB_PATH", test_db_file)
    db_module.init_db(test_db_file)
    yield test_db_file


@pytest.fixture
def client():
    """Provides a TestClient connected to the FastAPI app."""
    return TestClient(app)
