from fastapi.testclient import TestClient
from backend.app import main as main_module


def test_health_endpoint_success(client: TestClient):
    """Test that GET /health returns 200 and healthy platform status."""
    response = client.get("/health")
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "SentinelAI X Core Engine"
    assert data["version"] == "0.1.0"
    assert "timestamp" in data
    assert "database" in data
    assert data["database"]["connected"] is True
    assert "total_events" in data["database"]
    assert "path" not in data["database"]


def test_repository_sample_endpoint(client: TestClient):
    response = client.get("/samples/sample_auth_logs.csv")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert b"timestamp" in response.content


def test_health_returns_service_unavailable_without_database_details(
    client: TestClient, monkeypatch
):
    monkeypatch.setattr(
        main_module,
        "check_db_health",
        lambda: {"connected": False, "error": "secret database path"},
    )

    response = client.get("/health")

    assert response.status_code == 503
    assert response.json() == {"detail": "Database is unavailable."}
    assert "secret database path" not in response.text


def test_health_hides_event_count_outside_development(
    client: TestClient, monkeypatch
):
    monkeypatch.setenv("SENTINEL_ENV", "production")

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["database"]["total_events"] == 0
