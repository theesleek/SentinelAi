from fastapi.testclient import TestClient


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
