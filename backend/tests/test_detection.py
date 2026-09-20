import io
from fastapi.testclient import TestClient
from backend.app.database import get_event_by_id, save_events
from backend.app.models import CanonicalEvent, EventStatus, SeverityLevel
from backend.ml.anomaly_detector import IsolationForestAnomalyDetector
from backend.ml.service import DetectionService


def test_detection_service_model_registry():
    """Test model registration, retrieval, and listing in DetectionService."""
    service = DetectionService(auto_load_defaults=False)
    models = service.list_models()
    model_names = [m["name"] for m in models]

    assert "IsolationForest_Baseline_v1" in model_names
    assert "RandomForest_Supervised_v1" in model_names

    # Register custom detector
    custom_detector = IsolationForestAnomalyDetector(name="Custom_Iso_v2")
    service.register_model("Custom_Iso_v2", custom_detector)
    assert service.get_model("Custom_Iso_v2").name == "Custom_Iso_v2"


def test_detect_api_empty_database(client: TestClient):
    """Test POST /detect when database contains no events."""
    response = client.post("/detect", json={"limit": 50})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["total_evaluated"] == 0
    assert data["anomalies_detected"] == 0
    assert data["results"] == []


def test_detect_api_with_stored_events(client: TestClient):
    """Test running detection on stored events ingested via CSV."""
    csv_data = (
        "timestamp,src_ip,username,hostname,event_type,action,severity,risk_score\n"
        "2026-09-20T10:00:00Z,192.168.1.10,alice,WS-01,login,SUCCESS,INFO,5.0\n"
        "2026-09-20T10:05:00Z,192.168.1.11,bob,WS-02,login,SUCCESS,INFO,8.0\n"
        "2026-09-20T10:10:00Z,192.168.1.12,charlie,WS-03,login,SUCCESS,INFO,10.0\n"
        "2026-09-20T03:30:00Z,198.51.100.99,root,DC-01,privilege_escalation,FAILED,CRITICAL,95.0\n"
    )

    file_payload = {"file": ("auth_logs.csv", io.BytesIO(csv_data.encode("utf-8")), "text/csv")}
    ingest_resp = client.post("/ingest?source=auth_logs", files=file_payload)
    assert ingest_resp.status_code == 201

    # Run detection
    detect_resp = client.post("/detect", json={"limit": 10})
    assert detect_resp.status_code == 200

    data = detect_resp.json()
    assert data["status"] == "success"
    assert data["total_evaluated"] == 4
    assert len(data["results"]) == 4

    for res in data["results"]:
        assert "event_id" in res
        assert "anomaly_score" in res
        assert "classification" in res
        assert "confidence" in res
        assert "model_name" in res
        assert 0.0 <= res["anomaly_score"] <= 100.0
        assert res["classification"] in {"ANOMALOUS", "NORMAL"}


def test_detect_api_with_update_status(client: TestClient, test_db_environment):
    """Test that setting update_status=True updates event status in SQLite."""
    # Seed an obvious critical threat event
    event = CanonicalEvent(
        event_id="evt-critical-test",
        source="vpn_firewall",
        event_type="brute_force",
        ip_address="198.51.100.200",
        action="FAILED",
        risk_score=99.0,
        severity=SeverityLevel.CRITICAL,
        status=EventStatus.NEW
    )
    save_events([event], db_path=test_db_environment)

    # Run detection with update_status=True and specific event_id
    detect_resp = client.post(
        "/detect",
        json={
            "event_ids": ["evt-critical-test"],
            "update_status": True
        }
    )
    assert detect_resp.status_code == 200
    res_data = detect_resp.json()
    assert res_data["total_evaluated"] == 1

    # Verify event status in DB
    updated_evt = get_event_by_id("evt-critical-test", db_path=test_db_environment)
    assert updated_evt is not None
    # If anomalous, status should be updated to FLAGGED
    if res_data["results"][0]["classification"] == "ANOMALOUS":
        assert updated_evt.status == EventStatus.FLAGGED


def test_detect_api_invalid_model_name(client: TestClient):
    """Test that requesting an unknown model returns HTTP 400."""
    response = client.post("/detect", json={"model_name": "NonExistentModel"})
    assert response.status_code == 400
    assert "not registered" in response.json()["detail"]


def test_list_detection_models_endpoint(client: TestClient):
    """Test GET /detect/models lists all available detection models."""
    response = client.get("/detect/models")
    assert response.status_code == 200
    data = response.json()
    assert "models" in data
    names = [m["name"] for m in data["models"]]
    assert "IsolationForest_Baseline_v1" in names
    assert "RandomForest_Supervised_v1" in names
