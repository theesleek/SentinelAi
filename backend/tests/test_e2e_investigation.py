import io

from fastapi.testclient import TestClient

from backend.app.main import app
from backend.ml.copilot.config import CopilotConfig
from backend.ml.copilot.provider import MockLLMProvider
from backend.ml.copilot.service import CopilotService


def test_complete_synthetic_investigation_flow(test_db_environment, monkeypatch, tmp_path):
    """Exercise the persisted investigation path through the real local APIs."""
    monkeypatch.setattr("backend.app.main.DEFAULT_DB_PATH", test_db_environment)
    monkeypatch.setattr(
        "backend.app.main.default_copilot_service",
        CopilotService(CopilotConfig(api_key="test"), provider=MockLLMProvider()),
    )
    import backend.ml.reports.pdf_generator as pdf_generator

    monkeypatch.setattr(pdf_generator, "REPORTS_DIR", str(tmp_path))
    client = TestClient(app)

    csv_data = (
        "event_id,timestamp,source,event_type,user_id,ip_address,action,risk_score,severity\n"
        "evt-e2e-1,2026-01-01T12:00:00Z,auth-service,login,user-e2e,198.51.100.20,FAILED,88,HIGH\n"
    )
    ingest = client.post(
        "/ingest?source=synthetic-e2e",
        files={"file": ("synthetic.csv", io.BytesIO(csv_data.encode()), "text/csv")},
    )
    assert ingest.status_code == 201
    assert ingest.json()["event_ids"] == ["evt-e2e-1"]
    assert ingest.json()["ingested_count"] == 1

    detection = client.post("/detect", json={"event_ids": ["evt-e2e-1"]})
    assert detection.status_code == 200
    assert detection.json()["total_evaluated"] == 1

    correlation = client.post("/alerts/correlate", json={"event_ids": ["evt-e2e-1"]})
    assert correlation.status_code == 200
    alert = correlation.json()["alerts"][0]
    assert alert["related_event_ids"] == ["evt-e2e-1"]

    created = client.post(
        "/incidents",
        json={"title": "Synthetic login investigation", "alert_ids": [alert["alert_id"]]},
    )
    assert created.status_code == 201
    incident = created.json()["incident"]
    assert incident["event_ids"] == ["evt-e2e-1"]

    graph = client.get("/graph/neighborhood/user-e2e")
    assert graph.status_code == 200
    assert graph.json()["found"] is True
    assert graph.json()["edges"]
    assert graph.json()["edges"][0]["event_ids"] == ["evt-e2e-1"]

    copilot = client.post(
        "/copilot/query",
        json={"query": f"Summarize {incident['incident_id']} and its evidence."},
    )
    assert copilot.status_code == 200
    assert copilot.json()["context_status"] == "CONTEXT_AVAILABLE"
    assert copilot.json()["relevant_incident_ids"] == [incident["incident_id"]]
    assert "evt-e2e-1" in copilot.json()["relevant_event_ids"]

    report = client.post(f"/reports/generate/incident/{incident['incident_id']}")
    assert report.status_code == 200
    assert report.json()["incident_id"] == incident["incident_id"]
    assert any("direct relationships" in item for item in report.json()["attack_graph_findings"])

    download = client.get(f"/reports/{report.json()['report_id']}/download")
    assert download.status_code == 200
    assert download.headers["content-type"] == "application/pdf"
    assert len(download.content) > 0
