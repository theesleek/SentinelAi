import pytest
import os
import tempfile
from fastapi.testclient import TestClient
from datetime import datetime, timezone

from backend.app.models import (
    CanonicalEvent, AlertStatus, Alert, SeverityLevel,
    ActionType, ActionStatus, ResponseAction
)
from backend.app.database import save_events
from backend.ml.alerts.database import save_alert
from backend.ml.response.database import save_response_action
from backend.ml.reports.service import ReportService
from backend.ml.reports.database import save_report
from backend.ml.incidents.service import IncidentService
from backend.app.models import IncidentCreateRequest
from backend.app.main import app
import backend.ml.reports.pdf_generator

@pytest.fixture
def test_db():
    fd, path = tempfile.mkstemp()
    os.close(fd)
    yield path
    if os.path.exists(path):
        os.remove(path)

@pytest.fixture
def reports_dir():
    # Use temp dir for output
    with tempfile.TemporaryDirectory() as tmpdirname:
        old_dir = backend.ml.reports.pdf_generator.REPORTS_DIR
        backend.ml.reports.pdf_generator.REPORTS_DIR = tmpdirname
        yield tmpdirname
        backend.ml.reports.pdf_generator.REPORTS_DIR = old_dir

@pytest.fixture
def report_service():
    return ReportService()

def setup_mock_data(db_path):
    # Event
    ev = CanonicalEvent(
        event_id="evt-rep-1", timestamp=datetime.now(timezone.utc),
        source="auth", event_type="login", user_id="user_rep", risk_score=95.0
    )
    save_events([ev], db_path=db_path)
    
    # Alert
    alert = Alert(
        alert_id="ALT-REP",
        title="Test Alert",
        description="Testing reports",
        severity=SeverityLevel.CRITICAL,
        risk_score=95.0,
        status=AlertStatus.NEW,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
        primary_entity_id="user_rep",
        primary_entity_type="user",
        related_event_ids=["evt-rep-1"],
        behavioral_summary="High deviation",
        detection_summary="Anomalous login"
    )
    save_alert(alert, db_path=db_path)
    
    # Response
    act = ResponseAction(
        action_id="ACT-REP-1",
        alert_id="ALT-REP",
        action_type=ActionType.DISABLE_ACCOUNT,
        target_entity="user_rep",
        reason="Test",
        risk_score=95.0,
        severity=SeverityLevel.CRITICAL.value,
        status=ActionStatus.RECOMMENDED
    )
    save_response_action(act, db_path=db_path)
    return alert

class TestReportsEngine:
    def test_report_generation_compiles_data(self, report_service, test_db, reports_dir):
        setup_mock_data(test_db)
        
        report = report_service.generate_report("ALT-REP", db_path=test_db)
        
        assert report is not None
        assert report.alert_id == "ALT-REP"
        assert report.risk_score == 95.0
        assert report.severity == "CRITICAL"
        assert report.primary_entity == "user_rep"
        assert len(report.related_event_ids) == 1
        
        # Timeline includes alert, event, and response action
        assert len(report.timeline) >= 3
        types = [t.event_type for t in report.timeline]
        assert "ALERT_CREATED" in types
        
        # Check findings
        assert "Alert Behavioral Context: High deviation" in report.behavioral_findings
        assert "Alert Detection Context: Anomalous login" in report.detection_findings
        assert len(report.response_actions) == 1
        assert report.response_actions[0]["action_type"] == "DISABLE_ACCOUNT"
        assert any("connected to" in item for item in report.attack_graph_findings)

    def test_pdf_is_generated_and_saved(self, report_service, test_db, reports_dir):
        setup_mock_data(test_db)
        report = report_service.generate_report("ALT-REP", db_path=test_db)
        
        assert report.filepath is not None
        assert os.path.exists(report.filepath)
        assert report.filepath.endswith(".pdf")
        
        # Ensure it has content
        assert os.path.getsize(report.filepath) > 0

    def test_incident_report_includes_case_timeline_and_identity(
        self, report_service, test_db, reports_dir
    ):
        setup_mock_data(test_db)
        extra_event = CanonicalEvent(
            event_id="evt-rep-case-only",
            timestamp=datetime.now(timezone.utc),
            source="endpoint",
            event_type="process_start",
            device_id="device-rep",
            risk_score=70.0,
        )
        save_events([extra_event], db_path=test_db)
        incident = IncidentService().create(
            IncidentCreateRequest(
                title="Report case",
                alert_ids=["ALT-REP"],
                event_ids=[extra_event.event_id],
            ),
            actor="operator",
            db_path=test_db,
        )

        report = report_service.generate_incident_report(
            incident.incident_id, db_path=test_db
        )

        assert report is not None
        assert report.incident_id == incident.incident_id
        assert report.related_event_ids == ["evt-rep-1", "evt-rep-case-only"]
        assert any(item.event_type == "CASE_INCIDENT_CREATED" for item in report.timeline)
        assert any("linked evidence" in item for item in report.risk_analysis)

    def test_nonexistent_alert_returns_none(self, report_service, test_db, reports_dir):
        report = report_service.generate_report("ALT-GHOST", db_path=test_db)
        assert report is None

    def test_safe_filename_generation(self, report_service, test_db, reports_dir):
        setup_mock_data(test_db)
        report = report_service.generate_report("ALT-REP", db_path=test_db)
        
        # Filename should be exactly the report_id + .pdf
        expected_name = f"{report.report_id}.pdf"
        assert os.path.basename(report.filepath) == expected_name
        # Cannot contain slashes or traversals
        assert "/" not in expected_name
        assert "\\" not in expected_name

    def test_missing_optional_information_graceful(self, report_service, test_db, reports_dir):
        # Alert with NO events, NO behavior, NO responses
        alert = Alert(
            alert_id="ALT-EMPTY",
            title="Empty Alert",
            description="Testing",
            severity=SeverityLevel.LOW,
            risk_score=20.0,
            status=AlertStatus.NEW,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            primary_entity_id="unk",
            primary_entity_type="unknown",
            related_event_ids=[]
        )
        save_alert(alert, db_path=test_db)
        
        report = report_service.generate_report("ALT-EMPTY", db_path=test_db)
        assert report is not None
        assert report.alert_id == "ALT-EMPTY"
        assert len(report.timeline) == 1 # Only ALERT_CREATED
        assert len(report.response_actions) == 0
        assert os.path.exists(report.filepath)

class TestReportsAPI:
    @pytest.fixture
    def client(self, report_service, test_db, reports_dir, monkeypatch):
        monkeypatch.setattr("backend.app.database.DEFAULT_DB_PATH", test_db)
        monkeypatch.setattr("backend.app.main.DEFAULT_DB_PATH", test_db)
        monkeypatch.setattr("backend.app.main.default_report_service", report_service)
        return TestClient(app)

    def test_generate_and_fetch_report_api(self, client, test_db, reports_dir):
        setup_mock_data(test_db)
        
        # Generate
        resp = client.post("/reports/generate/ALT-REP")
        assert resp.status_code == 200
        report = resp.json()
        report_id = report["report_id"]
        
        # Fetch Detail
        resp2 = client.get(f"/reports/{report_id}")
        assert resp2.status_code == 200
        assert resp2.json()["report_id"] == report_id
        
        # Fetch List
        resp3 = client.get("/reports")
        assert resp3.status_code == 200
        assert len(resp3.json()) >= 1
        
        # Download PDF
        resp4 = client.get(f"/reports/{report_id}/download")
        assert resp4.status_code == 200
        assert resp4.headers["content-type"] == "application/pdf"
        assert len(resp4.content) > 0

    def test_generate_incident_report_api(self, client, test_db, reports_dir):
        setup_mock_data(test_db)
        incident = IncidentService().create(
            IncidentCreateRequest(title="API report case", alert_ids=["ALT-REP"]),
            db_path=test_db,
        )

        response = client.post(f"/reports/generate/incident/{incident.incident_id}")

        assert response.status_code == 200
        assert response.json()["incident_id"] == incident.incident_id

    def test_download_nonexistent_pdf(self, client):
        resp = client.get("/reports/REP-GHOST/download")
        assert resp.status_code == 404

    def test_download_rejects_existing_pdf_outside_reports_root(
        self, client, test_db, reports_dir, tmp_path
    ):
        setup_mock_data(test_db)
        report = ReportService().generate_report("ALT-REP", db_path=test_db)
        outside_path = tmp_path / "outside" / f"{report.report_id}.pdf"
        outside_path.parent.mkdir()
        outside_path.write_bytes(b"not a generated report")
        report.filepath = str(outside_path)
        save_report(report, db_path=test_db)

        response = client.get(f"/reports/{report.report_id}/download")
        assert response.status_code == 400
        assert response.json()["detail"] == "Invalid filepath configuration"
