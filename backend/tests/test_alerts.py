import pytest
import os
import tempfile
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from backend.app.models import CanonicalEvent, SeverityLevel, EventStatus, AlertStatus
from backend.app.database import save_events, get_event_by_id
from backend.ml.alerts.config import AlertConfig
from backend.ml.alerts.service import AlertService
from backend.app.main import app

@pytest.fixture
def test_db():
    fd, path = tempfile.mkstemp()
    os.close(fd)
    yield path
    if os.path.exists(path):
        os.remove(path)

@pytest.fixture
def alert_service():
    config = AlertConfig(min_risk_to_alert=50.0, correlation_window_seconds=3600)
    return AlertService(config=config)

def make_event(event_id, risk_score, user_id, timestamp_offset_minutes=0):
    now = datetime.now(timezone.utc)
    ts = now + timedelta(minutes=timestamp_offset_minutes)
    return CanonicalEvent(
        event_id=event_id,
        timestamp=ts,
        source="auth",
        event_type="login",
        user_id=user_id,
        risk_score=risk_score,
        severity=SeverityLevel.HIGH if risk_score >= 50 else SeverityLevel.LOW,
        status=EventStatus.NEW
    )

def make_event_ip(event_id, risk_score, ip_address, timestamp_offset_minutes=0):
    now = datetime.now(timezone.utc)
    ts = now + timedelta(minutes=timestamp_offset_minutes)
    return CanonicalEvent(
        event_id=event_id,
        timestamp=ts,
        source="auth",
        event_type="login",
        user_id=None,
        ip_address=ip_address,
        risk_score=risk_score,
        severity=SeverityLevel.HIGH if risk_score >= 50 else SeverityLevel.LOW,
        status=EventStatus.NEW
    )

class TestAlertService:
    def test_low_risk_event_no_alert(self, alert_service, test_db):
        ev = make_event("ev_low", 40.0, "user1")
        save_events([ev], db_path=test_db)
        
        alerts = alert_service.correlate_events(["ev_low"], db_path=test_db)
        assert len(alerts) == 0

    def test_alert_creation_and_severity_mapping(self, alert_service, test_db):
        ev_high = make_event("ev_high", 60.0, "user1")
        save_events([ev_high], db_path=test_db)
        
        alerts = alert_service.correlate_events(["ev_high"], db_path=test_db)
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.primary_entity_id == "user1"
        assert alert.risk_score == 60.0
        assert alert.severity == SeverityLevel.HIGH
        assert alert.status == AlertStatus.NEW
        assert "ev_high" in alert.related_event_ids
        
        ev_crit = make_event("ev_crit", 85.0, "user2")
        save_events([ev_crit], db_path=test_db)
        alerts_crit = alert_service.correlate_events(["ev_crit"], db_path=test_db)
        assert alerts_crit[0].severity == SeverityLevel.CRITICAL

    def test_same_entity_correlation_and_duplicate_prevention(self, alert_service, test_db):
        # First event
        ev1 = make_event("ev1", 55.0, "user3")
        save_events([ev1], db_path=test_db)
        alert_service.correlate_events(["ev1"], db_path=test_db)
        
        # Second event for same user shortly after
        ev2 = make_event("ev2", 70.0, "user3", timestamp_offset_minutes=10)
        save_events([ev2], db_path=test_db)
        alerts_updated = alert_service.correlate_events(["ev2"], db_path=test_db)
        
        # Should be correlated into the same alert
        assert len(alerts_updated) == 1
        alert = alerts_updated[0]
        assert "ev1" in alert.related_event_ids
        assert "ev2" in alert.related_event_ids
        assert alert.risk_score == 70.0  # Max of 55 and 70
        assert alert.severity == SeverityLevel.HIGH

    def test_time_window_correlation(self, alert_service, test_db):
        ev1 = make_event("tw1", 60.0, "user4", timestamp_offset_minutes=-100) # 100 mins ago
        save_events([ev1], db_path=test_db)
        alert_service.correlate_events(["tw1"], db_path=test_db)
        
        # This event is past the 60 min window (3600 seconds)
        ev2 = make_event("tw2", 65.0, "user4", timestamp_offset_minutes=0)
        save_events([ev2], db_path=test_db)
        alerts = alert_service.correlate_events(["tw2"], db_path=test_db)
        
        assert len(alerts) == 1
        alert = alerts[0]
        # Should be a new alert with only tw2
        assert "tw2" in alert.related_event_ids
        assert "tw1" not in alert.related_event_ids

    def test_unrelated_events_remain_separate(self, alert_service, test_db):
        ev1 = make_event("u1", 60.0, "userA")
        ev2 = make_event("u2", 65.0, "userB")
        save_events([ev1, ev2], db_path=test_db)
        
        alerts1 = alert_service.correlate_events(["u1"], db_path=test_db)
        alerts2 = alert_service.correlate_events(["u2"], db_path=test_db)
        
        assert alerts1[0].alert_id != alerts2[0].alert_id
        assert alerts1[0].primary_entity_id == "userA"
        assert alerts2[0].primary_entity_id == "userB"

    def test_alert_status_changes(self, alert_service, test_db):
        ev = make_event("s1", 60.0, "userS")
        save_events([ev], db_path=test_db)
        alert = alert_service.correlate_events(["s1"], db_path=test_db)[0]
        
        updated = alert_service.update_status(alert.alert_id, AlertStatus.INVESTIGATING, db_path=test_db)
        assert updated.status == AlertStatus.INVESTIGATING
        
        fetched = alert_service.get_alert(alert.alert_id, db_path=test_db)
        assert fetched.status == AlertStatus.INVESTIGATING

    def test_alert_retrieval_and_filtering(self, alert_service, test_db):
        ev1 = make_event("f1", 60.0, "userF")
        ev2 = make_event("f2", 80.0, "userF2")
        save_events([ev1, ev2], db_path=test_db)
        alert_service.correlate_events(["f1", "f2"], db_path=test_db)
        
        high_alerts = alert_service.get_alerts_filtered(severity="HIGH", db_path=test_db)
        assert len(high_alerts) == 1
        assert high_alerts[0].primary_entity_id == "userF"
        
        crit_alerts = alert_service.get_alerts_filtered(severity="CRITICAL", db_path=test_db)
        assert len(crit_alerts) == 1
        assert crit_alerts[0].primary_entity_id == "userF2"

    def test_alert_statistics(self, alert_service, test_db):
        ev1 = make_event("st1", 60.0, "userST1")
        ev2 = make_event("st2", 80.0, "userST2")
        save_events([ev1, ev2], db_path=test_db)
        alert_service.correlate_events(["st1", "st2"], db_path=test_db)
        
        stats = alert_service.get_stats(db_path=test_db)
        assert stats["total_alerts"] == 2
        assert stats["by_severity"]["HIGH"] == 1
        assert stats["by_severity"]["CRITICAL"] == 1
        assert stats["by_status"]["NEW"] == 2

    def test_empty_database_and_nonexistent_alert(self, alert_service, test_db):
        alerts = alert_service.get_alerts_filtered(db_path=test_db)
        assert len(alerts) == 0
        
        alert = alert_service.get_alert("invalid-id", db_path=test_db)
        assert alert is None

    def test_invalid_status_handled_by_enum(self, alert_service, test_db):
        ev = make_event("st_inv", 60.0, "userST_INV")
        save_events([ev], db_path=test_db)
        alert = alert_service.correlate_events(["st_inv"], db_path=test_db)[0]
        
        # Directly update DB to invalid status to test enum mapping fallback
        from backend.app.database import get_connection
        with get_connection(test_db) as conn:
            conn.execute("UPDATE alerts SET status = 'GARBAGE' WHERE alert_id = ?", (alert.alert_id,))
            
        fetched = alert_service.get_alert(alert.alert_id, db_path=test_db)
        assert fetched.status == AlertStatus.NEW


class TestAlertAPI:
    @pytest.fixture
    def client(self, alert_service, test_db, monkeypatch):
        # Override DEFAULT_DB_PATH
        monkeypatch.setattr("backend.app.database.DEFAULT_DB_PATH", test_db)
        monkeypatch.setattr("backend.app.main.DEFAULT_DB_PATH", test_db)
        monkeypatch.setattr("backend.app.main.default_alert_service", alert_service)
        # We need to make sure the endpoints use the mocked db_path
        # The easiest way is to patch the service methods directly to inject test_db
        
        # Because we didn't inject db_path properly into all route endpoints in a testable way 
        # (they use DEFAULT_DB_PATH import directly), we can just replace the alert_service methods
        # to always use test_db if None is passed.
        
        return TestClient(app)

    def test_api_behavior(self, client, test_db):
        # Generate some events
        ev1 = make_event("api1", 60.0, "api_user")
        save_events([ev1], db_path=test_db)
        
        # Correlate
        resp = client.post("/alerts/correlate", json={"event_ids": ["api1"]})
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"
        assert data["total_count"] == 1
        alert_id = data["alerts"][0]["alert_id"]
        
        # Get Alert
        resp = client.get(f"/alerts/{alert_id}")
        assert resp.status_code == 200
        assert resp.json()["alert"]["alert_id"] == alert_id
        
        # Update status
        resp = client.patch(f"/alerts/{alert_id}/status", json={"status": "INVESTIGATING"})
        assert resp.status_code == 200
        assert resp.json()["alert"]["status"] == "INVESTIGATING"
        
        # Get List
        resp = client.get("/alerts?status=INVESTIGATING")
        assert resp.status_code == 200
        assert resp.json()["total_count"] == 1
        
        # Stats
        resp = client.get("/alerts/stats")
        assert resp.status_code == 200
        assert resp.json()["by_status"]["INVESTIGATING"] == 1
        
        # Not found
        resp = client.get("/alerts/nonexistent")
        assert resp.status_code == 404
