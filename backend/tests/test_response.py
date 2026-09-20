import pytest
import os
import tempfile
from fastapi.testclient import TestClient
from datetime import datetime, timezone

from backend.app.models import (
    CanonicalEvent, AlertStatus, Alert, SeverityLevel,
    ActionType, ActionStatus, ResponseStatusUpdateRequest
)
from backend.app.database import save_events
from backend.ml.alerts.database import save_alert
from backend.ml.response.service import ResponseService
from backend.ml.response.database import get_response_actions, get_audit_logs_for_action
from backend.app.main import app

@pytest.fixture
def test_db():
    fd, path = tempfile.mkstemp()
    os.close(fd)
    yield path
    if os.path.exists(path):
        os.remove(path)

@pytest.fixture
def response_service():
    return ResponseService()

def create_mock_alert(alert_id, entity_id, entity_type, severity, risk, db_path, behavioral_summary=""):
    alert = Alert(
        alert_id=alert_id,
        title="Test Alert",
        description="Testing",
        severity=severity,
        risk_score=risk,
        status=AlertStatus.NEW,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
        primary_entity_id=entity_id,
        primary_entity_type=entity_type,
        related_event_ids=[],
        behavioral_summary=behavioral_summary
    )
    save_alert(alert, db_path=db_path)
    return alert

class TestResponseEngine:
    def test_ip_block_recommendation(self, response_service, test_db):
        create_mock_alert("ALT-IP", "10.0.0.1", "ip_address", SeverityLevel.CRITICAL, 95.0, test_db)
        actions = response_service.recommend_actions("ALT-IP", db_path=test_db)
        
        assert len(actions) >= 1
        types = [a.action_type for a in actions]
        assert ActionType.BLOCK_IP in types
        assert ActionType.ESCALATE_ALERT in types # General fallback
        
        # Test audit log created
        action = actions[0]
        logs = get_audit_logs_for_action(action.action_id, test_db)
        assert len(logs) == 1
        assert logs[0].new_status == ActionStatus.RECOMMENDED

    def test_account_disable_recommendation(self, response_service, test_db):
        create_mock_alert("ALT-ACC", "acc_123", "account", SeverityLevel.CRITICAL, 95.0, test_db)
        actions = response_service.recommend_actions("ALT-ACC", db_path=test_db)
        
        types = [a.action_type for a in actions]
        assert ActionType.DISABLE_ACCOUNT in types

    def test_device_isolate_recommendation(self, response_service, test_db):
        create_mock_alert("ALT-DEV", "dev_456", "device", SeverityLevel.HIGH, 80.0, test_db)
        actions = response_service.recommend_actions("ALT-DEV", db_path=test_db)
        
        types = [a.action_type for a in actions]
        assert ActionType.ISOLATE_DEVICE in types

    def test_session_terminate_recommendation_from_behavior(self, response_service, test_db):
        create_mock_alert("ALT-SESS", "user_auth", "user", SeverityLevel.HIGH, 80.0, test_db, behavioral_summary="HIGH_DEVIATION observed")
        actions = response_service.recommend_actions("ALT-SESS", db_path=test_db)
        
        types = [a.action_type for a in actions]
        assert ActionType.TERMINATE_SESSION in types

    def test_unsupported_target_returns_default_escalation(self, response_service, test_db):
        # A CRITICAL alert with an unknown entity type should still get ESCALATE_ALERT
        create_mock_alert("ALT-UNK", "unk_789", "unknown", SeverityLevel.CRITICAL, 90.0, test_db)
        actions = response_service.recommend_actions("ALT-UNK", db_path=test_db)
        
        types = [a.action_type for a in actions]
        assert ActionType.ESCALATE_ALERT in types
        assert len(actions) == 1

    def test_duplicate_recommendation_prevention(self, response_service, test_db):
        create_mock_alert("ALT-DUP", "acc_dup", "account", SeverityLevel.CRITICAL, 95.0, test_db)
        
        # First recommendation
        actions1 = response_service.recommend_actions("ALT-DUP", db_path=test_db)
        count1 = len(actions1)
        assert count1 > 0
        
        # Second recommendation shouldn't create duplicates
        actions2 = response_service.recommend_actions("ALT-DUP", db_path=test_db)
        assert len(actions2) == 0
        
        all_actions = response_service.get_all_actions(alert_id="ALT-DUP", db_path=test_db)
        assert len(all_actions) == count1

    def test_nonexistent_alert_returns_empty(self, response_service, test_db):
        actions = response_service.recommend_actions("ALT-GHOST", db_path=test_db)
        assert len(actions) == 0

    def test_status_transitions_and_rejection(self, response_service, test_db):
        create_mock_alert("ALT-TRANS", "user_trans", "user", SeverityLevel.CRITICAL, 95.0, test_db)
        actions = response_service.recommend_actions("ALT-TRANS", db_path=test_db)
        action_id = actions[0].action_id
        
        # Update to REJECTED
        updated = response_service.update_action_status(action_id, ActionStatus.REJECTED, "False positive", db_path=test_db)
        assert updated.status == ActionStatus.REJECTED
        
        # Audit log verification
        logs = get_audit_logs_for_action(action_id, test_db)
        assert len(logs) == 2
        assert logs[-1].new_status == ActionStatus.REJECTED
        assert logs[-1].prev_status == ActionStatus.RECOMMENDED

    def test_simulation_workflow_requires_approval(self, response_service, test_db):
        create_mock_alert("ALT-SIM", "ip_sim", "ip_address", SeverityLevel.CRITICAL, 99.0, test_db)
        actions = response_service.recommend_actions("ALT-SIM", db_path=test_db)
        action_id = actions[0].action_id
        
        # Simulating before approval should fail
        with pytest.raises(ValueError, match="requires explicit approval"):
            response_service.simulate_action(action_id, db_path=test_db)
            
        # Approve
        response_service.update_action_status(action_id, ActionStatus.APPROVED, "Approved by Analyst", db_path=test_db)
        
        # Simulate now succeeds
        detail = response_service.simulate_action(action_id, db_path=test_db)
        assert detail.action.status == ActionStatus.SIMULATED
        assert detail.action.simulated is True
        
        # Safety Check confirmation: No actual external call happens in simulate_action, just DB state changes.
        logs = detail.audit_trail
        assert logs[-1].new_status == ActionStatus.SIMULATED

class TestResponseAPI:
    @pytest.fixture
    def client(self, response_service, test_db, monkeypatch):
        monkeypatch.setattr("backend.app.database.DEFAULT_DB_PATH", test_db)
        monkeypatch.setattr("backend.app.main.DEFAULT_DB_PATH", test_db)
        monkeypatch.setattr("backend.app.main.default_response_service", response_service)
        return TestClient(app)

    def test_recommend_and_simulate_api_flow(self, client, test_db):
        create_mock_alert("ALT-API", "user_api", "user", SeverityLevel.CRITICAL, 99.0, test_db)
        
        # Recommend
        resp = client.post("/response/recommend/ALT-API")
        assert resp.status_code == 200
        actions = resp.json()
        assert len(actions) > 0
        action_id = actions[0]["action_id"]
        
        # Check details
        resp = client.get(f"/response/actions/{action_id}")
        assert resp.status_code == 200
        detail = resp.json()
        assert detail["action"]["action_id"] == action_id
        assert len(detail["audit_trail"]) == 1
        
        # Approve via PATCH
        patch_payload = {"status": "APPROVED", "reason": "Looks bad"}
        resp = client.patch(f"/response/actions/{action_id}/status", json=patch_payload)
        assert resp.status_code == 200
        assert resp.json()["status"] == "APPROVED"
        
        # Simulate
        resp = client.post(f"/response/simulate/{action_id}")
        assert resp.status_code == 200
        sim_detail = resp.json()
        assert sim_detail["action"]["status"] == "SIMULATED"
        
    def test_api_invalid_simulation_fails(self, client, test_db):
        create_mock_alert("ALT-FAIL", "user_fail", "user", SeverityLevel.CRITICAL, 99.0, test_db)
        resp = client.post("/response/recommend/ALT-FAIL")
        action_id = resp.json()[0]["action_id"]
        
        # Directly simulating without approval (for strict actions) -> 400 Bad Request
        resp = client.post(f"/response/simulate/{action_id}")
        assert resp.status_code == 400
        assert "explicit approval" in resp.json()["detail"]
