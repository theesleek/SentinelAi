import pytest
from datetime import datetime, timezone
import numpy as np

from backend.app.models import CanonicalEvent, SeverityLevel, EventStatus
from backend.ml.service import DetectionService
from backend.ml.anomaly_detector import IsolationForestAnomalyDetector
from backend.ml.supervised_classifier import SupervisedThreatClassifier
from backend.ml.explain.service import ExplainService
from backend.ml.explain.explainer import ExplainerException
from backend.app.models import ExplainRequest

def make_event(event_id, **kwargs):
    defaults = dict(
        event_id=event_id,
        timestamp=datetime.now(timezone.utc),
        source="auth",
        event_type="login",
        severity=SeverityLevel.LOW,
        status=EventStatus.NEW
    )
    defaults.update(kwargs)
    return CanonicalEvent(**defaults)

@pytest.fixture
def mock_db(monkeypatch):
    events = {
        "ev1": make_event("ev1", amount=500.0, action="FAIL"),
        "ev2": make_event("ev2", amount=10.0, action="SUCCESS")
    }
    def mock_get(eid, db_path=None):
        return events.get(eid)
    monkeypatch.setattr("backend.ml.explain.service.get_event_by_id", mock_get)
    return events

@pytest.fixture
def detection_service():
    ds = DetectionService(auto_load_defaults=False)
    
    # Train IF
    iso = IsolationForestAnomalyDetector(name="test_iso", random_state=42)
    train_events = [make_event(f"t{i}", amount=float(i)) for i in range(20)]
    iso.fit(train_events)
    ds.register_model("test_iso", iso, set_default=True)
    
    # Train RF
    rf = SupervisedThreatClassifier(name="test_rf", random_state=42)
    # y = 1 for amount > 10
    y = [1 if e.amount > 10 else 0 for e in train_events]
    rf.fit(train_events, y)
    ds.register_model("test_rf", rf)
    
    return ds

@pytest.fixture
def explain_service(detection_service):
    return ExplainService(detection_service=detection_service)


class TestExplainService:

    def test_explain_isolation_forest_success(self, explain_service, mock_db):
        req = ExplainRequest(event_id="ev1", model_name="test_iso")
        resp = explain_service.explain(req)
        
        assert resp.status == "success"
        assert resp.event_id == "ev1"
        assert resp.model_name == "test_iso"
        assert len(resp.features) > 0
        assert len(resp.feature_contributions) > 0
        assert "amount" in resp.features
        
        # Absolute sorting check
        contribs = resp.feature_contributions
        assert abs(contribs[0].contribution) >= abs(contribs[-1].contribution)

    def test_explain_random_forest_success(self, explain_service, mock_db):
        req = ExplainRequest(event_id="ev1", model_name="test_rf")
        resp = explain_service.explain(req)
        
        assert resp.status == "success"
        assert resp.event_id == "ev1"
        assert resp.model_name == "test_rf"
        assert len(resp.features) > 0
        assert len(resp.feature_contributions) > 0

    def test_explain_event_not_found(self, explain_service, mock_db):
        req = ExplainRequest(event_id="missing_event")
        resp = explain_service.explain(req)
        assert resp.status == "error"
        assert "not found" in resp.message

    def test_explain_model_not_found(self, explain_service, mock_db):
        req = ExplainRequest(event_id="ev1", model_name="missing_model")
        resp = explain_service.explain(req)
        assert resp.status == "error"
        assert "not registered" in resp.message

    def test_explain_unfitted_model(self, explain_service, mock_db):
        ds = explain_service.detection_service
        ds.register_model("unfitted_rf", SupervisedThreatClassifier(name="unfitted_rf"))
        req = ExplainRequest(event_id="ev1", model_name="unfitted_rf")
        resp = explain_service.explain(req)
        assert resp.status == "error"
        assert "not fitted" in resp.message

    def test_top_factors_and_summary(self, explain_service, mock_db):
        req = ExplainRequest(event_id="ev1", model_name="test_rf")
        resp = explain_service.explain(req)
        
        assert resp.status == "success"
        
        # ev1 has amount 500, which we trained to be anomaly.
        # So we should have top positive factors driving anomaly.
        assert len(resp.top_positive_factors) > 0
        
        # Check summary wording
        assert "strongest contributing factors driving the" in resp.explanation_summary
        
        # ev2 has amount 10, should be normal.
        req2 = ExplainRequest(event_id="ev2", model_name="test_rf")
        resp2 = explain_service.explain(req2)
        assert resp2.status == "success"


class TestExplainAPI:
    def test_api_explain_endpoint(self, client, monkeypatch, mock_db, explain_service):
        monkeypatch.setattr("backend.app.main.default_explain_service", explain_service)
        
        resp = client.post("/explain", json={"event_id": "ev1", "model_name": "test_iso"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"
        assert data["event_id"] == "ev1"
        assert data["model_name"] == "test_iso"
        assert "feature_contributions" in data
        assert "top_positive_factors" in data
        assert "top_negative_factors" in data
        assert "explanation_summary" in data
        assert "disclaimer" in data
