import pytest
import os
import tempfile
from fastapi.testclient import TestClient
from datetime import datetime, timezone

from backend.app.models import CanonicalEvent, AlertStatus, CopilotQueryRequest
from backend.app.database import save_events
from backend.ml.alerts.database import save_alert
from backend.app.models import Alert, SeverityLevel
from backend.ml.copilot.provider import MockLLMProvider
from backend.ml.copilot.service import CopilotService
from backend.ml.copilot.config import CopilotConfig
from backend.app.main import app

@pytest.fixture
def test_db():
    fd, path = tempfile.mkstemp()
    os.close(fd)
    yield path
    if os.path.exists(path):
        os.remove(path)

@pytest.fixture
def copilot_service():
    config = CopilotConfig(api_key="mock_key")
    provider = MockLLMProvider()
    return CopilotService(config=config, provider=provider)

class TestCopilotContextAndGrounding:
    def test_alert_based_query_retrieves_alert_context(self, copilot_service, test_db):
        # Create an alert
        alert = Alert(
            alert_id="ALT-12345",
            title="Test Alert",
            description="Testing context",
            severity=SeverityLevel.CRITICAL,
            risk_score=95.0,
            status=AlertStatus.NEW,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            primary_entity_id="user_mock",
            primary_entity_type="user",
            related_event_ids=["evt-1"]
        )
        save_alert(alert, db_path=test_db)
        
        req = CopilotQueryRequest(query="Tell me about ALT-12345")
        resp = copilot_service.query(req, db_path=test_db)
        
        assert resp.status == "success"
        assert "ALT-12345" in resp.relevant_alert_ids
        assert "Alert:ALT-12345" in resp.sources
        assert "MOCK_RESPONSE" in resp.answer

    def test_entity_based_query_retrieves_entity_context(self, copilot_service, test_db):
        # Event for user_123
        ev = CanonicalEvent(
            event_id="evt-u1", timestamp=datetime.now(timezone.utc),
            source="auth", event_type="login", user_id="user_123", risk_score=50.0
        )
        save_events([ev], db_path=test_db)
        
        req = CopilotQueryRequest(query="Why is user_123 risky?")
        resp = copilot_service.query(req, db_path=test_db)
        
        assert resp.status == "success"
        assert "user_123" in resp.relevant_entity_ids
        assert "RiskAssessment:user_123" in resp.sources

    def test_event_and_explainability_context(self, copilot_service, test_db):
        ev = CanonicalEvent(
            event_id="evt-explain1", timestamp=datetime.now(timezone.utc),
            source="auth", event_type="login", user_id="user_explain", risk_score=50.0
        )
        save_events([ev], db_path=test_db)
        
        req = CopilotQueryRequest(query="Explain evt-explain1")
        resp = copilot_service.query(req, db_path=test_db)
        
        assert resp.status == "success"
        assert "evt-explain1" in resp.relevant_event_ids
        # It tries to fetch explainability, which might return missing model, but event is still retrieved
        assert "Event:evt-explain1" in resp.sources

    def test_graph_based_query_retrieves_paths(self, copilot_service, test_db):
        ev1 = CanonicalEvent(
            event_id="evt-g1", timestamp=datetime.now(timezone.utc),
            source="auth", event_type="login", user_id="user_123", risk_score=50.0
        )
        ev2 = CanonicalEvent(
            event_id="evt-g2", timestamp=datetime.now(timezone.utc),
            source="auth", event_type="login", user_id=None, ip_address="192.168.1.1", risk_score=50.0
        )
        save_events([ev1, ev2], db_path=test_db)
        # When two entities are mentioned, it attempts to find a path
        req = CopilotQueryRequest(query="Is there a connection between user_123 and 192.168.1.1?")
        resp = copilot_service.query(req, db_path=test_db)
        
        # It will extract both entities
        assert "user_123" in resp.relevant_entity_ids
        assert len(resp.relevant_graph_paths) == 1
        
    def test_empty_context_triggers_insufficient_data_guardrail(self, copilot_service, test_db):
        req = CopilotQueryRequest(query="What is the weather like today?")
        resp = copilot_service.query(req, db_path=test_db)
        
        assert resp.status == "success"
        assert "insufficient" in resp.answer.lower()
        assert resp.confidence == "LOW"
        assert len(resp.sources) == 0

    def test_missing_entity_or_alert_returns_gracefully(self, copilot_service, test_db):
        req = CopilotQueryRequest(query="Tell me about ALT-99999 and user_999")
        resp = copilot_service.query(req, db_path=test_db)
        
        assert resp.status == "success"
        assert "insufficient" in resp.answer.lower()
        assert resp.confidence == "LOW"

    def test_structured_response_validation(self, copilot_service, test_db):
        alert = Alert(
            alert_id="ALT-STRUCT",
            title="Test",
            description="Testing context",
            severity=SeverityLevel.CRITICAL,
            risk_score=95.0,
            status=AlertStatus.NEW,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            primary_entity_id="user_struct",
            primary_entity_type="user",
            related_event_ids=[]
        )
        save_alert(alert, db_path=test_db)
        
        req = CopilotQueryRequest(query="Check ALT-STRUCT")
        resp = copilot_service.query(req, db_path=test_db)
        
        assert resp.status == "success"
        assert isinstance(resp.relevant_alert_ids, list)
        assert isinstance(resp.sources, list)
        assert isinstance(resp.recommendations, list)

    def test_missing_api_key(self, test_db):
        from backend.ml.copilot.provider import GroqProvider
        config = CopilotConfig(api_key="")
        provider = GroqProvider(config=config)
        service = CopilotService(config=config, provider=provider)
        
        # Force a match so it doesn't return early empty context
        alert = Alert(
            alert_id="ALT-NOKEY", title="Test", description="Test", severity=SeverityLevel.CRITICAL,
            risk_score=95.0, status=AlertStatus.NEW, created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc), primary_entity_id="user_nokey", primary_entity_type="user"
        )
        save_alert(alert, db_path=test_db)
        
        req = CopilotQueryRequest(query="Check ALT-NOKEY")
        resp = service.query(req, db_path=test_db)
        
        assert resp.status == "error"
        assert "API key is missing" in resp.error_message

    def test_llm_provider_timeout_failure(self, copilot_service, test_db):
        # Force a match so context isn't empty
        alert = Alert(
            alert_id="ALT-TIMEOUT", title="Test", description="Test", severity=SeverityLevel.CRITICAL,
            risk_score=95.0, status=AlertStatus.NEW, created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc), primary_entity_id="user_timeout", primary_entity_type="user"
        )
        save_alert(alert, db_path=test_db)
        
        # Trigger timeout in Mock
        req = CopilotQueryRequest(query="Check ALT-TIMEOUT. trigger timeout")
        resp = copilot_service.query(req, db_path=test_db)
        
        assert resp.status == "error"
        assert "timed out" in resp.error_message

    def test_llm_provider_http_error(self, copilot_service, test_db):
        alert = Alert(
            alert_id="ALT-HTTP", title="Test", description="Test", severity=SeverityLevel.CRITICAL,
            risk_score=95.0, status=AlertStatus.NEW, created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc), primary_entity_id="user_http", primary_entity_type="user"
        )
        save_alert(alert, db_path=test_db)
        
        # Trigger http error in Mock
        req = CopilotQueryRequest(query="Check ALT-HTTP. trigger http error")
        resp = copilot_service.query(req, db_path=test_db)
        
        assert resp.status == "error"
        assert "HTTP error" in resp.error_message

class TestCopilotAPI:
    @pytest.fixture
    def client(self, copilot_service, test_db, monkeypatch):
        monkeypatch.setattr("backend.app.database.DEFAULT_DB_PATH", test_db)
        monkeypatch.setattr("backend.app.main.DEFAULT_DB_PATH", test_db)
        monkeypatch.setattr("backend.app.main.default_copilot_service", copilot_service)
        return TestClient(app)

    def test_api_copilot_query_success(self, client, test_db):
        alert = Alert(
            alert_id="ALT-API1", title="Test", description="Test", severity=SeverityLevel.CRITICAL,
            risk_score=95.0, status=AlertStatus.NEW, created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc), primary_entity_id="user_api1", primary_entity_type="user"
        )
        save_alert(alert, db_path=test_db)
        
        resp = client.post("/copilot/query", json={"query": "What is going on with ALT-API1?"})
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"
        assert "ALT-API1" in data["relevant_alert_ids"]
        assert "MOCK_RESPONSE" in data["answer"]

    def test_api_copilot_malformed_request(self, client):
        resp = client.post("/copilot/query", json={"wrong_field": "test"})
        assert resp.status_code == 422 # Pydantic validation error

    def test_intent_greeting(self, copilot_service, test_db):
        req = CopilotQueryRequest(query="hello")
        resp = copilot_service.query(req, db_path=test_db)
        assert resp.status == "success"
        assert resp.context_status == "NO_SECURITY_QUERY"
        assert "Hello. I’m the SentinelAI X Security Copilot" in resp.answer

    def test_intent_multiple_greetings(self, copilot_service, test_db):
        for greeting in ["hi", "good morning", "hey"]:
            req = CopilotQueryRequest(query=greeting)
            resp = copilot_service.query(req, db_path=test_db)
            assert resp.context_status == "NO_SECURITY_QUERY"

    def test_intent_broad_overview(self, copilot_service, test_db):
        req = CopilotQueryRequest(query="What is happening?")
        resp = copilot_service.query(req, db_path=test_db)
        assert resp.status == "success"
        assert resp.context_status == "CONTEXT_AVAILABLE"
        assert "SystemOverview" in resp.sources

    def test_intent_broad_overview_variations(self, copilot_service, test_db):
        for phrase in ["What's going on?", "Show me the current threats"]:
            req = CopilotQueryRequest(query=phrase)
            resp = copilot_service.query(req, db_path=test_db)
            assert resp.context_status == "CONTEXT_AVAILABLE"
            
    def test_truly_empty_context_fallback(self, copilot_service, test_db):
        req = CopilotQueryRequest(query="this query does not match any known intent or IDs and is totally unknown")
        resp = copilot_service.query(req, db_path=test_db)
        assert resp.status == "success"
        assert resp.context_status == "INSUFFICIENT_CONTEXT"
        assert "insufficient" in resp.answer.lower()

