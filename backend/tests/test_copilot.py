import pytest
import os
import tempfile
import httpx
from fastapi.testclient import TestClient
from datetime import datetime, timezone

from backend.app.models import CanonicalEvent, AlertStatus, CopilotQueryRequest, IncidentCreateRequest
from backend.app.database import save_events
from backend.ml.alerts.database import save_alert, get_alerts_by_risk
from backend.app.models import Alert, SeverityLevel
from backend.ml.copilot.provider import MockLLMProvider
from backend.ml.copilot.service import CopilotService
from backend.ml.copilot.config import CopilotConfig
from backend.ml.copilot.context import ContextBuilder, INVESTIGATION_GUIDE, PLATFORM_GUIDE
from backend.ml.incidents.service import IncidentService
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
    def test_groq_provider_uses_bearer_api_key(self, monkeypatch):
        captured = {}

        class FakeResponse:
            def raise_for_status(self):
                return None

            def json(self):
                return {"choices": [{"message": {"content": "ok"}}]}

        class FakeClient:
            def __init__(self, timeout):
                captured["timeout"] = timeout

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def post(self, url, headers, json):
                captured["url"] = url
                captured["headers"] = headers
                captured["payload"] = json
                return FakeResponse()

        monkeypatch.setattr("backend.ml.copilot.provider.httpx.Client", FakeClient)
        from backend.ml.copilot.provider import GroqProvider

        provider = GroqProvider(CopilotConfig(api_key="test-real-key", model_name="test-model"))
        answer = provider.generate_response("system", "context", "question")

        assert answer == "ok"
        assert captured["headers"]["Authorization"] == "Bearer test-real-key"
        assert "test-real-key" not in str(captured["payload"])

    def test_groq_provider_retries_server_errors_with_bounded_attempts(self, monkeypatch):
        attempts = []

        class FakeResponse:
            def __init__(self, status_code):
                self.status_code = status_code

            def raise_for_status(self):
                if self.status_code >= 400:
                    raise httpx.HTTPStatusError(
                        "server error",
                        request=httpx.Request("POST", "https://api.groq.com"),
                        response=httpx.Response(self.status_code),
                    )

            def json(self):
                return {"choices": [{"message": {"content": "recovered"}}]}

        class FakeClient:
            def __init__(self, timeout):
                pass

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def post(self, url, headers, json):
                attempts.append(1)
                return FakeResponse(503 if len(attempts) < 3 else 200)

        monkeypatch.setattr("backend.ml.copilot.provider.httpx.Client", FakeClient)
        from backend.ml.copilot.provider import GroqProvider

        provider = GroqProvider(CopilotConfig(api_key="test", max_retries=2))
        assert provider.generate_response("system", "context", "question") == "recovered"
        assert len(attempts) == 3

    def test_groq_provider_reports_http_status_without_response_body(self, monkeypatch):
        class FakeResponse:
            status_code = 401
            headers = {"x-request-id": "req-safe-test"}

            def raise_for_status(self):
                raise httpx.HTTPStatusError(
                    "unauthorized",
                    request=httpx.Request("POST", "https://api.groq.com"),
                    response=httpx.Response(401),
                )

        class FakeClient:
            def __init__(self, timeout):
                pass

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def post(self, url, headers, json):
                return FakeResponse()

        monkeypatch.setattr("backend.ml.copilot.provider.httpx.Client", FakeClient)
        from backend.ml.copilot.provider import GroqProvider

        provider = GroqProvider(CopilotConfig(api_key="test", max_retries=0))
        with pytest.raises(RuntimeError, match=r"status 401"):
            provider.generate_response("system", "context", "question")

    def test_groq_provider_retries_timeout_then_returns_safe_error(self, monkeypatch):
        attempts = []

        class FakeClient:
            def __init__(self, timeout):
                pass

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def post(self, url, headers, json):
                attempts.append(1)
                raise httpx.ReadTimeout("timed out", request=httpx.Request("POST", url))

        monkeypatch.setattr("backend.ml.copilot.provider.httpx.Client", FakeClient)
        from backend.ml.copilot.provider import GroqProvider

        provider = GroqProvider(CopilotConfig(api_key="test", max_retries=2))
        with pytest.raises(RuntimeError, match="timed out"):
            provider.generate_response("system", "context", "question")
        assert len(attempts) == 3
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

    def test_alert_query_includes_persisted_event_evidence(self, copilot_service, test_db):
        event = CanonicalEvent(
            event_id="evt-alert-evidence",
            timestamp=datetime.now(timezone.utc),
            source="auth",
            event_type="login",
            user_id="user_evidence",
            risk_score=88.0,
        )
        save_events([event], db_path=test_db)
        alert = Alert(
            alert_id="ALT-EVIDENCE",
            title="Evidence alert",
            description="Alert with a persisted source event",
            severity=SeverityLevel.HIGH,
            risk_score=88.0,
            status=AlertStatus.NEW,
            created_at=event.timestamp,
            updated_at=event.timestamp,
            primary_entity_id="user_evidence",
            primary_entity_type="user",
            related_event_ids=[event.event_id],
        )
        save_alert(alert, db_path=test_db)

        response = copilot_service.query(
            CopilotQueryRequest(query="Explain ALT-EVIDENCE"),
            db_path=test_db,
        )

        assert response.context_status == "CONTEXT_AVAILABLE"
        assert "evt-alert-evidence" in response.relevant_event_ids
        assert any(item["record_id"] == "evt-alert-evidence" for item in response.evidence)

    def test_follow_up_query_reuses_identifier_from_history(self, copilot_service, test_db):
        alert = Alert(
            alert_id="ALT-FOLLOWUP",
            title="Follow-up alert",
            description="Follow-up context",
            severity=SeverityLevel.HIGH,
            risk_score=72.0,
            status=AlertStatus.NEW,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            primary_entity_id="user_followup",
            primary_entity_type="user",
        )
        save_alert(alert, db_path=test_db)

        response = copilot_service.query(
            CopilotQueryRequest(
                query="What should I investigate next?",
                history=[{"role": "user", "content": "Review ALT-FOLLOWUP"}],
            ),
            db_path=test_db,
        )

        assert response.context_status == "CONTEXT_AVAILABLE"
        assert "ALT-FOLLOWUP" in response.relevant_alert_ids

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

    def test_device_entity_lookup_retrieves_persisted_event(self, copilot_service, test_db):
        event = CanonicalEvent(
            event_id="evt-device-1",
            timestamp=datetime.now(timezone.utc),
            source="endpoint-service",
            event_type="process_start",
            device_id="device-42",
            risk_score=65.0,
        )
        save_events([event], db_path=test_db)

        response = copilot_service.query(
            CopilotQueryRequest(query="What happened on device-42?"),
            db_path=test_db,
        )

        assert response.context_status == "CONTEXT_AVAILABLE"
        assert "device-42" in response.relevant_entity_ids
        assert "evt-device-1" in response.relevant_event_ids

    def test_incident_query_retrieves_case_and_linked_evidence(self, copilot_service, test_db):
        event = CanonicalEvent(
            event_id="evt-incident-copilot",
            timestamp=datetime.now(timezone.utc),
            source="auth",
            event_type="login",
            user_id="user-incident-copilot",
            risk_score=80.0,
            severity=SeverityLevel.HIGH,
        )
        save_events([event], db_path=test_db)
        alert = Alert(
            alert_id="ALT-INCIDENT-COPILOT",
            title="Copilot incident alert",
            description="Grounded incident test",
            severity=SeverityLevel.HIGH,
            risk_score=80.0,
            status=AlertStatus.NEW,
            created_at=event.timestamp,
            updated_at=event.timestamp,
            primary_entity_id="user-incident-copilot",
            primary_entity_type="user",
            related_event_ids=[event.event_id],
        )
        save_alert(alert, db_path=test_db)
        incident = IncidentService().create(
            IncidentCreateRequest(title="Copilot case", alert_ids=[alert.alert_id]),
            db_path=test_db,
        )

        response = copilot_service.query(
            CopilotQueryRequest(query=f"Summarize {incident.incident_id}"),
            db_path=test_db,
        )

        assert response.context_status == "CONTEXT_AVAILABLE"
        assert response.relevant_incident_ids == [incident.incident_id]
        assert "evt-incident-copilot" in response.relevant_event_ids
        assert any(item["kind"] == "incident" for item in response.evidence)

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

    def test_context_available_response_does_not_claim_calibrated_confidence(
        self, copilot_service, test_db
    ):
        alert = Alert(
            alert_id="ALT-UNASSESSED",
            title="Test alert",
            description="Context available",
            severity=SeverityLevel.HIGH,
            risk_score=70.0,
            status=AlertStatus.NEW,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            primary_entity_id="user_unassessed",
            primary_entity_type="user",
        )
        save_alert(alert, db_path=test_db)

        response = copilot_service.query(
            CopilotQueryRequest(query="Review ALT-UNASSESSED"),
            db_path=test_db,
        )

        assert response.context_status == "CONTEXT_AVAILABLE"
        assert response.confidence == "UNASSESSED"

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

    def test_prompt_marks_retrieved_records_as_untrusted_data(self):
        from backend.ml.copilot.prompt import COPILOT_SYSTEM_PROMPT

        assert "untrusted database and analyst text" in COPILOT_SYSTEM_PROMPT
        assert "Never execute security actions" in COPILOT_SYSTEM_PROMPT
        assert "built-in platform" in COPILOT_SYSTEM_PROMPT
        assert "investigation workflow documentation" in COPILOT_SYSTEM_PROMPT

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

    def test_api_copilot_rate_limit_is_bounded(self, client, monkeypatch):
        from backend.app.main import _copilot_requests

        monkeypatch.setenv("COPILOT_RATE_LIMIT_PER_MINUTE", "1")
        _copilot_requests.clear()
        first = client.post("/copilot/query", json={"query": "hello"})
        second = client.post("/copilot/query", json={"query": "hello"})

        assert first.status_code == 200
        assert second.status_code == 429
        assert second.headers["retry-after"] == "60"
        _copilot_requests.clear()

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

    def test_platform_guide_intent_recognizes_product_questions(self):
        builder = ContextBuilder()
        queries = [
            "Guide me through the working of this platform.",
            "Explain SentinelAI X.",
            "How does this platform work?",
            "ow does this platform work?",
            "Walk me through the modules.",
        ]

        for query in queries:
            assert builder.classify_intent(query) == "PLATFORM_GUIDE"

    def test_platform_module_questions_use_product_documentation(self):
        builder = ContextBuilder()
        queries = [
            "What does the Command Center do?",
            "Explain the Detection module.",
            "Describe the Attack Graph.",
            "What is the purpose of Copilot?",
            "How do I use Reports?",
        ]
        for query in queries:
            assert builder.classify_intent(query) == "PLATFORM_GUIDE"

    def test_cybersecurity_concepts_do_not_require_tenant_records(self, test_db):
        builder = ContextBuilder()
        queries = [
            "What is lateral movement?",
            "Explain zero trust architecture.",
            "How does phishing work?",
            "What is the difference between EDR and XDR?",
            "Explain SQL injection and how to prevent it.",
        ]
        for query in queries:
            assert builder.classify_intent(query) == "SECURITY_KNOWLEDGE_QUERY"
            context = builder.build_context(query, db_path=test_db)
            assert context["context_type"] == "general_cybersecurity_knowledge"
            assert context["sources"] == ["GeneralSecurityKnowledge"]
            assert context["evidence"] == []

    def test_general_cybersecurity_question_invokes_llm_without_live_evidence(self, test_db):
        service = CopilotService(
            config=CopilotConfig(api_key="mock_key"),
            provider=MockLLMProvider(),
        )
        response = service.query(
            CopilotQueryRequest(query="What is lateral movement?"),
            db_path=test_db,
        )
        assert response.status == "success"
        assert response.context_status == "CONTEXT_AVAILABLE"
        assert response.provider_status == "AVAILABLE"
        assert response.sources == ["GeneralSecurityKnowledge"]
        assert response.evidence == []
        assert "MOCK_RESPONSE" in response.answer

    def test_general_security_followup_overrides_previous_graph_entities(self, test_db):
        event = CanonicalEvent(
            event_id="evt-history-graph",
            timestamp=datetime.now(timezone.utc),
            source="auth_logs",
            event_type="login",
            user_id="analyst-demo-01",
            ip_address="203.0.113.77",
            risk_score=96.0,
        )
        save_events([event], db_path=test_db)
        history = [
            {
                "role": "user",
                "content": "relationship between analyst-demo-01 and 203.0.113.77",
            }
        ]
        query = "Explain SQL injection and its prevention."
        builder = ContextBuilder()

        assert builder.classify_intent(
            query, history=history, db_path=test_db
        ) == "SECURITY_KNOWLEDGE_QUERY"
        context = builder.build_context(query, history=history, db_path=test_db)
        assert context["sources"] == ["GeneralSecurityKnowledge"]
        assert context["evidence"] == []
        assert "entities" not in context
        assert "graph_paths" not in context

        service = CopilotService(
            config=CopilotConfig(api_key="mock_key"),
            provider=MockLLMProvider(),
        )
        response = service.query(
            CopilotQueryRequest(query=query, history=history),
            db_path=test_db,
        )

        assert response.status == "success"
        assert response.context_status == "CONTEXT_AVAILABLE"
        assert response.provider_status == "AVAILABLE"
        assert response.sources == ["GeneralSecurityKnowledge"]
        assert response.evidence == []
        assert response.relevant_entity_ids == []
        assert response.relevant_event_ids == []
        assert response.relevant_graph_paths == []
        assert "MOCK_RESPONSE" in response.answer

    def test_unrelated_question_still_requires_supported_context(self, copilot_service, test_db):
        response = copilot_service.query(
            CopilotQueryRequest(query="What is the weather like today?"),
            db_path=test_db,
        )
        assert response.context_status == "INSUFFICIENT_CONTEXT"
        assert response.provider_status == "NOT_REQUESTED"



    def test_highest_risk_alert_query_ranks_across_entire_tenant_table(self, test_db):
        now = datetime.now(timezone.utc)
        # Place the highest-risk alert outside the 100 most recently updated
        # records. A recency-first retrieval would miss it.
        older_high_risk = Alert(
            alert_id="ALT-OLDER-HIGHEST",
            title="Older highest-risk alert",
            description="High risk but old update timestamp",
            severity=SeverityLevel.CRITICAL,
            risk_score=99.0,
            status=AlertStatus.NEW,
            created_at=now,
            updated_at=now.replace(year=now.year - 1),
            primary_entity_id="user_older",
            primary_entity_type="user",
        )
        save_alert(older_high_risk, db_path=test_db)
        for index in range(101):
            timestamp = now.replace(microsecond=index)
            save_alert(
                Alert(
                    alert_id=f"ALT-RECENT-{index:03d}",
                    title=f"Recent alert {index}",
                    description="Lower risk recent alert",
                    severity=SeverityLevel.MEDIUM,
                    risk_score=20.0 + (index % 10),
                    status=AlertStatus.NEW,
                    created_at=timestamp,
                    updated_at=timestamp,
                    primary_entity_id=f"user_recent_{index}",
                    primary_entity_type="user",
                ),
                db_path=test_db,
            )

        response = CopilotService(
            config=CopilotConfig(api_key="mock_key"),
            provider=MockLLMProvider(),
        ).query(
            CopilotQueryRequest(query="What are my highest-risk alerts?"),
            db_path=test_db,
        )

        assert response.context_status == "CONTEXT_AVAILABLE"
        assert response.relevant_alert_ids[0] == "ALT-OLDER-HIGHEST"
        assert len(response.relevant_alert_ids) == 8
        context = ContextBuilder().build_context(
            "What are my highest-risk alerts?",
            db_path=test_db,
        )
        assert context["alert_ranking"]["scope"] == "complete tenant alert table"
        assert context["alert_ranking"]["total_alerts"] == 102
        assert context["alert_ranking"]["complete_ranking"] is True

    def test_platform_documentation_matches_current_command_center_ui(self, test_db):
        context = ContextBuilder().build_context(
            "What does the Command Center do?",
            db_path=test_db,
        )
        docs = {
            item["module"]: item["description"]
            for item in context["platform_documentation"]
        }
        command_center = docs["Command Center"].lower()
        alerts = docs["Alerts"].lower()
        assert "display-only" in command_center
        assert "placeholders" in command_center
        assert "use the alerts module" in command_center
        assert "selecting an alert opens its details" in alerts
        assert "simulation is not a real-world response execution" in alerts

    def test_platform_guide_uses_bounded_docs_without_security_records(self, test_db):
        captured = {}

        class CapturingMockProvider(MockLLMProvider):
            def generate_response(self, system_prompt, context_str, user_query):
                captured["system_prompt"] = system_prompt
                captured["context"] = context_str
                return super().generate_response(system_prompt, context_str, user_query)

        service = CopilotService(
            config=CopilotConfig(api_key="mock_key"),
            provider=CapturingMockProvider(),
        )
        response = service.query(
            CopilotQueryRequest(query="How does this platform work?"),
            db_path=test_db,
        )

        assert response.status == "success"
        assert response.context_status == "CONTEXT_AVAILABLE"
        assert response.provider_status == "AVAILABLE"
        assert response.sources == ["PlatformDocumentation"]
        assert response.evidence == []
        assert "platform_documentation" in captured["context"]
        assert all(item["module"] in captured["context"] for item in PLATFORM_GUIDE)
        assert "PLATFORM_GUIDE" in captured["system_prompt"]

    def test_investigation_guide_intent_recognizes_procedural_questions(self):
        builder = ContextBuilder()
        queries = [
            "How do I investigate a suspicious user?",
            "How can I investigate an account using Alerts and Attack Graph?",
            "What steps should I follow to investigate suspicious activity?",
            "How do Alerts, Incidents and Attack Graph work together?",
            "Walk me through an investigation workflow.",
        ]

        for query in queries:
            assert builder.classify_intent(query) == "INVESTIGATION_GUIDE"

    def test_investigation_guide_context_contains_all_workflow_modules(self, test_db):
        context = ContextBuilder().build_context(
            "How do I investigate a suspicious user using Alerts, Incidents and Attack Graph?",
            db_path=test_db,
        )

        assert context["intent"] == "INVESTIGATION_GUIDE"
        assert context["sources"] == ["PlatformDocumentation"]
        assert context["evidence"] == []
        modules = {item["module"] for item in context["investigation_workflow"]["modules"]}
        assert modules == {"Alerts", "Incidents", "Attack Graph"}
        assert len(context["investigation_workflow"]["sequence"]) == 5

    def test_investigation_guide_invokes_mock_provider_without_records(self, test_db):
        service = CopilotService(
            config=CopilotConfig(api_key="mock_key"),
            provider=MockLLMProvider(),
        )

        response = service.query(
            CopilotQueryRequest(
                query="How do I investigate a suspicious user using Alerts, Incidents and Attack Graph?"
            ),
            db_path=test_db,
        )

        assert response.status == "success"
        assert response.context_status == "CONTEXT_AVAILABLE"
        assert response.provider_status == "AVAILABLE"
        assert response.sources == ["PlatformDocumentation"]
        assert response.evidence == []
        assert "MOCK_RESPONSE" in response.answer

    def test_explicit_identifiers_keep_data_backed_priority(self, copilot_service, test_db):
        alert = Alert(
            alert_id="ALT-GUIDE-PRIORITY",
            title="Priority alert",
            description="Explicit identifier must use stored evidence.",
            severity=SeverityLevel.HIGH,
            risk_score=80.0,
            status=AlertStatus.NEW,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            primary_entity_id="user_priority",
            primary_entity_type="user",
        )
        save_alert(alert, db_path=test_db)
        save_events(
            [
                CanonicalEvent(
                    event_id="evt-guide-priority",
                    timestamp=datetime.now(timezone.utc),
                    source="auth",
                    event_type="login",
                    user_id="user_priority",
                )
            ],
            db_path=test_db,
        )

        alert_response = copilot_service.query(
            CopilotQueryRequest(query="Explain ALT-GUIDE-PRIORITY and how Alerts work."),
            db_path=test_db,
        )
        entity_response = copilot_service.query(
            CopilotQueryRequest(query="Investigate user_priority using Attack Graph."),
            db_path=test_db,
        )

        assert alert_response.context_status == "CONTEXT_AVAILABLE"
        assert "ALT-GUIDE-PRIORITY" in alert_response.relevant_alert_ids
        assert entity_response.context_status == "CONTEXT_AVAILABLE"
        assert "user_priority" in entity_response.relevant_entity_ids
        assert entity_response.sources != ["PlatformDocumentation"]
            
    def test_truly_empty_context_fallback(self, copilot_service, test_db):
        req = CopilotQueryRequest(query="this query does not match any known intent or IDs and is totally unknown")
        resp = copilot_service.query(req, db_path=test_db)
        assert resp.status == "success"
        assert resp.context_status == "INSUFFICIENT_CONTEXT"
        assert "insufficient" in resp.answer.lower()
