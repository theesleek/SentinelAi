import asyncio
import io
import json
import logging
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from backend.app import auth as auth_module
from backend.app.auth import get_current_user
from backend.app.main import app, _validate_production_origins


ALL_PERMISSIONS = [
    "ingest:write",
    "events:read",
    "detection:run",
    "detection:read",
    "cicids2017:predict",
    "analytics:run",
    "analytics:read",
    "risk:run",
    "graph:write",
    "graph:read",
    "explain:read",
    "alerts:read",
    "alerts:manage",
    "incidents:read",
    "incidents:write",
    "copilot:query",
    "response:manage",
    "response:read",
    "reports:write",
    "reports:read",
]

PROTECTED_REQUESTS = [
    ("GET", "/events?limit=10", None),
    ("GET", "/pilot/postgres/events?limit=10", None),
    ("GET", "/detect/models", None),
    ("GET", "/behavior/profiles", None),
    ("GET", "/risk/entity/test_entity", None),
    ("GET", "/graph/entity/test_entity", None),
    ("GET", "/graph/neighborhood/test_entity", None),
    ("GET", "/graph/path", {"params": {"source": "a", "target": "b"}}),
    ("GET", "/graph/centrality/test_entity", None),
    ("GET", "/graph/summary", None),
    ("POST", "/detect", {"json": {"limit": 10}}),
    ("POST", "/behavior/analyze", {"json": {"limit": 10}}),
    ("POST", "/risk/assess", {"json": {"event_ids": []}}),
    ("POST", "/graph/update", {"json": {"rebuild": False, "limit": 10}}),
    ("POST", "/explain", {"json": {"event_id": "evt-missing"}}),
    ("GET", "/alerts", None),
    ("GET", "/alerts/stats", None),
    ("GET", "/alerts/ALT-MISSING", None),
    ("POST", "/alerts/correlate", {"json": {"limit": 10}}),
    ("PATCH", "/alerts/ALT-MISSING/status", {"json": {"status": "INVESTIGATING"}}),
    ("GET", "/incidents", None),
    ("GET", "/incidents/INC-MISSING", None),
    ("GET", "/incidents/INC-MISSING/audit", None),
    ("POST", "/incidents", {"json": {"title": "Test", "event_ids": ["evt-missing"]}}),
    ("PATCH", "/incidents/INC-MISSING", {"json": {"status": "INVESTIGATING"}}),
    ("POST", "/incidents/INC-MISSING/evidence", {"json": {"evidence_type": "NOTE", "record_id": "note-1"}}),
    ("POST", "/incidents/INC-MISSING/timeline", {"json": {"event_type": "NOTE", "description": "test"}}),
    ("POST", "/copilot/query", {"json": {"query": "hello"}}),
    ("POST", "/response/recommend/ALT-MISSING", None),
    ("GET", "/response/actions", None),
    ("GET", "/response/actions/ACT-MISSING", None),
    ("PATCH", "/response/actions/ACT-MISSING/status", {"json": {"status": "APPROVED", "reason": "test"}}),
    ("POST", "/response/simulate/ACT-MISSING", None),
    ("POST", "/reports/generate/ALT-MISSING", None),
    ("POST", "/reports/generate/incident/INC-MISSING", None),
    ("GET", "/reports", None),
    ("GET", "/reports/REP-MISSING", None),
    ("GET", "/reports/REP-MISSING/download", None),
    ("POST", "/cicids2017/predict", {"json": {"rows": [{"feature": 1.0}]}}),
]

TEST_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class StaticSigningKey:
    def __init__(self, key):
        self.key = key


class StaticJwksClient:
    def __init__(self, public_key):
        self.public_key = public_key

    def get_signing_key_from_jwt(self, _token):
        return StaticSigningKey(self.public_key)


@pytest.fixture
def auth_client(monkeypatch, tmp_path):
    domain = "sentinelai-test.us.auth0.com"
    audience = "https://api.sentinelai.test"
    private_key = TEST_PRIVATE_KEY
    app.dependency_overrides.pop(get_current_user, None)
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("AUTH0_DOMAIN", domain)
    monkeypatch.setenv("AUTH0_AUDIENCE", audience)
    monkeypatch.setenv("SENTINEL_OPERATOR_SUBJECT", "auth0|test-user")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sentinelai-test.example")
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "auth-test.db"))
    monkeypatch.setattr(
        auth_module,
        "get_jwks_client",
        lambda _issuer: StaticJwksClient(private_key.public_key()),
    )

    def token(permissions=None, **overrides):
        now = int(time.time())
        claims = {
            "iss": f"https://{domain}/",
            "aud": audience,
            "sub": "auth0|test-user",
            "iat": now,
            "exp": now + 300,
            "permissions": permissions if permissions is not None else ALL_PERMISSIONS,
        }
        claims.update(overrides)
        return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-key"})

    with TestClient(app) as client:
        yield client, token

    app.dependency_overrides.clear()


@pytest.mark.parametrize("method,path,kwargs", PROTECTED_REQUESTS)
def test_protected_endpoint_rejects_anonymous_requests(
    auth_client, method, path, kwargs
):
    client, _ = auth_client
    response = client.request(method, path, **(kwargs or {}))
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("method,path,kwargs", PROTECTED_REQUESTS)
def test_protected_endpoint_accepts_valid_user_access_token(
    auth_client, method, path, kwargs
):
    client, token = auth_client
    response = client.request(
        method,
        path,
        headers={"Authorization": f"Bearer {token()}"},
        **(kwargs or {}),
    )
    assert response.status_code != 401


def test_auth0_permission_is_required_for_write_access(auth_client):
    client, token = auth_client
    payload = {
        "file": (
            "auth.csv",
            io.BytesIO(b"timestamp,user_id,action\n2026-01-01T00:00:00Z,user_1,SUCCESS\n"),
            "text/csv",
        )
    }

    response = client.post(
        "/ingest",
        files=payload,
        headers={"Authorization": f"Bearer {token(['events:read'])}"},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Insufficient permissions."}


def test_single_operator_scope_rejects_a_different_subject(auth_client):
    client, token = auth_client
    response = client.get(
        "/events",
        headers={"Authorization": f"Bearer {token(sub='auth0|different-user')}"},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "User is not authorized for this deployment."}


def test_non_development_startup_requires_single_operator_scope(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("AUTH0_DOMAIN", "sentinelai-test.us.auth0.com")
    monkeypatch.setenv("AUTH0_AUDIENCE", "https://api.sentinelai.test")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sentinelai-test.example")
    monkeypatch.delenv("SENTINEL_OPERATOR_SUBJECT", raising=False)
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "operator-scope.db"))

    with pytest.raises(RuntimeError, match="SENTINEL_OPERATOR_SUBJECT"):
        with TestClient(app):
            pass


def test_tenant_mode_startup_does_not_require_operator_subject(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("SENTINEL_DATA_ISOLATION_MODE", "tenant")
    monkeypatch.setenv("AUTH0_DOMAIN", "sentinelai-test.us.auth0.com")
    monkeypatch.setenv("AUTH0_AUDIENCE", "https://api.sentinelai.test")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sentinelai-test.example")
    monkeypatch.delenv("SENTINEL_OPERATOR_SUBJECT", raising=False)
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "tenant-startup.db"))
    rebuild_calls = []
    monkeypatch.setattr(
        "backend.app.main.default_graph_service.rebuild_from_db",
        lambda **kwargs: rebuild_calls.append(kwargs),
    )

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
    assert rebuild_calls == []


@pytest.mark.parametrize(
    "claims",
    [
        {"aud": "https://wrong-audience.test"},
        {"iss": "https://attacker.example/"},
        {"exp": int(time.time()) - 1},
    ],
)
def test_auth0_rejects_invalid_access_token_claims(auth_client, claims):
    client, token = auth_client
    response = client.get(
        "/events",
        headers={"Authorization": f"Bearer {token(**claims)}"},
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid access token."}


def test_auth0_rejects_invalid_bearer_tokens(auth_client):
    client, _ = auth_client
    response = client.get(
        "/events",
        headers={"Authorization": "Bearer not-a-jwt"},
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid access token."}


def test_auth0_rejects_access_token_with_invalid_signature(auth_client):
    client, token = auth_client
    valid_claims = jwt.decode(
        token(permissions=["events:read"]),
        options={"verify_signature": False},
    )
    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged_token = jwt.encode(valid_claims, wrong_key, algorithm="RS256")

    response = client.get(
        "/events",
        headers={"Authorization": f"Bearer {forged_token}"},
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid access token."}


@pytest.mark.parametrize("environment", ["production", "staging"])
def test_missing_auth0_configuration_fails_non_development_startup(
    monkeypatch, tmp_path, environment
):
    monkeypatch.setenv("SENTINEL_ENV", environment)
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sentinelai-test.example")
    monkeypatch.delenv("AUTH0_DOMAIN", raising=False)
    monkeypatch.delenv("AUTH0_AUDIENCE", raising=False)
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "startup.db"))

    with pytest.raises(RuntimeError, match="Authentication is not configured"):
        with TestClient(app):
            pass


@pytest.mark.parametrize(
    "domain,audience",
    [
        ("http://sentinelai-test.us.auth0.com", "https://api.sentinelai.test"),
        ("sentinelai-test.us.auth0.com/path", "https://api.sentinelai.test"),
        ("sentinelai-test.us.auth0.com:invalid", "https://api.sentinelai.test"),
        ("https://[invalid", "https://api.sentinelai.test"),
        ("sentinelai-test.us.auth0.com", "https://api.sentinelai.test extra"),
    ],
)
def test_invalid_auth0_configuration_fails_startup(
    monkeypatch, tmp_path, domain, audience
):
    monkeypatch.setenv("SENTINEL_ENV", "production")
    monkeypatch.setenv("AUTH0_DOMAIN", domain)
    monkeypatch.setenv("AUTH0_AUDIENCE", audience)
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sentinelai-test.example")
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "invalid-auth-startup.db"))

    with pytest.raises(RuntimeError, match="Authentication configuration is invalid"):
        with TestClient(app):
            pass


def test_production_startup_succeeds_with_auth0_and_exact_https_origin(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("SENTINEL_ENV", "production")
    monkeypatch.setenv("AUTH0_DOMAIN", "sentinelai-test.us.auth0.com")
    monkeypatch.setenv("AUTH0_AUDIENCE", "https://api.sentinelai.test")
    monkeypatch.setenv("SENTINEL_OPERATOR_SUBJECT", "auth0|test-user")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sentinelai-test.example")
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "production-startup.db"))

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200


@pytest.mark.parametrize(
    "origins",
    [
        "",
        "*",
        "https://sentinelai-test.example, *",
        "http://sentinelai-test.example",
        "https://sentinelai-test.example/path",
        "https://sentinelai-test.example/",
        "https://sentinelai-test.example:invalid",
        "https://[invalid",
    ],
)
def test_production_cors_requires_exact_https_origins(monkeypatch, origins):
    monkeypatch.setenv("ALLOWED_ORIGINS", origins)

    with pytest.raises(RuntimeError, match="exact HTTPS frontend origin"):
        _validate_production_origins()


def test_health_and_allowlisted_samples_remain_public(auth_client):
    client, _ = auth_client

    health = client.get("/health")
    sample = client.get("/samples/sample_auth_logs.csv")
    disallowed = client.get("/samples/not_a_sample.csv")

    assert health.status_code == 200
    assert sample.status_code == 200
    assert sample.headers["content-type"].startswith("text/csv")
    assert disallowed.status_code == 404


def test_request_body_size_limit_rejects_oversized_requests(
    monkeypatch, auth_client
):
    client, _ = auth_client
    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "1")
    monkeypatch.setenv("MAX_REQUEST_SIZE_MB", "2")

    response = client.post(
        "/detect",
        content=b"x" * (2 * 1024 * 1024 + 1),
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json() == {
        "detail": "Request body exceeds the configured size limit."
    }


def test_request_body_size_limit_rejects_oversized_chunked_body(monkeypatch):
    from backend.app.main import MaxRequestBodySizeMiddleware

    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "1")
    monkeypatch.setenv("MAX_REQUEST_SIZE_MB", "2")
    messages = [
        {"type": "http.request", "body": b"x" * (2 * 1024 * 1024), "more_body": True},
        {"type": "http.request", "body": b"x", "more_body": False},
    ]
    sent = []
    app_received = []

    async def receive():
        return messages.pop(0)

    async def send(message):
        sent.append(message)

    async def consuming_app(_scope, app_receive, _send):
        while True:
            message = await app_receive()
            app_received.append(message)
            if message["type"] == "http.disconnect":
                return
            if not message.get("more_body", False):
                return

    middleware = MaxRequestBodySizeMiddleware(consuming_app)
    asyncio.run(
        middleware(
            {"type": "http", "method": "POST", "headers": []},
            receive,
            send,
        )
    )

    assert sent[0]["status"] == 413
    assert sent[1]["body"] == (
        b'{"detail":"Request body exceeds the configured size limit."}'
    )
    assert len(app_received) == 2
    assert app_received[0]["body"] == b"x" * (2 * 1024 * 1024)
    assert app_received[1] == {"type": "http.disconnect"}





def test_request_body_size_limit_rejects_malformed_content_length(monkeypatch):
    from backend.app.main import MaxRequestBodySizeMiddleware

    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "1")
    monkeypatch.setenv("MAX_REQUEST_SIZE_MB", "2")
    sent = []

    async def unexpected_receive():
        pytest.fail("Malformed Content-Length must be rejected before reading.")

    async def send(message):
        sent.append(message)

    async def unexpected_app(_scope, _receive, _send):
        pytest.fail("Malformed Content-Length must not reach the application.")

    middleware = MaxRequestBodySizeMiddleware(unexpected_app)
    asyncio.run(
        middleware(
            {
                "type": "http",
                "method": "POST",
                "headers": [(b"content-length", b"1x")],
            },
            unexpected_receive,
            send,
        )
    )

    assert sent[0]["status"] == 400
    assert json.loads(sent[1]["body"]) == {
        "detail": "Invalid Content-Length header."
    }


def test_request_body_size_limit_rejects_conflicting_content_lengths(monkeypatch):
    from backend.app.main import MaxRequestBodySizeMiddleware

    monkeypatch.setenv("MAX_UPLOAD_SIZE_MB", "1")
    monkeypatch.setenv("MAX_REQUEST_SIZE_MB", "2")
    sent = []

    async def unexpected_receive():
        pytest.fail("Conflicting Content-Length values must be rejected before reading.")

    async def send(message):
        sent.append(message)

    async def unexpected_app(_scope, _receive, _send):
        pytest.fail("Conflicting Content-Length values must not reach the application.")

    middleware = MaxRequestBodySizeMiddleware(unexpected_app)
    asyncio.run(
        middleware(
            {
                "type": "http",
                "method": "POST",
                "headers": [
                    (b"content-length", b"10"),
                    (b"content-length", b"11"),
                ],
            },
            unexpected_receive,
            send,
        )
    )

    assert sent[0]["status"] == 400


def test_security_headers_are_present_on_api_responses(auth_client):
    client, _ = auth_client
    response = client.get("/health")

    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert response.headers["permissions-policy"] == (
        "camera=(), microphone=(), geolocation=()"
    )
    assert response.headers["strict-transport-security"] == "max-age=31536000"


def test_copilot_rate_limiter_removes_expired_subject_entries(monkeypatch):
    from backend.app.main import _copilot_requests, _enforce_copilot_rate_limit

    clock = [100.0]
    monkeypatch.setattr("backend.app.main.time.monotonic", lambda: clock[0])
    monkeypatch.setenv("COPILOT_RATE_LIMIT_PER_MINUTE", "10")
    _copilot_requests.clear()

    _enforce_copilot_rate_limit("expired-subject")
    assert "expired-subject" in _copilot_requests

    clock[0] = 161.0
    _enforce_copilot_rate_limit("active-subject")

    assert "expired-subject" not in _copilot_requests
    assert list(_copilot_requests) == ["active-subject"]
    _copilot_requests.clear()



def test_application_log_formatter_emits_json():
    from backend.app.main import JsonLogFormatter

    record = logging.LogRecord(
        "sentinelai-x",
        logging.INFO,
        __file__,
        1,
        "health check completed",
        (),
        None,
    )

    entry = json.loads(JsonLogFormatter().format(record))

    assert entry["level"] == "INFO"
    assert entry["logger"] == "sentinelai-x"
    assert entry["message"] == "health check completed"
    assert "timestamp" in entry
