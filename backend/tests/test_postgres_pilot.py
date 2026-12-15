from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import os
import time
from uuid import uuid4

import jwt
import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy import event

import backend.app.main as main
import backend.app.postgres_events as postgres_events
from backend.app.auth import AuthenticatedUser, get_current_user
from backend.app import auth as auth_module
from backend.app.database_engine import (
    DatabaseConfigurationError,
    dispose_database_engine,
    get_runtime_database_manager,
)
from backend.app.models import CanonicalEvent


def _event(event_id="pilot-event"):
    return CanonicalEvent(
        event_id=event_id,
        timestamp=datetime.now(timezone.utc),
        source="pilot",
        event_type="test",
    )


def test_pilot_endpoint_is_authenticated_and_has_no_tenant_selector(client, monkeypatch):
    captured = {}

    def fake_read(user, *, limit, offset):
        captured.update({"user": user, "limit": limit, "offset": offset})
        return [_event()]

    monkeypatch.setattr(main, "read_postgres_events", fake_read)

    response = client.get(
        "/pilot/postgres/events?limit=7&offset=3&tenant_id=attacker-selected"
    )

    assert response.status_code == 200
    assert response.json()[0]["event_id"] == "pilot-event"
    assert captured["limit"] == 7
    assert captured["offset"] == 3
    assert not hasattr(captured["user"], "tenant_id")


def test_pilot_endpoint_fails_closed_without_sqlite_fallback(client, monkeypatch):
    monkeypatch.setattr(
        main,
        "read_postgres_events",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(SQLAlchemyError("database unavailable")),
    )

    response = client.get("/pilot/postgres/events")

    assert response.status_code == 503
    assert response.json() == {"detail": "PostgreSQL events pilot is unavailable."}


def test_postgres_repository_hashes_verified_subject_and_uses_one_transaction(monkeypatch):
    user = AuthenticatedUser(
        "auth0|pilot-user",
        frozenset({"events:read"}),
        "https://issuer.example/",
    )
    calls = {}

    class FakeResult:
        def mappings(self):
            return [{
                "event_id": "pilot-event",
                "timestamp": datetime.now(timezone.utc),
                "source": "pilot",
                "event_type": "test",
                "user_id": None,
                "account_id": None,
                "device_id": None,
                "ip_address": None,
                "location": None,
                "amount": None,
                "action": None,
                "risk_score": 0.0,
                "severity": "INFO",
                "status": "NEW",
                "metadata": {},
            }]

    class FakeConnection:
        def execute(self, statement, parameters):
            calls["statement"] = str(statement)
            calls["parameters"] = parameters
            return FakeResult()

    class FakeManager:
        @contextmanager
        def resolved_tenant_transaction(self, issuer, subject_hash):
            calls["issuer"] = issuer
            calls["subject_hash"] = subject_hash
            calls["connection"] = FakeConnection()
            yield calls["connection"]

    monkeypatch.setattr(postgres_events, "get_runtime_database_manager", lambda: FakeManager())

    result = postgres_events.read_postgres_events(user, limit=5, offset=2)

    assert [event.event_id for event in result] == ["pilot-event"]
    assert calls["issuer"] == user.issuer
    assert len(calls["subject_hash"]) == 64
    assert calls["parameters"] == {"limit": 5, "offset": 2}
    assert "FROM public.events" in calls["statement"]


def test_pilot_route_override_can_be_removed_for_real_authentication(monkeypatch):
    previous = main.app.dependency_overrides.get(get_current_user)
    main.app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(main.app) as unauthenticated_client:
            response = unauthenticated_client.get("/pilot/postgres/events")
        assert response.status_code == 401
    finally:
        if previous is not None:
            main.app.dependency_overrides[get_current_user] = previous


def test_authenticated_pilot_reads_real_postgres_when_configured(monkeypatch):
    admin_url = os.getenv("SENTINEL_POSTGRES_PILOT_TEST_URL", "").strip()
    runtime_url = os.getenv("SENTINEL_POSTGRES_PILOT_RUNTIME_URL", "").strip()
    if not admin_url or not runtime_url:
        pytest.skip("pilot admin and runtime URLs are not configured")

    domain = f"pilot-{uuid4()}.auth0.test"
    audience = "https://api.pilot.test"
    issuer = f"https://{domain}/"
    subject = f"auth0|pilot-{uuid4()}"
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    class StaticSigningKey:
        def get_signing_key_from_jwt(self, _token):
            return type("SigningKey", (), {"key": private_key.public_key()})()

    monkeypatch.setenv("SENTINEL_RUNTIME_DATABASE_URL", runtime_url)
    monkeypatch.setenv("SENTINEL_RUNTIME_DB_ROLE", "sentinel_runtime_login")
    monkeypatch.setenv("AUTH0_DOMAIN", domain)
    monkeypatch.setenv("AUTH0_AUDIENCE", audience)
    monkeypatch.setenv("SENTINEL_ENV", "development")
    monkeypatch.setattr(auth_module, "get_jwks_client", lambda _issuer: StaticSigningKey())
    dispose_database_engine()

    admin_engine = sa.create_engine(admin_url, future=True, pool_pre_ping=True)
    manager = get_runtime_database_manager()
    with manager.connection() as connection:
        identity = connection.execute(
            sa.text(
                "SELECT current_user, session_user, rolsuper, rolbypassrls "
                "FROM pg_roles WHERE rolname = current_user"
            )
        ).one()
    assert identity == ("sentinel_runtime_login", "sentinel_runtime_login", False, False)

    with admin_engine.begin() as connection:
        connection.execute(
            sa.text("INSERT INTO sentinel_registry.trusted_issuers (issuer) VALUES (:issuer)"),
            {"issuer": issuer},
        )

    subject_hash = hashlib.sha256(subject.encode("utf-8")).hexdigest()
    with manager.resolved_tenant_transaction(issuer, subject_hash) as connection:
        tenant_id = connection.execute(
            sa.text("SELECT current_setting('sentinel.tenant_id', true)::uuid")
        ).scalar_one()

    now = datetime.now(timezone.utc)
    event_id = f"pilot-{uuid4()}"
    with admin_engine.begin() as connection:
        connection.execute(
            sa.text(
                "INSERT INTO public.events "
                "(tenant_id, legacy_tenant_id, event_id, timestamp, source, event_type, created_at) "
                "VALUES (:tenant_id, :legacy_tenant_id, :event_id, :timestamp, 'pilot', 'TEST', :created_at)"
            ),
            {
                "tenant_id": tenant_id,
                "legacy_tenant_id": str(tenant_id),
                "event_id": event_id,
                "timestamp": now,
                "created_at": now,
            },
        )

    now_seconds = int(time.time())
    token = jwt.encode(
        {
            "iss": issuer,
            "aud": audience,
            "sub": subject,
            "iat": now_seconds,
            "exp": now_seconds + 300,
            "permissions": ["events:read"],
        },
        private_key,
        algorithm="RS256",
    )
    previous_override = main.app.dependency_overrides.get(get_current_user)
    main.app.dependency_overrides.pop(get_current_user, None)
    try:
        with TestClient(main.app) as client:
            response = client.get(
                "/pilot/postgres/events",
                headers={"Authorization": f"Bearer {token}"},
            )
    finally:
        if previous_override is not None:
            main.app.dependency_overrides[get_current_user] = previous_override
    assert response.status_code == 200
    assert [item["event_id"] for item in response.json()] == [event_id]
    admin_engine.dispose()


def _runtime_manager_for_pilot(url, monkeypatch):
    monkeypatch.setenv("SENTINEL_RUNTIME_DATABASE_URL", url)
    monkeypatch.setenv("SENTINEL_RUNTIME_DB_ROLE", "sentinel_runtime_login")
    dispose_database_engine()
    return get_runtime_database_manager()


def test_untrusted_issuer_fails_closed(monkeypatch):
    url = os.getenv("SENTINEL_POSTGRES_PILOT_RUNTIME_URL", "").strip()
    if not url:
        pytest.skip("SENTINEL_POSTGRES_PILOT_TEST_URL is not configured")

    manager = _runtime_manager_for_pilot(url, monkeypatch)
    with pytest.raises(DBAPIError):
        with manager.resolved_tenant_transaction(
            "https://untrusted.example/", "c" * 64
        ):
            pass


def test_runtime_manager_rejects_superuser_url(monkeypatch):
    admin_url = os.getenv("SENTINEL_POSTGRES_PILOT_TEST_URL", "").strip()
    if not admin_url:
        pytest.skip("pilot admin URL is not configured")

    monkeypatch.setenv("SENTINEL_RUNTIME_DATABASE_URL", admin_url)
    monkeypatch.setenv("SENTINEL_RUNTIME_DB_ROLE", "sentinel_runtime_login")
    dispose_database_engine()
    manager = get_runtime_database_manager()

    with pytest.raises(DatabaseConfigurationError, match="restricted runtime role"):
        with manager.connection():
            pass


@pytest.mark.parametrize("status", ["SUSPENDED", "DELETED"])
def test_inactive_identity_fails_closed(monkeypatch, status):
    url = os.getenv("SENTINEL_POSTGRES_PILOT_RUNTIME_URL", "").strip()
    admin_url = os.getenv("SENTINEL_POSTGRES_PILOT_TEST_URL", "").strip()
    if not url or not admin_url:
        pytest.skip("pilot admin and runtime URLs are not configured")

    manager = _runtime_manager_for_pilot(url, monkeypatch)
    admin_engine = sa.create_engine(admin_url, future=True, pool_pre_ping=True)
    issuer = f"https://inactive-{uuid4()}.test/"
    subject = f"auth0|inactive-{uuid4()}"
    subject_hash = hashlib.sha256(subject.encode("utf-8")).hexdigest()

    with admin_engine.begin() as connection:
        connection.execute(
            sa.text("INSERT INTO sentinel_registry.trusted_issuers (issuer) VALUES (:issuer)"),
            {"issuer": issuer},
        )

    with manager.resolved_tenant_transaction(issuer, subject_hash) as connection:
        tenant_id = connection.execute(
            sa.text("SELECT current_setting('sentinel.tenant_id', true)::uuid")
        ).scalar_one()

    with admin_engine.begin() as connection:
        if status == "SUSPENDED":
            connection.execute(
                sa.text(
                    "UPDATE sentinel_registry.tenant_metadata "
                    "SET status = 'SUSPENDED', suspended_at = CURRENT_TIMESTAMP, deleted_at = NULL "
                    "WHERE tenant_id = :tenant_id"
                ),
                {"tenant_id": tenant_id},
            )
        else:
            connection.execute(
                sa.text(
                    "UPDATE sentinel_registry.tenant_metadata "
                    "SET status = 'DELETED', deleted_at = CURRENT_TIMESTAMP "
                    "WHERE tenant_id = :tenant_id"
                ),
                {"tenant_id": tenant_id},
            )

    with pytest.raises(DBAPIError):
        with manager.resolved_tenant_transaction(issuer, subject_hash):
            pass
    admin_engine.dispose()
