import os
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from backend.app.database_engine import (
    DatabaseManager,
    DatabaseSettings,
    TenantContextError,
)


TENANT_TABLES = (
    "events",
    "alerts",
    "incidents",
    "incident_alerts",
    "incident_events",
    "incident_evidence",
    "incident_timeline",
    "incident_audit",
    "response_actions",
    "response_audit_logs",
    "incident_reports",
)


def _database_url() -> str:
    value = os.getenv("SENTINEL_POSTGRES_RLS_TEST_URL", "").strip()
    if not value:
        pytest.skip("SENTINEL_POSTGRES_RLS_TEST_URL is not configured")
    return value


def _runtime_database_url() -> str:
    value = os.getenv("SENTINEL_POSTGRES_RLS_RUNTIME_URL", "").strip()
    if not value:
        pytest.skip("SENTINEL_POSTGRES_RLS_RUNTIME_URL is not configured")
    return value


@pytest.fixture(scope="module")
def postgres_fixture():
    url = _database_url()
    runtime_url = _runtime_database_url()
    admin_engine = sa.create_engine(url, future=True, pool_pre_ping=True)
    with admin_engine.begin() as connection:
        revision = connection.execute(sa.text("SELECT version_num FROM alembic_version")).scalar_one()
        if revision != "0006_tenant_rls":
            pytest.fail(f"RLS integration database must be at 0006_tenant_rls, found {revision}")

    tenant_a = uuid4()
    tenant_b = uuid4()
    event_a = f"rls-a-{uuid4()}"
    event_b = f"rls-b-{uuid4()}"
    alert_a = f"rls-alert-a-{uuid4()}"
    alert_b = f"rls-alert-b-{uuid4()}"
    incident_a = f"rls-incident-a-{uuid4()}"
    incident_b = f"rls-incident-b-{uuid4()}"
    issuer = f"https://rls-{uuid4()}.test/"
    now = datetime.now(timezone.utc)

    with admin_engine.begin() as connection:
        connection.execute(
            sa.text(
                "INSERT INTO sentinel_registry.tenant_metadata "
                "(tenant_id, legacy_tenant_id, status, suspended_at, created_at) "
                "VALUES (:tenant_id, :legacy_tenant_id, 'ACTIVE', NULL, :created_at)"
            ),
            [
                {"tenant_id": tenant_a, "legacy_tenant_id": str(tenant_a), "created_at": now},
                {"tenant_id": tenant_b, "legacy_tenant_id": str(tenant_b), "created_at": now},
            ],
        )
        connection.execute(
            sa.text("INSERT INTO sentinel_registry.trusted_issuers (issuer) VALUES (:issuer)"),
            {"issuer": issuer},
        )
        connection.execute(
            sa.text(
                "INSERT INTO public.events "
                "(tenant_id, legacy_tenant_id, event_id, timestamp, source, event_type, created_at) "
                "VALUES (:tenant_id, :legacy_tenant_id, :event_id, :timestamp, 'rls-test', 'TEST', :created_at)"
            ),
            [
                {"tenant_id": tenant_a, "legacy_tenant_id": str(tenant_a), "event_id": event_a, "timestamp": now, "created_at": now},
                {"tenant_id": tenant_b, "legacy_tenant_id": str(tenant_b), "event_id": event_b, "timestamp": now, "created_at": now},
            ],
        )
        connection.execute(
            sa.text(
                "INSERT INTO public.alerts "
                "(tenant_id, legacy_tenant_id, alert_id, title, description, severity, risk_score, status, "
                "created_at, updated_at, primary_entity_id, primary_entity_type, related_event_ids) "
                "VALUES (:tenant_id, :legacy_tenant_id, :alert_id, 'RLS test', 'RLS test', 'LOW', 1, 'NEW', "
                ":created_at, :updated_at, 'entity', 'TEST', '[]'::jsonb)"
            ),
            [
                {"tenant_id": tenant_a, "legacy_tenant_id": str(tenant_a), "alert_id": alert_a, "created_at": now, "updated_at": now},
                {"tenant_id": tenant_b, "legacy_tenant_id": str(tenant_b), "alert_id": alert_b, "created_at": now, "updated_at": now},
            ],
        )
        connection.execute(
            sa.text(
                "INSERT INTO public.incidents "
                "(tenant_id, legacy_tenant_id, incident_id, title, description, status, severity, risk_score, created_at, updated_at) "
                "VALUES (:tenant_id, :legacy_tenant_id, :incident_id, 'RLS test', 'RLS test', 'OPEN', 'LOW', 1, :created_at, :updated_at)"
            ),
            [
                {"tenant_id": tenant_a, "legacy_tenant_id": str(tenant_a), "incident_id": incident_a, "created_at": now, "updated_at": now},
                {"tenant_id": tenant_b, "legacy_tenant_id": str(tenant_b), "incident_id": incident_b, "created_at": now, "updated_at": now},
            ],
        )

    manager = DatabaseManager(
        DatabaseSettings(
                url=sa.engine.make_url(runtime_url),
            backend="postgresql",
            pool_size=1,
            max_overflow=0,
            pool_timeout=10,
            pool_recycle=1800,
        ),
        require_restricted_runtime=True,
    )

    yield {
        "admin_engine": admin_engine,
        "manager": manager,
        "tenant_a": tenant_a,
        "tenant_b": tenant_b,
        "event_a": event_a,
        "event_b": event_b,
        "issuer": issuer,
    }

    with admin_engine.begin() as connection:
        for table in ("incidents", "alerts", "events"):
            connection.execute(
                sa.text(f"DELETE FROM public.{table} WHERE tenant_id IN (:tenant_a, :tenant_b)"),
                {"tenant_a": tenant_a, "tenant_b": tenant_b},
            )
        connection.execute(
            sa.text(
                "DELETE FROM sentinel_registry.tenant_metadata "
                "WHERE tenant_id IN (:tenant_a, :tenant_b)"
            ),
            {"tenant_a": tenant_a, "tenant_b": tenant_b},
        )
        connection.execute(
            sa.text("DELETE FROM sentinel_registry.trusted_issuers WHERE issuer = :issuer"),
            {"issuer": issuer},
        )
        resolver_tenant_ids = connection.execute(
            sa.text(
                "SELECT tenant_id FROM sentinel_registry.tenant_identities "
                "WHERE issuer = :issuer"
            ),
            {"issuer": issuer},
        ).scalars().all()
        connection.execute(
            sa.text(
                "DELETE FROM sentinel_registry.tenant_provisioning_audit "
                "WHERE issuer = :issuer"
            ),
            {"issuer": issuer},
        )
        connection.execute(
            sa.text("DELETE FROM sentinel_registry.tenant_identities WHERE issuer = :issuer"),
            {"issuer": issuer},
        )
        for resolver_tenant_id in resolver_tenant_ids:
            connection.execute(
                sa.text(
                    "DELETE FROM sentinel_registry.tenant_metadata WHERE tenant_id = :tenant_id"
                ),
                {"tenant_id": resolver_tenant_id},
            )
    admin_engine.dispose()


@contextmanager
def _runtime_transaction(manager):
    with manager.engine.connect() as connection:
        with connection.begin():
            yield connection


def test_application_runtime_connection_identity_is_restricted(postgres_fixture):
    manager = postgres_fixture["manager"]

    with manager.connection() as connection:
        identity = connection.execute(
            sa.text(
                "SELECT current_user, session_user, rolsuper, rolbypassrls "
                "FROM pg_catalog.pg_roles WHERE rolname = current_user"
            )
        ).one()

    assert identity == ("sentinel_runtime_login", "sentinel_runtime_login", False, False)


def test_rls_isolates_reads_and_writes(postgres_fixture):
    fixture = postgres_fixture
    manager = fixture["manager"]
    tenant_a = fixture["tenant_a"]
    tenant_b = fixture["tenant_b"]

    with manager.tenant_transaction(tenant_a) as connection:
        assert connection.execute(sa.text("SELECT current_user")).scalar_one() == "sentinel_runtime_login"
        assert connection.execute(sa.text("SELECT count(*) FROM public.events")).scalar_one() == 1
        assert connection.execute(sa.text("SELECT count(*) FROM public.alerts")).scalar_one() == 1
        assert connection.execute(sa.text("SELECT count(*) FROM public.incidents")).scalar_one() == 1

    with pytest.raises(DBAPIError):
        with manager.tenant_transaction(tenant_a) as connection:
            connection.execute(
                sa.text(
                    "INSERT INTO public.events "
                    "(tenant_id, legacy_tenant_id, event_id, timestamp, source, event_type, created_at) "
                    "VALUES (:tenant_id, :legacy_tenant_id, :event_id, CURRENT_TIMESTAMP, 'rls-test', 'TEST', CURRENT_TIMESTAMP)"
                ),
                {"tenant_id": tenant_b, "legacy_tenant_id": str(tenant_b), "event_id": f"blocked-{uuid4()}"},
            )

    with manager.tenant_transaction(tenant_a) as connection:
        assert connection.execute(
            sa.text("UPDATE public.events SET source = 'blocked' WHERE tenant_id = :tenant_id"),
            {"tenant_id": tenant_b},
        ).rowcount == 0
        assert connection.execute(
            sa.text("DELETE FROM public.events WHERE tenant_id = :tenant_id"),
            {"tenant_id": tenant_b},
        ).rowcount == 0

    with pytest.raises(DBAPIError):
        with manager.tenant_transaction(tenant_a) as connection:
            connection.execute(
                sa.text("UPDATE public.events SET tenant_id = :tenant_b WHERE tenant_id = :tenant_a"),
                {"tenant_a": tenant_a, "tenant_b": tenant_b},
            )


def test_missing_invalid_and_registry_context_fail_closed(postgres_fixture):
    manager = postgres_fixture["manager"]
    tenant_a = postgres_fixture["tenant_a"]

    with _runtime_transaction(manager) as connection:
        assert connection.execute(sa.text("SELECT count(*) FROM public.events")).scalar_one() == 0

    with pytest.raises(DBAPIError):
        with _runtime_transaction(manager) as connection:
            connection.execute(
                sa.text(
                    "INSERT INTO public.events "
                    "(tenant_id, legacy_tenant_id, event_id, timestamp, source, event_type, created_at) "
                    "VALUES (:tenant_id, :legacy_tenant_id, :event_id, CURRENT_TIMESTAMP, 'rls-test', 'TEST', CURRENT_TIMESTAMP)"
                ),
                {"tenant_id": tenant_a, "legacy_tenant_id": str(tenant_a), "event_id": f"missing-{uuid4()}"},
            )

    with _runtime_transaction(manager) as connection:
        connection.execute(sa.text("SELECT set_config('sentinel.tenant_id', 'not-a-uuid', true)"))
        assert connection.execute(sa.text("SELECT count(*) FROM public.events")).scalar_one() == 0

    with pytest.raises(DBAPIError):
        with _runtime_transaction(manager) as connection:
            connection.execute(sa.text("SELECT count(*) FROM sentinel_registry.tenant_metadata"))


def test_context_lifecycle_pool_reuse_and_nested_rejection(postgres_fixture):
    fixture = postgres_fixture
    manager = fixture["manager"]
    tenant_a = fixture["tenant_a"]

    with manager.tenant_transaction(tenant_a) as connection:
        assert connection.execute(
            sa.text("SELECT current_setting('sentinel.tenant_id', true)")
        ).scalar_one() == str(tenant_a)
        with pytest.raises(TenantContextError):
            with manager.tenant_transaction(tenant_a):
                pass

    with manager.engine.connect() as connection:
        assert connection.execute(
            sa.text("SELECT current_setting('sentinel.tenant_id', true)")
        ).scalar_one() in (None, "")

    with pytest.raises(RuntimeError):
        with manager.tenant_transaction(tenant_a):
            raise RuntimeError("rollback context")

    with manager.engine.connect() as connection:
        assert connection.execute(
            sa.text("SELECT current_setting('sentinel.tenant_id', true)")
        ).scalar_one() in (None, "")

    with pytest.raises(TenantContextError):
        manager.tenant_transaction("not-a-uuid").__enter__()


def test_resolver_and_context_share_one_transaction(postgres_fixture):
    fixture = postgres_fixture
    with fixture["manager"].resolved_tenant_transaction(
        fixture["issuer"], "b" * 64
    ) as connection:
        assert connection.execute(
            sa.text("SELECT current_setting('sentinel.tenant_id', true)::uuid IS NOT NULL")
        ).scalar_one()
        assert connection.execute(sa.text("SELECT count(*) FROM public.events")).scalar_one() == 0


def test_rls_and_runtime_role_contract(postgres_fixture):
    engine = postgres_fixture["admin_engine"]
    with engine.begin() as connection:
        rows = connection.execute(
            sa.text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, "
                "       pg_get_userbyid(c.relowner) AS owner, "
                "       EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'public' "
                "         AND p.tablename = c.relname) AS has_policy "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'public' AND c.relname = ANY(:tables)"
            ),
            {"tables": list(TENANT_TABLES)},
        ).mappings().all()
        assert len(rows) == len(TENANT_TABLES)
        assert all(
            row["relrowsecurity"]
            and row["relforcerowsecurity"]
            and row["has_policy"]
            and row["owner"] != "sentinel_runtime"
            for row in rows
        )

        role = connection.execute(
            sa.text(
                "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'sentinel_runtime'"
            )
        ).one()
        assert role == (False, False)

        registry_privilege = connection.execute(
            sa.text(
                "SELECT has_table_privilege('sentinel_runtime', "
                "'sentinel_registry.tenant_metadata', 'SELECT')"
            )
        ).scalar_one()
        assert registry_privilege is False

    with pytest.raises(DBAPIError):
        with _runtime_transaction(postgres_fixture["manager"]) as connection:
            connection.execute(sa.text("ALTER TABLE public.events DISABLE ROW LEVEL SECURITY"))
