import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from sqlalchemy import text

from backend.app.database_engine import (
    DatabaseConfigurationError,
    DatabaseManager,
    DatabaseSettings,
    TenantContextError,
    dispose_database_engine,
    get_runtime_database_manager,
    get_database_settings,
    get_migration_database_settings,
)
import backend.app.database_engine as database_engine
import backend.app.main as main


@pytest.fixture(autouse=True)
def reset_engine(monkeypatch):
    dispose_database_engine()
    for name in (
        "DATABASE_URL",
        "DATABASE_POOL_SIZE",
        "DATABASE_MAX_OVERFLOW",
        "DATABASE_POOL_TIMEOUT_SECONDS",
        "DATABASE_POOL_RECYCLE_SECONDS",
    ):
        monkeypatch.delenv(name, raising=False)
    yield
    dispose_database_engine()


def test_sqlite_fallback_uses_existing_database_path(monkeypatch, tmp_path):
    database_path = tmp_path / "local.db"
    monkeypatch.setenv("SENTINEL_DB_PATH", str(database_path))

    settings = get_database_settings()

    assert settings.backend == "sqlite"
    assert settings.url.get_backend_name() == "sqlite"
    assert Path(settings.url.database) == database_path


def test_postgresql_url_selects_psycopg_without_connecting(monkeypatch):
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://db_user:db_password@example.neon.tech:5432/sentinelai?sslmode=require",
    )

    settings = get_database_settings()

    assert settings.backend == "postgresql"
    assert settings.url.drivername == "postgresql+psycopg"
    assert settings.url.host == "example.neon.tech"
    assert settings.redacted_url.startswith("postgresql+psycopg://db_user:***@")


def test_postgresql_engine_constructs_without_opening_network_connection():
    settings = DatabaseSettings.from_environment().url.set(
        drivername="postgresql+psycopg",
        username="db_user",
        password="synthetic-password",
        host="unreachable.invalid",
        port=5432,
        database="sentinelai",
        query={"sslmode": "require", "application_name": "test-client"},
    )
    manager = DatabaseManager(
        DatabaseSettings(
            url=settings,
            backend="postgresql",
            pool_size=2,
            max_overflow=1,
            pool_timeout=10,
            pool_recycle=1800,
        )
    )

    engine = manager.engine

    assert engine.url.drivername == "postgresql+psycopg"
    assert engine.url.query["sslmode"] == "require"
    assert engine.url.query["application_name"] == "test-client"
    assert manager._engine is engine
    manager.dispose()


def test_redacted_url_masks_credential_like_query_parameters():
    settings = DatabaseSettings.from_environment().url.set(
        drivername="postgresql+psycopg",
        username="db_user",
        password="synthetic-password",
        host="db.example.invalid",
        database="sentinelai",
        query={
            "sslmode": "require",
            "application_name": "sentinelai",
            "connect_timeout": "5",
            "password": "query-password",
            "access-token": "query-token",
            "client_secret": "query-secret",
            "api_key": "query-api-key",
        },
    )
    redacted = DatabaseSettings(
        url=settings,
        backend="postgresql",
        pool_size=2,
        max_overflow=1,
        pool_timeout=10,
        pool_recycle=1800,
    ).redacted_url

    assert "synthetic-password" not in redacted
    assert "query-password" not in redacted
    assert "query-token" not in redacted
    assert "query-secret" not in redacted
    assert "query-api-key" not in redacted
    assert "sslmode=require" in redacted
    assert "application_name=sentinelai" in redacted
    assert "connect_timeout=5" in redacted


@pytest.mark.parametrize(
    "name,value",
    [
        ("DATABASE_POOL_SIZE", "0"),
        ("DATABASE_MAX_OVERFLOW", "11"),
        ("DATABASE_POOL_TIMEOUT_SECONDS", "not-an-int"),
        ("DATABASE_POOL_RECYCLE_SECONDS", "86401"),
    ],
)
def test_invalid_pool_configuration_fails_closed(monkeypatch, name, value):
    monkeypatch.setenv(name, value)

    with pytest.raises(DatabaseConfigurationError):
        get_database_settings()


def test_postgres_scheme_alias_is_supported(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@localhost/db")

    assert get_database_settings().backend == "postgresql"


@pytest.mark.parametrize("value", ["mysql://localhost/db", "not-a-url", "sqlite://"])
def test_unsupported_or_malformed_database_url_fails_closed(monkeypatch, value):
    monkeypatch.setenv("DATABASE_URL", value)

    with pytest.raises(DatabaseConfigurationError):
        get_database_settings()


def _sqlite_manager(path: Path) -> DatabaseManager:
    settings = DatabaseSettings(
        url=DatabaseSettings.from_environment().url.set(database=str(path)),
        backend="sqlite",
        pool_size=1,
        max_overflow=0,
        pool_timeout=5,
        pool_recycle=1800,
    )
    return DatabaseManager(settings)


def test_sqlite_transaction_commits_and_connection_is_reusable(tmp_path):
    manager = _sqlite_manager(tmp_path / "transactions.db")

    with manager.transaction() as connection:
        connection.execute(text("CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT)"))
        connection.execute(text("INSERT INTO records (value) VALUES (:value)"), {"value": "saved"})

    with manager.connection() as connection:
        assert connection.execute(text("SELECT value FROM records")).scalar_one() == "saved"

    manager.dispose()


def test_sqlite_transaction_rolls_back_on_error(tmp_path):
    manager = _sqlite_manager(tmp_path / "rollback.db")

    with manager.transaction() as connection:
        connection.execute(text("CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT)"))

    with pytest.raises(RuntimeError):
        with manager.transaction() as connection:
            connection.execute(text("INSERT INTO records (value) VALUES (:value)"), {"value": "discarded"})
            raise RuntimeError("force rollback")

    with manager.connection() as connection:
        assert connection.execute(text("SELECT COUNT(*) FROM records")).scalar_one() == 0

    manager.dispose()


def test_sqlite_tenant_transaction_is_explicitly_rejected(tmp_path):
    manager = _sqlite_manager(tmp_path / "tenant-context.db")

    with pytest.raises(TenantContextError, match="only for PostgreSQL"):
        with manager.tenant_transaction("00000000-0000-0000-0000-000000000001"):
            pass

    manager.dispose()


def test_runtime_database_manager_requires_explicit_runtime_url(monkeypatch):
    monkeypatch.delenv("SENTINEL_RUNTIME_DATABASE_URL", raising=False)

    with pytest.raises(DatabaseConfigurationError, match="SENTINEL_RUNTIME_DATABASE_URL"):
        get_runtime_database_manager()


def test_migration_settings_require_explicit_postgresql(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)

    with pytest.raises(DatabaseConfigurationError, match="explicit PostgreSQL"):
        get_migration_database_settings()

    monkeypatch.setenv("DATABASE_URL", "sqlite:///migration.db")
    with pytest.raises(DatabaseConfigurationError, match="explicit PostgreSQL"):
        get_migration_database_settings()


def test_runtime_identity_rejects_any_administrative_role_attribute(monkeypatch):
    settings = DatabaseSettings(
        url=DatabaseSettings.from_environment().url.set(
            drivername="postgresql+psycopg",
            username="runtime",
            password="synthetic-password",
            host="db.example.invalid",
            database="sentinelai",
        ),
        backend="postgresql",
        pool_size=1,
        max_overflow=0,
        pool_timeout=5,
        pool_recycle=1800,
    )
    fake_engine = object()
    callbacks = []
    monkeypatch.setenv("SENTINEL_RUNTIME_DB_ROLE", "sentinel_runtime_login")
    monkeypatch.setattr(database_engine, "create_engine", lambda *_args, **_kwargs: fake_engine)
    monkeypatch.setattr(
        database_engine.event,
        "listen",
        lambda _engine, _event_name, callback: callbacks.append(callback),
    )

    manager = DatabaseManager(settings, require_restricted_runtime=True)
    assert manager.engine is fake_engine
    assert len(callbacks) == 1

    class FakeCursor:
        def execute(self, _statement):
            pass

        def fetchone(self):
            return ("sentinel_runtime_login", "sentinel_runtime_login", False, False, False, True, False)

        def close(self):
            pass

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

    with pytest.raises(DatabaseConfigurationError, match="restricted runtime role"):
        callbacks[0](FakeConnection(), None)


def test_dispose_closes_engine_and_allows_clean_recreation(tmp_path):
    manager = _sqlite_manager(tmp_path / "cleanup.db")
    first_engine = manager.engine
    manager.dispose()
    second_engine = manager.engine

    assert first_engine is not second_engine
    manager.dispose()


def _install_test_global_engine(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "lifecycle.db"))
    manager = DatabaseManager(DatabaseSettings.from_environment())
    manager.engine
    monkeypatch.setattr(database_engine, "_DATABASE_MANAGER", manager)
    return manager


def test_fastapi_lifespan_disposes_engine_on_normal_shutdown(monkeypatch, tmp_path):
    _install_test_global_engine(monkeypatch, tmp_path)

    @asynccontextmanager
    async def fake_application_lifespan(_app):
        yield

    monkeypatch.setattr(main, "_application_lifespan", fake_application_lifespan)

    async def consume_lifespan():
        async with main.lifespan(main.app):
            pass

    asyncio.run(consume_lifespan())

    assert database_engine._DATABASE_MANAGER is None


def test_fastapi_lifespan_disposes_engine_when_startup_fails(monkeypatch, tmp_path):
    _install_test_global_engine(monkeypatch, tmp_path)

    @asynccontextmanager
    async def failing_application_lifespan(_app):
        raise RuntimeError("synthetic startup failure")
        yield

    monkeypatch.setattr(main, "_application_lifespan", failing_application_lifespan)

    async def consume_lifespan():
        async with main.lifespan(main.app):
            pass

    with pytest.raises(RuntimeError, match="synthetic startup failure"):
        asyncio.run(consume_lifespan())

    assert database_engine._DATABASE_MANAGER is None


def test_alembic_baseline_is_explicitly_schema_only():
    migration_path = Path(__file__).parents[2] / "alembic" / "versions" / "0001_database_foundation.py"
    migration_source = migration_path.read_text(encoding="utf-8")

    assert "BASELINE_ONLY = True" in migration_source
    assert "creates no application tables" in migration_source
    assert "op.create_table" not in migration_source
