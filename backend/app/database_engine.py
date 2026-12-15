"""Portable SQLAlchemy database foundation.

This module is intentionally separate from the current SQLite repository
functions. Phase 2A establishes engine/session configuration without changing
application persistence callers; Phase 2B can migrate those callers to the
named-parameter SQLAlchemy connection interface.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import Iterator, Optional
from uuid import UUID

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.engine import URL, make_url


_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_SQLITE_PATH = _PROJECT_ROOT / "data" / "processed" / "sentinelai.db"
_ENGINE_LOCK = RLock()
_DATABASE_MANAGER: Optional["DatabaseManager"] = None
_RUNTIME_DATABASE_MANAGER: Optional["DatabaseManager"] = None
_ACTIVE_TENANT_TRANSACTION: ContextVar[Optional[tuple[int, str]]] = ContextVar(
    "sentinel_active_tenant_transaction", default=None
)
_SENSITIVE_QUERY_TOKENS = (
    "password",
    "passwd",
    "token",
    "secret",
    "api_key",
    "apikey",
    "credential",
    "auth",
    "access_key",
    "private_key",
    "client_secret",
)


class DatabaseConfigurationError(ValueError):
    """Raised when database configuration is invalid or unsupported."""


class TenantContextError(ValueError):
    """Raised when a tenant transaction cannot be established safely."""


def _validated_tenant_id(tenant_id: UUID | str) -> str:
    """Return a canonical UUID string or reject an untrusted tenant value."""
    try:
        return str(tenant_id if isinstance(tenant_id, UUID) else UUID(str(tenant_id)))
    except (TypeError, ValueError, AttributeError) as exc:
        raise TenantContextError("tenant_id must be a valid internal UUID.") from exc


def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name, str(default)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise DatabaseConfigurationError(f"{name} must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise DatabaseConfigurationError(
            f"{name} must be between {minimum} and {maximum}."
        )
    return value


def _sqlite_url(path: str) -> URL:
    resolved = Path(path).expanduser().absolute()
    return URL.create("sqlite", database=str(resolved))


def _normalize_url(raw_url: str, sqlite_path: str) -> URL:
    value = raw_url.strip()
    if not value:
        return _sqlite_url(sqlite_path)
    if value.startswith("postgres://"):
        value = "postgresql://" + value[len("postgres://") :]
    try:
        parsed = make_url(value)
    except Exception as exc:
        raise DatabaseConfigurationError("DATABASE_URL is malformed.") from exc
    if parsed.drivername in {"postgresql", "postgresql+psycopg"}:
        return parsed.set(drivername="postgresql+psycopg")
    if parsed.drivername in {"sqlite", "sqlite+pysqlite"}:
        if parsed.database in {None, ""}:
            raise DatabaseConfigurationError("SQLite DATABASE_URL requires a database path.")
        return parsed.set(drivername="sqlite")
    raise DatabaseConfigurationError("DATABASE_URL must use PostgreSQL or SQLite.")


@dataclass(frozen=True)
class DatabaseSettings:
    """Validated engine settings derived from backend environment variables."""

    url: URL
    backend: str
    pool_size: int
    max_overflow: int
    pool_timeout: int
    pool_recycle: int

    @classmethod
    def from_environment(cls, *, runtime: bool = False) -> "DatabaseSettings":
        sqlite_path = os.getenv("SENTINEL_DB_PATH", str(_DEFAULT_SQLITE_PATH)).strip()
        if not sqlite_path:
            raise DatabaseConfigurationError("SENTINEL_DB_PATH must not be empty.")
        url_variable = "SENTINEL_RUNTIME_DATABASE_URL" if runtime else "DATABASE_URL"
        raw_url = os.getenv(url_variable, "").strip()
        if runtime and not raw_url:
            raise DatabaseConfigurationError(
                "SENTINEL_RUNTIME_DATABASE_URL must be configured for PostgreSQL runtime access."
            )
        url = _normalize_url(raw_url, sqlite_path)
        backend = "postgresql" if url.get_backend_name() == "postgresql" else "sqlite"
        return cls(
            url=url,
            backend=backend,
            pool_size=_bounded_int("DATABASE_POOL_SIZE", 2, 1, 10),
            max_overflow=_bounded_int("DATABASE_MAX_OVERFLOW", 1, 0, 10),
            pool_timeout=_bounded_int("DATABASE_POOL_TIMEOUT_SECONDS", 10, 1, 60),
            pool_recycle=_bounded_int("DATABASE_POOL_RECYCLE_SECONDS", 1800, 0, 86400),
        )

    @property
    def redacted_url(self) -> str:
        """Return a URL safe for diagnostics without credential-like queries."""
        redacted_query = {
            key: "***" if _is_sensitive_query_key(key) else value
            for key, value in self.url.query.items()
        }
        return self.url.set(query=redacted_query).render_as_string(hide_password=True)


def _is_sensitive_query_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(token in normalized for token in _SENSITIVE_QUERY_TOKENS)


class DatabaseManager:
    """Own one lazily-created SQLAlchemy engine and its lifecycle."""

    def __init__(
        self,
        settings: Optional[DatabaseSettings] = None,
        *,
        require_restricted_runtime: bool = False,
    ) -> None:
        self.settings = settings or DatabaseSettings.from_environment()
        self.require_restricted_runtime = require_restricted_runtime
        self.runtime_role = os.getenv(
            "SENTINEL_RUNTIME_DB_ROLE", "sentinel_runtime_login"
        ).strip()
        if self.require_restricted_runtime and not self.runtime_role:
            raise DatabaseConfigurationError("SENTINEL_RUNTIME_DB_ROLE must not be empty.")
        self._engine: Optional[Engine] = None
        self._lock = RLock()

    @property
    def engine(self) -> Engine:
        with self._lock:
            if self._engine is None:
                kwargs = {
                    "future": True,
                    "pool_pre_ping": True,
                    "pool_size": self.settings.pool_size,
                    "max_overflow": self.settings.max_overflow,
                    "pool_timeout": self.settings.pool_timeout,
                    "pool_recycle": self.settings.pool_recycle,
                }
                if self.settings.backend == "sqlite":
                    kwargs["connect_args"] = {"check_same_thread": False}
                else:
                    kwargs["connect_args"] = {
                        "connect_timeout": self.settings.pool_timeout,
                        "application_name": "sentinelai-x",
                    }
                self._engine = create_engine(self.settings.url, **kwargs)
                if self.require_restricted_runtime:
                    expected_role = self.runtime_role

                    def validate_runtime_identity(dbapi_connection, _connection_record):
                        cursor = dbapi_connection.cursor()
                        try:
                            cursor.execute(
                                """
                                SELECT current_user, session_user, rolsuper, rolbypassrls,
                                       rolcreatedb, rolcreaterole, rolreplication
                                FROM pg_catalog.pg_roles
                                WHERE rolname = current_user
                                """
                            )
                            identity = cursor.fetchone()
                        finally:
                            cursor.close()
                        if (
                            identity is None
                            or identity[0] != expected_role
                            or identity[1] != expected_role
                            or any(identity[2:])
                        ):
                            raise DatabaseConfigurationError(
                                "PostgreSQL runtime connection is not the restricted runtime role."
                            )

                    event.listen(self._engine, "connect", validate_runtime_identity)
            return self._engine

    @contextmanager
    def connection(self) -> Iterator[object]:
        """Yield a connection and always return it to the pool."""
        with self.engine.connect() as connection:
            yield connection

    @contextmanager
    def transaction(self) -> Iterator[object]:
        """Yield a transaction that commits or rolls back as one unit."""
        with self.engine.begin() as connection:
            yield connection

    @contextmanager
    def tenant_transaction(self, tenant_id: UUID | str) -> Iterator[object]:
        """Yield one transaction with a transaction-local PostgreSQL tenant context.

        The UUID must already have been returned by the trusted tenant resolver.
        This API deliberately does not accept request-supplied tenant selectors
        or establish context on a separate connection.
        """
        canonical_tenant_id = _validated_tenant_id(tenant_id)
        if self.settings.backend != "postgresql":
            raise TenantContextError(
                "tenant transaction context is available only for PostgreSQL."
            )
        active = _ACTIVE_TENANT_TRANSACTION.get()
        if active is not None:
            raise TenantContextError(
                "nested tenant transactions and tenant switching are not supported."
            )

        with self.engine.begin() as connection:
            connection.execute(
                text("SELECT set_config('sentinel.tenant_id', :tenant_id, true)"),
                {"tenant_id": canonical_tenant_id},
            )
            token = _ACTIVE_TENANT_TRANSACTION.set((id(self), canonical_tenant_id))
            try:
                yield connection
            finally:
                _ACTIVE_TENANT_TRANSACTION.reset(token)

    @contextmanager
    def resolved_tenant_transaction(
        self, issuer: str, subject_hash: str
    ) -> Iterator[object]:
        """Resolve a trusted identity and set its context on the same transaction.

        The caller remains responsible for supplying issuer and subject-hash
        values derived from verified authentication. PostgreSQL performs the
        Phase 2C.1 registry lookup/provisioning and the context setup on one
        connection; this method does not implement Auth0 verification.
        """
        if self.settings.backend != "postgresql":
            raise TenantContextError(
                "tenant transaction context is available only for PostgreSQL."
            )
        active = _ACTIVE_TENANT_TRANSACTION.get()
        if active is not None:
            raise TenantContextError(
                "nested tenant transactions and tenant switching are not supported."
            )

        with self.engine.begin() as connection:
            resolved_tenant_id = connection.execute(
                text(
                    "SELECT sentinel_registry.resolve_or_provision_tenant "
                    "(:issuer, :subject_hash)"
                ),
                {"issuer": issuer, "subject_hash": subject_hash},
            ).scalar_one_or_none()
            if resolved_tenant_id is None:
                raise TenantContextError("trusted tenant resolution returned no tenant.")
            canonical_tenant_id = _validated_tenant_id(resolved_tenant_id)
            connection.execute(
                text("SELECT set_config('sentinel.tenant_id', :tenant_id, true)"),
                {"tenant_id": canonical_tenant_id},
            )
            token = _ACTIVE_TENANT_TRANSACTION.set((id(self), canonical_tenant_id))
            try:
                yield connection
            finally:
                _ACTIVE_TENANT_TRANSACTION.reset(token)

    def dispose(self) -> None:
        with self._lock:
            if self._engine is not None:
                self._engine.dispose()
                self._engine = None


def get_database_settings() -> DatabaseSettings:
    """Return validated settings without opening a database connection."""
    return DatabaseSettings.from_environment()


def get_migration_database_settings() -> DatabaseSettings:
    """Return settings for Alembic, which must always target PostgreSQL."""
    settings = DatabaseSettings.from_environment()
    if settings.backend != "postgresql":
        raise DatabaseConfigurationError(
            "Alembic migrations require an explicit PostgreSQL DATABASE_URL."
        )
    return settings


def get_database_manager() -> DatabaseManager:
    """Return the process-local manager for the current environment."""
    global _DATABASE_MANAGER
    with _ENGINE_LOCK:
        if _DATABASE_MANAGER is None:
            _DATABASE_MANAGER = DatabaseManager()
        return _DATABASE_MANAGER


def get_runtime_database_manager() -> DatabaseManager:
    """Return the PostgreSQL manager that enforces the restricted runtime role."""
    global _RUNTIME_DATABASE_MANAGER
    with _ENGINE_LOCK:
        if _RUNTIME_DATABASE_MANAGER is None:
            settings = DatabaseSettings.from_environment(runtime=True)
            if settings.backend != "postgresql":
                raise DatabaseConfigurationError(
                    "SENTINEL_RUNTIME_DATABASE_URL must use PostgreSQL."
                )
            _RUNTIME_DATABASE_MANAGER = DatabaseManager(
                settings,
                require_restricted_runtime=True,
            )
        return _RUNTIME_DATABASE_MANAGER


def get_database_engine() -> Engine:
    """Return the lazily-created SQLAlchemy engine."""
    return get_database_manager().engine


def dispose_database_engine() -> None:
    """Dispose pooled connections during application shutdown or test teardown."""
    global _DATABASE_MANAGER, _RUNTIME_DATABASE_MANAGER
    with _ENGINE_LOCK:
        if _DATABASE_MANAGER is not None:
            _DATABASE_MANAGER.dispose()
            _DATABASE_MANAGER = None
        if _RUNTIME_DATABASE_MANAGER is not None:
            _RUNTIME_DATABASE_MANAGER.dispose()
            _RUNTIME_DATABASE_MANAGER = None
