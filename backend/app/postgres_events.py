"""Read-only PostgreSQL events pilot.

This module is intentionally limited to one authenticated read path. Existing
application persistence remains on the SQLite repositories.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import List

from sqlalchemy import text

from backend.app.auth import AuthenticatedUser
from backend.app.database_engine import (
    TenantContextError,
    get_runtime_database_manager,
)
from backend.app.models import CanonicalEvent


def read_postgres_events(
    user: AuthenticatedUser,
    *,
    limit: int,
    offset: int,
) -> List[CanonicalEvent]:
    """Resolve ``user`` and read only its PostgreSQL events in one transaction."""
    if not user.issuer:
        raise TenantContextError("verified issuer is required for PostgreSQL tenant resolution.")

    subject_hash = hashlib.sha256(user.subject.encode("utf-8")).hexdigest()
    manager = get_runtime_database_manager()
    with manager.resolved_tenant_transaction(user.issuer, subject_hash) as connection:
        rows = connection.execute(
            text(
                """
                SELECT event_id, timestamp, source, event_type, user_id,
                       account_id, device_id, ip_address, location, amount,
                       action, risk_score, severity, status, metadata
                FROM public.events
                ORDER BY timestamp DESC, event_id DESC
                LIMIT :limit OFFSET :offset
                """
            ),
            {"limit": limit, "offset": offset},
        ).mappings()
        return [_row_to_event(row) for row in rows]


def _row_to_event(row) -> CanonicalEvent:
    """Convert one PostgreSQL row to the existing API event contract."""
    return CanonicalEvent(
        event_id=row["event_id"],
        timestamp=_timestamp(row["timestamp"]),
        source=row["source"],
        event_type=row["event_type"],
        user_id=row["user_id"],
        account_id=row["account_id"],
        device_id=row["device_id"],
        ip_address=row["ip_address"],
        location=row["location"],
        amount=row["amount"],
        action=row["action"],
        risk_score=row["risk_score"],
        severity=row["severity"],
        status=row["status"],
        metadata=row["metadata"] or {},
    )


def _timestamp(value: datetime) -> datetime:
    """Require the PostgreSQL timestamp to remain timezone-aware."""
    if value.tzinfo is None:
        raise ValueError("PostgreSQL event timestamp must be timezone-aware.")
    return value
