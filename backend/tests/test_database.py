import sqlite3
from datetime import datetime, timezone
import pytest
from backend.app.database import (
    count_events,
    get_all_events,
    get_event_by_id,
    init_db,
    save_events,
    update_events,
)
from backend.app.models import CanonicalEvent, EventStatus, SeverityLevel


def test_save_and_retrieve_event(test_db_environment):
    """Test saving a CanonicalEvent to SQLite and retrieving it by ID."""
    event = CanonicalEvent(
        event_id="test-event-001",
        timestamp=datetime(2026, 9, 20, 12, 0, 0, tzinfo=timezone.utc),
        source="vpn_logs",
        event_type="auth_attempt",
        user_id="alice",
        account_id="ACC-991",
        device_id="LAPTOP-CORP-4",
        ip_address="192.0.2.1",
        location="Frankfurt",
        amount=None,
        action="SUCCESS",
        risk_score=25.0,
        severity=SeverityLevel.LOW,
        status=EventStatus.PROCESSED,
        metadata={"vpn_gateway": "gw-eu-1", "mfa_used": True}
    )

    saved_count = save_events([event], db_path=test_db_environment)
    assert saved_count == 1
    assert count_events(db_path=test_db_environment) == 1

    fetched = get_event_by_id("test-event-001", db_path=test_db_environment)
    assert fetched is not None
    assert fetched.event_id == "test-event-001"
    assert fetched.source == "vpn_logs"
    assert fetched.event_type == "auth_attempt"
    assert fetched.user_id == "alice"
    assert fetched.account_id == "ACC-991"
    assert fetched.ip_address == "192.0.2.1"
    assert fetched.location == "Frankfurt"
    assert fetched.risk_score == 25.0
    assert fetched.severity == SeverityLevel.LOW
    assert fetched.status == EventStatus.PROCESSED
    assert fetched.metadata["vpn_gateway"] == "gw-eu-1"
    assert fetched.metadata["mfa_used"] is True


def test_batch_save_and_pagination(test_db_environment):
    """Test batch insertion and pagination through get_all_events."""
    events = [
        CanonicalEvent(
            event_id=f"batch-evt-{i}",
            source="firewall",
            event_type="packet_drop",
            ip_address=f"10.0.0.{i}"
        )
        for i in range(10)
    ]

    saved_count = save_events(events, db_path=test_db_environment)
    assert saved_count == 10
    assert count_events(db_path=test_db_environment) == 10

    # Retrieve page 1 (limit 4)
    page_1 = get_all_events(limit=4, offset=0, db_path=test_db_environment)
    assert len(page_1) == 4

    # Retrieve page 2 (limit 4, offset 4)
    page_2 = get_all_events(limit=4, offset=4, db_path=test_db_environment)
    assert len(page_2) == 4

    # Retrieve page 3 (remaining 2)
    page_3 = get_all_events(limit=4, offset=8, db_path=test_db_environment)
    assert len(page_3) == 2


def test_duplicate_event_ids_are_idempotent_and_do_not_replace_existing_data(test_db_environment):
    original = CanonicalEvent(
        event_id="duplicate-event",
        source="original",
        event_type="login",
        risk_score=10.0,
    )
    replacement = CanonicalEvent(
        event_id="duplicate-event",
        source="replacement",
        event_type="login",
        risk_score=99.0,
    )

    assert save_events([original], db_path=test_db_environment) == 1
    assert save_events([replacement], db_path=test_db_environment) == 0

    fetched = get_event_by_id("duplicate-event", db_path=test_db_environment)
    assert fetched.source == "original"
    assert fetched.risk_score == 10.0


def test_update_events_changes_existing_records_without_inserting(test_db_environment):
    event = CanonicalEvent(
        event_id="update-event",
        source="auth",
        event_type="login",
        risk_score=10.0,
        status=EventStatus.NEW,
    )
    save_events([event], db_path=test_db_environment)
    event.risk_score = 91.0
    event.status = EventStatus.FLAGGED

    assert update_events([event], db_path=test_db_environment) == 1
    fetched = get_event_by_id("update-event", db_path=test_db_environment)
    assert fetched.risk_score == 91.0
    assert fetched.status == EventStatus.FLAGGED


def test_get_nonexistent_event(test_db_environment):
    """Test retrieving an event ID that doesn't exist returns None."""
    result = get_event_by_id("does-not-exist", db_path=test_db_environment)
    assert result is None


def test_sqlite_backup_restore_preserves_persisted_events(test_db_environment, tmp_path):
    event = CanonicalEvent(
        event_id="backup-restore-event",
        source="test",
        event_type="backup_validation",
        user_id="operator",
        metadata={"verified": True},
    )
    save_events([event], db_path=test_db_environment)
    backup_path = tmp_path / "sentinelai.backup.db"
    restored_path = tmp_path / "sentinelai.restored.db"

    with sqlite3.connect(test_db_environment) as source:
        with sqlite3.connect(backup_path) as backup:
            source.backup(backup)

    with sqlite3.connect(backup_path) as backup:
        assert backup.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        with sqlite3.connect(restored_path) as restored:
            backup.backup(restored)

    with sqlite3.connect(restored_path) as restored:
        assert restored.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        row = restored.execute(
            "SELECT event_id, metadata FROM events WHERE event_id = ?",
            ("backup-restore-event",),
        ).fetchone()

    assert row is not None
    assert row[0] == "backup-restore-event"
    assert row[1] == '{"verified": true}'
