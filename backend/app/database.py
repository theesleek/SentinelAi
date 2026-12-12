import json
import hashlib
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from threading import RLock
from typing import Generator, List, Optional
from backend.app.models import CanonicalEvent, EventStatus, SeverityLevel

DEFAULT_DB_PATH = os.getenv(
    "SENTINEL_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "processed", "sentinelai.db")
)
_tenant_binding_lock = RLock()


def get_scoped_db_path(subject: Optional[str]) -> str:
    """Return the database boundary for a verified Auth0 subject.

    ``single_operator`` preserves the historical database layout. ``tenant``
    gives each verified subject an independent SQLite database. Legacy records
    are never copied or assigned to a new subject.
    """
    mode = os.getenv("SENTINEL_DATA_ISOLATION_MODE", "single_operator").strip().lower()
    if mode not in {"single_operator", "tenant"}:
        raise ValueError("SENTINEL_DATA_ISOLATION_MODE must be single_operator or tenant.")
    if mode == "single_operator":
        return DEFAULT_DB_PATH
    if not subject or not subject.strip():
        raise ValueError("A verified subject is required for tenant database access.")
    tenant_root = os.path.realpath(os.path.abspath(os.getenv(
        "SENTINEL_TENANT_DB_DIR",
        os.path.join(os.path.dirname(DEFAULT_DB_PATH), "tenants"),
    )))
    os.makedirs(tenant_root, exist_ok=True)
    tenant_key = hashlib.sha256(subject.encode("utf-8")).hexdigest()
    return os.path.join(tenant_root, f"tenant-{tenant_key}.db")


def bind_tenant_database(db_path: str, subject: str) -> None:
    """Create/verify the immutable subject binding for a tenant database."""
    with _tenant_binding_lock:
        existed_before_init = os.path.exists(db_path)
        if existed_before_init:
            with sqlite3.connect(db_path) as existing_conn:
                existing_conn.row_factory = sqlite3.Row
                table = existing_conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'tenant_metadata'"
                ).fetchone()
                if table is None:
                    raise ValueError("Existing tenant database has no subject binding.")
                row = existing_conn.execute(
                    "SELECT tenant_subject FROM tenant_metadata LIMIT 2"
                ).fetchall()
                if len(row) != 1:
                    raise ValueError("Existing tenant database has an invalid subject binding.")
                if row[0]["tenant_subject"] != subject:
                    raise ValueError("Tenant database subject binding does not match.")
            return
        init_db(db_path)
        with get_connection(db_path) as conn:
            conn.execute(
                "INSERT INTO tenant_metadata (tenant_subject, created_at) VALUES (?, ?)",
                (subject, datetime.now(timezone.utc).isoformat()),
            )


def get_db_path(custom_path: Optional[str] = None) -> str:
    path = os.path.abspath(os.path.expanduser(custom_path or DEFAULT_DB_PATH))
    dir_name = os.path.dirname(path)
    if dir_name:
        os.makedirs(dir_name, exist_ok=True)
    return path


@contextmanager
def get_connection(db_path: Optional[str] = None) -> Generator[sqlite3.Connection, None, None]:
    path = get_db_path(db_path)
    conn = sqlite3.connect(path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Optional[str] = None) -> None:
    """Initializes the SQLite database schema and indexes."""
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                user_id TEXT,
                account_id TEXT,
                device_id TEXT,
                ip_address TEXT,
                location TEXT,
                amount REAL,
                action TEXT,
                risk_score REAL DEFAULT 0.0,
                severity TEXT DEFAULT 'INFO',
                status TEXT DEFAULT 'NEW',
                metadata TEXT DEFAULT '{}',
                created_at TEXT NOT NULL
            )
        """)

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON events(source)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_user_id ON events(user_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_ip_address ON events(ip_address)")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS tenant_metadata (
                tenant_subject TEXT PRIMARY KEY,
                created_at TEXT NOT NULL
            )
        """)


def _row_to_canonical_event(row: sqlite3.Row) -> CanonicalEvent:
    metadata_val = row["metadata"]
    metadata_dict = {}
    if metadata_val:
        try:
            metadata_dict = json.loads(metadata_val)
        except Exception:
            metadata_dict = {}

    return CanonicalEvent(
        event_id=row["event_id"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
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
        severity=SeverityLevel(row["severity"]) if row["severity"] in SeverityLevel.__members__ else SeverityLevel.INFO,
        status=EventStatus(row["status"]) if row["status"] in EventStatus.__members__ else EventStatus.NEW,
        metadata=metadata_dict
    )


def save_events(events: List[CanonicalEvent], db_path: Optional[str] = None) -> int:
    """Batch inserts CanonicalEvent objects into SQLite."""
    if not events:
        return 0

    init_db(db_path)
    now_utc = datetime.now(timezone.utc).isoformat()
    rows = [
        (
            e.event_id,
            e.timestamp.isoformat(),
            e.source,
            e.event_type,
            e.user_id,
            e.account_id,
            e.device_id,
            e.ip_address,
            e.location,
            e.amount,
            e.action,
            e.risk_score,
            e.severity.value,
            e.status.value,
            json.dumps(e.metadata, default=str),
            now_utc
        )
        for e in events
    ]

    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.executemany("""
            INSERT INTO events (
                event_id, timestamp, source, event_type,
                user_id, account_id, device_id, ip_address,
                location, amount, action, risk_score,
                severity, status, metadata, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(event_id) DO NOTHING
        """, rows)
        return cursor.rowcount


def update_events(events: List[CanonicalEvent], db_path: Optional[str] = None) -> int:
    """Update existing events without creating or replacing records."""
    if not events:
        return 0

    init_db(db_path)
    rows = [
        (
            e.timestamp.isoformat(),
            e.source,
            e.event_type,
            e.user_id,
            e.account_id,
            e.device_id,
            e.ip_address,
            e.location,
            e.amount,
            e.action,
            e.risk_score,
            e.severity.value,
            e.status.value,
            json.dumps(e.metadata, default=str),
            e.event_id,
        )
        for e in events
    ]
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.executemany(
            """
            UPDATE events SET
                timestamp = ?, source = ?, event_type = ?, user_id = ?,
                account_id = ?, device_id = ?, ip_address = ?, location = ?,
                amount = ?, action = ?, risk_score = ?, severity = ?,
                status = ?, metadata = ?
            WHERE event_id = ?
            """,
            rows,
        )
        return cursor.rowcount


def get_event_by_id(event_id: str, db_path: Optional[str] = None) -> Optional[CanonicalEvent]:
    """Retrieves a single CanonicalEvent by its unique event_id."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM events WHERE event_id = ?", (event_id,))
        row = cursor.fetchone()
        if row is None:
            return None
        return _row_to_canonical_event(row)


def get_all_events(limit: int = 50, offset: int = 0, db_path: Optional[str] = None) -> List[CanonicalEvent]:
    """Retrieves a paginated list of CanonicalEvents, ordered by timestamp descending."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM events ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            (limit, offset)
        )
        rows = cursor.fetchall()
        return [_row_to_canonical_event(r) for r in rows]


def count_events(db_path: Optional[str] = None) -> int:
    """Returns the total number of events in the database."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM events")
        return cursor.fetchone()[0]


def check_db_health(db_path: Optional[str] = None) -> dict:
    """Verifies SQLite database connectivity and returns metadata."""
    try:
        init_db(db_path)
        count = count_events(db_path)
        path = get_db_path(db_path)
        return {
            "connected": True,
            "path": path,
            "total_events": count
        }
    except Exception as exc:
        return {
            "connected": False,
            "error": str(exc)
        }


def get_events_by_entity(entity_id: str, limit: int = 1000, db_path: Optional[str] = None) -> List[CanonicalEvent]:
    """
    Retrieves events matching an entity ID across supported entity fields,
    ordered chronologically (timestamp ascending) to support baseline profiling.
    """
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT * FROM events 
            WHERE user_id = ? OR account_id = ? OR device_id = ? OR ip_address = ? OR source = ?
            ORDER BY timestamp ASC 
            LIMIT ?
            """,
            (entity_id, entity_id, entity_id, entity_id, entity_id, limit)
        )
        rows = cursor.fetchall()
        return [_row_to_canonical_event(r) for r in rows]


def search_events(
    search_text: str,
    limit: int = 50,
    db_path: Optional[str] = None,
) -> List[CanonicalEvent]:
    """Find bounded event records using parameterized text matching.

    This is intentionally a lightweight retrieval primitive for investigation
    workflows. It searches indexed identity columns plus serialized metadata;
    callers must still treat the result as evidence rather than a conclusion.
    """
    term = (search_text or "").strip()
    if not term:
        return []
    init_db(db_path)
    pattern = f"%{term}%"
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT * FROM events
            WHERE event_id LIKE ?
               OR source LIKE ?
               OR event_type LIKE ?
               OR user_id LIKE ?
               OR account_id LIKE ?
               OR device_id LIKE ?
               OR ip_address LIKE ?
               OR location LIKE ?
               OR action LIKE ?
               OR metadata LIKE ?
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (pattern,) * 10 + (limit,),
        )
        return [_row_to_canonical_event(row) for row in cursor.fetchall()]


def get_all_entity_ids(db_path: Optional[str] = None) -> List[str]:
    """
    Retrieves distinct user and account identifiers for behavioral analytics.
    """
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT DISTINCT user_id AS eid FROM events WHERE user_id IS NOT NULL AND TRIM(user_id) != ''
            UNION
            SELECT DISTINCT account_id AS eid FROM events WHERE account_id IS NOT NULL AND TRIM(account_id) != ''
            """
        )
        rows = cursor.fetchall()
        return [r["eid"] for r in rows if r["eid"]]


def get_all_investigation_entity_ids(db_path: Optional[str] = None) -> List[str]:
    """Retrieve identifiers that can be searched in Copilot and graph workflows."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT DISTINCT user_id AS eid FROM events WHERE user_id IS NOT NULL AND TRIM(user_id) != ''
            UNION
            SELECT DISTINCT account_id AS eid FROM events WHERE account_id IS NOT NULL AND TRIM(account_id) != ''
            UNION
            SELECT DISTINCT device_id AS eid FROM events WHERE device_id IS NOT NULL AND TRIM(device_id) != ''
            UNION
            SELECT DISTINCT ip_address AS eid FROM events WHERE ip_address IS NOT NULL AND TRIM(ip_address) != ''
            UNION
            SELECT DISTINCT source AS eid FROM events WHERE source IS NOT NULL AND TRIM(source) != ''
            """
        )
        rows = cursor.fetchall()
        return [r["eid"] for r in rows if r["eid"]]
