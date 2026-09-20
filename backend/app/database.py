import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Generator, List, Optional
from backend.app.models import CanonicalEvent, EventStatus, SeverityLevel

DEFAULT_DB_PATH = os.getenv(
    "SENTINEL_DB_PATH",
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "processed", "sentinelai.db")
)


def get_db_path(custom_path: Optional[str] = None) -> str:
    path = custom_path or DEFAULT_DB_PATH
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
            INSERT OR REPLACE INTO events (
                event_id, timestamp, source, event_type,
                user_id, account_id, device_id, ip_address,
                location, amount, action, risk_score,
                severity, status, metadata, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, rows)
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
    Retrieves events matching an entity ID (either user_id or account_id),
    ordered chronologically (timestamp ascending) to support baseline profiling.
    """
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT * FROM events 
            WHERE user_id = ? OR account_id = ? 
            ORDER BY timestamp ASC 
            LIMIT ?
            """,
            (entity_id, entity_id, limit)
        )
        rows = cursor.fetchall()
        return [_row_to_canonical_event(r) for r in rows]


def get_all_entity_ids(db_path: Optional[str] = None) -> List[str]:
    """
    Retrieves distinct entity identifiers (user_ids and account_ids) from SQLite.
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

