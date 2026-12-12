import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional

from backend.app.database import get_connection, init_db
from backend.app.models import (
    Incident,
    IncidentAuditEntry,
    IncidentEvidence,
    IncidentEvidenceType,
    IncidentStatus,
    IncidentTimelineEvent,
    SeverityLevel,
)


def init_incidents_db(db_path: Optional[str] = None) -> None:
    """Create the normalized incident/case tables and supporting indexes."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score REAL NOT NULL,
                owner TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_alerts (
                incident_id TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                PRIMARY KEY (incident_id, alert_id)
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_events (
                incident_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                PRIMARY KEY (incident_id, event_id)
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_evidence (
                evidence_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                record_id TEXT NOT NULL,
                summary TEXT NOT NULL,
                created_at TEXT NOT NULL,
                created_by TEXT
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_timeline (
                timeline_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                actor TEXT
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incident_audit (
                audit_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                actor TEXT,
                action TEXT NOT NULL,
                field_name TEXT,
                previous_value TEXT,
                new_value TEXT,
                reason TEXT
            )
            """
        )
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_owner ON incidents(owner)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incident_alerts_alert ON incident_alerts(alert_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incident_events_event ON incident_events(event_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incident_evidence_incident ON incident_evidence(incident_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incident_timeline_incident ON incident_timeline(incident_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incident_audit_incident ON incident_audit(incident_id)")


def _parse_datetime(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _row_to_incident(conn: sqlite3.Connection, row: sqlite3.Row) -> Incident:
    incident_id = row["incident_id"]
    cursor = conn.cursor()
    cursor.execute(
        "SELECT alert_id FROM incident_alerts WHERE incident_id = ? ORDER BY alert_id",
        (incident_id,),
    )
    alert_ids = [item["alert_id"] for item in cursor.fetchall()]
    cursor.execute(
        "SELECT event_id FROM incident_events WHERE incident_id = ? ORDER BY event_id",
        (incident_id,),
    )
    event_ids = [item["event_id"] for item in cursor.fetchall()]
    cursor.execute(
        "SELECT * FROM incident_evidence WHERE incident_id = ? ORDER BY created_at ASC",
        (incident_id,),
    )
    evidence = [
        IncidentEvidence(
            evidence_id=item["evidence_id"],
            evidence_type=IncidentEvidenceType(item["evidence_type"]),
            record_id=item["record_id"],
            summary=item["summary"],
            created_at=_parse_datetime(item["created_at"]),
            created_by=item["created_by"],
        )
        for item in cursor.fetchall()
    ]
    cursor.execute(
        "SELECT * FROM incident_timeline WHERE incident_id = ? ORDER BY timestamp ASC",
        (incident_id,),
    )
    timeline = [
        IncidentTimelineEvent(
            timeline_id=item["timeline_id"],
            timestamp=_parse_datetime(item["timestamp"]),
            event_type=item["event_type"],
            description=item["description"],
            actor=item["actor"],
        )
        for item in cursor.fetchall()
    ]
    cursor.execute(
        "SELECT * FROM incident_audit WHERE incident_id = ? ORDER BY timestamp ASC",
        (incident_id,),
    )
    audit_history = [
        IncidentAuditEntry(
            audit_id=item["audit_id"],
            timestamp=_parse_datetime(item["timestamp"]),
            actor=item["actor"],
            action=item["action"],
            field_name=item["field_name"],
            previous_value=item["previous_value"],
            new_value=item["new_value"],
            reason=item["reason"],
        )
        for item in cursor.fetchall()
    ]
    return Incident(
        incident_id=incident_id,
        title=row["title"],
        description=row["description"],
        status=IncidentStatus(row["status"]),
        severity=SeverityLevel(row["severity"]),
        risk_score=row["risk_score"],
        owner=row["owner"],
        created_at=_parse_datetime(row["created_at"]),
        updated_at=_parse_datetime(row["updated_at"]),
        alert_ids=alert_ids,
        event_ids=event_ids,
        evidence=evidence,
        timeline=timeline,
        audit_history=audit_history,
    )


def save_incident(incident: Incident, db_path: Optional[str] = None) -> None:
    init_incidents_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO incidents (
                incident_id, title, description, status, severity, risk_score,
                owner, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                title = excluded.title,
                description = excluded.description,
                status = excluded.status,
                severity = excluded.severity,
                risk_score = excluded.risk_score,
                owner = excluded.owner,
                updated_at = excluded.updated_at
            """,
            (
                incident.incident_id,
                incident.title,
                incident.description,
                incident.status.value,
                incident.severity.value,
                incident.risk_score,
                incident.owner,
                incident.created_at.isoformat(),
                incident.updated_at.isoformat(),
            ),
        )
        cursor.execute("DELETE FROM incident_alerts WHERE incident_id = ?", (incident.incident_id,))
        cursor.executemany(
            "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)",
            [(incident.incident_id, alert_id) for alert_id in incident.alert_ids],
        )
        cursor.execute("DELETE FROM incident_events WHERE incident_id = ?", (incident.incident_id,))
        cursor.executemany(
            "INSERT INTO incident_events (incident_id, event_id) VALUES (?, ?)",
            [(incident.incident_id, event_id) for event_id in incident.event_ids],
        )
        cursor.execute("DELETE FROM incident_evidence WHERE incident_id = ?", (incident.incident_id,))
        cursor.executemany(
            """
            INSERT INTO incident_evidence
            (evidence_id, incident_id, evidence_type, record_id, summary, created_at, created_by)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    item.evidence_id,
                    incident.incident_id,
                    item.evidence_type.value,
                    item.record_id,
                    item.summary,
                    item.created_at.isoformat(),
                    item.created_by,
                )
                for item in incident.evidence
            ],
        )
        cursor.execute("DELETE FROM incident_timeline WHERE incident_id = ?", (incident.incident_id,))
        cursor.executemany(
            """
            INSERT INTO incident_timeline
            (timeline_id, incident_id, timestamp, event_type, description, actor)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    item.timeline_id,
                    incident.incident_id,
                    item.timestamp.isoformat(),
                    item.event_type,
                    item.description,
                    item.actor,
                )
                for item in incident.timeline
            ],
        )
        cursor.execute("DELETE FROM incident_audit WHERE incident_id = ?", (incident.incident_id,))
        cursor.executemany(
            """
            INSERT INTO incident_audit
            (audit_id, incident_id, timestamp, actor, action, field_name,
             previous_value, new_value, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    item.audit_id,
                    incident.incident_id,
                    item.timestamp.isoformat(),
                    item.actor,
                    item.action,
                    item.field_name,
                    item.previous_value,
                    item.new_value,
                    item.reason,
                )
                for item in incident.audit_history
            ],
        )


def get_incident_by_id(incident_id: str, db_path: Optional[str] = None) -> Optional[Incident]:
    init_incidents_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        row = cursor.fetchone()
        return _row_to_incident(conn, row) if row else None


def get_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    owner: Optional[str] = None,
    limit: int = 100,
    db_path: Optional[str] = None,
) -> List[Incident]:
    init_incidents_db(db_path)
    query = "SELECT * FROM incidents WHERE 1=1"
    params: List[Any] = []
    if status:
        query += " AND status = ?"
        params.append(status.upper())
    if severity:
        query += " AND severity = ?"
        params.append(severity.upper())
    if owner:
        query += " AND owner = ?"
        params.append(owner)
    query += " ORDER BY updated_at DESC LIMIT ?"
    params.append(limit)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(query, tuple(params))
        return [_row_to_incident(conn, row) for row in cursor.fetchall()]


def get_incident_audit(incident_id: str, db_path: Optional[str] = None) -> List[IncidentAuditEntry]:
    incident = get_incident_by_id(incident_id, db_path=db_path)
    return incident.audit_history if incident else []
