import json
import sqlite3
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone

from backend.app.database import get_connection, init_db
from backend.app.models import Alert, AlertStatus, SeverityLevel

def init_alerts_db(db_path: Optional[str] = None) -> None:
    # Ensure base db is initialized first
    init_db(db_path)
    
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score REAL NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                primary_entity_id TEXT NOT NULL,
                primary_entity_type TEXT NOT NULL,
                related_event_ids TEXT NOT NULL,
                detection_summary TEXT,
                behavioral_summary TEXT,
                risk_factors TEXT,
                explanation_summary TEXT
            )
        """)
        
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_primary_entity_id ON alerts(primary_entity_id)")

def _row_to_alert(row: sqlite3.Row) -> Alert:
    return Alert(
        alert_id=row["alert_id"],
        title=row["title"],
        description=row["description"],
        severity=SeverityLevel(row["severity"]) if row["severity"] in SeverityLevel.__members__ else SeverityLevel.INFO,
        risk_score=row["risk_score"],
        status=AlertStatus(row["status"]) if row["status"] in AlertStatus.__members__ else AlertStatus.NEW,
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
        primary_entity_id=row["primary_entity_id"],
        primary_entity_type=row["primary_entity_type"],
        related_event_ids=json.loads(row["related_event_ids"]),
        detection_summary=row["detection_summary"],
        behavioral_summary=row["behavioral_summary"],
        risk_factors=json.loads(row["risk_factors"]) if row["risk_factors"] else [],
        explanation_summary=row["explanation_summary"]
    )

def save_alert(alert: Alert, db_path: Optional[str] = None) -> None:
    init_alerts_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO alerts (
                alert_id, title, description, severity, risk_score, status,
                created_at, updated_at, primary_entity_id, primary_entity_type,
                related_event_ids, detection_summary, behavioral_summary,
                risk_factors, explanation_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert.alert_id,
            alert.title,
            alert.description,
            alert.severity.value,
            alert.risk_score,
            alert.status.value,
            alert.created_at.isoformat(),
            alert.updated_at.isoformat(),
            alert.primary_entity_id,
            alert.primary_entity_type,
            json.dumps(alert.related_event_ids),
            alert.detection_summary,
            alert.behavioral_summary,
            json.dumps(alert.risk_factors),
            alert.explanation_summary
        ))

def get_alert_by_id(alert_id: str, db_path: Optional[str] = None) -> Optional[Alert]:
    init_alerts_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,))
        row = cursor.fetchone()
        if row is None:
            return None
        return _row_to_alert(row)

def get_alerts(
    severity: Optional[str] = None, 
    status: Optional[str] = None, 
    entity_id: Optional[str] = None,
    limit: int = 100,
    db_path: Optional[str] = None
) -> List[Alert]:
    init_alerts_db(db_path)
    query = "SELECT * FROM alerts WHERE 1=1"
    params = []
    
    if severity:
        query += " AND severity = ?"
        params.append(severity.upper())
    if status:
        query += " AND status = ?"
        params.append(status.upper())
    if entity_id:
        query += " AND primary_entity_id = ?"
        params.append(entity_id)
        
    query += " ORDER BY updated_at DESC LIMIT ?"
    params.append(limit)
    
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(query, tuple(params))
        rows = cursor.fetchall()
        return [_row_to_alert(r) for r in rows]

def get_alerts_by_risk(limit: int = 8, db_path: Optional[str] = None) -> List[Alert]:
    """Return the highest-risk alerts across the full tenant alert table."""
    if limit < 1:
        raise ValueError("limit must be a positive integer.")
    init_alerts_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM alerts ORDER BY risk_score DESC, updated_at DESC, alert_id ASC LIMIT ?",
            (limit,),
        )
        rows = cursor.fetchall()
        return [_row_to_alert(row) for row in rows]


def get_active_alerts_by_entity(entity_id: str, db_path: Optional[str] = None) -> List[Alert]:
    """Get non-closed alerts for an entity for correlation window checks."""
    init_alerts_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM alerts WHERE primary_entity_id = ? AND status NOT IN ('RESOLVED', 'CLOSED') ORDER BY updated_at DESC", 
            (entity_id,)
        )
        rows = cursor.fetchall()
        return [_row_to_alert(r) for r in rows]

def get_alert_stats(db_path: Optional[str] = None) -> Dict[str, Any]:
    init_alerts_db(db_path)
    stats = {
        "total_alerts": 0,
        "by_severity": {},
        "by_status": {}
    }
    
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        
        # Total
        cursor.execute("SELECT COUNT(*) FROM alerts")
        stats["total_alerts"] = cursor.fetchone()[0]
        
        # By Severity
        cursor.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity")
        for row in cursor.fetchall():
            stats["by_severity"][row[0]] = row[1]
            
        # By Status
        cursor.execute("SELECT status, COUNT(*) FROM alerts GROUP BY status")
        for row in cursor.fetchall():
            stats["by_status"][row[0]] = row[1]
            
    return stats

def clear_alerts(db_path: Optional[str] = None) -> None:
    init_alerts_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM alerts")
