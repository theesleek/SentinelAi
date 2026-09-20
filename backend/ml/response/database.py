import sqlite3
import json
from typing import List, Optional
from datetime import datetime, timezone
from backend.app.database import get_connection, DEFAULT_DB_PATH
from backend.app.models import ResponseAction, AuditLogEntry, ActionType, ActionStatus

def init_response_db(db_path: str = DEFAULT_DB_PATH):
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS response_actions (
                action_id TEXT PRIMARY KEY,
                alert_id TEXT,
                action_type TEXT,
                target_entity TEXT,
                reason TEXT,
                risk_score REAL,
                severity TEXT,
                status TEXT,
                created_at TEXT,
                simulated INTEGER,
                requires_approval INTEGER
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS response_audit_logs (
                log_id TEXT PRIMARY KEY,
                action_id TEXT,
                timestamp TEXT,
                prev_status TEXT,
                new_status TEXT,
                reason TEXT
            )
        """)
        conn.commit()

def save_response_action(action: ResponseAction, db_path: str = DEFAULT_DB_PATH):
    init_response_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO response_actions
            (action_id, alert_id, action_type, target_entity, reason, risk_score, severity, status, created_at, simulated, requires_approval)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            action.action_id,
            action.alert_id,
            action.action_type.value,
            action.target_entity,
            action.reason,
            action.risk_score,
            action.severity,
            action.status.value,
            action.created_at.isoformat(),
            int(action.simulated),
            int(action.requires_approval)
        ))
        conn.commit()

def get_response_actions(alert_id: Optional[str] = None, db_path: str = DEFAULT_DB_PATH) -> List[ResponseAction]:
    init_response_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        if alert_id:
            cursor.execute("SELECT * FROM response_actions WHERE alert_id = ? ORDER BY created_at DESC", (alert_id,))
        else:
            cursor.execute("SELECT * FROM response_actions ORDER BY created_at DESC")
        
        actions = []
        for row in cursor.fetchall():
            actions.append(ResponseAction(
                action_id=row["action_id"],
                alert_id=row["alert_id"],
                action_type=ActionType(row["action_type"]),
                target_entity=row["target_entity"],
                reason=row["reason"],
                risk_score=row["risk_score"],
                severity=row["severity"],
                status=ActionStatus(row["status"]),
                created_at=datetime.fromisoformat(row["created_at"]),
                simulated=bool(row["simulated"]),
                requires_approval=bool(row["requires_approval"])
            ))
        return actions

def get_response_action_by_id(action_id: str, db_path: str = DEFAULT_DB_PATH) -> Optional[ResponseAction]:
    init_response_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM response_actions WHERE action_id = ?", (action_id,))
        row = cursor.fetchone()
        if not row:
            return None
            
        return ResponseAction(
            action_id=row["action_id"],
            alert_id=row["alert_id"],
            action_type=ActionType(row["action_type"]),
            target_entity=row["target_entity"],
            reason=row["reason"],
            risk_score=row["risk_score"],
            severity=row["severity"],
            status=ActionStatus(row["status"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            simulated=bool(row["simulated"]),
            requires_approval=bool(row["requires_approval"])
        )

def save_audit_log(entry: AuditLogEntry, db_path: str = DEFAULT_DB_PATH):
    init_response_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO response_audit_logs
            (log_id, action_id, timestamp, prev_status, new_status, reason)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            entry.log_id,
            entry.action_id,
            entry.timestamp.isoformat(),
            entry.prev_status.value if entry.prev_status else None,
            entry.new_status.value,
            entry.reason
        ))
        conn.commit()

def get_audit_logs_for_action(action_id: str, db_path: str = DEFAULT_DB_PATH) -> List[AuditLogEntry]:
    init_response_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM response_audit_logs WHERE action_id = ? ORDER BY timestamp ASC", (action_id,))
        
        logs = []
        for row in cursor.fetchall():
            logs.append(AuditLogEntry(
                log_id=row["log_id"],
                action_id=row["action_id"],
                timestamp=datetime.fromisoformat(row["timestamp"]),
                prev_status=ActionStatus(row["prev_status"]) if row["prev_status"] else None,
                new_status=ActionStatus(row["new_status"]),
                reason=row["reason"]
            ))
        return logs
