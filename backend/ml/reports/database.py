import sqlite3
import json
from typing import List, Optional
from datetime import datetime, timezone
from backend.app.database import get_connection, DEFAULT_DB_PATH
from backend.app.models import IncidentReport, TimelineEvent

def init_reports_db(db_path: str = DEFAULT_DB_PATH):
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incident_reports (
                report_id TEXT PRIMARY KEY,
                alert_id TEXT,
                incident_id TEXT,
                generated_at TEXT,
                title TEXT,
                severity TEXT,
                risk_score REAL,
                filepath TEXT,
                full_json TEXT
            )
        """)
        columns = {row["name"] for row in cursor.execute("PRAGMA table_info(incident_reports)").fetchall()}
        if "incident_id" not in columns:
            cursor.execute("ALTER TABLE incident_reports ADD COLUMN incident_id TEXT")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_incident_reports_incident ON incident_reports(incident_id)")
        conn.commit()

def save_report(report: IncidentReport, db_path: str = DEFAULT_DB_PATH):
    init_reports_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO incident_reports
            (report_id, alert_id, incident_id, generated_at, title, severity, risk_score, filepath, full_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            report.report_id,
            report.alert_id,
            report.incident_id,
            report.generated_at.isoformat(),
            report.title,
            report.severity,
            report.risk_score,
            report.filepath,
            report.model_dump_json()
        ))
        conn.commit()

def get_report_by_id(report_id: str, db_path: str = DEFAULT_DB_PATH) -> Optional[IncidentReport]:
    init_reports_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT full_json FROM incident_reports WHERE report_id = ?", (report_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return IncidentReport.model_validate_json(row["full_json"])

def get_reports(alert_id: Optional[str] = None, db_path: str = DEFAULT_DB_PATH) -> List[IncidentReport]:
    init_reports_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        if alert_id:
            cursor.execute("SELECT full_json FROM incident_reports WHERE alert_id = ? ORDER BY generated_at DESC", (alert_id,))
        else:
            cursor.execute("SELECT full_json FROM incident_reports ORDER BY generated_at DESC")
        
        reports = []
        for row in cursor.fetchall():
            reports.append(IncidentReport.model_validate_json(row["full_json"]))
        return reports
