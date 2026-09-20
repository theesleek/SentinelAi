import logging
from typing import List, Optional, Dict, Any

from backend.app.models import (
    Alert, AlertStatus, CanonicalEvent
)
from backend.app.database import get_event_by_id, get_all_events
from backend.ml.alerts.config import DEFAULT_ALERT_CONFIG
from backend.ml.alerts.correlator import AlertCorrelator
from backend.ml.alerts.database import (
    get_alert_by_id, get_alerts, get_alert_stats, save_alert
)

logger = logging.getLogger("sentinelai-x.alerts")

class AlertService:
    def __init__(self, config=DEFAULT_ALERT_CONFIG):
        self.config = config
        self.correlator = AlertCorrelator(config=config)
        
    def correlate_events(self, event_ids: Optional[List[str]] = None, limit: int = 100, db_path: Optional[str] = None) -> List[Alert]:
        """
        Manually trigger correlation for specific events or latest events.
        Usually called by POST /alerts/correlate.
        """
        events_to_process = []
        if event_ids:
            for eid in event_ids:
                event = get_event_by_id(eid, db_path=db_path)
                if event:
                    events_to_process.append(event)
        else:
            events_to_process = get_all_events(limit=limit, offset=0, db_path=db_path)
            
        # Reverse chronological order to process oldest first during manual run
        # Wait, get_all_events returns descending. Let's process oldest first to build alert history correctly.
        events_to_process.sort(key=lambda x: x.timestamp)
        
        return self.correlator.process_events(events_to_process, db_path=db_path)
        
    def get_alert(self, alert_id: str, db_path: Optional[str] = None) -> Optional[Alert]:
        return get_alert_by_id(alert_id, db_path=db_path)
        
    def get_alerts_filtered(
        self, 
        severity: Optional[str] = None, 
        status: Optional[str] = None, 
        entity_id: Optional[str] = None, 
        limit: int = 100,
        db_path: Optional[str] = None
    ) -> List[Alert]:
        return get_alerts(severity, status, entity_id, limit, db_path=db_path)
        
    def update_status(self, alert_id: str, status: AlertStatus, db_path: Optional[str] = None) -> Optional[Alert]:
        alert = get_alert_by_id(alert_id, db_path=db_path)
        if not alert:
            return None
        alert.status = status
        save_alert(alert, db_path=db_path)
        return alert

    def get_stats(self, db_path: Optional[str] = None) -> Dict[str, Any]:
        return get_alert_stats(db_path=db_path)

default_alert_service = AlertService()
