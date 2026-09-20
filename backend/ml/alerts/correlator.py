import logging
import uuid
from typing import List, Optional
from datetime import datetime, timezone

from backend.app.models import CanonicalEvent, Alert, AlertStatus, SeverityLevel, ExplainRequest
from backend.ml.alerts.config import DEFAULT_ALERT_CONFIG
from backend.ml.alerts.database import save_alert, get_active_alerts_by_entity
from backend.ml.risk.service import default_risk_service
from backend.ml.explain.service import default_explain_service

logger = logging.getLogger("sentinelai-x.alerts")

class AlertCorrelator:
    def __init__(self, config=DEFAULT_ALERT_CONFIG):
        self.config = config

    def get_primary_entity(self, event: CanonicalEvent) -> tuple[Optional[str], Optional[str]]:
        if event.user_id:
            return event.user_id, "user"
        if event.account_id:
            return event.account_id, "account"
        if event.device_id:
            return event.device_id, "device"
        if event.ip_address:
            return event.ip_address, "ip_address"
        return None, None
        
    def _get_severity(self, risk_score: float) -> SeverityLevel:
        if risk_score >= 75.0:
            return SeverityLevel.CRITICAL
        elif risk_score >= 50.0:
            return SeverityLevel.HIGH
        elif risk_score >= 25.0:
            return SeverityLevel.MEDIUM
        return SeverityLevel.LOW

    def process_events(self, events: List[CanonicalEvent], db_path: Optional[str] = None) -> List[Alert]:
        alerts_updated_or_created = []
        
        for event in events:
            score = event.risk_score or 0.0
            if score < self.config.min_risk_to_alert:
                continue
                
            entity_id, entity_type = self.get_primary_entity(event)
            if not entity_id:
                logger.warning(f"Event {event.event_id} has high risk but no primary entity to correlate. Skipping alert.")
                continue
                
            # Get active alerts for this entity
            active_alerts = get_active_alerts_by_entity(entity_id, db_path=db_path)
            
            # Find an active alert within the correlation window
            target_alert = None
            now = datetime.now(timezone.utc)
            event_ts = event.timestamp
            
            for alert in active_alerts:
                time_diff = abs((event_ts - alert.updated_at).total_seconds())
                if time_diff <= self.config.correlation_window_seconds:
                    target_alert = alert
                    break
                    
            # Gather enrichments
            risk_assessment = default_risk_service.assess_event(event.event_id, db_path=db_path)
            explain_resp = default_explain_service.explain(
                ExplainRequest(event_id=event.event_id), 
                db_path=db_path
            )
            
            risk_factors = risk_assessment.risk_factors if risk_assessment else []
            detection_class = risk_assessment.detection_classification if risk_assessment else None
            behavior_status = risk_assessment.behavior_status if risk_assessment else None
            
            explain_summary = None
            if explain_resp and explain_resp.status == "success":
                explain_summary = explain_resp.explanation_summary
            
            if target_alert:
                # Update existing alert
                if event.event_id not in target_alert.related_event_ids:
                    target_alert.related_event_ids.append(event.event_id)
                
                target_alert.risk_score = max(target_alert.risk_score, score)
                target_alert.severity = self._get_severity(target_alert.risk_score)
                target_alert.updated_at = max(target_alert.updated_at, event_ts)
                
                # Merge risk factors uniquely
                for rf in risk_factors:
                    if rf not in target_alert.risk_factors:
                        target_alert.risk_factors.append(rf)
                        
                if detection_class and detection_class not in (target_alert.detection_summary or ""):
                    target_alert.detection_summary = detection_class
                    
                if behavior_status and behavior_status not in (target_alert.behavioral_summary or ""):
                    target_alert.behavioral_summary = behavior_status
                    
                if explain_summary:
                    target_alert.explanation_summary = explain_summary
                    
                save_alert(target_alert, db_path=db_path)
                alerts_updated_or_created.append(target_alert)
            else:
                # Create new alert
                new_alert = Alert(
                    alert_id=f"ALT-{uuid.uuid4().hex[:8].upper()}",
                    title=f"Security Alert for {entity_type} {entity_id}",
                    description=f"Correlated high-risk activity detected for {entity_type} {entity_id}.",
                    severity=self._get_severity(score),
                    risk_score=score,
                    status=AlertStatus.NEW,
                    created_at=event_ts,
                    updated_at=event_ts,
                    primary_entity_id=entity_id,
                    primary_entity_type=entity_type,
                    related_event_ids=[event.event_id],
                    detection_summary=detection_class,
                    behavioral_summary=behavior_status,
                    risk_factors=risk_factors,
                    explanation_summary=explain_summary
                )
                save_alert(new_alert, db_path=db_path)
                alerts_updated_or_created.append(new_alert)
                
        return alerts_updated_or_created
