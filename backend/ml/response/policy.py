from typing import List, Optional
import uuid
from backend.app.models import Alert, ResponseAction, ActionType, ActionStatus
from backend.app.database import get_event_by_id

class ActionPolicyEngine:
    def evaluate(self, alert: Alert, db_path: Optional[str] = None) -> List[ResponseAction]:
        """
        Evaluates an Alert and returns deterministic recommended response actions.
        Does not check for duplicates here; that is handled by the service.
        """
        actions = []
        
        target = alert.primary_entity_id
        entity_type = alert.primary_entity_type.lower() if alert.primary_entity_type else "unknown"
        
        # 1. IP Blocking Rule
        if alert.severity == "CRITICAL" and entity_type == "ip_address":
            actions.append(self._create_action(
                alert, ActionType.BLOCK_IP, target,
                "Simulated IP block recommended for CRITICAL risk IP."
            ))
            
        # 2. Account Disabling Rule
        if alert.severity == "CRITICAL" and entity_type in ["user", "account"]:
            actions.append(self._create_action(
                alert, ActionType.DISABLE_ACCOUNT, target,
                "Simulated account suspension recommended for CRITICAL risk user/account."
            ))
            
        # 3. Device Isolation Rule
        if alert.severity in ["HIGH", "CRITICAL"] and entity_type == "device":
            actions.append(self._create_action(
                alert, ActionType.ISOLATE_DEVICE, target,
                f"Simulated device isolation recommended for {alert.severity} risk device."
            ))
            
        # 4. Anomalous Authentication / Session Rule
        # We can detect this via behavioral summary or explain factors
        is_auth_anomaly = False
        if "HIGH_DEVIATION" in alert.behavioral_summary or "auth" in alert.description.lower():
            is_auth_anomaly = True
            
        # Alternatively, check underlying events
        if db_path and alert.related_event_ids:
            for ev_id in alert.related_event_ids:
                ev = get_event_by_id(ev_id, db_path=db_path)
                if ev and ev.event_type == "login" and ev.risk_score >= 80.0:
                    is_auth_anomaly = True
                    break
                    
        if is_auth_anomaly and entity_type in ["user", "account"]:
            actions.append(self._create_action(
                alert, ActionType.TERMINATE_SESSION, target,
                "Simulated session termination recommended due to high-risk anomalous authentication."
            ))
            
        # 5. Escalate Rule (General Fallback for HIGH/CRITICAL if no others apply, or universally)
        if alert.severity in ["HIGH", "CRITICAL"]:
            actions.append(self._create_action(
                alert, ActionType.ESCALATE_ALERT, target,
                f"Escalation recommended for {alert.severity} alert."
            ))
            
        return actions

    def _create_action(self, alert: Alert, act_type: ActionType, target: str, reason: str) -> ResponseAction:
        return ResponseAction(
            alert_id=alert.alert_id,
            action_type=act_type,
            target_entity=target,
            reason=reason,
            risk_score=alert.risk_score,
            severity=alert.severity,
            status=ActionStatus.RECOMMENDED,
            simulated=True,
            requires_approval=True
        )

default_policy_engine = ActionPolicyEngine()
