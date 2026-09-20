import logging
from typing import List, Optional
from datetime import datetime, timezone

from backend.app.models import Alert, ResponseAction, AuditLogEntry, ActionStatus, ResponseActionDetail
from backend.ml.alerts.database import get_alert_by_id
from backend.ml.response.database import (
    save_response_action,
    get_response_actions,
    get_response_action_by_id,
    save_audit_log,
    get_audit_logs_for_action
)
from backend.ml.response.policy import default_policy_engine

logger = logging.getLogger("sentinelai-x.response")

class ResponseService:
    def __init__(self, policy_engine=default_policy_engine):
        self.policy_engine = policy_engine

    def recommend_actions(self, alert_id: str, db_path: Optional[str] = None) -> List[ResponseAction]:
        """Evaluates an alert and generates recommended response actions without executing them."""
        alert = get_alert_by_id(alert_id, db_path=db_path)
        if not alert:
            logger.warning(f"ResponseService: Alert {alert_id} not found.")
            return []
            
        recommended = self.policy_engine.evaluate(alert, db_path=db_path)
        
        # Prevent exact duplicates (same alert_id and action_type)
        existing = get_response_actions(alert_id=alert_id, db_path=db_path)
        existing_types = {act.action_type for act in existing}
        
        new_actions = []
        for action in recommended:
            if action.action_type not in existing_types:
                save_response_action(action, db_path=db_path)
                
                # Create initial audit log
                log_entry = AuditLogEntry(
                    action_id=action.action_id,
                    prev_status=None,
                    new_status=action.status,
                    reason=f"Action generated via policy evaluation for alert {alert_id}"
                )
                save_audit_log(log_entry, db_path=db_path)
                new_actions.append(action)
                
        return new_actions

    def get_all_actions(self, alert_id: Optional[str] = None, db_path: Optional[str] = None) -> List[ResponseAction]:
        return get_response_actions(alert_id=alert_id, db_path=db_path)

    def get_action_detail(self, action_id: str, db_path: Optional[str] = None) -> Optional[ResponseActionDetail]:
        action = get_response_action_by_id(action_id, db_path=db_path)
        if not action:
            return None
        logs = get_audit_logs_for_action(action_id, db_path=db_path)
        return ResponseActionDetail(action=action, audit_trail=logs)

    def update_action_status(self, action_id: str, new_status: ActionStatus, reason: str, db_path: Optional[str] = None) -> Optional[ResponseAction]:
        action = get_response_action_by_id(action_id, db_path=db_path)
        if not action:
            return None
            
        if action.status == new_status:
            return action # No change
            
        prev_status = action.status
        action.status = new_status
        save_response_action(action, db_path=db_path)
        
        log_entry = AuditLogEntry(
            action_id=action.action_id,
            prev_status=prev_status,
            new_status=new_status,
            reason=reason
        )
        save_audit_log(log_entry, db_path=db_path)
        
        return action

    def simulate_action(self, action_id: str, db_path: Optional[str] = None) -> Optional[ResponseActionDetail]:
        """
        Executes a safe simulation of an action.
        Only acts on APPROVED actions (or RECOMMENDED if bypass is enabled, but we enforce boundary here).
        """
        action = get_response_action_by_id(action_id, db_path=db_path)
        if not action:
            raise ValueError(f"Action {action_id} not found.")
            
        if action.status not in [ActionStatus.RECOMMENDED, ActionStatus.APPROVED]:
            raise ValueError(f"Cannot simulate action in status: {action.status}")
            
        if action.requires_approval and action.status != ActionStatus.APPROVED:
            raise ValueError(f"Action requires explicit approval before simulation.")
            
        # Perform simulation (NO REAL EXTERNAL ACTIONS)
        logger.info(f"SIMULATION EXECUTING: {action.action_type.value} against {action.target_entity}")
        
        # Transition to SIMULATED
        updated = self.update_action_status(
            action_id=action.action_id,
            new_status=ActionStatus.SIMULATED,
            reason="Action successfully simulated in sandboxed environment.",
            db_path=db_path
        )
        
        return self.get_action_detail(action_id, db_path=db_path)

default_response_service = ResponseService()
