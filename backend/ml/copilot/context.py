import re
from typing import Dict, Any, List, Optional
import json

from backend.app.database import get_event_by_id, get_all_entity_ids
from backend.ml.alerts.database import get_alert_by_id, get_alerts
from backend.ml.graph.service import default_graph_service
from backend.ml.risk.service import default_risk_service
from backend.ml.explain.service import default_explain_service
from backend.app.models import ExplainRequest

class ContextBuilder:
    """
    Lightweight deterministic context retrieval.
    Parses queries for specific IDs (alerts, entities, events) or keywords 
    to fetch relevant structured data.
    """
    
    def extract_ids(self, query: str) -> Dict[str, List[str]]:
        # Regex for ALT-XXXXX
        alert_ids = re.findall(r'ALT-[A-Z0-9]+', query.upper())
        # Regex for evt-XXXXX
        event_ids = re.findall(r'evt-[\w-]+', query)
        
        # We need a db_path injection point for testing, but typically context builder uses the default DB
        # To make it safer, we will just rely on regex for entities.
        # Let's match typical user_X, account_X, device_X, ip_addresses
        entity_ids = []
        entity_ids.extend(re.findall(r'user_[\w-]+', query))
        entity_ids.extend(re.findall(r'account_[\w-]+', query))
        entity_ids.extend(re.findall(r'device_[\w-]+', query))
        entity_ids.extend(re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', query))
        
        return {
            "alerts": list(set(alert_ids)),
            "events": list(set(event_ids)),
            "entities": list(set(entity_ids))
        }

    def build_context(self, query: str, db_path: Optional[str] = None) -> Dict[str, Any]:
        ids = self.extract_ids(query)
        context = {
            "alerts": [],
            "events": [],
            "entities": [],
            "graph_paths": [],
            "sources": []
        }
        
        # 1. Alerts
        for alert_id in ids["alerts"]:
            alert = get_alert_by_id(alert_id, db_path=db_path)
            if alert:
                context["alerts"].append(alert.model_dump(mode="json"))
                context["sources"].append(f"Alert:{alert_id}")
                
        # 2. Keywords logic (if no specific alerts are requested but they ask for highest risk)
        if not ids["alerts"] and ("highest risk" in query.lower() or "critical" in query.lower()):
            alerts = get_alerts(severity="CRITICAL", limit=5, db_path=db_path)
            if not alerts:
                alerts = get_alerts(limit=5, db_path=db_path) # Fallback to latest
            for a in alerts:
                context["alerts"].append(a.model_dump(mode="json"))
                context["sources"].append(f"Alert:{a.alert_id}")
                
        # 3. Events & Explainability
        for event_id in ids["events"]:
            event = get_event_by_id(event_id, db_path=db_path)
            if event:
                context["events"].append(event.model_dump(mode="json"))
                context["sources"].append(f"Event:{event_id}")
                # Try getting explanation
                explain_resp = default_explain_service.explain(ExplainRequest(event_id=event_id), db_path=db_path)
                if explain_resp and explain_resp.status == "success":
                    context["events"].append({"explanation_for": event_id, "summary": explain_resp.explanation_summary})
                    context["sources"].append(f"Explainability:{event_id}")

        # 4. Entities & Risk Assessments
        for entity_id in ids["entities"]:
            # Get latest risk assessments for entity
            assessments = default_risk_service.assess_entity(entity_id, limit=5, db_path=db_path)
            if assessments:
                context["entities"].append({
                    "entity_id": entity_id,
                    "recent_risk_assessments": [a.model_dump(mode="json") for a in assessments]
                })
                context["sources"].append(f"RiskAssessment:{entity_id}")
                
        # 5. Graph Paths (if multiple entities mentioned)
        if len(ids["entities"]) >= 2:
            ent1, ent2 = ids["entities"][0], ids["entities"][1]
            try:
                path = default_graph_service.find_path(ent1, ent2)
                if path and "error" not in path:
                    context["graph_paths"].append(path)
                    context["sources"].append(f"GraphPath:{ent1}->{ent2}")
            except Exception:
                pass

        return context
