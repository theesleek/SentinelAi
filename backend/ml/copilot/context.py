import re
from typing import Dict, Any, List, Optional
import json

from backend.app.database import get_event_by_id, get_all_entity_ids, get_all_events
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
    
    def classify_intent(self, query: str) -> str:
        q = query.lower().strip()
        greetings = ["hi", "hello", "hey", "good morning", "good afternoon", "good evening"]
        if q in greetings:
            return "GREETING"
            
        overview_phrases = [
            "what is happening", "what's going on", "tell me about this system", 
            "give me an overview", "what's happening in security", 
            "summarize the current situation", "what should i investigate", 
            "what are the biggest risks", "show me the current threats",
            "i want to know about this"
        ]
        if any(phrase in q for phrase in overview_phrases):
            return "SECURITY_OVERVIEW"
            
        # Basic keyword classification for missing specific IDs but explicit intent
        if "explain" in q and "alert" not in q and "event" not in q and "entity" not in q:
             # Wait, usually explainability is for events, but keep it simple.
             pass

        ids = self.extract_ids(query)
        if ids["alerts"]:
            return "ALERT_QUERY"
        if ids["events"]:
            if "explain" in q:
                return "EXPLAINABILITY_QUERY"
            return "EVENT_QUERY"
        if len(ids["entities"]) >= 2 and ("path" in q or "connect" in q or "graph" in q or "relationship" in q):
            return "GRAPH_QUERY"
        if ids["entities"]:
            return "ENTITY_QUERY"
            
        return "UNKNOWN"
    
    def extract_ids(self, query: str) -> Dict[str, List[str]]:
        # Regex for ALT-XXXXX
        alert_ids = re.findall(r'ALT-[A-Z0-9]+', query.upper())
        # Regex for evt-XXXXX
        event_ids = re.findall(r'evt-[\w-]+', query)
        
        entity_ids = []
        entity_ids.extend(re.findall(r'user_[\w-]+', query))
        entity_ids.extend(re.findall(r'account_[\w-]+', query))
        entity_ids.extend(re.findall(r'device_[\w-]+', query))
        entity_ids.extend(re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', query))
        
        # Check against known entities
        try:
            all_known = get_all_entity_ids()
            for k in all_known:
                if k.lower() in query.lower():
                    entity_ids.append(k)
        except Exception:
            pass
        
        return {
            "alerts": list(set(alert_ids)),
            "events": list(set(event_ids)),
            "entities": list(set(entity_ids))
        }

    def build_context(self, query: str, db_path: Optional[str] = None) -> Dict[str, Any]:
        intent = self.classify_intent(query)
        
        if intent == "GREETING":
            return {"intent": "GREETING"}
            
        if intent == "SECURITY_OVERVIEW":
            # 6. SECURITY OVERVIEW CONTEXT
            alerts = get_alerts(limit=100, db_path=db_path)
            critical = [a for a in alerts if a.severity == "CRITICAL"]
            high = [a for a in alerts if a.severity == "HIGH"]
            
            top_alerts = get_alerts(severity="CRITICAL", limit=5, db_path=db_path)
            if not top_alerts:
                top_alerts = get_alerts(limit=5, db_path=db_path)
            
            events = get_all_events(limit=5, db_path=db_path)
            graph_summary = {}
            try:
                graph_summary = default_graph_service.get_summary()
            except Exception:
                pass
                
            return {
                "intent": "SECURITY_OVERVIEW",
                "context_type": "security_overview",
                "alert_stats": {
                    "total_alerts": len(alerts),
                    "critical_alerts": len(critical),
                    "high_alerts": len(high)
                },
                "top_alerts": [a.model_dump(mode="json") for a in top_alerts],
                "recent_events": [e.model_dump(mode="json") for e in events],
                "graph_summary": graph_summary,
                "behavior_summary": [],
                "sources": ["SystemOverview"]
            }

        ids = self.extract_ids(query)
        context = {
            "intent": intent,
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
                
        # 2. Keywords logic
        if not ids["alerts"] and ("highest risk" in query.lower() or "critical" in query.lower()):
            alerts = get_alerts(severity="CRITICAL", limit=5, db_path=db_path)
            if not alerts:
                alerts = get_alerts(limit=5, db_path=db_path) 
            for a in alerts:
                context["alerts"].append(a.model_dump(mode="json"))
                context["sources"].append(f"Alert:{a.alert_id}")
                
        # 3. Events & Explainability
        for event_id in ids["events"]:
            event = get_event_by_id(event_id, db_path=db_path)
            if event:
                context["events"].append(event.model_dump(mode="json"))
                context["sources"].append(f"Event:{event_id}")
                explain_resp = default_explain_service.explain(ExplainRequest(event_id=event_id), db_path=db_path)
                if explain_resp and explain_resp.status == "success":
                    context["events"].append({"explanation_for": event_id, "summary": explain_resp.explanation_summary})
                    context["sources"].append(f"Explainability:{event_id}")

        # 4. Entities & Risk Assessments
        for entity_id in ids["entities"]:
            assessments = default_risk_service.assess_entity(entity_id, limit=5, db_path=db_path)
            if assessments:
                context["entities"].append({
                    "entity_id": entity_id,
                    "recent_risk_assessments": [a.model_dump(mode="json") for a in assessments]
                })
                context["sources"].append(f"RiskAssessment:{entity_id}")
                
        # 5. Graph Paths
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
