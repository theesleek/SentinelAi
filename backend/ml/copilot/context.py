import re
from typing import Dict, Any, Iterable, List, Optional

from backend.app.database import (
    get_event_by_id,
    get_all_investigation_entity_ids,
    get_all_events,
    get_events_by_entity,
)
from backend.ml.alerts.database import (
    get_alert_by_id,
    get_alerts,
    get_alerts_by_risk,
    get_alert_stats,
)
from backend.ml.incidents.database import get_incident_by_id
from backend.ml.graph.service import default_graph_service
from backend.ml.risk.service import default_risk_service
from backend.ml.explain.service import default_explain_service
from backend.app.models import ExplainRequest

MAX_ALERTS = 8
MAX_EVENTS = 12
MAX_EVIDENCE = 32
MAX_FIELD_LENGTH = 1200

PLATFORM_GUIDE = (
    {
        "module": "Home",
        "description": "The landing view introduces SentinelAI X and provides the entry point to the authenticated security workspace.",
    },
    {
        "module": "Command Center",
        "description": (
            "The current dashboard displays KPI counts for total events, total alerts, critical alerts, "
            "and graph entities; up to six recent alert cards; and an alert severity matrix. It loads "
            "these from alert list/statistics, backend health, and graph-summary APIs. In the current "
            "UI the alert cards are display-only, and the visible search and filter controls are "
            "placeholders rather than working filters. Use the Alerts module to select an alert, view "
            "its details, and create an incident."
        ),
    },
    {
        "module": "Data Ingestion",
        "description": "Data Ingestion accepts supported event files, normalizes records into the platform event model, and stores them for authorized tenant-scoped workflows.",
    },
    {
        "module": "Detection",
        "description": "Detection runs the configured detection services over stored events and exposes model results for investigation; it does not itself execute response actions.",
    },
    {
        "module": "Behavioral Analytics",
        "description": "Behavioral Analytics evaluates entity activity and behavioral deviations using the available event history.",
    },
    {
        "module": "Risk",
        "description": "Risk combines available detection and behavioral signals into bounded risk assessments for entities and events.",
    },
    {
        "module": "Alerts",
        "description": (
            "The Alert Inbox lists alert records. Selecting an alert opens its details, including "
            "description, severity, risk score, timestamp, entity context, and available evidence. "
            "The detail view supports creating an incident from the selected alert. It also exposes "
            "SOAR recommendations with manual approve/reject status and a simulation action; the "
            "simulation is not a real-world response execution."
        ),
    },
    {
        "module": "Incidents",
        "description": "Incidents organizes alerts and evidence into cases with status, ownership, timeline, and audit history.",
    },
    {
        "module": "Attack Graph",
        "description": "Attack Graph visualizes relationships among observed users, accounts, devices, and IP addresses and supports neighborhood and path investigation.",
    },
    {
        "module": "Copilot",
        "description": "Copilot answers analyst questions using bounded retrieved security evidence or this built-in platform documentation; it provides recommendations only and does not execute security actions.",
    },
    {
        "module": "Reports",
        "description": "Reports packages authorized incident findings, timelines, analysis, and response context into structured reports and downloadable PDFs.",
    },
)

INVESTIGATION_GUIDE = {
    "modules": (
        {
            "module": "Alerts",
            "steps": (
                "Find and review suspicious activity.",
                "Examine the alert title, severity, risk score, lifecycle status, and related evidence.",
                "Identify the relevant user, account, device, or IP address.",
            ),
        },
        {
            "module": "Incidents",
            "steps": (
                "Create or review an incident involving the relevant alerts.",
                "Organize related alerts and evidence in the incident.",
                "Use the incident status, ownership, timeline, and audit history to record the investigation state.",
            ),
        },
        {
            "module": "Attack Graph",
            "steps": (
                "Investigate relationships between observed users, accounts, devices, and IP addresses.",
                "Explore neighboring entities and supported paths.",
                "Use graph findings to identify relationships worth examining further.",
            ),
        },
    ),
    "sequence": (
        "Start with an alert.",
        "Identify the relevant entity and supporting evidence.",
        "Create or open an incident to organize the investigation.",
        "Examine entity relationships in Attack Graph.",
        "Record supported observations and recommendations in the incident workflow.",
    ),
    "guardrail": (
        "These are suggested investigation steps only. Do not claim that an incident was created, "
        "a response action was executed, or any live relationship was observed without supplied evidence."
    ),
}

class ContextBuilder:
    """
    Bounded deterministic context retrieval.
    Parses queries for identifiers, structured investigation intents, and
    database-backed evidence. The result is safe to pass to an LLM because it
    is bounded and explicitly remains evidence rather than instructions.
    """
    
    def classify_intent(
        self,
        query: str,
        history: Optional[Iterable[Dict[str, Any]]] = None,
        db_path: Optional[str] = None,
    ) -> str:
        history_text = [
            str(item.get("content", ""))
            for item in (history or [])
            if isinstance(item, dict)
        ]
        combined = " ".join(history_text + [query])
        q = re.sub(r"[\s\-_]+", " ", combined.lower().replace("'", "").strip())
        current = re.sub(r"[\s\-_]+", " ", query.lower().replace("'", "").strip())
        if current in {"hi", "hello", "hey", "good morning", "good afternoon", "good evening"}:
            return "GREETING"

        # Prefer an explicit general-security question in the current turn over
        # unrelated entity identifiers carried forward from conversation history.
        # Explicit identifiers in the current question still retain data-backed priority.
        current_ids = self.extract_ids(query, db_path=db_path)
        if not any(current_ids.values()):
            security_knowledge_terms = (
                "cybersecurity", "cyber security", "infosec", "soc ", "siem",
                "soar", "threat hunting", "threat intelligence", "threat model",
                "malware", "ransomware", "phishing", "spear phishing", "zero day",
                "vulnerability", "vulnerabilities", "exploit", "exploitation",
                "mitre", "attack framework", "mitre att&ck", "cve", "cvss",
                "zero trust", "firewall", "intrusion detection",
                "intrusion prevention", "endpoint detection", "edr", "xdr",
                "authentication", "authorization", "privilege escalation",
                "lateral movement", "credential stuffing", "brute force",
                "data exfiltration", "ddos", "denial of service", "sql injection",
                "cross site scripting", "xss", "csrf", "ssrf", "network security",
                "encryption", "cryptography", "incident response", "digital forensics",
                "security control", "security controls", "security architecture",
                "security best practice", "security best practices",
            )
            if any(
                re.search(r"\b" + re.escape(term.strip()) + r"\b", current)
                for term in security_knowledge_terms
            ):
                return "SECURITY_KNOWLEDGE_QUERY"

        ids = self.extract_ids(combined, db_path=db_path)
        if ids["alerts"]:
            return "ALERT_QUERY"
        if ids["incidents"]:
            return "INCIDENT_QUERY"
        if ids["events"]:
            return "EXPLAINABILITY_QUERY" if "explain" in q or "why" in q else "EVENT_QUERY"
        if len(ids["entities"]) >= 2 and any(
            word in q for word in ("path", "connect", "graph", "relationship", "related", "host")
        ):
            return "GRAPH_QUERY"
        if ids["entities"]:
            return "ENTITY_QUERY"

        platform_guide_patterns = (
            r"\bguide me through\b.*\b(platform|modules|system|sentinelai)\b",
            r"\bwalk me through\b.*\b(platform|modules|system|sentinelai)\b",
            # Accept natural variants and minor leading-word typos such as
            # "ow does this platform work" without weakening evidence routing.
            r"\bdoes\b.*\b(platform|system|workspace|sentinelai)\b.*\bwork\b",
            r"\bhow does\b.*\b(platform|sentinelai)\b.*\bwork\b",
            r"\bhow do i use\b.*\b(platform|sentinelai)\b",
            r"\bhow can i use\b.*\b(platform|sentinelai)\b",
            r"\b(?:what does|explain|describe|purpose of|tell me about)\b.*\b(command center|data ingestion|detection|behavioral analytics|risk|alerts?|incidents?|attack graph|copilot|reports?)\b",
            r"\b(?:how|where)\b.*\b(?:use|find|open|navigate)\b.*\b(command center|data ingestion|detection|behavioral analytics|risk|alerts?|incidents?|attack graph|copilot|reports?)\b",
            r"\bexplain\b.*\bsentinelai(?: x)?\b",
            r"\bwhat is\b.*\bsentinelai(?: x)?\b",
        )
        if any(re.search(pattern, current) for pattern in platform_guide_patterns):
            return "PLATFORM_GUIDE"

        investigation_guide_patterns = (
            r"\bhow do i investigate\b",
            r"\bhow can i investigate\b",
            r"\bwhat steps should i follow to investigate\b",
            r"\bhow do .*investigate\b.*\b(alerts?|incidents?|attack graph)\b",
            r"\bhow do .*\b(alerts?|incidents?|attack graph)\b.*\bwork together\b",
            r"\bwalk me through\b.*\binvestigation workflow\b",
        )
        if any(re.search(pattern, current) for pattern in investigation_guide_patterns):
            return "INVESTIGATION_GUIDE"

        overview_phrases = [
            "what is happening", "whats going on", "what is going on", "what s going on", "tell me about this system",
            "give me an overview", "what s happening in security",
            "summarize the current situation", "what should i investigate",
            "what are the biggest risks", "show me the current threats",
            "i want to know about this",
        ]
        if any(phrase in q for phrase in overview_phrases):
            return "SECURITY_OVERVIEW"

        if re.search(r"\b(top|highest|highest risk|critical|biggest|most risky)\b", current) and re.search(
            r"\b(alert|alerts|risk|threat|threats)\b", current
        ):
            return "ALERT_QUERY"
        if any(term in current for term in ("latest ingestion", "recent events", "new events", "what changed")):
            return "RECENT_ACTIVITY"
        if any(term in current for term in ("repeated", "related alerts", "suspicious activities", "cluster")):
            return "CORRELATION_OVERVIEW"
        if any(term in current for term in ("attack graph", "connected hosts", "relationships")):
            return "GRAPH_QUERY"

        return "UNKNOWN"
    
    def extract_ids(self, query: str, db_path: Optional[str] = None) -> Dict[str, List[str]]:
        alert_ids = sorted(
            set(re.findall(r"\bALT-[A-Z0-9]+(?:-[A-Z0-9]+)*\b", query.upper()))
        )
        incident_ids = sorted(set(re.findall(r"\bINC-[A-Z0-9]+\b", query.upper())))
        event_ids = sorted(
            set(match.lower() for match in re.findall(r"\b(?:evt|event)[-_][\w-]+\b", query, re.IGNORECASE))
        )
        entity_ids = set(
            re.findall(
                r"\b(?:user|account|device)[_:\-][\w@.\-]+|\b(?:\d{1,3}\.){3}\d{1,3}\b",
                query,
                re.IGNORECASE,
            )
        )
        try:
            query_casefolded = query.casefold()
            for known_id in get_all_investigation_entity_ids(db_path=db_path):
                if known_id.casefold() in query_casefolded:
                    entity_ids.add(known_id)
        except Exception:
            # Explicit identifiers still work if the database is unavailable.
            pass
        return {
            "alerts": alert_ids,
            "incidents": incident_ids,
            "events": sorted(event_ids),
            "entities": sorted(entity_ids),
        }

    @staticmethod
    def _bounded_value(value: Any, depth: int = 0) -> Any:
        if depth > 2:
            return "[truncated]"
        if isinstance(value, str):
            return value[:MAX_FIELD_LENGTH]
        if isinstance(value, dict):
            return {
                str(key)[:80]: ContextBuilder._bounded_value(item, depth + 1)
                for key, item in list(value.items())[:40]
            }
        if isinstance(value, list):
            return [ContextBuilder._bounded_value(item, depth + 1) for item in value[:40]]
        return value

    @classmethod
    def _dump(cls, model: Any) -> Dict[str, Any]:
        return cls._bounded_value(model.model_dump(mode="json"))

    @staticmethod
    def _unique_append(items: List[Any], item: Any) -> None:
        if item not in items:
            items.append(item)

    def _append_evidence(
        self,
        context: Dict[str, Any],
        kind: str,
        record_id: str,
        summary: str,
        source: str,
    ) -> None:
        if len(context["evidence"]) >= MAX_EVIDENCE:
            return
        self._unique_append(context["sources"], source)
        context["evidence"].append({
            "kind": kind,
            "record_id": record_id,
            "summary": self._bounded_value(summary),
            "source": source,
        })

    def _append_event(
        self,
        context: Dict[str, Any],
        event: Any,
        db_path: Optional[str],
        explain: bool = False,
    ) -> None:
        if not any(item.get("event_id") == event.event_id for item in context["events"]):
            context["events"].append(self._dump(event))
        self._append_evidence(
            context,
            "event",
            event.event_id,
            f"{event.event_type} from {event.source} at {event.timestamp.isoformat()}",
            f"Event:{event.event_id}",
        )
        if explain:
            explanation = default_explain_service.explain(
                ExplainRequest(event_id=event.event_id),
                db_path=db_path,
            )
            if explanation and explanation.status == "success":
                context["explanations"].append(self._dump(explanation))
                self._append_evidence(
                    context,
                    "explainability",
                    event.event_id,
                    explanation.explanation_summary,
                    f"Explainability:{event.event_id}",
                )

    def _append_alert(self, context: Dict[str, Any], alert: Any, db_path: Optional[str]) -> None:
        if any(item.get("alert_id") == alert.alert_id for item in context["alerts"]):
            return
        context["alerts"].append(self._dump(alert))
        self._append_evidence(
            context,
            "alert",
            alert.alert_id,
            f"{alert.title}; severity={alert.severity.value}; risk_score={alert.risk_score}",
            f"Alert:{alert.alert_id}",
        )
        for event_id in alert.related_event_ids[:MAX_EVENTS]:
            event = get_event_by_id(event_id, db_path=db_path)
            if event:
                self._append_event(context, event, db_path)

    def _append_incident(self, context: Dict[str, Any], incident: Any) -> None:
        if any(item.get("incident_id") == incident.incident_id for item in context["incidents"]):
            return
        context["incidents"].append(self._dump(incident))
        self._append_evidence(
            context,
            "incident",
            incident.incident_id,
            f"{incident.title}; status={incident.status.value}; severity={incident.severity.value}; risk_score={incident.risk_score}",
            f"Incident:{incident.incident_id}",
        )
        for evidence in incident.evidence[:MAX_EVENTS]:
            self._append_evidence(
                context,
                evidence.evidence_type.value.lower(),
                evidence.record_id,
                evidence.summary or "Linked incident evidence.",
                f"IncidentEvidence:{incident.incident_id}:{evidence.evidence_id}",
            )

    def build_context(
        self,
        query: str,
        db_path: Optional[str] = None,
        history: Optional[Iterable[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        intent = self.classify_intent(query, history=history, db_path=db_path)
        if intent == "GREETING":
            return {"intent": "GREETING"}
        if intent == "PLATFORM_GUIDE":
            return {
                "intent": intent,
                "context_type": "platform_documentation",
                "platform_documentation": list(PLATFORM_GUIDE),
                "documentation_note": (
                    "Answer product-how-it-works questions only from this bounded built-in documentation."
                ),
                "evidence": [],
                "sources": ["PlatformDocumentation"],
            }
        if intent == "INVESTIGATION_GUIDE":
            return {
                "intent": intent,
                "context_type": "platform_documentation",
                "investigation_workflow": self._bounded_value(INVESTIGATION_GUIDE),
                "documentation_note": (
                    "Answer procedural investigation questions only from this bounded workflow."
                ),
                "evidence": [],
                "sources": ["PlatformDocumentation"],
            }
        if intent == "SECURITY_KNOWLEDGE_QUERY":
            return {
                "intent": intent,
                "context_type": "general_cybersecurity_knowledge",
                "knowledge_scope": (
                    "General cybersecurity concepts and defensive security guidance. "
                    "This is not telemetry, an alert, a finding, or a configuration value "
                    "from the current SentinelAI tenant."
                ),
                "evidence": [],
                "sources": ["GeneralSecurityKnowledge"],
            }

        history_text = [
            str(item.get("content", ""))
            for item in (history or [])
            if isinstance(item, dict)
        ]
        ids = self.extract_ids(" ".join(history_text + [query]), db_path=db_path)
        context: Dict[str, Any] = {
            "intent": intent,
            "context_type": "security_investigation",
            "alerts": [],
            "incidents": [],
            "events": [],
            "entities": [],
            "graph_paths": [],
            "graph_neighborhoods": [],
            "explanations": [],
            "evidence": [],
            "sources": [],
        }

        if intent in {"SECURITY_OVERVIEW", "ALERT_QUERY", "CORRELATION_OVERVIEW"}:
            alert_stats = get_alert_stats(db_path=db_path)
            is_top_risk_query = (
                intent == "ALERT_QUERY"
                and not ids["alerts"]
                and bool(
                    re.search(
                        r"\b(top|highest|highest risk|critical|biggest|most risky)\b",
                        query.lower(),
                    )
                )
            )
            if intent == "ALERT_QUERY" and ids["alerts"]:
                candidates = [get_alert_by_id(item, db_path=db_path) for item in ids["alerts"]]
                selected_alerts = [item for item in candidates if item]
            elif is_top_risk_query:
                # Rank in SQL across the complete tenant alert table. Do not first
                # truncate to the 100 most recently updated alerts.
                selected_alerts = get_alerts_by_risk(limit=MAX_ALERTS, db_path=db_path)
                context["alert_ranking"] = {
                    "ranking_basis": "risk_score descending",
                    "scope": "complete tenant alert table",
                    "total_alerts": alert_stats["total_alerts"],
                    "returned_alerts": len(selected_alerts),
                    "complete_ranking": True,
                }
            else:
                all_alerts = get_alerts(limit=100, db_path=db_path)
                selected_alerts = sorted(
                    all_alerts,
                    key=lambda item: item.risk_score,
                    reverse=True,
                )[:MAX_ALERTS]
                context["alert_ranking"] = {
                    "ranking_basis": "risk_score descending",
                    "scope": "up to 100 most recently updated tenant alerts",
                    "total_alerts": alert_stats["total_alerts"],
                    "returned_alerts": len(selected_alerts),
                    "complete_ranking": False,
                }
            for alert in selected_alerts:
                self._append_alert(context, alert, db_path)
            context["alert_stats"] = {
                "total_alerts": alert_stats["total_alerts"],
                "critical_alerts": alert_stats["by_severity"].get("CRITICAL", 0),
                "high_alerts": alert_stats["by_severity"].get("HIGH", 0),
            }
            context["top_alerts"] = context["alerts"][:MAX_ALERTS]
            self._unique_append(context["sources"], "SystemOverview" if intent == "SECURITY_OVERVIEW" else "AlertIndex")

        if ids["incidents"]:
            candidates = [get_incident_by_id(item, db_path=db_path) for item in ids["incidents"]]
            for incident in candidates:
                if incident:
                    self._append_incident(context, incident)
                    for event_id in incident.event_ids[:MAX_EVENTS]:
                        event = get_event_by_id(event_id, db_path=db_path)
                        if event:
                            self._append_event(context, event, db_path)

        if intent in {"SECURITY_OVERVIEW", "RECENT_ACTIVITY"}:
            recent_events = get_all_events(limit=MAX_EVENTS, db_path=db_path)
            for event in recent_events:
                self._append_event(context, event, db_path)
            context["recent_events"] = context["events"][:MAX_EVENTS]

        if intent == "CORRELATION_OVERVIEW":
            context["correlation_note"] = (
                "Alert grouping is based on persisted records and configured correlation rules; "
                "it is not proof of a confirmed common root cause."
            )

        for event_id in ids["events"]:
            event = get_event_by_id(event_id, db_path=db_path)
            if event:
                self._append_event(
                    context,
                    event,
                    db_path,
                    explain=(intent == "EXPLAINABILITY_QUERY" or "explain" in query.lower() or "why" in query.lower()),
                )

        for entity_id in ids["entities"]:
            assessments = default_risk_service.assess_entity(entity_id, limit=5, db_path=db_path)
            entity_events = get_events_by_entity(entity_id, limit=MAX_EVENTS, db_path=db_path)
            if entity_events:
                # Query-time upsert keeps the graph useful when events were
                # loaded by a batch job or a test harness instead of /ingest.
                default_graph_service.process_events(entity_events, db_path=db_path)
            for event in entity_events:
                self._append_event(context, event, db_path)
            neighborhood = None
            try:
                neighborhood = default_graph_service.get_neighborhood(entity_id, depth=2, db_path=db_path)
            except Exception:
                pass
            has_entity_evidence = bool(entity_events or assessments or (neighborhood and neighborhood.get("found")))
            if not has_entity_evidence:
                continue
            context["entities"].append({
                "entity_id": entity_id,
                "recent_risk_assessments": [self._dump(item) for item in assessments],
                "event_ids": [event.event_id for event in entity_events],
            })
            self._append_evidence(
                context,
                "entity",
                entity_id,
                f"Entity referenced by {len(entity_events)} persisted event(s).",
                f"Entity:{entity_id}",
            )
            if assessments:
                self._unique_append(context["sources"], f"RiskAssessment:{entity_id}")
            if neighborhood and neighborhood.get("found"):
                context["graph_neighborhoods"].append(self._bounded_value(neighborhood))
                self._append_evidence(
                    context,
                    "graph",
                    entity_id,
                    f"Graph neighborhood contains {neighborhood.get('node_count', 0)} node(s) and {neighborhood.get('edge_count', 0)} edge(s).",
                    f"GraphNeighborhood:{entity_id}",
                )

        if len(ids["entities"]) >= 2:
            source_id, target_id = ids["entities"][:2]
            try:
                path = default_graph_service.find_path(source_id, target_id, db_path=db_path)
                if path:
                    context["graph_paths"].append(self._bounded_value(path))
                    self._append_evidence(
                        context,
                        "graph_path",
                        f"{source_id}->{target_id}",
                        f"Path found={path.get('path_found', False)}; length={path.get('length', 0)}.",
                        f"GraphPath:{source_id}->{target_id}",
                    )
            except Exception:
                pass

        if intent in {"SECURITY_OVERVIEW", "CORRELATION_OVERVIEW", "GRAPH_QUERY"}:
            try:
                context["graph_summary"] = self._bounded_value(default_graph_service.get_graph_summary(db_path=db_path))
                self._unique_append(context["sources"], "GraphSummary")
            except Exception:
                context["graph_summary"] = {"status": "unavailable"}

        return context
