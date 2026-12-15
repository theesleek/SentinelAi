import json
import logging
from typing import Optional

from backend.app.models import CopilotQueryRequest, CopilotResponse
from backend.ml.copilot.config import DEFAULT_COPILOT_CONFIG, CopilotConfig
from backend.ml.copilot.provider import BaseLLMProvider, GroqProvider
from backend.ml.copilot.context import ContextBuilder
from backend.ml.copilot.prompt import COPILOT_SYSTEM_PROMPT

logger = logging.getLogger("sentinelai-x.copilot.service")

class CopilotService:
    def __init__(self, config: Optional[CopilotConfig] = None, provider: Optional[BaseLLMProvider] = None):
        self.config = config or DEFAULT_COPILOT_CONFIG
        self.provider = provider or GroqProvider(config=self.config)
        self.context_builder = ContextBuilder()

    @staticmethod
    def _local_evidence_summary(context: dict) -> str:
        evidence = context.get("evidence", [])[:8]
        if not evidence:
            return "Available data is insufficient to answer this query."
        lines = ["Structured evidence was retrieved, but the language provider is unavailable:"]
        for item in evidence:
            lines.append(f"- {item.get('record_id')}: {item.get('summary')}")
        return "\n".join(lines)

    def query(self, request: CopilotQueryRequest, db_path: Optional[str] = None) -> CopilotResponse:
        try:
            # 1. Build Context
            history = [message.model_dump(mode="json") for message in request.history[-8:]]
            context = self.context_builder.build_context(
                request.query,
                db_path=db_path,
                history=history,
            )
            intent = context.pop("intent", "UNKNOWN")
            
            if intent == "GREETING":
                return CopilotResponse(
                    status="success",
                    answer="Hello. I’m the SentinelAI X Security Copilot. I can analyze alerts, risk scores, behavioral anomalies, attack-graph relationships, explainability results, and incident context from the available SentinelAI X data.",
                    confidence="UNASSESSED",
                    context_status="NO_SECURITY_QUERY",
                    provider_status="NOT_REQUESTED",
                )
            
            sources = context.pop("sources", [])
            evidence = context.get("evidence", [])
            
            if intent == "SECURITY_OVERVIEW":
                alert_ids = [a.get("alert_id") for a in context.get("top_alerts", [])]
                event_ids = [e.get("event_id") for e in context.get("recent_events", []) if "event_id" in e]
                entity_ids = []
                graph_paths = []
            else:
                alert_ids = [a.get("alert_id") for a in context.get("alerts", [])]
                event_ids = [e.get("event_id") for e in context.get("events", []) if "event_id" in e]
                entity_ids = [e.get("entity_id") for e in context.get("entities", [])]
                graph_paths = context.get("graph_paths", [])

            incident_ids = [
                item.get("incident_id")
                for item in context.get("incidents", [])
                if item.get("incident_id")
            ]
            
            # Detect if empty context
            is_empty = (
                not alert_ids
                and not event_ids
                and not entity_ids
                and not incident_ids
                and not graph_paths
                and not evidence
                and intent not in {
                    "SECURITY_OVERVIEW",
                    "PLATFORM_GUIDE",
                    "INVESTIGATION_GUIDE",
                    "SECURITY_KNOWLEDGE_QUERY",
                }
            )
            
            if is_empty:
                return CopilotResponse(
                    status="success",
                    answer="Available data is insufficient to answer this query.",
                    confidence="LOW",
                    context_status="INSUFFICIENT_CONTEXT",
                    provider_status="NOT_REQUESTED",
                    sources=sources,
                )
                
            # Convert context dictionary to formatted string
            context_str = json.dumps(context, indent=2)
            
            # 2. Call LLM
            answer = self.provider.generate_response(
                system_prompt=COPILOT_SYSTEM_PROMPT,
                context_str=context_str,
                user_query=request.query
            )
            
            # 3. Build Response
            return CopilotResponse(
                status="success",
                answer=answer,
                confidence="UNASSESSED",
                context_status="CONTEXT_AVAILABLE",
                sources=sources,
                relevant_alert_ids=alert_ids,
                relevant_event_ids=event_ids,
                relevant_entity_ids=entity_ids,
                relevant_incident_ids=incident_ids,
                relevant_graph_paths=graph_paths,
                evidence=evidence,
                provider_status="AVAILABLE",
            )
            
        except ValueError as e:
            logger.warning(f"Copilot Configuration Error: {e}")
            return CopilotResponse(
                status="error",
                answer=self._local_evidence_summary(locals().get("context", {})),
                context_status="CONTEXT_AVAILABLE" if locals().get("context") else None,
                sources=locals().get("sources", []),
                evidence=locals().get("evidence", []),
                provider_status="NOT_CONFIGURED",
                error_message=str(e),
            )
        except RuntimeError as e:
            logger.error(f"Copilot Provider Error: {e}")
            return CopilotResponse(
                status="error",
                answer=self._local_evidence_summary(locals().get("context", {})),
                context_status="CONTEXT_AVAILABLE" if locals().get("context") else None,
                sources=locals().get("sources", []),
                evidence=locals().get("evidence", []),
                provider_status="UNAVAILABLE",
                error_message=str(e),
            )
        except Exception as e:
            logger.error(f"Unexpected Copilot Error: {e}")
            return CopilotResponse(
                status="error",
                answer=self._local_evidence_summary(locals().get("context", {})),
                context_status="CONTEXT_AVAILABLE" if locals().get("context") else None,
                sources=locals().get("sources", []),
                evidence=locals().get("evidence", []),
                provider_status="ERROR",
                error_message="An internal error occurred while processing the Copilot query.",
            )

default_copilot_service = CopilotService()
