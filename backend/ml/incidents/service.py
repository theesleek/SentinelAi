from datetime import datetime, timezone
from typing import List, Optional

from backend.app.database import get_event_by_id
from backend.app.models import (
    Incident,
    IncidentAuditEntry,
    IncidentCreateRequest,
    IncidentEvidence,
    IncidentEvidenceRequest,
    IncidentEvidenceType,
    IncidentStatus,
    IncidentTimelineEvent,
    IncidentTimelineRequest,
    IncidentUpdateRequest,
    SeverityLevel,
)
from backend.ml.alerts.database import get_alert_by_id
from backend.ml.incidents.database import (
    get_incident_by_id,
    get_incidents,
    init_incidents_db,
    save_incident,
)


_SEVERITY_ORDER = {
    SeverityLevel.INFO: 0,
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}

_ALLOWED_TRANSITIONS = {
    IncidentStatus.OPEN: {IncidentStatus.INVESTIGATING, IncidentStatus.CLOSED},
    IncidentStatus.INVESTIGATING: {
        IncidentStatus.OPEN,
        IncidentStatus.CONTAINED,
        IncidentStatus.RESOLVED,
    },
    IncidentStatus.CONTAINED: {IncidentStatus.INVESTIGATING, IncidentStatus.RESOLVED},
    IncidentStatus.RESOLVED: {IncidentStatus.INVESTIGATING, IncidentStatus.CLOSED},
    IncidentStatus.CLOSED: {IncidentStatus.INVESTIGATING},
}


class IncidentService:
    def _now(self) -> datetime:
        return datetime.now(timezone.utc)

    @staticmethod
    def _append_unique(items: List[str], values: List[str]) -> None:
        for value in values:
            if value not in items:
                items.append(value)

    @staticmethod
    def _max_severity(current: SeverityLevel, candidate: SeverityLevel) -> SeverityLevel:
        return candidate if _SEVERITY_ORDER[candidate] > _SEVERITY_ORDER[current] else current

    def _audit(
        self,
        incident: Incident,
        actor: Optional[str],
        action: str,
        field_name: Optional[str] = None,
        previous_value: Optional[str] = None,
        new_value: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> None:
        incident.audit_history.append(
            IncidentAuditEntry(
                actor=actor,
                action=action,
                field_name=field_name,
                previous_value=previous_value,
                new_value=new_value,
                reason=reason,
            )
        )

    def _timeline(
        self,
        incident: Incident,
        event_type: str,
        description: str,
        actor: Optional[str],
    ) -> None:
        incident.timeline.append(
            IncidentTimelineEvent(
                event_type=event_type,
                description=description,
                actor=actor,
            )
        )

    def create(
        self,
        request: IncidentCreateRequest,
        actor: Optional[str] = None,
        db_path: Optional[str] = None,
    ) -> Incident:
        init_incidents_db(db_path)
        alert_ids = list(dict.fromkeys(request.alert_ids))
        event_ids = list(dict.fromkeys(request.event_ids))
        if not alert_ids and not event_ids:
            raise ValueError("An incident must link at least one alert or event.")

        alerts = []
        for alert_id in alert_ids:
            alert = get_alert_by_id(alert_id, db_path=db_path)
            if not alert:
                raise ValueError(f"Alert '{alert_id}' was not found.")
            alerts.append(alert)
            self._append_unique(event_ids, alert.related_event_ids)

        events = []
        for event_id in event_ids:
            event = get_event_by_id(event_id, db_path=db_path)
            if not event:
                raise ValueError(f"Event '{event_id}' was not found.")
            events.append(event)

        severity = request.severity or SeverityLevel.INFO
        risk_score = 0.0
        for alert in alerts:
            severity = self._max_severity(severity, alert.severity)
            risk_score = max(risk_score, alert.risk_score)
        for event in events:
            severity = self._max_severity(severity, event.severity)
            risk_score = max(risk_score, event.risk_score or 0.0)

        now = self._now()
        incident = Incident(
            title=request.title,
            description=request.description,
            severity=severity,
            risk_score=risk_score,
            # The authenticated actor is the only trusted owner identity.
            owner=actor or request.owner,
            created_at=now,
            updated_at=now,
            alert_ids=alert_ids,
            event_ids=event_ids,
        )
        for alert in alerts:
            incident.evidence.append(
                IncidentEvidence(
                    evidence_type=IncidentEvidenceType.ALERT,
                    record_id=alert.alert_id,
                    summary=alert.title,
                    created_by=actor,
                )
            )
        for event in events:
            incident.evidence.append(
                IncidentEvidence(
                    evidence_type=IncidentEvidenceType.EVENT,
                    record_id=event.event_id,
                    summary=f"{event.event_type} from {event.source}",
                    created_by=actor,
                )
            )
        self._timeline(incident, "INCIDENT_CREATED", "Incident created from linked evidence.", actor)
        self._audit(incident, actor, "CREATE", reason="Incident created.")
        save_incident(incident, db_path=db_path)
        return incident

    def get(self, incident_id: str, db_path: Optional[str] = None) -> Optional[Incident]:
        return get_incident_by_id(incident_id, db_path=db_path)

    def list(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        owner: Optional[str] = None,
        limit: int = 100,
        db_path: Optional[str] = None,
    ) -> List[Incident]:
        return get_incidents(status, severity, owner, limit, db_path=db_path)

    def update(
        self,
        incident_id: str,
        request: IncidentUpdateRequest,
        actor: Optional[str] = None,
        db_path: Optional[str] = None,
    ) -> Optional[Incident]:
        incident = self.get(incident_id, db_path=db_path)
        if not incident:
            return None

        changed = False
        fields = request.model_fields_set
        if "status" in fields and request.status is not None and request.status != incident.status:
            if request.status not in _ALLOWED_TRANSITIONS[incident.status]:
                raise ValueError(
                    f"Invalid incident status transition: {incident.status.value} -> {request.status.value}."
                )
            previous = incident.status.value
            incident.status = request.status
            self._audit(incident, actor, "STATUS_CHANGE", "status", previous, request.status.value, request.reason)
            self._timeline(
                incident,
                "STATUS_CHANGED",
                f"Status changed from {previous} to {request.status.value}.",
                actor,
            )
            changed = True

        for field_name in ("title", "description", "severity", "owner"):
            if field_name not in fields:
                continue
            new_value = getattr(request, field_name)
            if field_name == "owner" and actor:
                new_value = actor
            if field_name == "severity" and new_value is None:
                continue
            old_value = getattr(incident, field_name)
            old_serialized = old_value.value if isinstance(old_value, (IncidentStatus, SeverityLevel)) else old_value
            new_serialized = new_value.value if isinstance(new_value, (IncidentStatus, SeverityLevel)) else new_value
            if old_serialized == new_serialized:
                continue
            setattr(incident, field_name, new_value)
            self._audit(
                incident,
                actor,
                "UPDATE",
                field_name,
                None if old_serialized is None else str(old_serialized),
                None if new_serialized is None else str(new_serialized),
                request.reason,
            )
            changed = True

        if not changed:
            return incident
        incident.updated_at = self._now()
        self._timeline(incident, "INCIDENT_UPDATED", "Incident details updated.", actor)
        save_incident(incident, db_path=db_path)
        return incident

    def add_evidence(
        self,
        incident_id: str,
        request: IncidentEvidenceRequest,
        actor: Optional[str] = None,
        db_path: Optional[str] = None,
    ) -> Optional[Incident]:
        incident = self.get(incident_id, db_path=db_path)
        if not incident:
            return None
        summary = request.summary
        if request.evidence_type == IncidentEvidenceType.ALERT:
            alert = get_alert_by_id(request.record_id, db_path=db_path)
            if not alert:
                raise ValueError(f"Alert '{request.record_id}' was not found.")
            self._append_unique(incident.alert_ids, [alert.alert_id])
            if not summary:
                summary = alert.title
        elif request.evidence_type == IncidentEvidenceType.EVENT:
            event = get_event_by_id(request.record_id, db_path=db_path)
            if not event:
                raise ValueError(f"Event '{request.record_id}' was not found.")
            self._append_unique(incident.event_ids, [event.event_id])
            if not summary:
                summary = f"{event.event_type} from {event.source}"

        evidence = IncidentEvidence(
            evidence_type=request.evidence_type,
            record_id=request.record_id,
            summary=summary,
            created_by=actor,
        )
        incident.evidence.append(evidence)
        incident.updated_at = self._now()
        self._audit(incident, actor, "ADD_EVIDENCE", "evidence", None, evidence.evidence_id, None)
        self._timeline(
            incident,
            "EVIDENCE_ADDED",
            f"{request.evidence_type.value} evidence {request.record_id} linked.",
            actor,
        )
        save_incident(incident, db_path=db_path)
        return incident

    def add_timeline(
        self,
        incident_id: str,
        request: IncidentTimelineRequest,
        actor: Optional[str] = None,
        db_path: Optional[str] = None,
    ) -> Optional[Incident]:
        incident = self.get(incident_id, db_path=db_path)
        if not incident:
            return None
        self._timeline(incident, request.event_type, request.description, actor)
        incident.updated_at = self._now()
        self._audit(incident, actor, "ADD_TIMELINE", "timeline", None, request.event_type, None)
        save_incident(incident, db_path=db_path)
        return incident


default_incident_service = IncidentService()
