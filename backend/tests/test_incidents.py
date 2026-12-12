from datetime import datetime, timezone

import pytest

from backend.app.database import save_events
from backend.app.main import app
from backend.app.models import (
    Alert,
    AlertStatus,
    CanonicalEvent,
    IncidentCreateRequest,
    IncidentEvidenceRequest,
    IncidentEvidenceType,
    IncidentStatus,
    IncidentTimelineRequest,
    IncidentUpdateRequest,
    SeverityLevel,
)
from backend.ml.alerts.database import save_alert
from backend.ml.incidents.service import IncidentService
from fastapi.testclient import TestClient


def _seed_case(db_path: str) -> Alert:
    timestamp = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    events = [
        CanonicalEvent(
            event_id="evt-incident-1",
            timestamp=timestamp,
            source="auth",
            event_type="login",
            user_id="user-incident",
            risk_score=82.0,
            severity=SeverityLevel.CRITICAL,
        ),
        CanonicalEvent(
            event_id="evt-incident-2",
            timestamp=timestamp,
            source="network",
            event_type="connection",
            user_id="user-incident",
            ip_address="198.51.100.10",
            risk_score=61.0,
            severity=SeverityLevel.HIGH,
        ),
    ]
    save_events(events, db_path=db_path)
    alert = Alert(
        alert_id="ALT-INCIDENT",
        title="Suspicious account activity",
        description="Synthetic investigation alert",
        severity=SeverityLevel.CRITICAL,
        risk_score=82.0,
        status=AlertStatus.NEW,
        created_at=timestamp,
        updated_at=timestamp,
        primary_entity_id="user-incident",
        primary_entity_type="user",
        related_event_ids=[event.event_id for event in events],
        risk_factors=["elevated risk"],
    )
    save_alert(alert, db_path=db_path)
    return alert


def test_incident_creation_persists_linked_evidence_and_audit(test_db_environment):
    alert = _seed_case(test_db_environment)
    service = IncidentService()

    incident = service.create(
        IncidentCreateRequest(
            title="Account takeover investigation",
            alert_ids=[alert.alert_id],
            owner="analyst@example.test",
        ),
        actor="auth0|analyst",
        db_path=test_db_environment,
    )

    assert incident.status == IncidentStatus.OPEN
    assert incident.severity == SeverityLevel.CRITICAL
    assert incident.risk_score == 82.0
    assert incident.event_ids == ["evt-incident-1", "evt-incident-2"]
    assert {item.record_id for item in incident.evidence} == {
        "ALT-INCIDENT",
        "evt-incident-1",
        "evt-incident-2",
    }
    assert incident.timeline[0].event_type == "INCIDENT_CREATED"
    assert incident.audit_history[0].action == "CREATE"

    fetched = service.get(incident.incident_id, db_path=test_db_environment)
    assert fetched is not None
    assert fetched.owner == "auth0|analyst"
    assert len(fetched.audit_history) == 1


def test_incident_lifecycle_updates_are_validated_and_audited(test_db_environment):
    alert = _seed_case(test_db_environment)
    service = IncidentService()
    incident = service.create(
        IncidentCreateRequest(title="Lifecycle test", alert_ids=[alert.alert_id]),
        actor="operator",
        db_path=test_db_environment,
    )

    updated = service.update(
        incident.incident_id,
        IncidentUpdateRequest(status=IncidentStatus.INVESTIGATING, owner="operator"),
        actor="operator",
        db_path=test_db_environment,
    )
    assert updated.status == IncidentStatus.INVESTIGATING
    assert updated.owner == "operator"
    assert [item.action for item in updated.audit_history] == ["CREATE", "STATUS_CHANGE"]

    with pytest.raises(ValueError, match="Invalid incident status transition"):
        service.update(
            incident.incident_id,
            IncidentUpdateRequest(status=IncidentStatus.CLOSED),
            actor="operator",
            db_path=test_db_environment,
        )


def test_incident_evidence_and_timeline_round_trip(test_db_environment):
    alert = _seed_case(test_db_environment)
    service = IncidentService()
    incident = service.create(
        IncidentCreateRequest(title="Evidence test", alert_ids=[alert.alert_id]),
        db_path=test_db_environment,
    )

    with_evidence = service.add_evidence(
        incident.incident_id,
        IncidentEvidenceRequest(
            evidence_type=IncidentEvidenceType.GRAPH,
            record_id="user-incident->198.51.100.10",
            summary="Heuristic graph relationship requiring analyst validation.",
        ),
        actor="operator",
        db_path=test_db_environment,
    )
    with_timeline = service.add_timeline(
        incident.incident_id,
        IncidentTimelineRequest(event_type="ANALYST_NOTE", description="Reviewed graph relationship."),
        actor="operator",
        db_path=test_db_environment,
    )

    fetched = service.get(incident.incident_id, db_path=test_db_environment)
    assert fetched is not None
    assert fetched.evidence[-1].record_id == "user-incident->198.51.100.10"
    assert fetched.timeline[-1].event_type == "ANALYST_NOTE"
    assert len(fetched.audit_history) == 3
    assert with_evidence.updated_at <= with_timeline.updated_at


def test_incident_api_supports_complete_case_round_trip(test_db_environment, monkeypatch):
    alert = _seed_case(test_db_environment)
    monkeypatch.setattr("backend.app.main.DEFAULT_DB_PATH", test_db_environment)
    client = TestClient(app)

    created = client.post(
        "/incidents",
        json={"title": "API incident", "alert_ids": [alert.alert_id]},
    )
    assert created.status_code == 201
    incident_id = created.json()["incident"]["incident_id"]

    added = client.post(
        f"/incidents/{incident_id}/evidence",
        json={"evidence_type": "COPILOT", "record_id": "copilot-turn-1", "summary": "Grounded answer"},
    )
    assert added.status_code == 200

    updated = client.patch(
        f"/incidents/{incident_id}",
        json={"status": "INVESTIGATING", "reason": "Analyst began review"},
    )
    assert updated.status_code == 200
    assert updated.json()["incident"]["status"] == "INVESTIGATING"

    listed = client.get("/incidents?status=INVESTIGATING")
    assert listed.status_code == 200
    assert listed.json()["total_count"] == 1

    audit = client.get(f"/incidents/{incident_id}/audit")
    assert audit.status_code == 200
    assert [entry["action"] for entry in audit.json()["audit_history"]] == [
        "CREATE",
        "ADD_EVIDENCE",
        "STATUS_CHANGE",
    ]


def test_incident_rejects_unknown_evidence_sources(test_db_environment):
    service = IncidentService()
    with pytest.raises(ValueError, match="at least one alert or event"):
        service.create(
            IncidentCreateRequest(title="Missing evidence"),
            db_path=test_db_environment,
        )

    with pytest.raises(ValueError, match="Event 'evt-missing' was not found"):
        service.create(
            IncidentCreateRequest(title="Missing event", event_ids=["evt-missing"]),
            db_path=test_db_environment,
        )
