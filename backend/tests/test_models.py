from datetime import datetime, timezone
import pytest
from pydantic import ValidationError
from backend.app.models import CanonicalEvent, EventStatus, SeverityLevel


def test_canonical_event_defaults():
    """Verify default values and auto-generated fields."""
    event = CanonicalEvent(
        source="firewall",
        event_type="connection_dropped"
    )

    assert event.event_id is not None
    assert len(event.event_id) > 10
    assert isinstance(event.timestamp, datetime)
    assert event.source == "firewall"
    assert event.event_type == "connection_dropped"
    assert event.risk_score == 0.0
    assert event.severity == SeverityLevel.INFO
    assert event.status == EventStatus.NEW
    assert event.metadata == {}
    assert event.user_id is None
    assert event.amount is None


def test_canonical_event_custom_values():
    """Verify explicit attribute assignments."""
    now = datetime.now(timezone.utc)
    event = CanonicalEvent(
        event_id="evt-12345",
        timestamp=now,
        source="upi_gateway",
        event_type="fund_transfer",
        user_id="user_99",
        account_id="user99@okaxis",
        device_id="DEV-88",
        ip_address="192.168.1.50",
        location="Bengaluru",
        amount=12500.50,
        action="SUCCESS",
        risk_score=75.5,
        severity=SeverityLevel.HIGH,
        status=EventStatus.FLAGGED,
        metadata={"gateway": "Razorpay", "latency_ms": 42}
    )

    assert event.event_id == "evt-12345"
    assert event.timestamp == now
    assert event.source == "upi_gateway"
    assert event.user_id == "user_99"
    assert event.amount == 12500.50
    assert event.risk_score == 75.5
    assert event.severity == SeverityLevel.HIGH
    assert event.status == EventStatus.FLAGGED
    assert event.metadata["gateway"] == "Razorpay"


def test_canonical_event_severity_normalization():
    """Verify string case insensitivity and fallback for severity."""
    event_low = CanonicalEvent(source="test", event_type="test", severity="low")
    assert event_low.severity == SeverityLevel.LOW

    event_crit = CanonicalEvent(source="test", event_type="test", severity="critical")
    assert event_crit.severity == SeverityLevel.CRITICAL

    event_fallback = CanonicalEvent(source="test", event_type="test", severity="UNKNOWN_SEVERITY")
    assert event_fallback.severity == SeverityLevel.INFO


def test_canonical_event_status_normalization():
    """Verify status normalization and fallback."""
    event_flagged = CanonicalEvent(source="test", event_type="test", status="flagged")
    assert event_flagged.status == EventStatus.FLAGGED

    event_resolved = CanonicalEvent(source="test", event_type="test", status="RESOLVED")
    assert event_resolved.status == EventStatus.RESOLVED

    event_fallback = CanonicalEvent(source="test", event_type="test", status="invalid_status")
    assert event_fallback.status == EventStatus.NEW


def test_canonical_event_risk_score_clamping():
    """Verify risk_score is bounded between 0.0 and 100.0."""
    event_neg = CanonicalEvent(source="test", event_type="test", risk_score=-15.0)
    assert event_neg.risk_score == 0.0

    event_high = CanonicalEvent(source="test", event_type="test", risk_score=150.0)
    assert event_high.risk_score == 100.0

    event_str = CanonicalEvent(source="test", event_type="test", risk_score="85.4")
    assert event_str.risk_score == 85.4

    event_invalid_str = CanonicalEvent(source="test", event_type="test", risk_score="invalid_score")
    assert event_invalid_str.risk_score == 0.0


def test_canonical_event_required_fields_validation():
    """Verify that omitting required fields (source, event_type) raises ValidationError."""
    with pytest.raises(ValidationError):
        CanonicalEvent(event_type="test_type")  # missing source

    with pytest.raises(ValidationError):
        CanonicalEvent(source="test_source")  # missing event_type

    with pytest.raises(ValidationError):
        CanonicalEvent(source="", event_type="test_type")  # empty source
