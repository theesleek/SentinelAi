from datetime import datetime, timezone
import pytest
from fastapi.testclient import TestClient
from backend.app.database import save_events
from backend.app.models import BehaviorStatus, CanonicalEvent, SeverityLevel
from backend.ml.behavioral import (
    BehavioralAnalyzer,
    BehavioralConfig,
    BehavioralService,
    EntityProfile,
    EntityProfiler,
)


@pytest.fixture
def normal_baseline_events():
    """Generates consistent historical baseline events for user 'alice'."""
    return [
        CanonicalEvent(
            event_id=f"alice-base-{i}",
            timestamp=datetime(2026, 9, 20, 10 + i, 0, 0, tzinfo=timezone.utc),
            source="auth_logs",
            event_type="login",
            user_id="alice",
            account_id="ACC-ALICE-1",
            device_id="DEV-LAPTOP-01",
            ip_address="192.168.1.100",
            location="Delhi",
            amount=150.0 + (i * 10),
            action="SUCCESS",
            risk_score=5.0,
            severity=SeverityLevel.INFO
        )
        for i in range(4)
    ]


def test_normal_behavior(normal_baseline_events):
    """Test that activity adhering to historical baseline produces low deviation and NORMAL status."""
    analyzer = BehavioralAnalyzer()

    # Target event matching historical patterns
    target_event = CanonicalEvent(
        event_id="alice-target-normal",
        timestamp=datetime(2026, 9, 20, 12, 30, 0, tzinfo=timezone.utc),
        source="auth_logs",
        event_type="login",
        user_id="alice",
        account_id="ACC-ALICE-1",
        device_id="DEV-LAPTOP-01",
        ip_address="192.168.1.100",
        location="Delhi",
        amount=165.0,
        action="SUCCESS",
        risk_score=5.0,
        severity=SeverityLevel.INFO
    )

    all_events = normal_baseline_events + [target_event]
    result = analyzer.analyze_entity(entity_id="alice", events=all_events)

    assert result.entity_id == "alice"
    assert result.deviation_score < 30.0
    assert result.behavior_status == BehaviorStatus.NORMAL
    assert result.evaluated_events_count >= 1
    assert "conforms" in result.reasons[0].lower()


def test_anomalous_behavior(normal_baseline_events):
    """Test that multiple deviations (new device, new IP, novel location, amount spike, off-hours) trigger HIGH_RISK."""
    analyzer = BehavioralAnalyzer()

    # Target event deviating across all key dimensions (next morning at 03:30 AM)
    target_anomalous = CanonicalEvent(
        event_id="alice-target-anomalous",
        timestamp=datetime(2026, 9, 21, 3, 30, 0, tzinfo=timezone.utc),  # 03:30 AM off-hours
        source="auth_logs",
        event_type="login",
        user_id="alice",
        account_id="ACC-ALICE-1",
        device_id="DEV-UNKNOWN-ATTACKER",                                  # Novel device
        ip_address="198.51.100.88",                                        # Novel IP
        location="Moscow",                                                 # Novel location
        amount=50000.0,                                                    # 300x historical mean
        action="FAILED",                                                   # Failed action
        risk_score=85.0,
        severity=SeverityLevel.HIGH
    )

    all_events = normal_baseline_events + [target_anomalous]
    result = analyzer.analyze_entity(entity_id="alice", events=all_events)

    assert result.entity_id == "alice"
    assert result.deviation_score >= 70.0
    assert result.behavior_status == BehaviorStatus.HIGH_RISK
    assert len(result.reasons) >= 3

    reasons_text = " ".join(result.reasons)
    assert "device" in reasons_text.lower()
    assert "ip" in reasons_text.lower()
    assert "location" in reasons_text.lower()
    assert "amount" in reasons_text.lower()


def test_missing_optional_fields():
    """Verify behavioral analyzer handles sparse records missing optional fields gracefully."""
    analyzer = BehavioralAnalyzer()

    baseline = [
        CanonicalEvent(
            event_id=f"sparse-evt-{i}",
            timestamp=datetime(2026, 9, 20, 10, i, 0, tzinfo=timezone.utc),
            source="network",
            event_type="ping",
            user_id="charlie",
            device_id=None,
            ip_address=None,
            location=None,
            amount=None,
            action=None
        )
        for i in range(3)
    ]

    target = CanonicalEvent(
        event_id="sparse-target",
        timestamp=datetime(2026, 9, 20, 10, 30, 0, tzinfo=timezone.utc),
        source="network",
        event_type="ping",
        user_id="charlie",
        device_id=None,
        ip_address=None,
        location=None,
        amount=None,
        action=None
    )

    result = analyzer.analyze_entity(entity_id="charlie", events=baseline + [target])
    assert result.entity_id == "charlie"
    assert 0.0 <= result.deviation_score <= 100.0
    assert result.behavior_status == BehaviorStatus.NORMAL


def test_multiple_entities():
    """Test behavioral profiling isolates entities and evaluates them independently."""
    service = BehavioralService()

    alice_events = [
        CanonicalEvent(
            event_id=f"alice-{i}",
            timestamp=datetime(2026, 9, 20, 10 + i, 0, 0, tzinfo=timezone.utc),
            source="auth",
            event_type="login",
            user_id="alice",
            location="Delhi",
            device_id="DEV-A"
        )
        for i in range(3)
    ]

    bob_events = [
        CanonicalEvent(
            event_id=f"bob-{i}",
            timestamp=datetime(2026, 9, 20, 10 + i, 0, 0, tzinfo=timezone.utc),
            source="auth",
            event_type="login",
            user_id="bob",
            location="Mumbai",
            device_id="DEV-B"
        )
        for i in range(3)
    ]

    # Add an anomalous event only for bob (following morning off-hours)
    bob_anom = CanonicalEvent(
        event_id="bob-anom",
        timestamp=datetime(2026, 9, 21, 3, 0, 0, tzinfo=timezone.utc),
        source="auth",
        event_type="login",
        user_id="bob",
        location="London",
        device_id="DEV-ROGUE",
        ip_address="203.0.113.1"
    )
    bob_events.append(bob_anom)

    res_alice = service.analyze_entity_events(entity_id="alice", events=alice_events)
    res_bob = service.analyze_entity_events(entity_id="bob", events=bob_events)

    assert res_alice.behavior_status == BehaviorStatus.NORMAL
    assert res_bob.deviation_score > res_alice.deviation_score
    assert res_bob.behavior_status in {BehaviorStatus.SUSPICIOUS, BehaviorStatus.HIGH_RISK}


def test_empty_database(client: TestClient):
    """Test behavioral analysis against an empty database returns 0 analyzed entities."""
    response = client.post("/behavior/analyze", json={"limit": 50})
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["total_entities_analyzed"] == 0
    assert data["results"] == []


def test_deviation_score_bounds():
    """Verify deviation scores are strictly bounded in [0.0, 100.0]."""
    config = BehavioralConfig(
        weight_new_device=50.0,
        weight_new_ip=50.0,
        weight_new_location=50.0,
        weight_amount_spike=50.0
    )
    analyzer = BehavioralAnalyzer(config=config)

    baseline = [
        CanonicalEvent(
            event_id="evt-base",
            timestamp=datetime(2026, 9, 20, 10, 0, 0, tzinfo=timezone.utc),
            source="vpn",
            event_type="login",
            user_id="test_user",
            device_id="DEV-BASE",
            ip_address="10.0.0.1",
            location="Local",
            amount=10.0
        )
        for _ in range(3)
    ]

    extreme_event = CanonicalEvent(
        event_id="evt-extreme",
        timestamp=datetime(2026, 9, 21, 2, 0, 0, tzinfo=timezone.utc),
        source="vpn",
        event_type="login",
        user_id="test_user",
        device_id="DEV-DIFFERENT",
        ip_address="198.51.100.2",
        location="RemoteCountry",
        amount=999999.0,
        action="FAILED"
    )

    result = analyzer.analyze_entity(entity_id="test_user", events=baseline + [extreme_event])
    assert 0.0 <= result.deviation_score <= 100.0
    assert result.deviation_score == 100.0


def test_configurable_thresholds():
    """Verify modifying behavioral config changes the classification thresholds."""
    strict_config = BehavioralConfig(
        suspicious_threshold=15.0,
        high_risk_threshold=30.0
    )
    analyzer = BehavioralAnalyzer(config=strict_config)

    baseline = [
        CanonicalEvent(
            event_id=f"base-{i}",
            timestamp=datetime(2026, 9, 20, 10 + i, 0, 0, tzinfo=timezone.utc),
            source="vpn",
            event_type="login",
            user_id="dave",
            device_id="DEV-DAVE"
        )
        for i in range(3)
    ]

    # Single deviation: new device (+20.0 score) at 13:00 (after 10, 11, 12 baseline)
    single_deviation = CanonicalEvent(
        event_id="dev-single",
        timestamp=datetime(2026, 9, 20, 13, 0, 0, tzinfo=timezone.utc),
        source="vpn",
        event_type="login",
        user_id="dave",
        device_id="DEV-NEW"
    )

    # With default config (suspicious=30), 20 is NORMAL.
    default_analyzer = BehavioralAnalyzer()
    res_default = default_analyzer.analyze_entity("dave", baseline + [single_deviation])
    assert res_default.behavior_status == BehaviorStatus.NORMAL

    # With strict config (suspicious=15), 20 is SUSPICIOUS.
    res_strict = analyzer.analyze_entity("dave", baseline + [single_deviation])
    assert res_strict.behavior_status == BehaviorStatus.SUSPICIOUS


def test_behavioral_api_endpoints(client: TestClient, test_db_environment):
    """Test POST /behavior/analyze and GET /behavior/profiles via FastAPI."""
    # Seed baseline events in SQLite
    events = [
        CanonicalEvent(
            event_id="api-evt-1",
            timestamp=datetime(2026, 9, 20, 10, 0, 0, tzinfo=timezone.utc),
            source="auth",
            event_type="login",
            user_id="elena",
            device_id="DEV-E1",
            location="Berlin"
        ),
        CanonicalEvent(
            event_id="api-evt-2",
            timestamp=datetime(2026, 9, 20, 11, 0, 0, tzinfo=timezone.utc),
            source="auth",
            event_type="login",
            user_id="elena",
            device_id="DEV-E1",
            location="Berlin"
        ),
        CanonicalEvent(
            event_id="api-evt-3",
            timestamp=datetime(2026, 9, 21, 2, 0, 0, tzinfo=timezone.utc),  # next morning off-hours
            source="auth",
            event_type="login",
            user_id="elena",
            device_id="DEV-E2",                                            # new device
            location="Tokyo"                                               # new location
        )
    ]
    save_events(events, db_path=test_db_environment)

    # 1. Analyze all entities
    res_all = client.post("/behavior/analyze")
    assert res_all.status_code == 200
    data_all = res_all.json()
    assert data_all["status"] == "success"
    assert data_all["total_entities_analyzed"] >= 1
    assert len(data_all["results"]) >= 1

    elena_res = next(r for r in data_all["results"] if r["entity_id"] == "elena")
    assert elena_res["deviation_score"] > 0
    assert elena_res["behavior_status"] in ["SUSPICIOUS", "HIGH_RISK"]

    # 2. Analyze specific entity
    res_single = client.post("/behavior/analyze", json={"entity_id": "elena"})
    assert res_single.status_code == 200
    data_single = res_single.json()
    assert data_single["total_entities_analyzed"] == 1
    assert data_single["results"][0]["entity_id"] == "elena"

    # 3. Get behavioral profiles
    res_profiles = client.get("/behavior/profiles")
    assert res_profiles.status_code == 200
    profiles_data = res_profiles.json()
    assert profiles_data["total_profiles"] >= 1
    assert any(p["entity_id"] == "elena" for p in profiles_data["profiles"])
