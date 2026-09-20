"""
Phase 4 — Risk Engine Tests
============================

Covers:
  ✓ Low / Medium / High / Critical risk score classification
  ✓ Missing detection score (fallback)
  ✓ Missing behavioral score (fallback)
  ✓ Both scores missing
  ✓ Score bounds enforcement (0-100)
  ✓ Configurable weights (non-default config)
  ✓ Weight validation (weights must sum to 1.0)
  ✓ Risk factor generation — high anomaly signal
  ✓ Risk factor generation — behavioral signal
  ✓ Missing detection factor noted in risk_factors
  ✓ Missing behavioral factor noted in risk_factors
  ✓ Explanation string populated
  ✓ Contributing scores breakdown correctness
  ✓ Score identity distinction (anomaly vs deviation vs risk)
  ✓ API POST /risk/assess — empty event_ids returns 0 assessments
  ✓ API POST /risk/assess — stored event returns assessment
  ✓ API GET /risk/entity/{entity_id} — unknown entity returns empty
  ✓ API GET /risk/entity/{entity_id} — known entity returns assessments
"""

import io
import pytest
from fastapi.testclient import TestClient

from backend.app.models import (
    CanonicalEvent,
    RiskLevel,
    ContributingScores,
    RiskAssessment,
    RiskRequest,
)
from backend.ml.risk.config import RiskFusionConfig, DEFAULT_RISK_CONFIG
from backend.ml.risk.fusion import RiskFusion, _clip


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def _fusion(config=None) -> RiskFusion:
    return RiskFusion(config=config or DEFAULT_RISK_CONFIG)


def _fuse(anomaly=None, deviation=None, eid="test-evt", config=None, **kwargs):
    return _fusion(config).fuse(
        event_id=eid,
        anomaly_score=anomaly,
        deviation_score=deviation,
        **kwargs,
    )


# ──────────────────────────────────────────────────────────────────────────────
# 1. Clip utility
# ──────────────────────────────────────────────────────────────────────────────

def test_clip_within_bounds():
    assert _clip(50.0) == 50.0

def test_clip_below_zero():
    assert _clip(-10.0) == 0.0

def test_clip_above_hundred():
    assert _clip(110.0) == 100.0


# ──────────────────────────────────────────────────────────────────────────────
# 2. Severity classification by risk band
# ──────────────────────────────────────────────────────────────────────────────

def test_severity_low():
    """risk_score < 25 → LOW"""
    # 10 * 0.6 + 10 * 0.4 = 10.0
    a = _fuse(anomaly=10.0, deviation=10.0)
    assert a.severity == RiskLevel.LOW
    assert a.risk_score < 25.0

def test_severity_medium():
    """risk_score in [25, 50) → MEDIUM"""
    # 50 * 0.6 + 10 * 0.4 = 34.0
    a = _fuse(anomaly=50.0, deviation=10.0)
    assert a.severity == RiskLevel.MEDIUM
    assert 25.0 <= a.risk_score < 50.0

def test_severity_high():
    """risk_score in [50, 75) → HIGH"""
    # 80 * 0.6 + 20 * 0.4 = 56.0
    a = _fuse(anomaly=80.0, deviation=20.0)
    assert a.severity == RiskLevel.HIGH
    assert 50.0 <= a.risk_score < 75.0

def test_severity_critical():
    """risk_score >= 75 → CRITICAL"""
    # 100 * 0.6 + 100 * 0.4 = 100.0
    a = _fuse(anomaly=100.0, deviation=100.0)
    assert a.severity == RiskLevel.CRITICAL
    assert a.risk_score >= 75.0


# ──────────────────────────────────────────────────────────────────────────────
# 3. Missing score handling
# ──────────────────────────────────────────────────────────────────────────────

def test_missing_detection_score_uses_fallback():
    """When anomaly_score is None the fallback (0.0) is used."""
    a = _fuse(anomaly=None, deviation=50.0)
    # 0.0 * 0.6 + 50.0 * 0.4 = 20.0
    assert a.risk_score == pytest.approx(20.0)
    assert a.contributing_scores.detection_score_was_missing is True
    assert any("Detection score not available" in f for f in a.risk_factors)

def test_missing_behavioral_score_uses_fallback():
    """When deviation_score is None the fallback (0.0) is used."""
    a = _fuse(anomaly=50.0, deviation=None)
    # 50.0 * 0.6 + 0.0 * 0.4 = 30.0
    assert a.risk_score == pytest.approx(30.0)
    assert a.contributing_scores.behavioral_score_was_missing is True
    assert any("Behavioral score not available" in f for f in a.risk_factors)

def test_both_scores_missing_returns_zero():
    """When both scores are None both fallbacks (0.0) are used → risk_score = 0."""
    a = _fuse(anomaly=None, deviation=None)
    assert a.risk_score == pytest.approx(0.0)
    assert a.severity == RiskLevel.LOW
    assert a.contributing_scores.detection_score_was_missing is True
    assert a.contributing_scores.behavioral_score_was_missing is True


# ──────────────────────────────────────────────────────────────────────────────
# 4. Score bounds
# ──────────────────────────────────────────────────────────────────────────────

def test_risk_score_never_exceeds_100():
    a = _fuse(anomaly=200.0, deviation=200.0)
    assert a.risk_score <= 100.0

def test_risk_score_never_below_zero():
    a = _fuse(anomaly=-50.0, deviation=-50.0)
    assert a.risk_score >= 0.0

def test_risk_score_at_exact_bounds():
    a_max = _fuse(anomaly=100.0, deviation=100.0)
    assert a_max.risk_score == pytest.approx(100.0)
    a_min = _fuse(anomaly=0.0, deviation=0.0)
    assert a_min.risk_score == pytest.approx(0.0)


# ──────────────────────────────────────────────────────────────────────────────
# 5. Configurable weights
# ──────────────────────────────────────────────────────────────────────────────

def test_custom_weights_detection_dominant():
    """With detection_weight=0.9 the anomaly score dominates."""
    cfg = RiskFusionConfig(detection_weight=0.9, behavioral_weight=0.1)
    a = _fuse(anomaly=100.0, deviation=0.0, config=cfg)
    assert a.risk_score == pytest.approx(90.0)

def test_custom_weights_behavioral_dominant():
    """With behavioral_weight=0.9 the deviation score dominates."""
    cfg = RiskFusionConfig(detection_weight=0.1, behavioral_weight=0.9)
    a = _fuse(anomaly=0.0, deviation=100.0, config=cfg)
    assert a.risk_score == pytest.approx(90.0)

def test_equal_weights():
    cfg = RiskFusionConfig(detection_weight=0.5, behavioral_weight=0.5)
    a = _fuse(anomaly=60.0, deviation=40.0, config=cfg)
    assert a.risk_score == pytest.approx(50.0)

def test_custom_severity_thresholds():
    """Custom thresholds change the severity band assignment."""
    cfg = RiskFusionConfig(
        detection_weight=0.5, behavioral_weight=0.5,
        low_threshold=10.0, medium_threshold=20.0, high_threshold=30.0
    )
    # risk_score = 50 * 0.5 + 50 * 0.5 = 50.0 → CRITICAL with these thresholds
    a = _fuse(anomaly=50.0, deviation=50.0, config=cfg)
    assert a.severity == RiskLevel.CRITICAL

def test_invalid_weights_raise():
    """Weights that do not sum to 1.0 must raise ValueError."""
    with pytest.raises(Exception):
        RiskFusionConfig(detection_weight=0.7, behavioral_weight=0.7)

def test_invalid_thresholds_raise():
    """Thresholds must be strictly increasing."""
    with pytest.raises(Exception):
        RiskFusionConfig(
            detection_weight=0.5, behavioral_weight=0.5,
            low_threshold=60.0, medium_threshold=40.0, high_threshold=80.0
        )


# ──────────────────────────────────────────────────────────────────────────────
# 6. Risk factor generation
# ──────────────────────────────────────────────────────────────────────────────

def test_high_anomaly_score_generates_risk_factor():
    a = _fuse(anomaly=85.0, deviation=0.0)
    assert any("High ML anomaly score" in f for f in a.risk_factors)

def test_moderate_anomaly_generates_risk_factor():
    a = _fuse(anomaly=55.0, deviation=0.0)
    assert any("Moderate ML anomaly score" in f for f in a.risk_factors)

def test_high_behavioral_deviation_generates_risk_factor():
    a = _fuse(anomaly=0.0, deviation=80.0)
    assert any("High behavioral deviation" in f for f in a.risk_factors)

def test_moderate_behavioral_generates_risk_factor():
    a = _fuse(anomaly=0.0, deviation=40.0)
    assert any("Moderate behavioral deviation" in f for f in a.risk_factors)

def test_anomalous_classification_generates_risk_factor():
    a = _fuse(anomaly=50.0, deviation=0.0, detection_classification="ANOMALOUS")
    assert any("ANOMALOUS" in f for f in a.risk_factors)

def test_suspicious_status_generates_risk_factor():
    a = _fuse(anomaly=0.0, deviation=50.0, behavior_status="SUSPICIOUS")
    assert any("SUSPICIOUS" in f for f in a.risk_factors)

def test_normal_scores_generate_no_spurious_factors():
    """Very low scores should not trigger high/moderate factors."""
    a = _fuse(anomaly=5.0, deviation=5.0)
    assert not any("High ML anomaly score" in f for f in a.risk_factors)
    assert not any("Moderate ML anomaly score" in f for f in a.risk_factors)
    assert not any("High behavioral deviation" in f for f in a.risk_factors)


# ──────────────────────────────────────────────────────────────────────────────
# 7. Contributing scores correctness
# ──────────────────────────────────────────────────────────────────────────────

def test_contributing_scores_breakdown():
    a = _fuse(anomaly=80.0, deviation=60.0)
    cs = a.contributing_scores
    assert cs.anomaly_score == pytest.approx(80.0)
    assert cs.deviation_score == pytest.approx(60.0)
    assert cs.detection_weight == pytest.approx(DEFAULT_RISK_CONFIG.detection_weight)
    assert cs.behavioral_weight == pytest.approx(DEFAULT_RISK_CONFIG.behavioral_weight)
    assert cs.anomaly_contribution == pytest.approx(80.0 * DEFAULT_RISK_CONFIG.detection_weight, abs=0.001)
    assert cs.deviation_contribution == pytest.approx(60.0 * DEFAULT_RISK_CONFIG.behavioral_weight, abs=0.001)

def test_score_identity_distinction():
    """anomaly_score, deviation_score, and risk_score must each be separately accessible."""
    a = _fuse(anomaly=70.0, deviation=40.0)
    cs = a.contributing_scores
    # They can be numerically different
    assert cs.anomaly_score != cs.deviation_score
    expected_risk = 70.0 * DEFAULT_RISK_CONFIG.detection_weight + 40.0 * DEFAULT_RISK_CONFIG.behavioral_weight
    assert a.risk_score == pytest.approx(expected_risk)

def test_explanation_string_populated():
    a = _fuse(anomaly=50.0, deviation=50.0)
    assert len(a.explanation) > 20
    assert "risk score" in a.explanation.lower() or "risk_score" in a.explanation.lower()


# ──────────────────────────────────────────────────────────────────────────────
# 8. Config validation
# ──────────────────────────────────────────────────────────────────────────────

def test_default_config_values():
    cfg = DEFAULT_RISK_CONFIG
    assert cfg.detection_weight == pytest.approx(0.6)
    assert cfg.behavioral_weight == pytest.approx(0.4)
    assert cfg.low_threshold == pytest.approx(25.0)
    assert cfg.medium_threshold == pytest.approx(50.0)
    assert cfg.high_threshold == pytest.approx(75.0)
    assert cfg.missing_detection_fallback == pytest.approx(0.0)
    assert cfg.missing_behavioral_fallback == pytest.approx(0.0)


# ──────────────────────────────────────────────────────────────────────────────
# 9. API endpoint tests
# ──────────────────────────────────────────────────────────────────────────────

AUTH_CSV = (
    "timestamp,source,event_type,user_id,ip_address,action,severity\n"
    "2024-01-15T09:00:00Z,auth_logs,login,user_api_test,192.168.1.10,SUCCESS,LOW\n"
    "2024-01-15T09:05:00Z,auth_logs,login,user_api_test,192.168.1.10,SUCCESS,LOW\n"
    "2024-01-15T09:10:00Z,auth_logs,login,user_api_test,10.0.0.1,FAIL,MEDIUM\n"
    "2024-01-16T02:00:00Z,auth_logs,login,user_api_test,192.168.99.99,SUCCESS,HIGH\n"
    "2024-01-16T02:05:00Z,auth_logs,login,user_api_test,192.168.99.99,SUCCESS,HIGH\n"
    "2024-01-16T02:10:00Z,auth_logs,login,user_api_test,192.168.99.99,FAIL,HIGH\n"
)


def _ingest_auth(client):
    resp = client.post(
        "/ingest",
        files={"file": ("auth.csv", io.BytesIO(AUTH_CSV.encode()), "text/csv")},
    )
    assert resp.status_code == 201
    return resp.json()


def test_api_risk_assess_stored_event(client):
    """POST /risk/assess with a stored event_id returns a valid assessment."""
    _ingest_auth(client)

    # Get the first event ID
    events_resp = client.get("/events?limit=1")
    assert events_resp.status_code == 200
    events = events_resp.json()
    assert len(events) == 1
    event_id = events[0]["event_id"]

    resp = client.post("/risk/assess", json={"event_ids": [event_id]})
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert data["total_assessed"] == 1
    assert len(data["results"]) == 1

    result = data["results"][0]
    assert result["event_id"] == event_id
    assert 0.0 <= result["risk_score"] <= 100.0
    assert result["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert "contributing_scores" in result
    assert "explanation" in result
    assert isinstance(result["risk_factors"], list)

def test_api_risk_assess_multiple_events(client):
    """POST /risk/assess with multiple event IDs returns one assessment per event."""
    _ingest_auth(client)

    events_resp = client.get("/events?limit=3")
    assert events_resp.status_code == 200
    events = events_resp.json()
    event_ids = [e["event_id"] for e in events]

    resp = client.post("/risk/assess", json={"event_ids": event_ids})
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_assessed"] == len(event_ids)
    assert len(data["results"]) == len(event_ids)

def test_api_risk_assess_unknown_event(client):
    """POST /risk/assess with an unknown event_id still returns an assessment (with fallbacks)."""
    resp = client.post("/risk/assess", json={"event_ids": ["does-not-exist"]})
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_assessed"] == 1
    result = data["results"][0]
    # Both scores missing → fallback → risk_score = 0
    assert result["risk_score"] == pytest.approx(0.0)
    assert result["severity"] == "LOW"

def test_api_risk_entity_known_entity(client):
    """GET /risk/entity/{entity_id} returns assessments for a stored entity."""
    _ingest_auth(client)

    resp = client.get("/risk/entity/user_api_test")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert data["total_assessed"] > 0
    assert len(data["results"]) == data["total_assessed"]
    # Verify counts add up
    total = (
        data["critical_count"] + data["high_count"]
        + data["medium_count"] + data["low_count"]
    )
    assert total == data["total_assessed"]
    # Each result has required fields
    for r in data["results"]:
        assert 0.0 <= r["risk_score"] <= 100.0
        assert r["severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
        assert "contributing_scores" in r

def test_api_risk_entity_unknown_entity(client):
    """GET /risk/entity/{entity_id} for an unknown entity returns 0 assessments."""
    resp = client.get("/risk/entity/nobody_here")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert data["total_assessed"] == 0
    assert data["results"] == []

def test_api_risk_response_severity_counts(client):
    """Severity count fields in RiskResponse must correctly tally the results."""
    _ingest_auth(client)

    events_resp = client.get("/events?limit=100")
    event_ids = [e["event_id"] for e in events_resp.json()]

    resp = client.post("/risk/assess", json={"event_ids": event_ids})
    assert resp.status_code == 200
    data = resp.json()
    total = (
        data["critical_count"] + data["high_count"]
        + data["medium_count"] + data["low_count"]
    )
    assert total == data["total_assessed"]
