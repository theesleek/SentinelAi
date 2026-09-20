import os
import tempfile
from datetime import datetime, timezone
import pytest
from backend.app.models import CanonicalEvent, EventStatus, SeverityLevel
from backend.ml.anomaly_detector import IsolationForestAnomalyDetector
from backend.ml.feature_extractor import EventFeatureExtractor, extract_event_features
from backend.ml.supervised_classifier import SupervisedThreatClassifier


@pytest.fixture
def sample_events():
    return [
        CanonicalEvent(
            event_id="evt-normal-1",
            timestamp=datetime(2026, 9, 20, 10, 0, 0, tzinfo=timezone.utc),
            source="auth_logs",
            event_type="login",
            user_id="alice",
            ip_address="192.168.1.10",
            action="SUCCESS",
            amount=None,
            risk_score=5.0,
            severity=SeverityLevel.INFO
        ),
        CanonicalEvent(
            event_id="evt-normal-2",
            timestamp=datetime(2026, 9, 20, 10, 5, 0, tzinfo=timezone.utc),
            source="auth_logs",
            event_type="login",
            user_id="bob",
            ip_address="192.168.1.11",
            action="SUCCESS",
            amount=None,
            risk_score=10.0,
            severity=SeverityLevel.INFO
        ),
        CanonicalEvent(
            event_id="evt-threat-1",
            timestamp=datetime(2026, 9, 20, 3, 30, 0, tzinfo=timezone.utc),
            source="auth_logs",
            event_type="privilege_escalation",
            user_id="root",
            ip_address="203.0.113.99",
            action="FAILED",
            amount=99999.0,
            risk_score=95.0,
            severity=SeverityLevel.CRITICAL
        ),
    ]


def test_feature_extraction(sample_events):
    """Test feature dictionary extraction and shape consistency."""
    extractor = EventFeatureExtractor()
    X = extractor.fit_transform(sample_events)
    assert X.shape[0] == 3
    assert X.shape[1] > 5

    # Transforming new event without re-fitting
    new_event = [
        CanonicalEvent(
            source="network",
            event_type="port_scan",
            action="BLOCK",
            amount=0.0
        )
    ]
    X_new = extractor.transform(new_event)
    assert X_new.shape[0] == 1
    assert X_new.shape[1] == X.shape[1]


def test_isolation_forest_detector_fit_and_predict(sample_events):
    """Test Isolation Forest fit, predict output schema, and scores."""
    detector = IsolationForestAnomalyDetector(contamination=0.3)
    detector.fit(sample_events)
    assert detector.is_fitted is True

    results = detector.predict(sample_events)
    assert len(results) == len(sample_events)

    for r in results:
        assert r.event_id is not None
        assert 0.0 <= r.anomaly_score <= 100.0
        assert r.classification in {"ANOMALOUS", "NORMAL"}
        assert 0.0 <= r.confidence <= 1.0
        assert r.model_name == detector.name
        assert "raw_decision_score" in r.details


def test_isolation_forest_save_and_load(sample_events, tmp_path):
    """Test model artifact serialization and deserialization."""
    detector = IsolationForestAnomalyDetector(contamination=0.2)
    detector.fit(sample_events)

    artifact_file = str(tmp_path / "test_iso_forest.joblib")
    detector.save(artifact_file)
    assert os.path.exists(artifact_file)

    loaded_detector = IsolationForestAnomalyDetector().load(artifact_file)
    assert loaded_detector.is_fitted is True
    assert loaded_detector.name == detector.name

    results = loaded_detector.predict(sample_events)
    assert len(results) == len(sample_events)


def test_supervised_classifier_training_and_inference(sample_events, tmp_path):
    """Test SupervisedThreatClassifier fit, predict, and artifact loading."""
    classifier = SupervisedThreatClassifier(n_estimators=10)
    labels = [0, 0, 1]  # 2 benign, 1 threat

    classifier.fit(sample_events, labels)
    assert classifier.is_fitted is True

    results = classifier.predict(sample_events)
    assert len(results) == 3

    for r in results:
        assert r.classification in {"THREAT", "NORMAL"}
        assert 0.0 <= r.anomaly_score <= 100.0
        assert 0.0 <= r.confidence <= 1.0
        assert r.model_name == classifier.name

    # Test artifact save & load
    artifact_path = str(tmp_path / "test_rf.joblib")
    classifier.save(artifact_path)
    assert os.path.exists(artifact_path)

    loaded = SupervisedThreatClassifier().load(artifact_path)
    assert loaded.is_fitted is True
    loaded_results = loaded.predict(sample_events)
    assert len(loaded_results) == 3


def test_supervised_classifier_validation_errors(sample_events):
    """Test that supervised classifier requires valid ground-truth labels."""
    classifier = SupervisedThreatClassifier()

    # Missing labels
    with pytest.raises(ValueError):
        classifier.fit(sample_events, y=None)

    # Mismatched length
    with pytest.raises(ValueError):
        classifier.fit(sample_events, y=[1])

    # Single class only (requires at least 2 classes)
    with pytest.raises(ValueError):
        classifier.fit(sample_events, y=[0, 0, 0])
