import os
from typing import Any, Dict, List, Optional
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from backend.app.models import CanonicalEvent, DetectionResult
from backend.ml.base import BaseDetector
from backend.ml.feature_extractor import EventFeatureExtractor

DEFAULT_ARTIFACT_PATH = os.path.join(
    os.path.dirname(__file__), "artifacts", "isolation_forest.joblib"
)


class IsolationForestAnomalyDetector(BaseDetector):
    """
    Baseline unsupervised anomaly detector using scikit-learn's Isolation Forest.
    Detects irregular patterns in authentication logs, transactions, and network telemetry.
    """

    def __init__(
        self,
        name: str = "IsolationForest_Baseline_v1",
        contamination: float = 0.1,
        random_state: int = 42
    ):
        super().__init__(name=name)
        self.contamination = contamination
        self.random_state = random_state
        self.extractor = EventFeatureExtractor()
        self.model = IsolationForest(
            contamination=self.contamination,
            random_state=self.random_state,
            n_estimators=100
        )
        self.metadata: Dict[str, Any] = {}

    def fit(self, events: List[CanonicalEvent], y: Optional[List[int]] = None) -> "IsolationForestAnomalyDetector":
        """
        Fits the Isolation Forest on a batch of CanonicalEvents.
        """
        if not events:
            raise ValueError("Cannot fit Isolation Forest on an empty event list.")

        X = self.extractor.fit_transform(events)
        self.model.fit(X)
        self.is_fitted = True
        self.metadata = {
            "training_samples": len(events),
            "feature_count": X.shape[1],
            "contamination": self.contamination,
            "feature_names": self.extractor.feature_names
        }
        return self

    def predict(self, events: List[CanonicalEvent]) -> List[DetectionResult]:
        """
        Evaluates events and returns standardized DetectionResults.
        """
        if not events:
            return []

        if not self.is_fitted:
            # Attempt loading pre-trained artifact if available
            if os.path.exists(DEFAULT_ARTIFACT_PATH):
                self.load(DEFAULT_ARTIFACT_PATH)
            else:
                # Auto-fit on incoming batch if no artifact exists yet
                self.fit(events)

        X = self.extractor.transform(events)
        raw_decision_scores = self.model.decision_function(X)
        predictions = self.model.predict(X)  # -1 for anomaly, 1 for normal

        results: List[DetectionResult] = []
        for i, event in enumerate(events):
            raw_score = float(raw_decision_scores[i])
            is_anomaly = bool(predictions[i] == -1)

            # Map raw decision function to [0.0, 100.0] via sigmoid centered at boundary
            # Lower raw_score -> more anomalous -> higher anomaly_score
            anomaly_score = float(100.0 / (1.0 + np.exp(raw_score * 5.0)))
            anomaly_score = float(np.clip(anomaly_score, 0.0, 100.0))

            # Classification
            classification = "ANOMALOUS" if (is_anomaly or anomaly_score >= 50.0) else "NORMAL"

            # Heuristic distance from the decision threshold; not a calibrated probability.
            confidence = float(np.clip(abs(anomaly_score - 50.0) / 50.0, 0.0, 1.0))

            results.append(
                DetectionResult(
                    event_id=event.event_id,
                    anomaly_score=round(anomaly_score, 2),
                    classification=classification,
                    confidence=round(confidence, 4),
                    model_name=self.name,
                    timestamp=event.timestamp,
                    details={
                        "raw_decision_score": round(raw_score, 4),
                        "isolation_outlier": is_anomaly,
                        "source": event.source,
                        "event_type": event.event_type
                    }
                )
            )

        return results

    def save(self, filepath: Optional[str] = None) -> None:
        """Saves model and extractor artifacts to disk."""
        target_path = filepath or DEFAULT_ARTIFACT_PATH
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        artifact_data = {
            "name": self.name,
            "contamination": self.contamination,
            "random_state": self.random_state,
            "model": self.model,
            "extractor": self.extractor,
            "is_fitted": self.is_fitted,
            "metadata": self.metadata
        }
        joblib.dump(artifact_data, target_path)

    def load(self, filepath: Optional[str] = None) -> "IsolationForestAnomalyDetector":
        """Loads model and extractor artifacts from disk."""
        target_path = filepath or DEFAULT_ARTIFACT_PATH
        if not os.path.exists(target_path):
            raise FileNotFoundError(f"Model artifact not found at: {target_path}")

        artifact_data = joblib.load(target_path)
        self.name = artifact_data["name"]
        self.contamination = artifact_data["contamination"]
        self.random_state = artifact_data["random_state"]
        self.model = artifact_data["model"]
        self.extractor = artifact_data["extractor"]
        self.is_fitted = artifact_data["is_fitted"]
        self.metadata = artifact_data.get("metadata", {})
        return self
