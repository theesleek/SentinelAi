import os
from typing import Any, Dict, List, Optional
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from backend.app.models import CanonicalEvent, DetectionResult
from backend.ml.base import BaseDetector
from backend.ml.feature_extractor import EventFeatureExtractor

DEFAULT_SUPERVISED_ARTIFACT_PATH = os.path.join(
    os.path.dirname(__file__), "artifacts", "random_forest_supervised.joblib"
)


class SupervisedThreatClassifier(BaseDetector):
    """
    Supervised classifier interface for SentinelAI X.
    Uses Random Forest when labeled threat/fraud datasets are available.
    Adheres strictly to empirical evaluation without inventing training metrics.
    """

    def __init__(
        self,
        name: str = "RandomForest_Supervised_v1",
        n_estimators: int = 100,
        random_state: int = 42
    ):
        super().__init__(name=name)
        self.n_estimators = n_estimators
        self.random_state = random_state
        self.extractor = EventFeatureExtractor()
        self.model = RandomForestClassifier(
            n_estimators=self.n_estimators,
            random_state=self.random_state,
            class_weight="balanced"
        )
        self.metadata: Dict[str, Any] = {}

    def fit(self, events: List[CanonicalEvent], y: Optional[List[int]] = None) -> "SupervisedThreatClassifier":
        """
        Trains the supervised model.
        Requires labeled target values (0 = benign, 1 = threat/fraud).
        """
        if not events:
            raise ValueError("Cannot train on an empty event list.")
        if y is None or len(y) != len(events):
            raise ValueError("Supervised training requires a valid label array matching the number of events.")

        y_arr = np.array(y, dtype=int)
        unique_classes = np.unique(y_arr)
        if len(unique_classes) < 2:
            raise ValueError(f"Supervised training requires at least 2 classes, found: {unique_classes}")

        X = self.extractor.fit_transform(events)
        self.model.fit(X, y_arr)
        self.is_fitted = True

        self.metadata = {
            "training_samples": len(events),
            "class_distribution": {int(c): int(count) for c, count in zip(*np.unique(y_arr, return_counts=True))},
            "feature_count": X.shape[1],
            "feature_names": self.extractor.feature_names
        }
        return self

    def predict(self, events: List[CanonicalEvent]) -> List[DetectionResult]:
        """
        Performs inference on events using class probability outputs.
        """
        if not events:
            return []

        if not self.is_fitted:
            if os.path.exists(DEFAULT_SUPERVISED_ARTIFACT_PATH):
                self.load(DEFAULT_SUPERVISED_ARTIFACT_PATH)
            else:
                raise RuntimeError(
                    "SupervisedThreatClassifier is not fitted. Train the model with labeled data or load a pre-trained artifact."
                )

        X = self.extractor.transform(events)
        probabilities = self.model.predict_proba(X)
        predictions = self.model.predict(X)

        # Assuming class 1 corresponds to threat/fraud
        classes_list = list(self.model.classes_)
        threat_idx = classes_list.index(1) if 1 in classes_list else -1

        results: List[DetectionResult] = []
        for i, event in enumerate(events):
            if threat_idx != -1:
                threat_prob = float(probabilities[i][threat_idx])
            else:
                threat_prob = 1.0 if predictions[i] == 1 else 0.0

            confidence = float(np.max(probabilities[i]))
            classification = "THREAT" if predictions[i] == 1 else "NORMAL"
            anomaly_score = float(np.clip(threat_prob * 100.0, 0.0, 100.0))

            results.append(
                DetectionResult(
                    event_id=event.event_id,
                    anomaly_score=round(anomaly_score, 2),
                    classification=classification,
                    confidence=round(confidence, 4),
                    model_name=self.name,
                    timestamp=event.timestamp,
                    details={
                        "predicted_class": int(predictions[i]),
                        "threat_probability": round(threat_prob, 4),
                        "source": event.source,
                        "event_type": event.event_type
                    }
                )
            )

        return results

    def save(self, filepath: Optional[str] = None) -> None:
        """Saves model and extractor artifacts to disk."""
        target_path = filepath or DEFAULT_SUPERVISED_ARTIFACT_PATH
        os.makedirs(os.path.dirname(target_path), exist_ok=True)
        artifact_data = {
            "name": self.name,
            "n_estimators": self.n_estimators,
            "random_state": self.random_state,
            "model": self.model,
            "extractor": self.extractor,
            "is_fitted": self.is_fitted,
            "metadata": self.metadata
        }
        joblib.dump(artifact_data, target_path)

    def load(self, filepath: Optional[str] = None) -> "SupervisedThreatClassifier":
        """Loads model and extractor artifacts from disk."""
        target_path = filepath or DEFAULT_SUPERVISED_ARTIFACT_PATH
        if not os.path.exists(target_path):
            raise FileNotFoundError(f"Model artifact not found at: {target_path}")

        artifact_data = joblib.load(target_path)
        self.name = artifact_data["name"]
        self.n_estimators = artifact_data["n_estimators"]
        self.random_state = artifact_data["random_state"]
        self.model = artifact_data["model"]
        self.extractor = artifact_data["extractor"]
        self.is_fitted = artifact_data["is_fitted"]
        self.metadata = artifact_data.get("metadata", {})
        return self
