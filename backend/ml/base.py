from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from backend.app.models import CanonicalEvent, DetectionResult


class BaseDetector(ABC):
    """
    Abstract Base Class defining the unified interface for all SentinelAI X
    detection models (unsupervised anomaly detectors and supervised classifiers).
    """

    def __init__(self, name: str):
        self.name = name
        self.is_fitted: bool = False

    @abstractmethod
    def fit(self, events: List[CanonicalEvent], y: Optional[List[int]] = None) -> "BaseDetector":
        """
        Trains or fits the detector on a collection of CanonicalEvents.
        - events: List of CanonicalEvent objects.
        - y: Optional binary ground-truth labels (0 = benign, 1 = malicious/fraudulent).
        """
        pass

    @abstractmethod
    def predict(self, events: List[CanonicalEvent]) -> List[DetectionResult]:
        """
        Performs inference on a batch of CanonicalEvents and returns standardized
        DetectionResult instances.
        """
        pass

    @abstractmethod
    def save(self, filepath: str) -> None:
        """Serializes and saves the fitted model artifact to disk."""
        pass

    @abstractmethod
    def load(self, filepath: str) -> "BaseDetector":
        """Loads and deserializes the model artifact from disk."""
        pass

    def evaluate(self, events: List[CanonicalEvent], y: List[int]) -> Dict[str, Any]:
        """
        Evaluates the detector on ground-truth labeled events.
        Default implementation provides standard classification metrics.
        """
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

        if not events or not y:
            return {"error": "Empty evaluation dataset or labels"}

        results = self.predict(events)
        # Classify as 1 if classification indicates anomaly/threat
        preds = [
            1 if r.classification in {"ANOMALOUS", "THREAT", "FRAUD"} else 0
            for r in results
        ]

        return {
            "model_name": self.name,
            "total_samples": len(y),
            "accuracy": float(accuracy_score(y, preds)),
            "precision": float(precision_score(y, preds, zero_division=0)),
            "recall": float(recall_score(y, preds, zero_division=0)),
            "f1": float(f1_score(y, preds, zero_division=0)),
        }
