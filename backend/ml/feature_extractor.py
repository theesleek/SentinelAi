from typing import Any, Dict, List
import numpy as np
from sklearn.feature_extraction import DictVectorizer
from sklearn.preprocessing import StandardScaler
from backend.app.models import CanonicalEvent

SEVERITY_MAPPING: Dict[str, float] = {
    "INFO": 0.0,
    "LOW": 1.0,
    "MEDIUM": 2.0,
    "HIGH": 3.0,
    "CRITICAL": 4.0
}

FAILED_ACTIONS = {"FAIL", "FAILED", "BLOCK", "DENIED", "DENY", "REJECT", "REJECTED"}


def extract_event_features(event: CanonicalEvent) -> Dict[str, Any]:
    """
    Extracts a tabular dictionary of numerical and categorical feature tokens
    from a single CanonicalEvent instance.
    """
    ts = event.timestamp
    amount_val = float(event.amount) if event.amount is not None else 0.0
    action_str = (event.action or "UNKNOWN").upper().strip()
    is_failed = 1.0 if any(fail_word in action_str for fail_word in FAILED_ACTIONS) else 0.0

    severity_str = event.severity.value if hasattr(event.severity, "value") else str(event.severity)
    severity_num = SEVERITY_MAPPING.get(severity_str.upper(), 0.0)

    features: Dict[str, Any] = {
        "amount": amount_val,
        "has_amount": 1.0 if event.amount is not None else 0.0,
        "hour": float(ts.hour),
        "day_of_week": float(ts.weekday()),
        "risk_score": float(event.risk_score or 0.0),
        "severity_level": severity_num,
        "is_failed_action": is_failed,
        "has_ip": 1.0 if event.ip_address else 0.0,
        "has_user": 1.0 if event.user_id else 0.0,
        "has_account": 1.0 if event.account_id else 0.0,
        "has_device": 1.0 if event.device_id else 0.0,
        # Categorical features for DictVectorizer one-hot encoding
        "source": str(event.source).lower().strip(),
        "event_type": str(event.event_type).lower().strip(),
        "action": action_str
    }
    return features


class EventFeatureExtractor:
    """
    Transforms lists of CanonicalEvents into normalized numeric feature matrices.
    Maintains training vocabulary across inference cycles.
    """

    def __init__(self):
        self.vectorizer = DictVectorizer(sparse=False)
        self.scaler = StandardScaler()
        self.is_fitted: bool = False

    def fit(self, events: List[CanonicalEvent]) -> "EventFeatureExtractor":
        """Fits the vectorizer and scaler on canonical events."""
        if not events:
            raise ValueError("Cannot fit feature extractor on empty event list")

        raw_dicts = [extract_event_features(e) for e in events]
        dense_matrix = self.vectorizer.fit_transform(raw_dicts)
        self.scaler.fit(dense_matrix)
        self.is_fitted = True
        return self

    def transform(self, events: List[CanonicalEvent]) -> np.ndarray:
        """Transforms canonical events into scaled numeric feature matrix."""
        if not events:
            return np.empty((0, 0))

        raw_dicts = [extract_event_features(e) for e in events]
        if not self.is_fitted:
            # Fallback fit if transforming before explicit fit
            dense_matrix = self.vectorizer.fit_transform(raw_dicts)
            self.scaler.fit(dense_matrix)
            self.is_fitted = True
            return self.scaler.transform(dense_matrix)

        dense_matrix = self.vectorizer.transform(raw_dicts)
        return self.scaler.transform(dense_matrix)

    def fit_transform(self, events: List[CanonicalEvent]) -> np.ndarray:
        return self.fit(events).transform(events)

    @property
    def feature_names(self) -> List[str]:
        if self.is_fitted:
            return self.vectorizer.get_feature_names_out().tolist()
        return []
