from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional
from backend.app.database import get_all_events, get_event_by_id, update_events
from backend.app.models import CanonicalEvent, DetectResponse, DetectionResult, EventStatus
from backend.ml.lazy import LazyService

logger = logging.getLogger("sentinelai-x.detection")


class DetectionService:
    """
    Core detection engine service orchestrating model lifecycle, inference,
    and results generation across SentinelAI X security events.
    """

    def __init__(self, auto_load_defaults: bool = True):
        from backend.ml.anomaly_detector import (
            DEFAULT_ARTIFACT_PATH,
            IsolationForestAnomalyDetector,
        )
        from backend.ml.supervised_classifier import SupervisedThreatClassifier

        self._models: Dict[str, BaseDetector] = {}
        self._default_model_name: str = "IsolationForest_Baseline_v1"

        # Register baseline anomaly detector
        iso_detector = IsolationForestAnomalyDetector(name=self._default_model_name)
        if auto_load_defaults and os.path.exists(DEFAULT_ARTIFACT_PATH):
            try:
                iso_detector.load(DEFAULT_ARTIFACT_PATH)
                logger.info(f"Loaded trained artifact for {self._default_model_name}")
            except Exception as e:
                logger.warning(f"Could not load pre-trained artifact for {self._default_model_name}: {e}")

        self.register_model(self._default_model_name, iso_detector, set_default=True)

        # Register supervised classifier interface
        supervised_model = SupervisedThreatClassifier()
        self.register_model("RandomForest_Supervised_v1", supervised_model, set_default=False)

    def register_model(
        self,
        name: str,
        detector: BaseDetector,
        set_default: bool = False
    ) -> None:
        """Registers a new detection model into the service."""
        self._models[name] = detector
        if set_default or not self._default_model_name:
            self._default_model_name = name
        logger.info(f"Registered model: {name} (default={set_default})")

    def get_model(self, name: Optional[str] = None) -> BaseDetector:
        """Retrieves a registered model by name or returns the default detector."""
        model_name = name or self._default_model_name
        if model_name not in self._models:
            raise KeyError(
                f"Model '{model_name}' is not registered. Available models: {list(self._models.keys())}"
            )
        return self._models[model_name]

    def list_models(self) -> List[Dict[str, Any]]:
        """Lists metadata of all registered models."""
        return [
            {
                "name": name,
                "is_default": name == self._default_model_name,
                "is_fitted": model.is_fitted,
                "type": model.__class__.__name__
            }
            for name, model in self._models.items()
        ]

    def detect_events(
        self,
        events: List[CanonicalEvent],
        model_name: Optional[str] = None
    ) -> List[DetectionResult]:
        """Runs inference on a collection of in-memory CanonicalEvents."""
        if not events:
            return []

        detector = self.get_model(model_name)
        return detector.predict(events)

    def detect_stored_events(
        self,
        limit: int = 100,
        event_ids: Optional[List[str]] = None,
        model_name: Optional[str] = None,
        update_status: bool = False,
        db_path: Optional[str] = None
    ) -> DetectResponse:
        """
        Retrieves events stored in the SQLite database, executes detection,
        and optionally flags anomalous events.
        """
        # Validate model existence upfront
        detector = self.get_model(model_name)

        events: List[CanonicalEvent] = []

        if event_ids:
            for eid in event_ids:
                event = get_event_by_id(eid, db_path=db_path)
                if event:
                    events.append(event)
        else:
            events = get_all_events(limit=limit, offset=0, db_path=db_path)

        if not events:
            return DetectResponse(
                status="success",
                model_name=detector.name,
                total_evaluated=0,
                anomalies_detected=0,
                results=[]
            )
        results = detector.predict(events)

        anomalies_count = 0
        events_to_update: List[CanonicalEvent] = []

        for event, res in zip(events, results):
            if res.classification in {"ANOMALOUS", "THREAT", "FRAUD"}:
                anomalies_count += 1
                if update_status:
                    # Update status and risk_score
                    event.status = EventStatus.FLAGGED
                    event.risk_score = res.anomaly_score
                    events_to_update.append(event)

        if update_status and events_to_update:
            update_events(events_to_update, db_path=db_path)

        return DetectResponse(
            status="success",
            model_name=detector.name,
            total_evaluated=len(results),
            anomalies_detected=anomalies_count,
            results=results
        )


# Lazy singleton for use in FastAPI routes. Importing this module does not
# import scikit-learn or construct/load model artifacts.
default_detection_service = LazyService(
    DetectionService,
    "DetectionService",
)
