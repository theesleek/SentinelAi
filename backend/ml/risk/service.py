"""
Risk Service for SentinelAI X — Phase 4.

Orchestrates the detection and behavioral services, then calls RiskFusion
to produce a unified RiskAssessment.  Follows the same singleton pattern
used by DetectionService and BehavioralService.
"""

import logging
from typing import Dict, List, Optional

from backend.app.database import get_all_entity_ids, get_all_events, get_event_by_id
from backend.app.models import (
    EntityBehaviorResult,
    DetectionResult,
    RiskAssessment,
    RiskRequest,
    RiskResponse,
)
from backend.ml.risk.config import RiskFusionConfig, DEFAULT_RISK_CONFIG
from backend.ml.risk.fusion import RiskFusion
from backend.ml.service import DetectionService, default_detection_service
from backend.ml.behavioral.service import BehavioralService, default_behavioral_service

logger = logging.getLogger("sentinelai-x.risk")


class RiskService:
    """
    High-level risk orchestration service.

    For each requested event this service:
    1. Retrieves the stored CanonicalEvent from SQLite.
    2. Runs the detection service to obtain an anomaly_score.
    3. Identifies the entity (user_id or account_id) and runs the behavioral
       service to obtain a deviation_score.
    4. Calls RiskFusion to produce a RiskAssessment.

    The service is intentionally additive — it does NOT modify any existing
    Detection or Behavioral functionality.
    """

    def __init__(
        self,
        config: Optional[RiskFusionConfig] = None,
        detection_service: Optional[DetectionService] = None,
        behavioral_service: Optional[BehavioralService] = None,
    ) -> None:
        self.config = config or DEFAULT_RISK_CONFIG
        self._detection = detection_service or default_detection_service
        self._behavioral = behavioral_service or default_behavioral_service
        self._fusion = RiskFusion(config=self.config)

    # ──────────────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────────────

    def assess_event(
        self,
        event_id: str,
        db_path: Optional[str] = None,
    ) -> RiskAssessment:
        """
        Compute a full RiskAssessment for a single stored event.

        Steps:
            1. Fetch the event from SQLite.
            2. Run detection (anomaly_score).
            3. Resolve entity; run behavioral analysis (deviation_score).
            4. Fuse scores into RiskAssessment.

        If the event is not found, returns a RiskAssessment with
        risk_score = 0.0 and an explanatory note in risk_factors.
        """
        # ── Step 1: Fetch event ───────────────────────────────────────────────
        event = get_event_by_id(event_id, db_path=db_path)
        if event is None:
            logger.warning(f"Event '{event_id}' not found in database.")
            return self._fusion.fuse(
                event_id=event_id,
                anomaly_score=None,
                deviation_score=None,
                risk_factors_extra=[f"Event '{event_id}' was not found in the database."],
            )

        # ── Step 2: Detection score ───────────────────────────────────────────
        detection_result: Optional[DetectionResult] = None
        anomaly_score: Optional[float] = None
        detection_classification: Optional[str] = None
        detection_reasons: List[str] = []

        try:
            results = self._detection.detect_events([event], db_path=db_path)
            if results:
                detection_result = results[0]
                anomaly_score = detection_result.anomaly_score
                detection_classification = detection_result.classification
        except Exception as exc:
            logger.warning(f"Detection failed for event '{event_id}': {exc}")
            detection_reasons.append(f"Detection service error: {exc}")

        # ── Step 3: Behavioral score ──────────────────────────────────────────
        behavioral_result: Optional[EntityBehaviorResult] = None
        deviation_score: Optional[float] = None
        behavior_status: Optional[str] = None
        behavioral_reasons: List[str] = []

        entity_id = event.user_id or event.account_id
        if entity_id:
            try:
                behavioral_result = self._behavioral.analyze_stored_entity(
                    entity_id=entity_id,
                    db_path=db_path,
                )
                deviation_score = behavioral_result.deviation_score
                behavior_status = behavioral_result.behavior_status.value
                behavioral_reasons = behavioral_result.reasons or []
            except Exception as exc:
                logger.warning(
                    f"Behavioral analysis failed for entity '{entity_id}': {exc}"
                )
                behavioral_reasons.append(f"Behavioral service error: {exc}")
        else:
            behavioral_reasons.append(
                "No user_id or account_id on event — behavioral score not available."
            )

        # ── Step 4: Fuse ─────────────────────────────────────────────────────
        return self._fusion.fuse(
            event_id=event_id,
            anomaly_score=anomaly_score,
            deviation_score=deviation_score,
            detection_classification=detection_classification,
            behavior_status=behavior_status,
            detection_reasons=detection_reasons if detection_reasons else None,
            behavioral_reasons=behavioral_reasons if behavioral_reasons else None,
        )

    def assess_events_batch(
        self,
        event_ids: List[str],
        db_path: Optional[str] = None,
    ) -> List[RiskAssessment]:
        """Compute RiskAssessments for a batch of event IDs."""
        return [self.assess_event(event_id=eid, db_path=db_path) for eid in event_ids]

    def assess_entity(
        self,
        entity_id: str,
        limit: int = 100,
        db_path: Optional[str] = None,
    ) -> List[RiskAssessment]:
        """
        Compute RiskAssessments for all recent events belonging to an entity.

        Behavioral analysis is run once for the entity; detection is run per-event.
        """
        from backend.app.database import get_events_by_entity

        events = get_events_by_entity(entity_id=entity_id, limit=limit, db_path=db_path)
        if not events:
            logger.info(f"No events found for entity '{entity_id}'.")
            return []

        # Behavioral analysis for the entity (run once)
        deviation_score: Optional[float] = None
        behavior_status: Optional[str] = None
        behavioral_reasons: List[str] = []
        try:
            behavioral_result = self._behavioral.analyze_entity_events(
                entity_id=entity_id,
                events=events,
            )
            deviation_score = behavioral_result.deviation_score
            behavior_status = behavioral_result.behavior_status.value
            behavioral_reasons = behavioral_result.reasons or []
        except Exception as exc:
            logger.warning(f"Behavioral analysis failed for entity '{entity_id}': {exc}")
            behavioral_reasons.append(f"Behavioral service error: {exc}")

        # Detection per event
        assessments: List[RiskAssessment] = []
        for event in events:
            anomaly_score: Optional[float] = None
            detection_classification: Optional[str] = None
            try:
                det_results = self._detection.detect_events([event])
                if det_results:
                    anomaly_score = det_results[0].anomaly_score
                    detection_classification = det_results[0].classification
            except Exception as exc:
                logger.warning(f"Detection failed for event '{event.event_id}': {exc}")

            assessment = self._fusion.fuse(
                event_id=event.event_id,
                anomaly_score=anomaly_score,
                deviation_score=deviation_score,
                detection_classification=detection_classification,
                behavior_status=behavior_status,
                behavioral_reasons=behavioral_reasons if behavioral_reasons else None,
            )
            assessments.append(assessment)

        return assessments

    def build_risk_response(
        self,
        assessments: List[RiskAssessment],
    ) -> RiskResponse:
        """Wraps a list of RiskAssessments into the standard RiskResponse schema."""
        from backend.app.models import RiskLevel

        counts: Dict[str, int] = {lvl.value: 0 for lvl in RiskLevel}
        for a in assessments:
            counts[a.severity.value] += 1

        return RiskResponse(
            status="success",
            total_assessed=len(assessments),
            critical_count=counts[RiskLevel.CRITICAL.value],
            high_count=counts[RiskLevel.HIGH.value],
            medium_count=counts[RiskLevel.MEDIUM.value],
            low_count=counts[RiskLevel.LOW.value],
            results=assessments,
        )


# Global singleton used by FastAPI routes
default_risk_service = RiskService()
