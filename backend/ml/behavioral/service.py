import logging
from typing import Any, Dict, List, Optional
from backend.app.database import get_all_entity_ids, get_all_events, get_events_by_entity
from backend.app.models import BehaviorAnalysisResponse, BehaviorStatus, CanonicalEvent, EntityBehaviorResult
from backend.ml.behavioral.analyzer import BehavioralAnalyzer
from backend.ml.behavioral.config import BehavioralConfig, DEFAULT_BEHAVIORAL_CONFIG
from backend.ml.behavioral.profiler import EntityProfile, EntityProfiler

logger = logging.getLogger("sentinelai-x.behavioral")


class BehavioralService:
    """
    Independent behavioral analytics service for SentinelAI X.
    Constructs entity baseline profiles and computes deviation scores.
    Kept independent of the risk engine so Phase 4 can cleanly consume its outputs.
    """

    def __init__(self, config: Optional[BehavioralConfig] = None):
        self.config: BehavioralConfig = config or DEFAULT_BEHAVIORAL_CONFIG
        self.profiler: EntityProfiler = EntityProfiler()
        self.analyzer: BehavioralAnalyzer = BehavioralAnalyzer(config=self.config)

    def analyze_entity_events(
        self,
        entity_id: str,
        events: List[CanonicalEvent],
        baseline_window: Optional[int] = None
    ) -> EntityBehaviorResult:
        """
        Analyzes a provided list of in-memory events for a specific entity.
        """
        return self.analyzer.analyze_entity(
            entity_id=entity_id,
            events=events,
            baseline_window=baseline_window
        )

    def analyze_stored_entity(
        self,
        entity_id: str,
        limit: int = 100,
        baseline_window: Optional[int] = None,
        db_path: Optional[str] = None
    ) -> EntityBehaviorResult:
        """
        Retrieves stored events for a specific entity from SQLite and analyzes deviation.
        """
        events = get_events_by_entity(entity_id=entity_id, limit=limit, db_path=db_path)
        return self.analyze_entity_events(
            entity_id=entity_id,
            events=events,
            baseline_window=baseline_window
        )

    def analyze_all_stored_entities(
        self,
        limit_per_entity: int = 100,
        baseline_window: Optional[int] = None,
        db_path: Optional[str] = None
    ) -> BehaviorAnalysisResponse:
        """
        Analyzes all known user and account entities currently stored in the database.
        """
        entity_ids = get_all_entity_ids(db_path=db_path)
        results: List[EntityBehaviorResult] = []
        high_risk_count = 0
        suspicious_count = 0

        for eid in entity_ids:
            res = self.analyze_stored_entity(
                entity_id=eid,
                limit=limit_per_entity,
                baseline_window=baseline_window,
                db_path=db_path
            )
            results.append(res)
            if res.behavior_status == BehaviorStatus.HIGH_RISK:
                high_risk_count += 1
            elif res.behavior_status == BehaviorStatus.SUSPICIOUS:
                suspicious_count += 1

        return BehaviorAnalysisResponse(
            status="success",
            total_entities_analyzed=len(results),
            high_risk_entities=high_risk_count,
            suspicious_entities=suspicious_count,
            results=results
        )

    def get_all_profiles(self, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Builds and returns all current entity baseline profiles from SQLite.
        """
        events = get_all_events(limit=5000, offset=0, db_path=db_path)
        profiles = self.profiler.build_profiles(events)
        return [p.to_dict() for p in profiles.values()]


# Global default instance
default_behavioral_service = BehavioralService()
