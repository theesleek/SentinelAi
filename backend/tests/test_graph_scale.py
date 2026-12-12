from datetime import datetime, timezone
from time import monotonic

from backend.app.models import CanonicalEvent, SeverityLevel
from backend.ml.graph.graph import AttackGraph
from backend.ml.graph.processor import GraphProcessor


def test_graph_processes_a_bounded_large_batch_with_upserted_evidence():
    events = [
        CanonicalEvent(
            event_id=f"evt-scale-{index}",
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            source="auth-service",
            event_type="login",
            user_id=f"user-scale-{index}",
            ip_address=f"198.51.100.{(index % 200) + 1}",
            risk_score=float(index % 100),
            severity=SeverityLevel.MEDIUM,
        )
        for index in range(1000)
    ]
    graph = AttackGraph()
    started = monotonic()
    GraphProcessor().process_events(events, graph)
    elapsed = monotonic() - started

    assert graph.node_count >= 1001
    assert graph.edge_count >= 1000
    assert graph.get_entity("user-scale-999").event_ids == ["evt-scale-999"]
    assert elapsed < 10.0
