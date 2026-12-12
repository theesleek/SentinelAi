"""
Phase 5 — Attack Graph Tests
==============================

Uses a small DETERMINISTIC test graph built explicitly in fixtures so that
all tests are reproducible regardless of what events are in SQLite.

Test categories:
  ✓ Node creation (add_entity)
  ✓ Node upsert (same entity twice → single node, accumulated metadata)
  ✓ Edge creation (add_relationship)
  ✓ Edge upsert (same relationship twice → single edge, accumulated)
  ✓ Entity lookup (get_entity — found / not found)
  ✓ Neighborhood retrieval (depth=1, depth=2)
  ✓ BFS traversal (order, max_depth)
  ✓ DFS traversal (order, max_depth)
  ✓ Path finding — path exists / no path / same node
  ✓ All simple paths
  ✓ Degree centrality (single entity / all nodes)
  ✓ Betweenness centrality (single entity / all nodes)
  ✓ Suspicious path detection — high risk triggers / low risk clean
  ✓ Empty graph edge cases
  ✓ Non-existent entity queries
  ✓ Invalid relationship (missing node) raises ValueError
  ✓ GraphProcessor — login event creates expected nodes/edges
  ✓ GraphProcessor — transfer event
  ✓ GraphProcessor — idempotency (same event twice)
  ✓ GraphService — process_events returns correct summary
  ✓ GraphService — get_entity, get_neighborhood, get_centrality, find_path
  ✓ API POST /graph/update (rebuild and incremental)
  ✓ API GET /graph/entity/{entity_id} (found / not found)
  ✓ API GET /graph/neighborhood/{entity_id}
  ✓ API GET /graph/path
  ✓ API GET /graph/centrality/{entity_id}
  ✓ API GET /graph/summary
  ✓ Risk formula is unchanged (Phase 4 integrity check)
"""

import io
from datetime import datetime, timezone
from typing import List

import pytest

from backend.app.models import CanonicalEvent, SeverityLevel
from backend.ml.graph.graph import AttackGraph, DEFAULT_SUSPICIOUS_RISK_THRESHOLD
from backend.ml.graph.models import EntityType, RelationshipType, GraphNode, GraphEdge
from backend.ml.graph.processor import GraphProcessor
from backend.ml.graph.service import GraphService


# ──────────────────────────────────────────────────────────────────────────────
# Deterministic test graph fixture
# ──────────────────────────────────────────────────────────────────────────────

def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)


@pytest.fixture
def empty_graph() -> AttackGraph:
    """A fresh, empty AttackGraph."""
    return AttackGraph()


@pytest.fixture
def small_graph() -> AttackGraph:
    """
    Deterministic 6-node, 5-edge graph:

        user_alice --[LOGGED_INTO]--> server_web
        user_alice --[ASSOCIATED_WITH]--> ip_10_0_0_1
        ip_10_0_0_1 --[CONNECTED_TO]--> server_web
        user_bob --[LOGGED_INTO]--> server_db
        server_web --[ACCESSED]--> server_db   (high risk)

    Risk scores:
        user_alice      : 20
        ip_10_0_0_1     : 30
        server_web      : 15
        user_bob        : 10
        server_db       : 80   ← HIGH risk
        device_laptop   : 5
    """
    g = AttackGraph()
    g.add_entity("user_alice", EntityType.USER, event_id="e1",
                 timestamp=_ts("2024-01-01T08:00:00"), risk_score=20.0, severity="LOW")
    g.add_entity("ip_10_0_0_1", EntityType.IP_ADDRESS, event_id="e1",
                 timestamp=_ts("2024-01-01T08:00:00"), risk_score=30.0, severity="MEDIUM")
    g.add_entity("server_web", EntityType.SERVER, event_id="e1",
                 timestamp=_ts("2024-01-01T08:00:00"), risk_score=15.0, severity="LOW")
    g.add_entity("user_bob", EntityType.USER, event_id="e2",
                 timestamp=_ts("2024-01-01T09:00:00"), risk_score=10.0, severity="INFO")
    g.add_entity("server_db", EntityType.SERVER, event_id="e3",
                 timestamp=_ts("2024-01-01T10:00:00"), risk_score=80.0, severity="HIGH")
    g.add_entity("device_laptop", EntityType.DEVICE, event_id="e2",
                 timestamp=_ts("2024-01-01T09:00:00"), risk_score=5.0, severity="INFO")

    g.add_relationship("user_alice", "server_web", RelationshipType.LOGGED_INTO,
                       event_id="e1", timestamp=_ts("2024-01-01T08:00:00"),
                       risk_score=20.0, severity="LOW")
    g.add_relationship("user_alice", "ip_10_0_0_1", RelationshipType.ASSOCIATED_WITH,
                       event_id="e1", timestamp=_ts("2024-01-01T08:00:00"),
                       risk_score=20.0, severity="LOW")
    g.add_relationship("ip_10_0_0_1", "server_web", RelationshipType.CONNECTED_TO,
                       event_id="e1", timestamp=_ts("2024-01-01T08:00:00"),
                       risk_score=30.0, severity="MEDIUM")
    g.add_relationship("user_bob", "server_db", RelationshipType.LOGGED_INTO,
                       event_id="e2", timestamp=_ts("2024-01-01T09:00:00"),
                       risk_score=10.0, severity="INFO")
    g.add_relationship("server_web", "server_db", RelationshipType.ACCESSED,
                       event_id="e3", timestamp=_ts("2024-01-01T10:00:00"),
                       risk_score=80.0, severity="HIGH")
    return g


@pytest.fixture
def graph_service_with_data(small_graph: AttackGraph) -> GraphService:
    """A GraphService whose internal graph is pre-populated with small_graph data."""
    svc = GraphService()
    svc.graph = small_graph
    return svc


# ──────────────────────────────────────────────────────────────────────────────
# 1. Node creation and upsert
# ──────────────────────────────────────────────────────────────────────────────

class TestNodeManagement:

    def test_add_entity_creates_node(self, empty_graph):
        node = empty_graph.add_entity("user1", EntityType.USER, event_id="e1", risk_score=10.0)
        assert empty_graph.entity_exists("user1")
        assert node.entity_id == "user1"
        assert node.entity_type == EntityType.USER
        assert node.risk_score == 10.0
        assert "e1" in node.event_ids

    def test_node_count_increments(self, empty_graph):
        assert empty_graph.node_count == 0
        empty_graph.add_entity("u1", EntityType.USER)
        assert empty_graph.node_count == 1
        empty_graph.add_entity("u2", EntityType.USER)
        assert empty_graph.node_count == 2

    def test_upsert_same_entity_twice_no_duplicate(self, empty_graph):
        empty_graph.add_entity("user1", EntityType.USER, event_id="e1", risk_score=20.0)
        empty_graph.add_entity("user1", EntityType.USER, event_id="e2", risk_score=30.0)
        assert empty_graph.node_count == 1
        node = empty_graph.get_entity("user1")
        assert node.risk_score == 30.0         # max taken
        assert "e1" in node.event_ids
        assert "e2" in node.event_ids
        assert node.event_count == 2

    def test_upsert_same_event_id_not_duplicated(self, empty_graph):
        """Processing the same event_id twice must not duplicate it in event_ids."""
        empty_graph.add_entity("user1", EntityType.USER, event_id="e1")
        empty_graph.add_entity("user1", EntityType.USER, event_id="e1")
        node = empty_graph.get_entity("user1")
        assert node.event_ids.count("e1") == 1

    def test_upsert_updates_timestamps(self, empty_graph):
        t1 = _ts("2024-01-01T08:00:00")
        t2 = _ts("2024-01-02T08:00:00")
        empty_graph.add_entity("u1", EntityType.USER, event_id="e1", timestamp=t1)
        empty_graph.add_entity("u1", EntityType.USER, event_id="e2", timestamp=t2)
        node = empty_graph.get_entity("u1")
        assert node.first_seen == t1
        assert node.last_seen == t2

    def test_upsert_severity_takes_max(self, empty_graph):
        empty_graph.add_entity("u1", EntityType.USER, severity="LOW")
        empty_graph.add_entity("u1", EntityType.USER, severity="CRITICAL")
        assert empty_graph.get_entity("u1").severity == "CRITICAL"

    def test_get_entity_nonexistent_returns_none(self, empty_graph):
        assert empty_graph.get_entity("nobody") is None

    def test_node_to_dict_is_json_serializable(self, empty_graph):
        empty_graph.add_entity("u1", EntityType.USER, event_id="e1",
                               timestamp=_ts("2024-01-01T00:00:00"), risk_score=42.0)
        d = empty_graph.get_entity("u1").to_dict()
        assert d["entity_id"] == "u1"
        assert d["entity_type"] == "user"
        assert d["risk_score"] == 42.0
        assert isinstance(d["event_ids"], list)

    def test_risk_score_clamped_to_100(self, empty_graph):
        empty_graph.add_entity("u1", EntityType.USER, risk_score=200.0)
        assert empty_graph.get_entity("u1").risk_score == 100.0

    def test_risk_score_clamped_to_zero(self, empty_graph):
        empty_graph.add_entity("u1", EntityType.USER, risk_score=-50.0)
        assert empty_graph.get_entity("u1").risk_score == 0.0


# ──────────────────────────────────────────────────────────────────────────────
# 2. Edge creation and upsert
# ──────────────────────────────────────────────────────────────────────────────

class TestEdgeManagement:

    def test_add_relationship_creates_edge(self, empty_graph):
        empty_graph.add_entity("u1", EntityType.USER)
        empty_graph.add_entity("s1", EntityType.SERVER)
        edge = empty_graph.add_relationship(
            "u1", "s1", RelationshipType.LOGGED_INTO,
            event_id="e1", risk_score=25.0
        )
        assert edge.source_id == "u1"
        assert edge.target_id == "s1"
        assert edge.relationship == RelationshipType.LOGGED_INTO
        assert empty_graph.edge_count == 1

    def test_upsert_same_edge_no_duplicate(self, empty_graph):
        empty_graph.add_entity("u1", EntityType.USER)
        empty_graph.add_entity("s1", EntityType.SERVER)
        empty_graph.add_relationship("u1", "s1", RelationshipType.LOGGED_INTO,
                                     event_id="e1", risk_score=20.0)
        empty_graph.add_relationship("u1", "s1", RelationshipType.LOGGED_INTO,
                                     event_id="e2", risk_score=40.0)
        assert empty_graph.edge_count == 1
        edge = empty_graph.get_relationship("u1", "s1", RelationshipType.LOGGED_INTO)
        assert edge.max_risk_score == 40.0
        assert "e1" in edge.event_ids
        assert "e2" in edge.event_ids
        assert edge.event_count == 2

    def test_different_relationship_types_create_separate_edges(self, empty_graph):
        empty_graph.add_entity("u1", EntityType.USER)
        empty_graph.add_entity("s1", EntityType.SERVER)
        empty_graph.add_relationship("u1", "s1", RelationshipType.LOGGED_INTO)
        empty_graph.add_relationship("u1", "s1", RelationshipType.ACCESSED)
        assert empty_graph.edge_count == 2

    def test_add_relationship_missing_source_raises(self, empty_graph):
        empty_graph.add_entity("s1", EntityType.SERVER)
        with pytest.raises(ValueError, match="Source entity"):
            empty_graph.add_relationship("missing", "s1", RelationshipType.LOGGED_INTO)

    def test_add_relationship_missing_target_raises(self, empty_graph):
        empty_graph.add_entity("u1", EntityType.USER)
        with pytest.raises(ValueError, match="Target entity"):
            empty_graph.add_relationship("u1", "missing", RelationshipType.LOGGED_INTO)

    def test_edge_to_dict_is_json_serializable(self, empty_graph):
        empty_graph.add_entity("u1", EntityType.USER)
        empty_graph.add_entity("s1", EntityType.SERVER)
        edge = empty_graph.add_relationship("u1", "s1", RelationshipType.ACCESSED,
                                             event_id="e1", risk_score=55.0,
                                             timestamp=_ts("2024-01-01T00:00:00"))
        d = edge.to_dict()
        assert d["source_id"] == "u1"
        assert d["target_id"] == "s1"
        assert d["relationship"] == "accessed"
        assert d["max_risk_score"] == 55.0


# ──────────────────────────────────────────────────────────────────────────────
# 3. Neighborhood retrieval
# ──────────────────────────────────────────────────────────────────────────────

class TestNeighborhood:

    def test_neighborhood_found(self, small_graph):
        nbh = small_graph.get_neighborhood("user_alice", depth=1)
        assert nbh["found"] is True
        neighbor_ids = [n["entity_id"] for n in nbh["neighbors"]]
        assert "server_web" in neighbor_ids
        assert "ip_10_0_0_1" in neighbor_ids

    def test_neighborhood_depth_2_includes_distant_nodes(self, small_graph):
        nbh = small_graph.get_neighborhood("user_alice", depth=2)
        neighbor_ids = [n["entity_id"] for n in nbh["neighbors"]]
        # server_db is 2 hops from user_alice via server_web
        assert "server_db" in neighbor_ids

    def test_neighborhood_nonexistent_entity(self, small_graph):
        nbh = small_graph.get_neighborhood("nobody", depth=1)
        assert nbh["found"] is False
        assert nbh["neighbors"] == []

    def test_neighborhood_edge_count_non_zero(self, small_graph):
        nbh = small_graph.get_neighborhood("user_alice", depth=1)
        assert nbh["edge_count"] >= 1

    def test_empty_graph_neighborhood(self, empty_graph):
        nbh = empty_graph.get_neighborhood("u1", depth=1)
        assert nbh["found"] is False


# ──────────────────────────────────────────────────────────────────────────────
# 4. BFS traversal
# ──────────────────────────────────────────────────────────────────────────────

class TestBFS:

    def test_bfs_starts_with_start_node(self, small_graph):
        order = small_graph.bfs("user_alice")
        assert order[0] == "user_alice"

    def test_bfs_visits_all_connected_nodes(self, small_graph):
        order = small_graph.bfs("user_alice")
        # The graph has 6 nodes, but device_laptop is disconnected from this component
        assert len(order) == 5

    def test_bfs_max_depth_limits_traversal(self, small_graph):
        order = small_graph.bfs("user_alice", max_depth=1)
        # Only user_alice + immediate neighbors
        assert len(order) < 6

    def test_bfs_nonexistent_raises(self, small_graph):
        with pytest.raises(ValueError):
            small_graph.bfs("nobody")

    def test_bfs_empty_graph_raises(self, empty_graph):
        with pytest.raises(ValueError):
            empty_graph.bfs("u1")

    def test_bfs_single_node(self, empty_graph):
        empty_graph.add_entity("solo", EntityType.USER)
        order = empty_graph.bfs("solo")
        assert order == ["solo"]


# ──────────────────────────────────────────────────────────────────────────────
# 5. DFS traversal
# ──────────────────────────────────────────────────────────────────────────────

class TestDFS:

    def test_dfs_starts_with_start_node(self, small_graph):
        order = small_graph.dfs("user_alice")
        assert order[0] == "user_alice"

    def test_dfs_visits_all_connected_nodes(self, small_graph):
        order = small_graph.dfs("user_alice")
        assert len(order) == 5

    def test_dfs_max_depth_limits_traversal(self, small_graph):
        order = small_graph.dfs("user_alice", max_depth=1)
        assert len(order) < 6

    def test_dfs_nonexistent_raises(self, small_graph):
        with pytest.raises(ValueError):
            small_graph.dfs("nobody")

    def test_dfs_single_node(self, empty_graph):
        empty_graph.add_entity("solo", EntityType.USER)
        order = empty_graph.dfs("solo")
        assert order == ["solo"]


# ──────────────────────────────────────────────────────────────────────────────
# 6. Path finding
# ──────────────────────────────────────────────────────────────────────────────

class TestPathFinding:

    def test_path_exists(self, small_graph):
        path = small_graph.find_path("user_alice", "server_db")
        assert path is not None
        assert path[0] == "user_alice"
        assert path[-1] == "server_db"

    def test_path_same_node(self, small_graph):
        path = small_graph.find_path("user_alice", "user_alice")
        assert path == ["user_alice"]

    def test_path_nonexistent_source(self, small_graph):
        assert small_graph.find_path("nobody", "server_web") is None

    def test_path_nonexistent_target(self, small_graph):
        assert small_graph.find_path("user_alice", "nobody") is None

    def test_path_disconnected_graph(self, empty_graph):
        """Two isolated nodes have no path between them."""
        empty_graph.add_entity("a", EntityType.USER)
        empty_graph.add_entity("b", EntityType.SERVER)
        assert empty_graph.find_path("a", "b") is None

    def test_find_all_simple_paths_returns_list(self, small_graph):
        paths = small_graph.find_all_simple_paths("user_alice", "server_db")
        assert isinstance(paths, list)
        assert len(paths) >= 1
        for p in paths:
            assert p[0] == "user_alice"
            assert p[-1] == "server_db"

    def test_find_all_simple_paths_empty_when_disconnected(self, empty_graph):
        empty_graph.add_entity("a", EntityType.USER)
        empty_graph.add_entity("b", EntityType.SERVER)
        assert empty_graph.find_all_simple_paths("a", "b") == []

    def test_find_all_simple_paths_nonexistent_nodes(self, small_graph):
        assert small_graph.find_all_simple_paths("nobody", "server_db") == []


# ──────────────────────────────────────────────────────────────────────────────
# 7. Centrality
# ──────────────────────────────────────────────────────────────────────────────

class TestCentrality:

    def test_degree_centrality_all_nodes(self, small_graph):
        scores = small_graph.degree_centrality()
        assert isinstance(scores, dict)
        assert len(scores) == small_graph.node_count
        for v in scores.values():
            assert 0.0 <= v <= 1.0

    def test_degree_centrality_single_entity(self, small_graph):
        scores = small_graph.degree_centrality("server_web")
        assert "server_web" in scores
        assert 0.0 <= scores["server_web"] <= 1.0

    def test_degree_centrality_nonexistent_returns_zero(self, small_graph):
        scores = small_graph.degree_centrality("nobody")
        assert scores.get("nobody", 0.0) == 0.0

    def test_betweenness_centrality_all_nodes(self, small_graph):
        scores = small_graph.betweenness_centrality()
        assert isinstance(scores, dict)
        for v in scores.values():
            assert 0.0 <= v <= 1.0

    def test_betweenness_centrality_single_entity(self, small_graph):
        scores = small_graph.betweenness_centrality("server_web")
        assert "server_web" in scores
        assert 0.0 <= scores["server_web"] <= 1.0

    def test_betweenness_empty_graph(self, empty_graph):
        scores = empty_graph.betweenness_centrality()
        assert scores == {}

    def test_degree_empty_graph(self, empty_graph):
        scores = empty_graph.degree_centrality()
        assert scores == {}

    def test_hub_node_has_higher_degree_than_leaf(self, small_graph):
        """server_web has more connections than device_laptop."""
        scores = small_graph.degree_centrality()
        assert scores.get("server_web", 0) > scores.get("device_laptop", 0)


# ──────────────────────────────────────────────────────────────────────────────
# 8. Suspicious path detection
# ──────────────────────────────────────────────────────────────────────────────

class TestSuspiciousPaths:

    def test_path_through_high_risk_node_is_suspicious(self, small_graph):
        """server_db has risk_score=80 > default threshold 50 → suspicious."""
        results = small_graph.find_suspicious_paths("user_alice", "server_db")
        assert len(results) >= 1
        suspicious = [r for r in results if r["is_suspicious"]]
        assert len(suspicious) >= 1

    def test_path_through_low_risk_nodes_not_suspicious(self, small_graph):
        """Path user_alice → server_web stays below threshold 50."""
        results = small_graph.find_suspicious_paths(
            "user_alice", "server_web", risk_threshold=50.0
        )
        # server_web risk=15, user_alice risk=20, ip=30 → all < 50
        # Check at least one path is NOT suspicious
        non_suspicious = [r for r in results if not r["is_suspicious"]]
        assert len(non_suspicious) >= 1

    def test_suspicious_path_contains_reasons(self, small_graph):
        results = small_graph.find_suspicious_paths("user_alice", "server_db")
        suspicious = [r for r in results if r["is_suspicious"]]
        assert len(suspicious) > 0
        reasons = suspicious[0]["suspicion_reasons"]
        assert len(reasons) >= 1
        assert all(isinstance(r, str) and len(r) > 0 for r in reasons)

    def test_suspicious_path_has_disclaimer(self, small_graph):
        results = small_graph.find_suspicious_paths("user_alice", "server_db")
        assert len(results) >= 1
        assert "disclaimer" in results[0]
        assert len(results[0]["disclaimer"]) > 10

    def test_suspicious_path_nonexistent_entities(self, small_graph):
        results = small_graph.find_suspicious_paths("nobody", "server_db")
        assert results == []

    def test_suspicious_path_no_path(self, empty_graph):
        empty_graph.add_entity("a", EntityType.USER)
        empty_graph.add_entity("b", EntityType.SERVER)
        results = empty_graph.find_suspicious_paths("a", "b")
        assert results == []

    def test_custom_risk_threshold(self, small_graph):
        """With threshold=90, even server_db (80) should not be suspicious."""
        results = small_graph.find_suspicious_paths(
            "user_alice", "server_db", risk_threshold=90.0
        )
        assert all(not r["is_suspicious"] for r in results)

    def test_suspicious_path_risk_threshold_used_in_result(self, small_graph):
        results = small_graph.find_suspicious_paths(
            "user_alice", "server_db", risk_threshold=55.0
        )
        for r in results:
            assert r["risk_threshold_used"] == 55.0


# ──────────────────────────────────────────────────────────────────────────────
# 9. Graph summary and clear
# ──────────────────────────────────────────────────────────────────────────────

class TestGraphSummary:

    def test_summary_correct_counts(self, small_graph):
        s = small_graph.summary()
        assert s["node_count"] == 6
        assert s["edge_count"] == 5

    def test_summary_entity_type_counts(self, small_graph):
        s = small_graph.summary()
        counts = s["entity_type_counts"]
        assert counts.get("user", 0) == 2
        assert counts.get("server", 0) == 2

    def test_summary_empty_graph(self, empty_graph):
        s = empty_graph.summary()
        assert s["node_count"] == 0
        assert s["edge_count"] == 0

    def test_clear_resets_graph(self, small_graph):
        small_graph.clear()
        assert small_graph.node_count == 0
        assert small_graph.edge_count == 0


# ──────────────────────────────────────────────────────────────────────────────
# 10. GraphProcessor
# ──────────────────────────────────────────────────────────────────────────────

def _make_event(**kwargs) -> CanonicalEvent:
    defaults = dict(
        source="auth_logs",
        event_type="login",
        timestamp=datetime(2024, 1, 15, 9, 0, 0, tzinfo=timezone.utc),
        risk_score=20.0,
        severity=SeverityLevel.LOW,
    )
    defaults.update(kwargs)
    return CanonicalEvent(**defaults)


class TestGraphProcessor:

    def test_login_event_creates_user_and_server_nodes(self, empty_graph):
        proc = GraphProcessor()
        event = _make_event(user_id="alice", ip_address="1.2.3.4")
        proc.process_events([event], empty_graph)
        assert empty_graph.entity_exists("alice")
        assert empty_graph.entity_exists("auth_logs")  # source → server
        assert empty_graph.entity_exists("1.2.3.4")

    def test_login_event_creates_logged_into_edge(self, empty_graph):
        proc = GraphProcessor()
        event = _make_event(user_id="alice")
        proc.process_events([event], empty_graph)
        edge = empty_graph.get_relationship("alice", "auth_logs", RelationshipType.LOGGED_INTO)
        assert edge is not None
        assert edge.properties["relationship_origin"] == "derived"

    def test_login_event_creates_connected_to_edge_for_ip(self, empty_graph):
        proc = GraphProcessor()
        event = _make_event(user_id="alice", ip_address="1.2.3.4")
        proc.process_events([event], empty_graph)
        edge = empty_graph.get_relationship("1.2.3.4", "auth_logs", RelationshipType.CONNECTED_TO)
        assert edge is not None
        assert edge.event_ids == [event.event_id]

    def test_transfer_event_creates_account_nodes(self, empty_graph):
        proc = GraphProcessor()
        event = _make_event(
            event_type="transfer",
            source="upi_gateway",
            account_id="acc_sender",
            amount=5000.0,
            metadata={"to_account": "acc_receiver"},
        )
        proc.process_events([event], empty_graph)
        assert empty_graph.entity_exists("acc_sender")
        assert empty_graph.entity_exists("acc_receiver")
        edge = empty_graph.get_relationship("acc_sender", "acc_receiver", RelationshipType.TRANSFERRED_TO)
        assert edge is not None

    def test_idempotency_same_event_twice(self, empty_graph):
        proc = GraphProcessor()
        event = _make_event(user_id="alice", source="server_x")
        proc.process_events([event], empty_graph)
        node_count_after_first = empty_graph.node_count
        edge_count_after_first = empty_graph.edge_count

        # Process same event again
        proc.process_events([event], empty_graph)
        assert empty_graph.node_count == node_count_after_first
        assert empty_graph.edge_count == edge_count_after_first

    def test_multiple_events_accumulate_correctly(self, empty_graph):
        proc = GraphProcessor()
        e1 = _make_event(user_id="alice", source="server_a",
                         event_id="e1", risk_score=10.0)
        e2 = _make_event(user_id="alice", source="server_b",
                         event_id="e2", risk_score=90.0,
                         event_type="login", severity=SeverityLevel.CRITICAL)
        proc.process_events([e1, e2], empty_graph)
        alice = empty_graph.get_entity("alice")
        assert alice.risk_score == 90.0          # max taken
        assert alice.severity == "CRITICAL"
        assert "e1" in alice.event_ids
        assert "e2" in alice.event_ids

    def test_process_returns_counts(self, empty_graph):
        proc = GraphProcessor()
        event = _make_event(user_id="alice", ip_address="10.0.0.1")
        n, e = proc.process_events([event], empty_graph)
        assert n > 0
        assert e > 0


# ──────────────────────────────────────────────────────────────────────────────
# 11. GraphService
# ──────────────────────────────────────────────────────────────────────────────

class TestGraphService:

    def test_process_events_returns_summary(self):
        svc = GraphService()
        events = [_make_event(user_id="alice")]
        result = svc.process_events(events)
        assert result["status"] == "success"
        assert result["events_processed"] == 1
        assert result["nodes_touched"] > 0
        assert "graph_summary" in result

    def test_get_entity_found(self, graph_service_with_data):
        result = graph_service_with_data.get_entity("user_alice")
        assert result["found"] is True
        assert result["entity_id"] == "user_alice"
        assert result["entity_type"] == "user"
        assert result["risk_score"] == 20.0

    def test_get_entity_not_found(self, graph_service_with_data):
        result = graph_service_with_data.get_entity("nobody")
        assert result["found"] is False

    def test_get_neighborhood_found(self, graph_service_with_data):
        result = graph_service_with_data.get_neighborhood("user_alice", depth=1)
        assert result["found"] is True
        neighbor_ids = [n["entity_id"] for n in result["neighbors"]]
        assert "server_web" in neighbor_ids

    def test_get_neighborhood_not_found(self, graph_service_with_data):
        result = graph_service_with_data.get_neighborhood("nobody", depth=1)
        assert result["found"] is False

    def test_get_centrality_found(self, graph_service_with_data):
        result = graph_service_with_data.get_centrality("server_web")
        assert result["found"] is True
        assert 0.0 <= result["degree_centrality"] <= 1.0
        assert 0.0 <= result["betweenness_centrality"] <= 1.0

    def test_get_centrality_not_found(self, graph_service_with_data):
        result = graph_service_with_data.get_centrality("nobody")
        assert result["found"] is False
        assert result["degree_centrality"] == 0.0

    def test_find_path_found(self, graph_service_with_data):
        result = graph_service_with_data.find_path("user_alice", "server_db")
        assert result["path_found"] is True
        assert len(result["path"]) >= 2

    def test_find_path_not_found(self):
        svc = GraphService()
        svc.graph.add_entity("a", EntityType.USER)
        svc.graph.add_entity("b", EntityType.SERVER)
        result = svc.find_path("a", "b")
        assert result["path_found"] is False

    def test_graph_summary(self, graph_service_with_data):
        s = graph_service_with_data.get_graph_summary()
        assert s["node_count"] == 6
        assert s["edge_count"] == 5

    def test_bfs_service(self, graph_service_with_data):
        result = graph_service_with_data.bfs("user_alice")
        assert result["found"] is True
        assert result["traversal"][0] == "user_alice"
        assert result["count"] == 5

    def test_dfs_service(self, graph_service_with_data):
        result = graph_service_with_data.dfs("user_alice")
        assert result["found"] is True
        assert result["traversal"][0] == "user_alice"

    def test_bfs_unknown_entity(self, graph_service_with_data):
        result = graph_service_with_data.bfs("nobody")
        assert result["found"] is False

    def test_dfs_unknown_entity(self, graph_service_with_data):
        result = graph_service_with_data.dfs("nobody")
        assert result["found"] is False


# ──────────────────────────────────────────────────────────────────────────────
# 12. API endpoint tests
# ──────────────────────────────────────────────────────────────────────────────

AUTH_CSV = (
    "timestamp,source,event_type,user_id,ip_address,device_id,action,severity\n"
    "2024-01-15T09:00:00Z,auth_server,login,graph_user1,192.168.1.10,dev-001,SUCCESS,LOW\n"
    "2024-01-15T09:05:00Z,auth_server,login,graph_user1,192.168.1.10,dev-001,SUCCESS,LOW\n"
    "2024-01-15T09:10:00Z,auth_server,login,graph_user2,10.0.0.55,dev-002,FAIL,MEDIUM\n"
)


def _ingest(client):
    resp = client.post(
        "/ingest",
        files={"file": ("auth.csv", io.BytesIO(AUTH_CSV.encode()), "text/csv")},
    )
    assert resp.status_code == 201


class TestGraphAPI:

    def test_graph_update_rebuild(self, client):
        _ingest(client)
        resp = client.post("/graph/update", json={"rebuild": True, "limit": 100})
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "success"
        assert data["events_processed"] >= 1
        assert data["nodes_touched"] >= 1
        assert "graph_summary" in data

    def test_graph_update_incremental(self, client):
        _ingest(client)
        resp = client.post("/graph/update", json={"rebuild": False, "limit": 50})
        assert resp.status_code == 200
        assert resp.json()["status"] == "success"

    def test_graph_update_no_body_uses_defaults(self, client):
        resp = client.post("/graph/update")
        assert resp.status_code == 200

    def test_graph_entity_found_after_update(self, client):
        _ingest(client)
        client.post("/graph/update", json={"rebuild": True})
        resp = client.get("/graph/entity/graph_user1")
        assert resp.status_code == 200
        data = resp.json()
        assert data["entity_id"] == "graph_user1"
        assert data["found"] is True
        assert data["entity_type"] == "user"
        assert "risk_score" in data
        assert isinstance(data["neighbors"], list)

    def test_graph_entity_not_found(self, client):
        resp = client.get("/graph/entity/does_not_exist")
        assert resp.status_code == 200
        data = resp.json()
        assert data["found"] is False

    def test_graph_neighborhood_found(self, client):
        _ingest(client)
        client.post("/graph/update", json={"rebuild": True})
        resp = client.get("/graph/neighborhood/graph_user1?depth=1")
        assert resp.status_code == 200
        data = resp.json()
        assert data["entity_id"] == "graph_user1"
        assert data["found"] is True
        assert isinstance(data["neighbors"], list)
        assert isinstance(data["edges"], list)

    def test_graph_neighborhood_not_found(self, client):
        resp = client.get("/graph/neighborhood/nobody?depth=1")
        assert resp.status_code == 200
        assert resp.json()["found"] is False

    def test_graph_path_found(self, client):
        _ingest(client)
        client.post("/graph/update", json={"rebuild": True})
        # graph_user1 and 192.168.1.10 should be connected via auth_server
        resp = client.get("/graph/path?source=graph_user1&target=192.168.1.10")
        assert resp.status_code == 200
        data = resp.json()
        assert "path_found" in data
        assert "path" in data
        assert "suspicious_paths" in data
        assert "disclaimer" in data

    def test_graph_path_no_path(self, client):
        resp = client.get("/graph/path?source=nobody_a&target=nobody_b")
        assert resp.status_code == 200
        data = resp.json()
        assert data["path_found"] is False

    def test_graph_path_missing_source_param(self, client):
        resp = client.get("/graph/path?target=something")
        assert resp.status_code == 422   # FastAPI validation error

    def test_graph_centrality_found(self, client):
        _ingest(client)
        client.post("/graph/update", json={"rebuild": True})
        resp = client.get("/graph/centrality/graph_user1")
        assert resp.status_code == 200
        data = resp.json()
        assert data["found"] is True
        assert "degree_centrality" in data
        assert "betweenness_centrality" in data
        assert 0.0 <= data["degree_centrality"] <= 1.0
        assert 0.0 <= data["betweenness_centrality"] <= 1.0
        assert "disclaimer" in data

    def test_graph_centrality_not_found(self, client):
        resp = client.get("/graph/centrality/nobody")
        assert resp.status_code == 200
        data = resp.json()
        assert data["found"] is False
        assert data["degree_centrality"] == 0.0

    def test_graph_summary_endpoint(self, client):
        resp = client.get("/graph/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert "node_count" in data
        assert "edge_count" in data
        assert "entity_type_counts" in data
        assert "relationship_type_counts" in data

    def test_graph_summary_after_update(self, client):
        _ingest(client)
        client.post("/graph/update", json={"rebuild": True})
        resp = client.get("/graph/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert data["node_count"] >= 1


# ──────────────────────────────────────────────────────────────────────────────
# 13. Phase 4 risk formula integrity check
# ──────────────────────────────────────────────────────────────────────────────

class TestPhase4Integrity:
    """
    Verifies that Phase 5 has NOT altered the Risk Engine formula.
    The formula must remain:
        risk_score = clip(anomaly_score * 0.6 + deviation_score * 0.4, 0, 100)
    """

    def test_risk_formula_unchanged(self):
        from backend.ml.risk.fusion import RiskFusion
        from backend.ml.risk.config import DEFAULT_RISK_CONFIG

        assert DEFAULT_RISK_CONFIG.detection_weight == pytest.approx(0.6)
        assert DEFAULT_RISK_CONFIG.behavioral_weight == pytest.approx(0.4)
        assert DEFAULT_RISK_CONFIG.low_threshold == pytest.approx(25.0)
        assert DEFAULT_RISK_CONFIG.medium_threshold == pytest.approx(50.0)
        assert DEFAULT_RISK_CONFIG.high_threshold == pytest.approx(75.0)

        fusion = RiskFusion()
        result = fusion.fuse("e1", anomaly_score=80.0, deviation_score=60.0)
        # 80*0.6 + 60*0.4 = 48 + 24 = 72
        assert result.risk_score == pytest.approx(72.0)

    def test_risk_severity_bands_unchanged(self):
        from backend.ml.risk.fusion import RiskFusion
        from backend.app.models import RiskLevel
        f = RiskFusion()
        assert f.fuse("e", anomaly_score=10.0, deviation_score=10.0).severity == RiskLevel.LOW
        assert f.fuse("e", anomaly_score=50.0, deviation_score=30.0).severity == RiskLevel.MEDIUM
        assert f.fuse("e", anomaly_score=80.0, deviation_score=40.0).severity == RiskLevel.HIGH
        assert f.fuse("e", anomaly_score=100.0, deviation_score=100.0).severity == RiskLevel.CRITICAL
