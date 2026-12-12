"""
GraphService for SentinelAI X Attack Graph — Phase 5.

High-level service consumed by FastAPI routes.
Follows the same singleton pattern as DetectionService and BehavioralService.

Responsibilities:
    - Maintain the global AttackGraph singleton.
    - Provide rebuild_from_db() to populate the graph from SQLite.
    - Expose all query operations needed by API routes.
    - Translate between internal dataclasses and API-friendly dicts.
"""

import logging
from threading import RLock
from typing import Any, Dict, List, Optional

from backend.app.database import get_all_events
from backend.app.models import CanonicalEvent
from backend.ml.graph.graph import AttackGraph, DEFAULT_SUSPICIOUS_RISK_THRESHOLD
from backend.ml.graph.models import EntityType, GraphNode, RelationshipType
from backend.ml.graph.processor import GraphProcessor

logger = logging.getLogger("sentinelai-x.graph.service")


class GraphService:
    """
    Orchestrates the AttackGraph lifecycle for SentinelAI X.

    Usage
    -----
    The global singleton `default_graph_service` is imported by main.py.
    The graph starts empty; call POST /graph/update or rebuild_from_db()
    to populate it.
    """

    def __init__(self) -> None:
        self.graphs: Dict[str, AttackGraph] = {}
        self._initialized: set[str] = set()
        self._locks: Dict[str, RLock] = {}
        self._registry_lock = RLock()
        self.processor = GraphProcessor()

    def _graph(self, db_path: Optional[str] = None) -> AttackGraph:
        key = db_path or "__default__"
        with self._registry_lock:
            if key not in self.graphs:
                self.graphs[key] = AttackGraph()
                self._locks[key] = RLock()
            if key not in self._initialized:
                events = get_all_events(limit=5000, offset=0, db_path=db_path)
                if events:
                    self.processor.process_events(events, self.graphs[key])
                self._initialized.add(key)
        return self.graphs[key]

    def _lock(self, db_path: Optional[str] = None) -> RLock:
        self._graph(db_path)
        return self._locks[db_path or "__default__"]

    @property
    def graph(self) -> AttackGraph:
        """Backward-compatible default graph handle for direct service users."""
        return self._graph()

    @graph.setter
    def graph(self, value: AttackGraph) -> None:
        self.graphs["__default__"] = value
        self._locks["__default__"] = RLock()
        self._initialized.add("__default__")

    # ──────────────────────────────────────────────────────────────────────────
    # Graph population
    # ──────────────────────────────────────────────────────────────────────────

    def process_events(
        self,
        events: List[CanonicalEvent],
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Processes a list of CanonicalEvents into the graph (upsert semantics).

        Returns a summary dict suitable for API responses.
        """
        with self._lock(db_path):
            graph = self._graph(db_path)
            n_nodes, n_edges = self.processor.process_events(events, graph)
        return {
            "status": "success",
            "events_processed": len(events),
            "nodes_touched": n_nodes,
            "edges_touched": n_edges,
            "graph_summary": graph.summary(),
        }

    def rebuild_from_db(
        self,
        limit: int = 5000,
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Clears the in-memory graph and rebuilds it from all stored events.

        NOTE: This replaces the current graph entirely.  In-flight queries
        should complete before calling this.
        """
        logger.info("Rebuilding AttackGraph from SQLite...")
        with self._lock(db_path):
            graph = self._graph(db_path)
            graph.clear()
            self._initialized.add(db_path or "__default__")
            events = get_all_events(limit=limit, offset=0, db_path=db_path)
            n_nodes, n_edges = self.processor.process_events(events, graph)
            result = {
                "status": "success",
                "events_processed": len(events),
                "nodes_touched": n_nodes,
                "edges_touched": n_edges,
                "graph_summary": graph.summary(),
            }
        logger.info(
            f"AttackGraph rebuilt: {graph.node_count} nodes, "
            f"{graph.edge_count} edges from {len(events)} events."
        )
        return result

    # ──────────────────────────────────────────────────────────────────────────
    # Entity queries
    # ──────────────────────────────────────────────────────────────────────────

    def get_entity(self, entity_id: str, db_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Returns the node data for an entity.

        Response shape:
            {entity_id, entity_type, risk_score, severity, found, neighbors,
             first_seen, last_seen, event_ids, event_count}
        """
        with self._lock(db_path):
            graph = self._graph(db_path)
            node = graph.get_entity(entity_id)
            if node is None:
                return {
                    "entity_id": entity_id,
                    "found": False,
                    "entity_type": None,
                    "risk_score": 0.0,
                    "neighbors": [],
                }
            nbh = graph.get_neighborhood(entity_id, depth=1, include_incoming=True)
            neighbor_ids = [n["entity_id"] for n in nbh.get("neighbors", [])]
            result = node.to_dict()
            result["found"] = True
            result["neighbors"] = neighbor_ids
            return result

    def get_neighborhood(
        self,
        entity_id: str,
        depth: int = 1,
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Returns the ego-network of an entity up to `depth` hops."""
        with self._lock(db_path):
            return self._graph(db_path).get_neighborhood(entity_id, depth=depth, include_incoming=True)

    def get_centrality(self, entity_id: str, db_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Returns degree and betweenness centrality for a single entity.

        Centrality values are computed on the undirected projection of the
        graph and are normalized to [0, 1].
        """
        with self._lock(db_path):
            graph = self._graph(db_path)
            node = graph.get_entity(entity_id)
            if node is None:
                return {
                    "entity_id": entity_id,
                    "found": False,
                    "degree_centrality": 0.0,
                    "betweenness_centrality": 0.0,
                }
            deg = graph.degree_centrality(entity_id).get(entity_id, 0.0)
            btw = graph.betweenness_centrality(entity_id).get(entity_id, 0.0)
            return {
                "entity_id": entity_id,
                "found": True,
                "entity_type": node.entity_type.value,
                "degree_centrality": round(deg, 6),
                "betweenness_centrality": round(btw, 6),
                "graph_node_count": graph.node_count,
                "disclaimer": (
                    "Centrality is computed on the undirected projection of the graph "
                    "and is normalized to [0, 1].  Higher betweenness indicates this "
                    "entity appears frequently on shortest paths."
                ),
            }

    def find_path(
        self,
        source_id: str,
        target_id: str,
        risk_threshold: float = DEFAULT_SUSPICIOUS_RISK_THRESHOLD,
        db_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Finds the shortest path between two entities and evaluates it for
        potentially suspicious connections.

        Returns a dict containing:
            source_id, target_id, path_found, path, length,
            suspicious_paths (heuristic), disclaimer.
        """
        with self._lock(db_path):
            graph = self._graph(db_path)
            path = graph.find_path(source_id, target_id, use_directed=False)
            suspicious = graph.find_suspicious_paths(
                source_id, target_id,
                risk_threshold=risk_threshold,
                cutoff=6,
            )
        # Filter to only paths that are suspicious for the suspicious_paths field
        suspicious_only = [p for p in suspicious if p["is_suspicious"]]

        return {
            "source_id": source_id,
            "target_id": target_id,
            "path_found": path is not None,
            "path": path or [],
            "length": len(path) - 1 if path else 0,
            "all_paths_count": len(suspicious),
            "suspicious_paths": suspicious_only,
            "risk_threshold_used": risk_threshold,
            "disclaimer": (
                "Path analysis is a HEURISTIC. A path labeled 'suspicious' "
                "indicates elevated risk scores along the path, NOT a confirmed "
                "attack or malicious activity."
            ),
        }

    def get_graph_summary(self, db_path: Optional[str] = None) -> Dict[str, Any]:
        """Returns a summary of the current graph state."""
        with self._lock(db_path):
            summary = self._graph(db_path).summary()
            summary["status"] = "success"
            return summary

    def bfs(self, start_id: str, max_depth: Optional[int] = None) -> Dict[str, Any]:
        """BFS traversal from start_id."""
        if not self.graph.entity_exists(start_id):
            return {"start_id": start_id, "found": False, "traversal": []}
        order = self.graph.bfs(start_id, max_depth=max_depth)
        return {"start_id": start_id, "found": True, "traversal": order, "count": len(order)}

    def dfs(self, start_id: str, max_depth: Optional[int] = None) -> Dict[str, Any]:
        """DFS traversal from start_id."""
        if not self.graph.entity_exists(start_id):
            return {"start_id": start_id, "found": False, "traversal": []}
        order = self.graph.dfs(start_id, max_depth=max_depth)
        return {"start_id": start_id, "found": True, "traversal": order, "count": len(order)}


# Global singleton used by FastAPI routes
default_graph_service = GraphService()
