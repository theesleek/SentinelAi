"""
AttackGraph — NetworkX-backed directed graph engine for SentinelAI X (Phase 5).

DESIGN DECISIONS
────────────────
* Uses networkx.DiGraph so directed relationships are preserved.
  Undirected views are used internally where algorithms require them
  (e.g. betweenness centrality on small sparse security graphs).
* Node / edge data is stored directly in the NetworkX graph AND mirrored
  in GraphNode / GraphEdge dataclasses (kept in separate dicts) so that
  callers can work with typed objects without reaching into nx internals.
* Upsert semantics: processing the same event twice never creates duplicate
  nodes or edges; it accumulates event_ids, updates timestamps, and takes
  the max of risk_score.
* Suspicious-path detection is HEURISTIC.  A path is labeled "suspicious"
  when the aggregate risk along the path exceeds a configurable threshold.
  This does NOT confirm that the path represents a real attack.

ASSUMPTIONS AND LIMITATIONS
────────────────────────────
* Graph lives in memory.  It is rebuilt from SQLite via GraphService when
  needed.  Persistence is not the responsibility of this class.
* A graph database (Neo4j, etc.) can replace this class in a later phase
  without changing the GraphService public API.
* Centrality algorithms run on the undirected projection of the graph for
  correctness on sparse graphs typical of security telemetry.  For very
  large graphs (>100k nodes) these algorithms should be replaced with
  approximate variants.
"""

import logging
from collections import deque
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

import networkx as nx

from backend.ml.graph.models import (
    EntityType,
    GraphEdge,
    GraphNode,
    RelationshipType,
)

logger = logging.getLogger("sentinelai-x.graph")

# Severity ordering for max-severity comparison
_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

# Default threshold above which a path node/edge is considered suspicious.
# This is a heuristic default — callers may override it per query.
DEFAULT_SUSPICIOUS_RISK_THRESHOLD = 50.0


class AttackGraph:
    """
    In-memory directed attack graph backed by NetworkX.

    Each node stores a GraphNode; each edge stores a GraphEdge.
    All mutations go through add_entity() / add_relationship() which
    enforce upsert semantics.
    """

    def __init__(self) -> None:
        self._graph: nx.DiGraph = nx.DiGraph()
        # Typed mirrors for convenient access without nx internals
        self._nodes: Dict[str, GraphNode] = {}
        self._edges: Dict[Tuple[str, str, str], GraphEdge] = {}  # (src, tgt, rel.value)

    # ──────────────────────────────────────────────────────────────────────────
    # Node management
    # ──────────────────────────────────────────────────────────────────────────

    def add_entity(
        self,
        entity_id: str,
        entity_type: EntityType,
        event_id: Optional[str] = None,
        timestamp: Optional[datetime] = None,
        risk_score: float = 0.0,
        severity: str = "INFO",
        properties: Optional[Dict[str, Any]] = None,
    ) -> GraphNode:
        """
        Add a new entity node or update an existing one (upsert).

        If the node already exists, event_ids are accumulated, timestamps
        are updated to first/last seen, and risk_score is set to the max
        observed value.  Returns the current GraphNode state.
        """
        risk_score = max(0.0, min(100.0, float(risk_score)))

        if entity_id in self._nodes:
            node = self._nodes[entity_id]
            if event_id and event_id not in node.event_ids:
                node.event_ids.append(event_id)
                node.event_count += 1
            if timestamp:
                if node.first_seen is None or timestamp < node.first_seen:
                    node.first_seen = timestamp
                if node.last_seen is None or timestamp > node.last_seen:
                    node.last_seen = timestamp
            if risk_score > node.risk_score:
                node.risk_score = risk_score
            if _SEVERITY_ORDER.get(severity, 0) > _SEVERITY_ORDER.get(node.severity, 0):
                node.severity = severity
            if properties:
                node.properties.update(properties)
        else:
            node = GraphNode(
                entity_id=entity_id,
                entity_type=entity_type,
                first_seen=timestamp,
                last_seen=timestamp,
                event_ids=[event_id] if event_id else [],
                risk_score=risk_score,
                severity=severity,
                event_count=1 if event_id else 0,
                properties=properties or {},
            )
            self._nodes[entity_id] = node
            self._graph.add_node(entity_id, **node.to_dict())

        # Keep nx node attributes in sync
        self._graph.nodes[entity_id].update(self._nodes[entity_id].to_dict())
        return node

    def get_entity(self, entity_id: str) -> Optional[GraphNode]:
        """Returns the GraphNode for an entity, or None if not present."""
        return self._nodes.get(entity_id)

    def entity_exists(self, entity_id: str) -> bool:
        return entity_id in self._nodes

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return len(self._edges)

    def all_nodes(self) -> List[GraphNode]:
        return list(self._nodes.values())

    # ──────────────────────────────────────────────────────────────────────────
    # Edge management
    # ──────────────────────────────────────────────────────────────────────────

    def add_relationship(
        self,
        source_id: str,
        target_id: str,
        relationship: RelationshipType,
        event_id: Optional[str] = None,
        timestamp: Optional[datetime] = None,
        risk_score: float = 0.0,
        severity: str = "INFO",
        properties: Optional[Dict[str, Any]] = None,
    ) -> GraphEdge:
        """
        Add a directed relationship between two entities (upsert).

        Both entities MUST already exist in the graph (call add_entity first).
        If the edge already exists for the same source/target/relationship
        triple, event_ids are accumulated and max values are updated.
        """
        if source_id not in self._nodes:
            raise ValueError(
                f"Source entity '{source_id}' does not exist in the graph. "
                "Call add_entity() first."
            )
        if target_id not in self._nodes:
            raise ValueError(
                f"Target entity '{target_id}' does not exist in the graph. "
                "Call add_entity() first."
            )

        risk_score = max(0.0, min(100.0, float(risk_score)))
        edge_key = (source_id, target_id, relationship.value)

        if edge_key in self._edges:
            edge = self._edges[edge_key]
            if event_id and event_id not in edge.event_ids:
                edge.event_ids.append(event_id)
                edge.event_count += 1
            if timestamp:
                if edge.first_seen is None or timestamp < edge.first_seen:
                    edge.first_seen = timestamp
                if edge.last_seen is None or timestamp > edge.last_seen:
                    edge.last_seen = timestamp
            if risk_score > edge.max_risk_score:
                edge.max_risk_score = risk_score
            if _SEVERITY_ORDER.get(severity, 0) > _SEVERITY_ORDER.get(edge.max_severity, 0):
                edge.max_severity = severity
            if properties:
                edge.properties.update(properties)
        else:
            edge = GraphEdge(
                source_id=source_id,
                target_id=target_id,
                relationship=relationship,
                first_seen=timestamp,
                last_seen=timestamp,
                event_ids=[event_id] if event_id else [],
                event_count=1 if event_id else 0,
                max_risk_score=risk_score,
                max_severity=severity,
                properties=properties or {},
            )
            self._edges[edge_key] = edge
            self._graph.add_edge(
                source_id, target_id,
                key=relationship.value,
                **edge.to_dict()
            )

        # Keep nx edge attributes in sync
        self._graph[source_id][target_id].update(self._edges[edge_key].to_dict())
        return edge

    def get_relationship(
        self,
        source_id: str,
        target_id: str,
        relationship: RelationshipType,
    ) -> Optional[GraphEdge]:
        """Returns the GraphEdge for a directed edge triple, or None."""
        return self._edges.get((source_id, target_id, relationship.value))

    def get_edges_between(self, source_id: str, target_id: str) -> List[GraphEdge]:
        """Returns all GraphEdges from source_id to target_id (all relationship types)."""
        result = []
        for key, edge in self._edges.items():
            if key[0] == source_id and key[1] == target_id:
                result.append(edge)
        return result

    # ──────────────────────────────────────────────────────────────────────────
    # Neighborhood
    # ──────────────────────────────────────────────────────────────────────────

    def get_neighborhood(
        self,
        entity_id: str,
        depth: int = 1,
        include_incoming: bool = True,
    ) -> Dict[str, Any]:
        """
        Returns the ego-network of an entity up to `depth` hops.

        Parameters
        ----------
        entity_id:
            The focal entity.
        depth:
            Number of hops.  depth=1 returns immediate neighbors.
        include_incoming:
            If True, treat the graph as undirected for neighbor discovery
            so that entities pointing TO this entity are also included.

        Returns
        -------
        Dict with keys: entity_id, entity_type, risk_score, neighbors (list),
        edges (list), node_count, edge_count.
        """
        if entity_id not in self._nodes:
            return {
                "entity_id": entity_id,
                "found": False,
                "neighbors": [],
                "edges": [],
                "node_count": 0,
                "edge_count": 0,
            }

        working_graph = self._graph.to_undirected() if include_incoming else self._graph
        try:
            ego = nx.ego_graph(working_graph, entity_id, radius=depth)
        except nx.NetworkXError:
            ego = nx.Graph()
            ego.add_node(entity_id)

        neighbor_ids = [n for n in ego.nodes if n != entity_id]
        neighbors = [
            self._nodes[nid].to_dict()
            for nid in neighbor_ids
            if nid in self._nodes
        ]

        focal = self._nodes[entity_id]
        edges = [
            e.to_dict()
            for e in self._edges.values()
            if e.source_id in ego.nodes and e.target_id in ego.nodes
        ]

        return {
            "entity_id": entity_id,
            "entity_type": focal.entity_type.value,
            "risk_score": focal.risk_score,
            "severity": focal.severity,
            "found": True,
            "neighbors": neighbors,
            "edges": edges,
            "node_count": ego.number_of_nodes(),
            "edge_count": len(edges),
        }

    # ──────────────────────────────────────────────────────────────────────────
    # Traversal algorithms
    # ──────────────────────────────────────────────────────────────────────────

    def bfs(
        self,
        start_id: str,
        max_depth: Optional[int] = None,
    ) -> List[str]:
        """
        Breadth-first traversal starting from start_id.

        Returns entity IDs in BFS discovery order.  Uses the undirected
        view so traversal is not blocked by edge direction.

        Raises ValueError if start_id is not in the graph.
        """
        if start_id not in self._nodes:
            raise ValueError(f"Entity '{start_id}' not found in graph.")

        undirected = self._graph.to_undirected()
        visited: List[str] = []
        seen: Set[str] = set()
        queue: deque = deque([(start_id, 0)])
        seen.add(start_id)

        while queue:
            node_id, depth = queue.popleft()
            visited.append(node_id)
            if max_depth is not None and depth >= max_depth:
                continue
            for neighbor in undirected.neighbors(node_id):
                if neighbor not in seen:
                    seen.add(neighbor)
                    queue.append((neighbor, depth + 1))

        return visited

    def dfs(
        self,
        start_id: str,
        max_depth: Optional[int] = None,
    ) -> List[str]:
        """
        Depth-first traversal starting from start_id.

        Returns entity IDs in DFS discovery order.  Uses the undirected
        view so traversal is not blocked by edge direction.

        Raises ValueError if start_id is not in the graph.
        """
        if start_id not in self._nodes:
            raise ValueError(f"Entity '{start_id}' not found in graph.")

        undirected = self._graph.to_undirected()
        visited: List[str] = []
        seen: Set[str] = set()

        def _dfs_recursive(node_id: str, depth: int) -> None:
            seen.add(node_id)
            visited.append(node_id)
            if max_depth is not None and depth >= max_depth:
                return
            for neighbor in undirected.neighbors(node_id):
                if neighbor not in seen:
                    _dfs_recursive(neighbor, depth + 1)

        _dfs_recursive(start_id, 0)
        return visited

    # ──────────────────────────────────────────────────────────────────────────
    # Path finding
    # ──────────────────────────────────────────────────────────────────────────

    def find_path(
        self,
        source_id: str,
        target_id: str,
        use_directed: bool = False,
    ) -> Optional[List[str]]:
        """
        Finds the shortest path between two entities.

        Parameters
        ----------
        source_id, target_id:
            Entity IDs to route between.
        use_directed:
            If True, path must follow edge direction.  If False (default),
            uses the undirected view so paths can traverse edges in either
            direction.

        Returns None if no path exists or if either entity is not in the graph.
        """
        if source_id not in self._nodes or target_id not in self._nodes:
            return None

        working_graph = self._graph if use_directed else self._graph.to_undirected()
        try:
            return nx.shortest_path(working_graph, source=source_id, target=target_id)
        except nx.NetworkXNoPath:
            return None
        except nx.NodeNotFound:
            return None

    def find_all_simple_paths(
        self,
        source_id: str,
        target_id: str,
        cutoff: int = 5,
        use_directed: bool = False,
    ) -> List[List[str]]:
        """
        Returns all simple paths (no repeated nodes) between two entities
        up to `cutoff` hops, sorted shortest first.

        Returns an empty list if no path exists.
        """
        if source_id not in self._nodes or target_id not in self._nodes:
            return []

        working_graph = self._graph if use_directed else self._graph.to_undirected()
        try:
            paths = list(nx.all_simple_paths(
                working_graph, source=source_id, target=target_id, cutoff=cutoff
            ))
            return sorted(paths, key=len)
        except (nx.NetworkXNoPath, nx.NodeNotFound, nx.NetworkXError):
            return []

    # ──────────────────────────────────────────────────────────────────────────
    # Centrality metrics
    # ──────────────────────────────────────────────────────────────────────────

    def degree_centrality(self, entity_id: Optional[str] = None) -> Dict[str, float]:
        """
        Computes degree centrality for all nodes or a single entity.

        Degree centrality is computed on the undirected projection so both
        in- and out-edges are counted.  Values are normalized to [0, 1].

        Returns a dict of {entity_id: centrality_score}.  If entity_id is
        specified, returns a single-entry dict.
        """
        if self._graph.number_of_nodes() == 0:
            return {}
        undirected = self._graph.to_undirected()
        scores = nx.degree_centrality(undirected)
        if entity_id is not None:
            val = scores.get(entity_id, 0.0)
            return {entity_id: val}
        return scores

    def betweenness_centrality(
        self,
        entity_id: Optional[str] = None,
        normalized: bool = True,
    ) -> Dict[str, float]:
        """
        Computes betweenness centrality for all nodes or a single entity.

        Betweenness is computed on the undirected projection.  For graphs
        with fewer than 2 nodes the result is always 0.0.

        Returns a dict of {entity_id: centrality_score}.
        """
        if self._graph.number_of_nodes() < 2:
            all_ids = list(self._nodes.keys())
            scores = {nid: 0.0 for nid in all_ids}
            if entity_id is not None:
                return {entity_id: scores.get(entity_id, 0.0)}
            return scores
        undirected = self._graph.to_undirected()
        scores = nx.betweenness_centrality(undirected, normalized=normalized)
        if entity_id is not None:
            val = scores.get(entity_id, 0.0)
            return {entity_id: val}
        return scores

    # ──────────────────────────────────────────────────────────────────────────
    # Suspicious path detection  (HEURISTIC — see module docstring)
    # ──────────────────────────────────────────────────────────────────────────

    def find_suspicious_paths(
        self,
        source_id: str,
        target_id: str,
        risk_threshold: float = DEFAULT_SUSPICIOUS_RISK_THRESHOLD,
        cutoff: int = 6,
    ) -> List[Dict[str, Any]]:
        """
        Finds paths between two entities and labels them as potentially
        suspicious based on the aggregate risk along the path.

        HEURISTIC DISCLAIMER:
            A path is labeled "suspicious" when ANY node on the path has
            a risk_score >= risk_threshold, OR when any edge on the path
            has a max_risk_score >= risk_threshold.
            This is a conservative heuristic.  It does NOT confirm that
            the path represents a confirmed attack or malicious activity.

        Parameters
        ----------
        source_id, target_id:
            Entities to route between.
        risk_threshold:
            Minimum risk_score that causes a path or node to be flagged.
            Default is 50.0 (MEDIUM risk or above).
        cutoff:
            Maximum path length in hops.

        Returns
        -------
        List of path descriptors, each containing:
            path          — ordered list of entity IDs
            length        — number of hops
            is_suspicious — bool (heuristic flag)
            suspicion_reasons — list of human-readable notes
            max_node_risk — highest node risk_score on the path
            max_edge_risk — highest edge max_risk_score on the path
        """
        all_paths = self.find_all_simple_paths(
            source_id=source_id,
            target_id=target_id,
            cutoff=cutoff,
            use_directed=False,
        )

        results = []
        for path in all_paths:
            max_node_risk = 0.0
            max_edge_risk = 0.0
            suspicion_reasons: List[str] = []

            for nid in path:
                node = self._nodes.get(nid)
                if node and node.risk_score > max_node_risk:
                    max_node_risk = node.risk_score
                if node and node.risk_score >= risk_threshold:
                    suspicion_reasons.append(
                        f"Entity '{nid}' (type: {node.entity_type.value}) has "
                        f"risk_score {node.risk_score:.1f} >= threshold {risk_threshold:.1f}."
                    )

            for i in range(len(path) - 1):
                src, tgt = path[i], path[i + 1]
                edges_fwd = self.get_edges_between(src, tgt)
                edges_bwd = self.get_edges_between(tgt, src)
                for edge in edges_fwd + edges_bwd:
                    if edge.max_risk_score > max_edge_risk:
                        max_edge_risk = edge.max_risk_score
                    if edge.max_risk_score >= risk_threshold:
                        suspicion_reasons.append(
                            f"Relationship '{edge.relationship.value}' between "
                            f"'{src}' and '{tgt}' has max_risk_score "
                            f"{edge.max_risk_score:.1f} >= threshold {risk_threshold:.1f}."
                        )

            is_suspicious = bool(suspicion_reasons)
            results.append({
                "path": path,
                "length": len(path) - 1,
                "is_suspicious": is_suspicious,
                "suspicion_reasons": suspicion_reasons,
                "max_node_risk": round(max_node_risk, 4),
                "max_edge_risk": round(max_edge_risk, 4),
                "risk_threshold_used": risk_threshold,
                "disclaimer": (
                    "Suspicious path detection is a HEURISTIC based on risk score "
                    "thresholds. It does NOT confirm malicious activity or a real attack."
                ),
            })

        return results

    # ──────────────────────────────────────────────────────────────────────────
    # Graph summary
    # ──────────────────────────────────────────────────────────────────────────

    def summary(self) -> Dict[str, Any]:
        """Returns a concise summary of the current graph state."""
        entity_type_counts: Dict[str, int] = {}
        for node in self._nodes.values():
            key = node.entity_type.value
            entity_type_counts[key] = entity_type_counts.get(key, 0) + 1

        rel_type_counts: Dict[str, int] = {}
        for edge in self._edges.values():
            key = edge.relationship.value
            rel_type_counts[key] = rel_type_counts.get(key, 0) + 1

        return {
            "node_count": self.node_count,
            "edge_count": self.edge_count,
            "entity_type_counts": entity_type_counts,
            "relationship_type_counts": rel_type_counts,
            "is_connected": (
                nx.is_weakly_connected(self._graph)
                if self._graph.number_of_nodes() > 0
                else False
            ),
        }

    def clear(self) -> None:
        """Removes all nodes and edges from the graph."""
        self._graph.clear()
        self._nodes.clear()
        self._edges.clear()
        logger.info("AttackGraph cleared.")
