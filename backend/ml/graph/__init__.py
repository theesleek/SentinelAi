"""
Attack Graph module for SentinelAI X — Phase 5.

Converts CanonicalEvents into a queryable NetworkX-backed attack graph.
Exposes entity/relationship management, traversal algorithms, centrality
metrics, and heuristic suspicious-path detection.

Public API
──────────
    EntityType          — enum of supported graph node types
    RelationshipType    — enum of supported graph edge types
    GraphNode           — dataclass for node metadata
    GraphEdge           — dataclass for edge metadata
    AttackGraph         — core graph data structure and algorithm engine
    GraphProcessor      — translates CanonicalEvents into AttackGraph mutations
    GraphService        — high-level service used by FastAPI routes
    default_graph_service — global singleton

Design decisions
────────────────
* NetworkX DiGraph is used so that directed relationships (e.g. user →
  logged_into → server) are represented faithfully.  Many algorithms
  work on the underlying undirected view when direction is not meaningful.
* The graph lives in-memory.  It can be rebuilt from the SQLite event store
  at any time via GraphService.rebuild_from_db().  A graph database such as
  Neo4j can replace this layer in a later phase without changing the public
  GraphService API.
* Suspicious-path detection is a HEURISTIC that uses existing risk/severity
  metadata stored on nodes and edges.  It does NOT claim to confirm attacks.
"""

from backend.ml.graph.models import EntityType, RelationshipType, GraphNode, GraphEdge
from backend.ml.graph.graph import AttackGraph
from backend.ml.graph.processor import GraphProcessor
from backend.ml.graph.service import GraphService, default_graph_service

__all__ = [
    "EntityType",
    "RelationshipType",
    "GraphNode",
    "GraphEdge",
    "AttackGraph",
    "GraphProcessor",
    "GraphService",
    "default_graph_service",
]
