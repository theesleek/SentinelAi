"""
Graph data model for SentinelAI X Attack Graph — Phase 5.

Defines EntityType, RelationshipType, GraphNode, and GraphEdge.
These are pure data structures with no NetworkX dependency so they
can be serialized and transported independently of the graph backend.

ASSUMPTIONS AND LIMITATIONS
────────────────────────────
* Entity types cover the most common security/fraud telemetry fields
  in CanonicalEvent.  Additional types can be added without changing
  the graph core logic.
* RelationshipType values are derived from common cybersecurity event
  patterns.  They are heuristic labels, not confirmed attack semantics.
* Risk scores on nodes and edges are taken directly from existing
  Risk Engine outputs (Phase 4) or from CanonicalEvent.risk_score where
  a full risk assessment has not yet been run.  No new scoring is
  introduced here.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


# ──────────────────────────────────────────────────────────────────────────────
# Entity types (graph node classes)
# ──────────────────────────────────────────────────────────────────────────────

class EntityType(str, Enum):
    """
    Supported graph node (entity) categories.

    Mapped from CanonicalEvent fields:
        USER        ← user_id
        ACCOUNT     ← account_id
        DEVICE      ← device_id
        IP_ADDRESS  ← ip_address
        SERVER      ← source (when source looks like a server/host)
        DOMAIN      ← extracted from metadata or ip_address where applicable
        TRANSACTION ← event_id when event_type is a financial transaction

    Additional types may be added in future phases.
    """
    USER = "user"
    ACCOUNT = "account"
    DEVICE = "device"
    IP_ADDRESS = "ip_address"
    SERVER = "server"
    DOMAIN = "domain"
    TRANSACTION = "transaction"
    UNKNOWN = "unknown"


# ──────────────────────────────────────────────────────────────────────────────
# Relationship types (graph edge classes)
# ──────────────────────────────────────────────────────────────────────────────

class RelationshipType(str, Enum):
    """
    Supported directed graph edge (relationship) types.

    These labels are heuristic interpretations of event patterns.
    They do NOT confirm that any particular relationship represents
    a real attack or malicious activity.

    Mapping from event_type / action combinations:
        LOGGED_INTO      ← login events (user → server/device)
        CONNECTED_TO     ← network events (ip_address → server/device)
        ACCESSED         ← file/resource access events (user → server)
        TRANSFERRED_TO   ← financial transfer events (account → account)
        ASSOCIATED_WITH  ← generic co-occurrence (any entity pair)
    """
    LOGGED_INTO = "logged_into"
    CONNECTED_TO = "connected_to"
    ACCESSED = "accessed"
    TRANSFERRED_TO = "transferred_to"
    ASSOCIATED_WITH = "associated_with"


# ──────────────────────────────────────────────────────────────────────────────
# Graph node data class
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class GraphNode:
    """
    Metadata stored on a graph node (entity).

    Fields are updated via upsert — later events can enrich a node
    with additional event_ids, updated risk_score, or new timestamps.
    """
    entity_id: str
    entity_type: EntityType
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    event_ids: List[str] = field(default_factory=list)
    risk_score: float = 0.0          # max risk_score seen across all associated events
    severity: str = "INFO"           # severity of the highest-risk associated event
    event_count: int = 0
    properties: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Returns a JSON-serializable dictionary suitable for API responses."""
        return {
            "entity_id": self.entity_id,
            "entity_type": self.entity_type.value,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "event_ids": self.event_ids,
            "risk_score": round(self.risk_score, 4),
            "severity": self.severity,
            "event_count": self.event_count,
            "properties": self.properties,
        }


# ──────────────────────────────────────────────────────────────────────────────
# Graph edge data class
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class GraphEdge:
    """
    Metadata stored on a directed graph edge (relationship).

    Multiple events between the same entity pair accumulate into a single
    edge via upsert, with event_count tracking the number of occurrences.
    """
    source_id: str
    target_id: str
    relationship: RelationshipType
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    event_ids: List[str] = field(default_factory=list)
    event_count: int = 0
    max_risk_score: float = 0.0      # max risk_score across all events on this edge
    max_severity: str = "INFO"       # highest severity seen on this edge
    properties: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Returns a JSON-serializable dictionary suitable for API responses."""
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "relationship": self.relationship.value,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "event_ids": self.event_ids,
            "event_count": self.event_count,
            "max_risk_score": round(self.max_risk_score, 4),
            "max_severity": self.max_severity,
            "properties": self.properties,
        }
