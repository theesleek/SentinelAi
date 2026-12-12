"""
GraphProcessor — translates CanonicalEvents into AttackGraph mutations.

RELATIONSHIP DERIVATION RULES (transparent heuristics)
───────────────────────────────────────────────────────
These rules derive graph edges from CanonicalEvent fields.  They are
interpretive heuristics, not confirmed attack semantics.

    event_type contains "login" or "auth"
        → user_id --[LOGGED_INTO]--> source (treated as server/endpoint)
        → ip_address --[CONNECTED_TO]--> source

    event_type contains "transfer" or "payment" or "transaction"
        → account_id --[TRANSFERRED_TO]--> metadata["to_account"] if present
          otherwise account_id --[ASSOCIATED_WITH]--> event_id (transaction node)

    event_type contains "access" or "file" or "read" or "write"
        → user_id --[ACCESSED]--> source

    event_type contains "connect" or "network" or "port" or "scan"
        → ip_address --[CONNECTED_TO]--> source

    fallback (any event with user_id and device_id)
        → user_id --[ASSOCIATED_WITH]--> device_id

    fallback (any event with user_id and ip_address)
        → user_id --[ASSOCIATED_WITH]--> ip_address

UPSERT GUARANTEE
────────────────
Processing the same CanonicalEvent twice produces the same graph state
as processing it once.  Event IDs are tracked per node and per edge to
enforce idempotency.
"""

import logging
from typing import List, Optional, Tuple

from backend.app.models import CanonicalEvent
from backend.ml.graph.graph import AttackGraph
from backend.ml.graph.models import EntityType, RelationshipType

logger = logging.getLogger("sentinelai-x.graph.processor")

# Keywords used to classify event_type into relationship categories
_LOGIN_KEYWORDS = {"login", "auth", "logon", "signin", "sign_in"}
_TRANSFER_KEYWORDS = {"transfer", "payment", "transaction", "withdraw", "deposit", "upi", "wire"}
_ACCESS_KEYWORDS = {"access", "file", "read", "write", "open", "download", "upload"}
_NETWORK_KEYWORDS = {"connect", "network", "port", "scan", "socket", "flow", "packet", "dns"}


def _classify_event_type(event_type: str) -> str:
    """Returns a simple category string for an event_type value."""
    et = event_type.lower()
    for kw in _LOGIN_KEYWORDS:
        if kw in et:
            return "login"
    for kw in _TRANSFER_KEYWORDS:
        if kw in et:
            return "transfer"
    for kw in _ACCESS_KEYWORDS:
        if kw in et:
            return "access"
    for kw in _NETWORK_KEYWORDS:
        if kw in et:
            return "network"
    return "other"


class GraphProcessor:
    """
    Translates a list of CanonicalEvents into AttackGraph node/edge mutations.

    All methods are stateless — the AttackGraph is passed in and mutated
    in place so the same processor can be reused across multiple calls.
    """

    def process_events(
        self,
        events: List[CanonicalEvent],
        graph: AttackGraph,
    ) -> Tuple[int, int]:
        """
        Process a list of CanonicalEvents into the given AttackGraph.

        Returns
        -------
        (nodes_touched, edges_touched)
            Counts of how many node/edge upserts were performed.
            Note: upserts on existing nodes/edges count as 1 touch each.
        """
        nodes_touched = 0
        edges_touched = 0

        for event in events:
            n, e = self._process_single_event(event, graph)
            nodes_touched += n
            edges_touched += e

        logger.info(
            f"GraphProcessor processed {len(events)} events: "
            f"{nodes_touched} node touches, {edges_touched} edge touches."
        )
        return nodes_touched, edges_touched

    # ──────────────────────────────────────────────────────────────────────────
    # Private helpers
    # ──────────────────────────────────────────────────────────────────────────

    def _process_single_event(
        self,
        event: CanonicalEvent,
        graph: AttackGraph,
    ) -> Tuple[int, int]:
        """Derives nodes and edges from one CanonicalEvent and upserts them."""
        nodes_touched = 0
        edges_touched = 0
        risk = float(event.risk_score or 0.0)
        severity = event.severity.value if event.severity else "INFO"
        ts = event.timestamp
        eid = event.event_id

        # ── Build entity nodes from available fields ──────────────────────────

        user_node = None
        if event.user_id:
            user_node = graph.add_entity(
                entity_id=event.user_id,
                entity_type=EntityType.USER,
                event_id=eid,
                timestamp=ts,
                risk_score=risk,
                severity=severity,
            )
            nodes_touched += 1

        account_node = None
        if event.account_id:
            account_node = graph.add_entity(
                entity_id=event.account_id,
                entity_type=EntityType.ACCOUNT,
                event_id=eid,
                timestamp=ts,
                risk_score=risk,
                severity=severity,
            )
            nodes_touched += 1

        device_node = None
        if event.device_id:
            device_node = graph.add_entity(
                entity_id=event.device_id,
                entity_type=EntityType.DEVICE,
                event_id=eid,
                timestamp=ts,
                risk_score=risk,
                severity=severity,
            )
            nodes_touched += 1

        ip_node = None
        if event.ip_address:
            ip_node = graph.add_entity(
                entity_id=event.ip_address,
                entity_type=EntityType.IP_ADDRESS,
                event_id=eid,
                timestamp=ts,
                risk_score=risk,
                severity=severity,
            )
            nodes_touched += 1

        # Source is treated as a server / service endpoint node
        server_node = graph.add_entity(
            entity_id=event.source,
            entity_type=EntityType.SERVER,
            event_id=eid,
            timestamp=ts,
            risk_score=risk,
            severity=severity,
        )
        nodes_touched += 1

        # ── Derive edges from event_type classification ────────────────────────

        category = _classify_event_type(event.event_type)
        edge_props = {
            "event_type": event.event_type,
            "action": event.action,
            "relationship_origin": "derived",
        }

        if category == "login":
            if user_node:
                graph.add_relationship(
                    source_id=event.user_id,
                    target_id=event.source,
                    relationship=RelationshipType.LOGGED_INTO,
                    event_id=eid, timestamp=ts,
                    risk_score=risk, severity=severity,
                    properties=edge_props,
                )
                edges_touched += 1
            if ip_node:
                graph.add_relationship(
                    source_id=event.ip_address,
                    target_id=event.source,
                    relationship=RelationshipType.CONNECTED_TO,
                    event_id=eid, timestamp=ts,
                    risk_score=risk, severity=severity,
                    properties=edge_props,
                )
                edges_touched += 1

        elif category == "transfer":
            to_account = event.metadata.get("to_account") or event.metadata.get("beneficiary_account")
            if account_node and to_account:
                graph.add_entity(
                    entity_id=to_account,
                    entity_type=EntityType.ACCOUNT,
                    event_id=eid, timestamp=ts,
                    risk_score=risk, severity=severity,
                )
                nodes_touched += 1
                graph.add_relationship(
                    source_id=event.account_id,
                    target_id=to_account,
                    relationship=RelationshipType.TRANSFERRED_TO,
                    event_id=eid, timestamp=ts,
                    risk_score=risk, severity=severity,
                    properties={**edge_props, "amount": event.amount},
                )
                edges_touched += 1
            elif account_node:
                # No destination account — link account → transaction node
                txn_id = f"txn:{eid}"
                graph.add_entity(
                    entity_id=txn_id,
                    entity_type=EntityType.TRANSACTION,
                    event_id=eid, timestamp=ts,
                    risk_score=risk, severity=severity,
                    properties={"amount": event.amount},
                )
                nodes_touched += 1
                graph.add_relationship(
                    source_id=event.account_id,
                    target_id=txn_id,
                    relationship=RelationshipType.TRANSFERRED_TO,
                    event_id=eid, timestamp=ts,
                    risk_score=risk, severity=severity,
                    properties={**edge_props, "amount": event.amount},
                )
                edges_touched += 1

        elif category == "access":
            if user_node:
                graph.add_relationship(
                    source_id=event.user_id,
                    target_id=event.source,
                    relationship=RelationshipType.ACCESSED,
                    event_id=eid, timestamp=ts,
                    risk_score=risk, severity=severity,
                    properties=edge_props,
                )
                edges_touched += 1

        elif category == "network":
            if ip_node:
                graph.add_relationship(
                    source_id=event.ip_address,
                    target_id=event.source,
                    relationship=RelationshipType.CONNECTED_TO,
                    event_id=eid, timestamp=ts,
                    risk_score=risk, severity=severity,
                    properties=edge_props,
                )
                edges_touched += 1

        # ── Fallback edges for common field co-occurrences ────────────────────

        # user ↔ device
        if user_node and device_node:
            graph.add_relationship(
                source_id=event.user_id,
                target_id=event.device_id,
                relationship=RelationshipType.ASSOCIATED_WITH,
                event_id=eid, timestamp=ts,
                risk_score=risk, severity=severity,
                properties={"relationship_origin": "heuristic"},
            )
            edges_touched += 1

        # user ↔ ip (if not already handled)
        if user_node and ip_node and category not in ("login",):
            graph.add_relationship(
                source_id=event.user_id,
                target_id=event.ip_address,
                relationship=RelationshipType.ASSOCIATED_WITH,
                event_id=eid, timestamp=ts,
                risk_score=risk, severity=severity,
                properties={"relationship_origin": "heuristic"},
            )
            edges_touched += 1

        # account ↔ user
        if user_node and account_node:
            graph.add_relationship(
                source_id=event.user_id,
                target_id=event.account_id,
                relationship=RelationshipType.ASSOCIATED_WITH,
                event_id=eid, timestamp=ts,
                risk_score=risk, severity=severity,
                properties={"relationship_origin": "heuristic"},
            )
            edges_touched += 1

        return nodes_touched, edges_touched
