from datetime import datetime
import math
from typing import Any, Dict, List, Optional, Set
from backend.app.models import CanonicalEvent


class EntityProfile:
    """
    Maintains the historical baseline profile for a single user or account entity.
    """

    def __init__(self, entity_id: str):
        self.entity_id: str = entity_id
        self.total_events: int = 0
        self.known_devices: Set[str] = set()
        self.known_ips: Set[str] = set()
        self.known_locations: Set[str] = set()
        self.typical_hours: Set[int] = set()
        self.amounts: List[float] = []
        self.event_timestamps: List[datetime] = []
        self.login_count: int = 0
        self.transaction_count: int = 0
        self.failed_action_count: int = 0

    @property
    def amount_mean(self) -> float:
        if not self.amounts:
            return 0.0
        return sum(self.amounts) / len(self.amounts)

    @property
    def amount_std(self) -> float:
        if len(self.amounts) < 2:
            return 0.0
        mean = self.amount_mean
        variance = sum((x - mean) ** 2 for x in self.amounts) / (len(self.amounts) - 1)
        return math.sqrt(variance)

    @property
    def amount_max(self) -> float:
        return max(self.amounts) if self.amounts else 0.0

    def update(self, event: CanonicalEvent) -> None:
        """Incorporates an observed CanonicalEvent into the entity baseline profile."""
        self.total_events += 1
        self.event_timestamps.append(event.timestamp)

        # Update devices
        if event.device_id and event.device_id.strip():
            self.known_devices.add(event.device_id.strip())

        # Update IPs
        if event.ip_address and event.ip_address.strip():
            self.known_ips.add(event.ip_address.strip())

        # Update locations
        if event.location and event.location.strip():
            self.known_locations.add(event.location.strip())

        # Update typical hours
        self.typical_hours.add(event.timestamp.hour)

        # Update financial metrics
        if event.amount is not None:
            self.amounts.append(float(event.amount))
            self.transaction_count += 1

        # Track event categories
        evt_type = (event.event_type or "").lower()
        if "login" in evt_type or "auth" in evt_type:
            self.login_count += 1

        action_str = (event.action or "").upper()
        if any(w in action_str for w in ["FAIL", "BLOCK", "DENIED"]):
            self.failed_action_count += 1

    def to_dict(self) -> Dict[str, Any]:
        """Returns JSON-serializable dictionary representing the baseline profile."""
        return {
            "entity_id": self.entity_id,
            "total_events": self.total_events,
            "known_devices": sorted(list(self.known_devices)),
            "known_ips": sorted(list(self.known_ips)),
            "known_locations": sorted(list(self.known_locations)),
            "typical_hours": sorted(list(self.typical_hours)),
            "transaction_stats": {
                "count": self.transaction_count,
                "mean": round(self.amount_mean, 2),
                "std": round(self.amount_std, 2),
                "max": round(self.amount_max, 2)
            },
            "login_count": self.login_count,
            "failed_action_count": self.failed_action_count,
            "first_seen": self.event_timestamps[0].isoformat() if self.event_timestamps else None,
            "last_seen": self.event_timestamps[-1].isoformat() if self.event_timestamps else None
        }


class EntityProfiler:
    """
    Constructs and maintains behavioral profiles for users and accounts
    from historical event telemetry.
    """

    def __init__(self):
        self._profiles: Dict[str, EntityProfile] = {}

    def get_or_create_profile(self, entity_id: str) -> EntityProfile:
        if entity_id not in self._profiles:
            self._profiles[entity_id] = EntityProfile(entity_id=entity_id)
        return self._profiles[entity_id]

    def build_profiles(self, events: List[CanonicalEvent]) -> Dict[str, EntityProfile]:
        """
        Builds behavioral profiles for all entities present in the provided events list.
        """
        profiles: Dict[str, EntityProfile] = {}
        for event in sorted(events, key=lambda e: e.timestamp):
            # Extract relevant entity identifiers
            entity_keys = set()
            if event.user_id and event.user_id.strip():
                entity_keys.add(event.user_id.strip())
            if event.account_id and event.account_id.strip():
                entity_keys.add(event.account_id.strip())

            for eid in entity_keys:
                if eid not in profiles:
                    profiles[eid] = EntityProfile(entity_id=eid)
                profiles[eid].update(event)

        return profiles
