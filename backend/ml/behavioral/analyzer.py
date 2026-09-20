from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from backend.app.models import BehaviorStatus, CanonicalEvent, EntityBehaviorResult
from backend.ml.behavioral.config import BehavioralConfig, DEFAULT_BEHAVIORAL_CONFIG
from backend.ml.behavioral.profiler import EntityProfile


class BehavioralAnalyzer:
    """
    Evaluates entity activity against established historical baseline profiles,
    calculating interpretable deviation scores and status classifications.
    """

    def __init__(self, config: Optional[BehavioralConfig] = None):
        self.config: BehavioralConfig = config or DEFAULT_BEHAVIORAL_CONFIG

    def evaluate_single_event(
        self,
        event: CanonicalEvent,
        profile: EntityProfile
    ) -> Tuple[float, List[str], Dict[str, Any]]:
        """
        Evaluates an individual CanonicalEvent against an EntityProfile.
        Returns: (deviation_score, reasons, breakdown_details)
        """
        score: float = 0.0
        reasons: List[str] = []
        breakdown: Dict[str, Any] = {}

        # 1. New Device Check
        if event.device_id and event.device_id.strip():
            dev = event.device_id.strip()
            if profile.known_devices and dev not in profile.known_devices:
                penalty = self.config.weight_new_device
                score += penalty
                reasons.append(f"Activity from unobserved device: '{dev}'")
                breakdown["new_device"] = {"device": dev, "penalty": penalty}

        # 2. New IP Check
        if event.ip_address and event.ip_address.strip():
            ip = event.ip_address.strip()
            if profile.known_ips and ip not in profile.known_ips:
                penalty = self.config.weight_new_ip
                score += penalty
                reasons.append(f"Connection from unobserved IP address: '{ip}'")
                breakdown["new_ip"] = {"ip": ip, "penalty": penalty}

        # 3. New Location Check
        if event.location and event.location.strip():
            loc = event.location.strip()
            if profile.known_locations and loc not in profile.known_locations:
                penalty = self.config.weight_new_location
                score += penalty
                reasons.append(f"Activity from unobserved geographic location: '{loc}'")
                breakdown["new_location"] = {"location": loc, "penalty": penalty}

        # 4. Unusual Time of Activity Check
        if profile.typical_hours and len(profile.typical_hours) >= 1:
            h = event.timestamp.hour
            buffer = self.config.typical_hour_buffer
            buffered_hours = {
                (th + delta) % 24
                for th in profile.typical_hours
                for delta in range(-buffer, buffer + 1)
            }
            if h not in buffered_hours:
                penalty = self.config.weight_unusual_time
                score += penalty
                reasons.append(f"Activity at unusual hour ({h:02d}:00 UTC), outside typical operating hours")
                breakdown["unusual_time"] = {"hour": h, "typical_hours": sorted(list(profile.typical_hours)), "penalty": penalty}

        # 5. Transaction Amount Anomaly Check
        if event.amount is not None and profile.amounts:
            amt = float(event.amount)
            mean_amt = profile.amount_mean
            std_amt = profile.amount_std
            max_amt = profile.amount_max

            is_spike = False
            if std_amt > 0 and amt > (mean_amt + self.config.amount_std_multiplier * std_amt):
                is_spike = True
            elif max_amt > 0 and amt > (max_amt * self.config.amount_max_multiplier):
                is_spike = True

            if is_spike:
                penalty = self.config.weight_amount_spike
                score += penalty
                reasons.append(
                    f"Transaction amount ({amt:.2f}) significantly deviates from baseline (mean: {mean_amt:.2f}, max: {max_amt:.2f})"
                )
                breakdown["amount_spike"] = {
                    "amount": amt,
                    "baseline_mean": round(mean_amt, 2),
                    "baseline_max": round(max_amt, 2),
                    "penalty": penalty
                }

        # 6. Burst Velocity / Rapid Succession Check
        if profile.event_timestamps:
            delta = abs((event.timestamp - profile.event_timestamps[-1]).total_seconds())
            if 0 < delta <= self.config.burst_window_seconds:
                penalty = self.config.weight_burst_velocity
                score += penalty
                reasons.append(f"High-velocity event burst: occurred {int(delta)}s after previous activity")
                breakdown["burst_velocity"] = {"seconds_since_last": int(delta), "penalty": penalty}

        # 7. Action Failure Check
        action_str = (event.action or "").upper()
        if any(w in action_str for w in ["FAIL", "BLOCK", "DENIED", "REJECT"]):
            penalty = self.config.weight_failed_action
            score += penalty
            reasons.append(f"Action failure or denial recorded: '{event.action}'")
            breakdown["failed_action"] = {"action": event.action, "penalty": penalty}

        # Bounded between 0.0 and 100.0
        final_score = float(min(100.0, max(0.0, score)))
        return final_score, reasons, breakdown

    def analyze_entity(
        self,
        entity_id: str,
        events: List[CanonicalEvent],
        baseline_profile: Optional[EntityProfile] = None,
        baseline_window: Optional[int] = None
    ) -> EntityBehaviorResult:
        """
        Analyzes an entity's recent activities against their baseline profile.
        """
        if not events:
            return EntityBehaviorResult(
                entity_id=entity_id,
                deviation_score=0.0,
                behavior_status=BehaviorStatus.NORMAL,
                reasons=["No events found for entity."],
                evaluated_events_count=0,
                baseline_events_count=0,
                details={}
            )

        # Sort chronologically
        sorted_events = sorted(events, key=lambda e: e.timestamp)

        # Determine baseline vs target evaluation events
        if baseline_profile is not None:
            profile = baseline_profile
            target_events = sorted_events
        elif len(sorted_events) <= 1:
            # Single event: build minimal profile and consider normal
            profile = EntityProfile(entity_id=entity_id)
            profile.update(sorted_events[0])
            return EntityBehaviorResult(
                entity_id=entity_id,
                deviation_score=0.0,
                behavior_status=BehaviorStatus.NORMAL,
                reasons=["Initial baseline event; insufficient historical data to detect deviation."],
                evaluated_events_count=1,
                baseline_events_count=1,
                details={"profile": profile.to_dict()}
            )
        else:
            # Use earlier events as baseline and the latest events as target
            split_idx = max(1, len(sorted_events) - 1)
            if baseline_window and baseline_window < len(sorted_events):
                split_idx = baseline_window

            baseline_events = sorted_events[:split_idx]
            target_events = sorted_events[split_idx:]

            profile = EntityProfile(entity_id=entity_id)
            for be in baseline_events:
                profile.update(be)

        # Evaluate target events
        all_reasons: List[str] = []
        max_score: float = 0.0
        event_breakdowns: List[Dict[str, Any]] = []

        for te in target_events:
            score, reasons, breakdown = self.evaluate_single_event(te, profile)
            if score > max_score:
                max_score = score
            for r in reasons:
                if r not in all_reasons:
                    all_reasons.append(r)
            event_breakdowns.append({
                "event_id": te.event_id,
                "score": score,
                "breakdown": breakdown
            })

        # Ensure score within 0.0 - 100.0 bounds
        final_score = float(min(100.0, max(0.0, max_score)))

        # Determine behavior status according to documented assumptions
        if final_score >= self.config.high_risk_threshold:
            status = BehaviorStatus.HIGH_RISK
        elif final_score >= self.config.suspicious_threshold:
            status = BehaviorStatus.SUSPICIOUS
        else:
            status = BehaviorStatus.NORMAL

        if not all_reasons:
            all_reasons = ["Behavior fully conforms to established baseline profile."]

        return EntityBehaviorResult(
            entity_id=entity_id,
            deviation_score=round(final_score, 2),
            behavior_status=status,
            reasons=all_reasons,
            evaluated_events_count=len(target_events),
            baseline_events_count=profile.total_events,
            details={
                "profile": profile.to_dict(),
                "event_evaluations": event_breakdowns,
                "thresholds": {
                    "suspicious": self.config.suspicious_threshold,
                    "high_risk": self.config.high_risk_threshold
                }
            }
        )
