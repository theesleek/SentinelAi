from typing import List
from pydantic import BaseModel, ConfigDict, Field


class BehavioralConfig(BaseModel):
    """
    Configurable parameters and assumptions for SentinelAI X Entity Behavioral Analytics (UEBA).

    Documented Assumptions & Rationale:
    1. Score Scale: Deviation scores are bounded in [0.0, 100.0].
    2. Status Thresholds:
       - 0.0 <= score < suspicious_threshold (default 30.0): Conforms to baseline (NORMAL).
       - suspicious_threshold <= score < high_risk_threshold (default 70.0): Noticeable anomalies (SUSPICIOUS).
       - score >= high_risk_threshold (default 70.0): Multiple severe deviations or critical anomalies (HIGH_RISK).
    3. Feature Weights:
       - Novel Device (20 pts): Attacker switching to compromised / unobserved device.
       - Novel IP (15 pts): Remote / unexpected connection source.
       - Novel Location (20 pts): Geo-hopping, cross-country travel anomaly.
       - Unusual Time of Activity (15 pts): Activity outside established typical hours (e.g. 02:00 AM off-hours).
       - Transaction Amount Anomaly (up to 25 pts): Amount exceeding baseline mean by > 2.5 standard deviations or 1.5x max.
       - Frequency Burst / Rapid Velocity (15 pts): Bursts of requests within short time window (< 120s).
       - Failed Actions (10 pts): Authentication failure or transaction rejection.
    4. Minimum Profile History:
       - min_baseline_events (default 2): Minimum prior events needed to construct a reliable baseline.
    """
    model_config = ConfigDict(
        populate_by_name=True,
        from_attributes=True
    )

    # Classification Thresholds
    suspicious_threshold: float = Field(
        default=30.0,
        ge=0.0,
        le=100.0,
        description="Minimum score to classify behavior as SUSPICIOUS."
    )
    high_risk_threshold: float = Field(
        default=70.0,
        ge=0.0,
        le=100.0,
        description="Minimum score to classify behavior as HIGH_RISK."
    )

    # Feature Deviation Weights (Sum bounded to 100.0 for interpretability)
    weight_new_device: float = Field(
        default=20.0,
        ge=0.0,
        le=50.0,
        description="Score penalty for an event originating from a novel/unobserved device."
    )
    weight_new_ip: float = Field(
        default=15.0,
        ge=0.0,
        le=50.0,
        description="Score penalty for connection from an unobserved IP address."
    )
    weight_new_location: float = Field(
        default=20.0,
        ge=0.0,
        le=50.0,
        description="Score penalty for activity originating from a novel geographic location."
    )
    weight_unusual_time: float = Field(
        default=15.0,
        ge=0.0,
        le=50.0,
        description="Score penalty for activity occurring outside the entity's typical hours."
    )
    weight_amount_spike: float = Field(
        default=25.0,
        ge=0.0,
        le=50.0,
        description="Maximum score penalty for significant transaction amount deviation."
    )
    weight_burst_velocity: float = Field(
        default=15.0,
        ge=0.0,
        le=50.0,
        description="Score penalty for abnormal burst frequency or rapid successive actions."
    )
    weight_failed_action: float = Field(
        default=10.0,
        ge=0.0,
        le=50.0,
        description="Score penalty for failed action or rejected transaction."
    )

    # Statistical Multipliers and Windows
    min_baseline_events: int = Field(
        default=2,
        ge=1,
        description="Minimum events required in historical profile to evaluate deviations."
    )
    amount_std_multiplier: float = Field(
        default=2.5,
        ge=1.0,
        description="Standard deviation multiplier (Z-score) to trigger amount spike penalty."
    )
    amount_max_multiplier: float = Field(
        default=1.5,
        ge=1.0,
        description="Multiplier over historical maximum amount to trigger amount spike penalty."
    )
    burst_window_seconds: float = Field(
        default=120.0,
        ge=1.0,
        description="Time delta in seconds between events considered a rapid burst."
    )
    typical_hour_buffer: int = Field(
        default=1,
        ge=0,
        le=3,
        description="Hour buffer (+/- hours) around observed historical active hours considered normal."
    )


# Default global configuration instance
DEFAULT_BEHAVIORAL_CONFIG = BehavioralConfig()
