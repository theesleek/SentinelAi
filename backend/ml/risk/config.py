"""
Risk Engine configuration for SentinelAI X — Phase 4.

ASSUMPTIONS AND DESIGN NOTES
─────────────────────────────
All weights and thresholds below are initial HEURISTIC defaults chosen for
interpretability. They have NOT been statistically calibrated against a
labelled ground-truth dataset. They should be treated as reasonable
starting points to be tuned with domain-labelled data once available.

FUSION FORMULA
──────────────
risk_score = clip(
    (anomaly_score * detection_weight) + (deviation_score * behavioral_weight),
    0.0, 100.0
)

If a component score is missing (service returned None or the component
did not run), a configurable fallback value is substituted AND a risk
factor note is recorded in the output explaining the substitution.

SEVERITY THRESHOLDS
────────────────────
These thresholds divide the 0-100 risk score range into four bands:

    [0, low_threshold)       → LOW
    [low_threshold, medium_threshold)   → MEDIUM
    [medium_threshold, high_threshold)  → HIGH
    [high_threshold, 100]    → CRITICAL

Default values:  25 / 50 / 75  (equal 25-point bands across 0-100).
"""

from pydantic import BaseModel, Field, model_validator, ConfigDict


class RiskFusionConfig(BaseModel):
    """
    Configurable parameters for the Risk Engine fusion layer.

    Weights must sum to 1.0.  Thresholds must satisfy:
        0 <= low_threshold < medium_threshold < high_threshold <= 100
    """
    model_config = ConfigDict(populate_by_name=True)

    # ── Fusion weights ────────────────────────────────────────────────────────
    detection_weight: float = Field(
        default=0.6,
        ge=0.0,
        le=1.0,
        description=(
            "Fraction of the risk score contributed by the ML anomaly detection "
            "score (0.0-100.0).  Heuristic default: 0.6 (60%). Not calibrated."
        ),
    )
    behavioral_weight: float = Field(
        default=0.4,
        ge=0.0,
        le=1.0,
        description=(
            "Fraction of the risk score contributed by the behavioral deviation "
            "score (0.0-100.0).  Heuristic default: 0.4 (40%). Not calibrated."
        ),
    )

    # ── Missing-score fallbacks ───────────────────────────────────────────────
    missing_detection_fallback: float = Field(
        default=0.0,
        ge=0.0,
        le=100.0,
        description=(
            "Score substituted when no detection result is available for an event. "
            "Defaulting to 0.0 means missing detection does not inflate risk. "
            "This is a conservative assumption — adjust if your threat model requires "
            "treating unknown events as suspicious."
        ),
    )
    missing_behavioral_fallback: float = Field(
        default=0.0,
        ge=0.0,
        le=100.0,
        description=(
            "Score substituted when no behavioral profile/deviation result is "
            "available for an entity.  Same conservative default as detection."
        ),
    )

    # ── Severity thresholds ───────────────────────────────────────────────────
    low_threshold: float = Field(
        default=25.0,
        ge=0.0,
        le=100.0,
        description="Maximum risk score (exclusive) classified as LOW severity.",
    )
    medium_threshold: float = Field(
        default=50.0,
        ge=0.0,
        le=100.0,
        description="Maximum risk score (exclusive) classified as MEDIUM severity.",
    )
    high_threshold: float = Field(
        default=75.0,
        ge=0.0,
        le=100.0,
        description=(
            "Maximum risk score (exclusive) classified as HIGH severity. "
            "Scores at or above this value are classified as CRITICAL."
        ),
    )

    @model_validator(mode="after")
    def _validate_weights_and_thresholds(self) -> "RiskFusionConfig":
        total = round(self.detection_weight + self.behavioral_weight, 10)
        if abs(total - 1.0) > 1e-6:
            raise ValueError(
                f"detection_weight ({self.detection_weight}) + "
                f"behavioral_weight ({self.behavioral_weight}) must equal 1.0 "
                f"(got {total})."
            )
        if not (self.low_threshold < self.medium_threshold < self.high_threshold):
            raise ValueError(
                "Severity thresholds must satisfy: "
                "low_threshold < medium_threshold < high_threshold. "
                f"Got: {self.low_threshold} / {self.medium_threshold} / {self.high_threshold}."
            )
        return self


# Platform-wide default configuration instance.
# These weights are heuristic defaults — see module docstring for full caveats.
DEFAULT_RISK_CONFIG = RiskFusionConfig()
