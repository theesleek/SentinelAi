"""
Risk Fusion calculator for SentinelAI X — Phase 4.

This module is intentionally STATELESS: RiskFusion does not query the database
or call other services.  It accepts numeric scores (already computed by the
Detection and Behavioral services) and produces a RiskAssessment.

Fusion formula (transparent weighted sum):
    risk_score = clip(
        anomaly_score * detection_weight
        + deviation_score * behavioral_weight,
        0.0, 100.0
    )

Distinct score identities are preserved in every output:
    • anomaly_score   — raw detection model output (0-100)
    • deviation_score — raw behavioral deviation output (0-100)
    • risk_score      — fused composite score (0-100)
"""

from typing import List, Optional

from backend.app.models import RiskAssessment, RiskLevel, ContributingScores
from backend.ml.risk.config import RiskFusionConfig, DEFAULT_RISK_CONFIG


class RiskFusion:
    """
    Transparent weighted-sum risk score calculator.

    No machine learning is involved in this class.  All fusion logic is
    deterministic and fully explained in the returned RiskAssessment.
    """

    def __init__(self, config: Optional[RiskFusionConfig] = None) -> None:
        self.config: RiskFusionConfig = config or DEFAULT_RISK_CONFIG

    # ──────────────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────────────

    def fuse(
        self,
        event_id: str,
        anomaly_score: Optional[float] = None,
        deviation_score: Optional[float] = None,
        detection_classification: Optional[str] = None,
        behavior_status: Optional[str] = None,
        detection_reasons: Optional[List[str]] = None,
        behavioral_reasons: Optional[List[str]] = None,
        risk_factors_extra: Optional[List[str]] = None,
    ) -> RiskAssessment:
        """
        Compute a fused RiskAssessment for a single event/entity pair.

        Parameters
        ----------
        event_id:
            Identifier of the event being assessed.
        anomaly_score:
            ML anomaly score in [0, 100] from the detection service.
            If None, config.missing_detection_fallback is used.
        deviation_score:
            Behavioral deviation score in [0, 100] from behavioral service.
            If None, config.missing_behavioral_fallback is used.
        detection_classification:
            Optional classification label from the detection model
            (e.g. ANOMALOUS, NORMAL, THREAT).
        behavior_status:
            Optional behavioral status string (NORMAL, SUSPICIOUS, HIGH_RISK).
        detection_reasons:
            Optional list of diagnostic notes from the detection model.
        behavioral_reasons:
            Optional list of deviation factors from the behavioral analyzer.

        Returns
        -------
        RiskAssessment
        """
        risk_factors: List[str] = []

        # ── Resolve effective anomaly score ───────────────────────────────────
        if anomaly_score is None:
            effective_anomaly = self.config.missing_detection_fallback
            risk_factors.append(
                f"Detection score not available — substituted fallback value "
                f"({self.config.missing_detection_fallback:.1f}) as defined in "
                f"RiskFusionConfig.missing_detection_fallback. "
                f"This does NOT indicate the event is safe."
            )
        else:
            effective_anomaly = _clip(anomaly_score)

        # ── Resolve effective deviation score ─────────────────────────────────
        if deviation_score is None:
            effective_deviation = self.config.missing_behavioral_fallback
            risk_factors.append(
                f"Behavioral score not available — substituted fallback value "
                f"({self.config.missing_behavioral_fallback:.1f}) as defined in "
                f"RiskFusionConfig.missing_behavioral_fallback."
            )
        else:
            effective_deviation = _clip(deviation_score)

        # ── Weighted fusion ───────────────────────────────────────────────────
        raw_score = (
            effective_anomaly * self.config.detection_weight
            + effective_deviation * self.config.behavioral_weight
        )
        risk_score = _clip(raw_score)

        # ── Severity classification ───────────────────────────────────────────
        severity = self._classify_severity(risk_score)

        # ── Risk factor collection ────────────────────────────────────────────
        risk_factors += self._generate_risk_factors(
            effective_anomaly=effective_anomaly,
            effective_deviation=effective_deviation,
            detection_classification=detection_classification,
            behavior_status=behavior_status,
            detection_reasons=detection_reasons,
            behavioral_reasons=behavioral_reasons,
        )

        if risk_factors_extra:
            risk_factors.extend(risk_factors_extra)

        # ── Explanation string ────────────────────────────────────────────────
        explanation = self._build_explanation(
            risk_score=risk_score,
            severity=severity,
            effective_anomaly=effective_anomaly,
            effective_deviation=effective_deviation,
            anomaly_score=anomaly_score,
            deviation_score=deviation_score,
        )

        contributing = ContributingScores(
            anomaly_score=effective_anomaly,
            deviation_score=effective_deviation,
            detection_weight=self.config.detection_weight,
            behavioral_weight=self.config.behavioral_weight,
            anomaly_contribution=round(effective_anomaly * self.config.detection_weight, 4),
            deviation_contribution=round(effective_deviation * self.config.behavioral_weight, 4),
            detection_score_was_missing=anomaly_score is None,
            behavioral_score_was_missing=deviation_score is None,
        )

        return RiskAssessment(
            event_id=event_id,
            risk_score=round(risk_score, 4),
            severity=severity,
            risk_factors=risk_factors,
            contributing_scores=contributing,
            explanation=explanation,
            detection_classification=detection_classification,
            behavior_status=behavior_status,
        )

    # ──────────────────────────────────────────────────────────────────────────
    # Private helpers
    # ──────────────────────────────────────────────────────────────────────────

    def _classify_severity(self, risk_score: float) -> RiskLevel:
        """Maps a 0-100 risk score to a RiskLevel band using configured thresholds."""
        if risk_score < self.config.low_threshold:
            return RiskLevel.LOW
        if risk_score < self.config.medium_threshold:
            return RiskLevel.MEDIUM
        if risk_score < self.config.high_threshold:
            return RiskLevel.HIGH
        return RiskLevel.CRITICAL

    def _generate_risk_factors(
        self,
        effective_anomaly: float,
        effective_deviation: float,
        detection_classification: Optional[str],
        behavior_status: Optional[str],
        detection_reasons: Optional[List[str]],
        behavioral_reasons: Optional[List[str]],
    ) -> List[str]:
        """Assembles a human-readable list of contributing risk factors."""
        factors: List[str] = []

        # Score-level factors
        if effective_anomaly >= 70.0:
            factors.append(
                f"High ML anomaly score ({effective_anomaly:.1f}/100) — "
                "event is a significant outlier relative to the training distribution."
            )
        elif effective_anomaly >= 40.0:
            factors.append(
                f"Moderate ML anomaly score ({effective_anomaly:.1f}/100)."
            )

        if effective_deviation >= 70.0:
            factors.append(
                f"High behavioral deviation ({effective_deviation:.1f}/100) — "
                "entity activity significantly deviates from its established baseline."
            )
        elif effective_deviation >= 30.0:
            factors.append(
                f"Moderate behavioral deviation ({effective_deviation:.1f}/100)."
            )

        # Classification-level factors
        if detection_classification and detection_classification.upper() in (
            "ANOMALOUS", "THREAT", "FRAUD"
        ):
            factors.append(
                f"Detection model classified this event as '{detection_classification}'."
            )

        if behavior_status and behavior_status.upper() in ("SUSPICIOUS", "HIGH_RISK"):
            factors.append(
                f"Behavioral analysis status: {behavior_status}."
            )

        # Pass-through behavioral reasons (trimmed to top 5 to keep output terse)
        if behavioral_reasons:
            for r in behavioral_reasons[:5]:
                factors.append(f"Behavioral signal — {r}")

        # Pass-through detection reasons
        if detection_reasons:
            for r in detection_reasons[:3]:
                factors.append(f"Detection signal — {r}")

        return factors

    def _build_explanation(
        self,
        risk_score: float,
        severity: RiskLevel,
        effective_anomaly: float,
        effective_deviation: float,
        anomaly_score: Optional[float],
        deviation_score: Optional[float],
    ) -> str:
        """Returns a compact, human-readable explanation of the risk calculation."""
        detection_note = (
            f"{effective_anomaly:.1f} (fallback)"
            if anomaly_score is None
            else f"{effective_anomaly:.1f}"
        )
        behavioral_note = (
            f"{effective_deviation:.1f} (fallback)"
            if deviation_score is None
            else f"{effective_deviation:.1f}"
        )

        return (
            f"Risk score {risk_score:.1f}/100 ({severity.value}) computed using a "
            f"transparent weighted sum: "
            f"anomaly_score {detection_note} × {self.config.detection_weight:.2f} + "
            f"deviation_score {behavioral_note} × {self.config.behavioral_weight:.2f} = "
            f"{risk_score:.1f}. "
            f"Severity thresholds (heuristic, not statistically calibrated): "
            f"LOW < {self.config.low_threshold}, "
            f"MEDIUM < {self.config.medium_threshold}, "
            f"HIGH < {self.config.high_threshold}, "
            f"CRITICAL ≥ {self.config.high_threshold}."
        )


# ──────────────────────────────────────────────────────────────────────────────
# Module-level utility
# ──────────────────────────────────────────────────────────────────────────────

def _clip(value: float) -> float:
    """Clips a float to [0.0, 100.0]."""
    return min(100.0, max(0.0, float(value)))
