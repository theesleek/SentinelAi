"""
Risk Engine package for SentinelAI X (Phase 4).

Fuses anomaly detection scores and behavioral deviation scores into a single
transparent, explainable risk assessment.

Public API:
    RiskFusionConfig         — documented weight and threshold configuration
    DEFAULT_RISK_CONFIG      — platform-default configuration instance
    RiskFusion               — stateless fusion calculator
    RiskService              — orchestrates detection + behavioral + fusion
    default_risk_service     — global singleton used by FastAPI routes
"""

from backend.ml.risk.config import RiskFusionConfig, DEFAULT_RISK_CONFIG
from backend.ml.risk.fusion import RiskFusion
from backend.ml.risk.service import RiskService, default_risk_service

__all__ = [
    "RiskFusionConfig",
    "DEFAULT_RISK_CONFIG",
    "RiskFusion",
    "RiskService",
    "default_risk_service",
]
