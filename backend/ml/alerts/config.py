from pydantic import BaseModel

class AlertConfig(BaseModel):
    # Events with risk_score >= this threshold are considered for alert correlation
    min_risk_to_alert: float = 75.0
    
    # Active correlation window in seconds (default: 1 hour)
    correlation_window_seconds: int = 3600

DEFAULT_ALERT_CONFIG = AlertConfig()
