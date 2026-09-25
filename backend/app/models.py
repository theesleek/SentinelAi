from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
import uuid
from pydantic import BaseModel, ConfigDict, Field, field_validator


class SeverityLevel(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventStatus(str, Enum):
    NEW = "NEW"
    PENDING = "PENDING"
    PROCESSED = "PROCESSED"
    FLAGGED = "FLAGGED"
    RESOLVED = "RESOLVED"


def default_timestamp() -> datetime:
    return datetime.now(timezone.utc)


class CanonicalEvent(BaseModel):
    """
    Unified internal event model for SentinelAI X.
    Normalizes heterogeneous telemetry (cybersecurity logs, financial/UPI
    transactions, network events, and user behavior).
    """
    model_config = ConfigDict(
        populate_by_name=True,
        from_attributes=True
    )

    event_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for the event"
    )
    timestamp: datetime = Field(
        default_factory=default_timestamp,
        description="Standardized UTC event timestamp"
    )
    source: str = Field(
        ...,
        min_length=1,
        description="Origin data source (e.g. auth_logs, network, upi, transaction, csv_upload)"
    )
    event_type: str = Field(
        ...,
        min_length=1,
        description="Category of the event (e.g. login, payment, transfer, port_scan, access)"
    )
    user_id: Optional[str] = Field(default=None, description="Associated user identifier")
    account_id: Optional[str] = Field(default=None, description="Associated account / wallet / UPI ID")
    device_id: Optional[str] = Field(default=None, description="Device, endpoint, or host identifier")
    ip_address: Optional[str] = Field(default=None, description="Associated IP address")
    location: Optional[str] = Field(default=None, description="Geographic location, city, or country")
    amount: Optional[float] = Field(default=None, description="Financial transaction amount if applicable")
    action: Optional[str] = Field(default=None, description="Action taken or status (e.g. ALLOW, BLOCK, SUCCESS, FAIL)")
    risk_score: Optional[float] = Field(
        default=0.0,
        ge=0.0,
        le=100.0,
        description="Calculated or initial risk score between 0.0 and 100.0"
    )
    severity: SeverityLevel = Field(
        default=SeverityLevel.INFO,
        description="Severity classification (INFO, LOW, MEDIUM, HIGH, CRITICAL)"
    )
    status: EventStatus = Field(
        default=EventStatus.NEW,
        description="Processing status of the event"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Source-specific unmapped raw attributes"
    )

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, v: Any) -> SeverityLevel:
        if isinstance(v, SeverityLevel):
            return v
        if isinstance(v, str):
            v_upper = v.strip().upper()
            if v_upper in SeverityLevel.__members__:
                return SeverityLevel(v_upper)
        return SeverityLevel.INFO

    @field_validator("status", mode="before")
    @classmethod
    def normalize_status(cls, v: Any) -> EventStatus:
        if isinstance(v, EventStatus):
            return v
        if isinstance(v, str):
            v_upper = v.strip().upper()
            if v_upper in EventStatus.__members__:
                return EventStatus(v_upper)
        return EventStatus.NEW

    @field_validator("risk_score", mode="before")
    @classmethod
    def parse_risk_score(cls, v: Any) -> float:
        if v is None or v == "":
            return 0.0
        try:
            val = float(v)
            if val < 0.0:
                return 0.0
            if val > 100.0:
                return 100.0
            return val
        except (ValueError, TypeError):
            return 0.0


class IngestResponse(BaseModel):
    """API response model for POST /ingest."""
    status: str
    message: str
    filename: str
    total_records: int
    ingested_count: int
    failed_count: int
    errors: List[str] = []
    sample_events: List[CanonicalEvent] = []


class HealthResponse(BaseModel):
    """API response model for GET /health."""
    status: str
    version: str
    service: str
    timestamp: datetime
    database: Dict[str, Any]


class DetectionResult(BaseModel):
    """
    Standard detection output structure for SentinelAI X detection models.
    """
    model_config = ConfigDict(
        populate_by_name=True,
        from_attributes=True
    )

    event_id: str = Field(description="Unique identifier of the evaluated event")
    anomaly_score: float = Field(
        ge=0.0,
        le=100.0,
        description="Anomaly / outlier score normalized between 0.0 and 100.0 (higher = more anomalous)"
    )
    classification: str = Field(
        description="Classification label, e.g. ANOMALOUS, NORMAL, THREAT, or BENIGN"
    )
    confidence: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Model confidence level between 0.0 and 1.0 where applicable"
    )
    model_name: str = Field(description="Identifier or name of the model that evaluated the event")
    timestamp: Optional[datetime] = Field(default=None, description="Timestamp of the event evaluated")
    details: Dict[str, Any] = Field(
        default_factory=dict,
        description="Optional diagnostic features or reason explanations"
    )


class DetectRequest(BaseModel):
    """API request model for POST /detect."""
    event_ids: Optional[List[str]] = Field(
        default=None,
        description="Specific list of event IDs to run detection on. If omitted, evaluates stored events up to limit."
    )
    limit: int = Field(
        default=100,
        ge=1,
        le=1000,
        description="Maximum number of stored events to evaluate if event_ids is not provided."
    )
    model_name: Optional[str] = Field(
        default=None,
        description="Optional model identifier to use. Defaults to active baseline anomaly detector."
    )
    update_status: bool = Field(
        default=False,
        description="Whether to automatically update status to FLAGGED in SQLite for anomalous events."
    )


class DetectResponse(BaseModel):
    """API response model for POST /detect."""
    status: str
    model_name: str
    total_evaluated: int
    anomalies_detected: int
    results: List[DetectionResult]


class BehaviorStatus(str, Enum):
    NORMAL = "NORMAL"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH_RISK = "HIGH_RISK"


class EntityBehaviorResult(BaseModel):
    """
    Standard output structure for behavioral analysis of an entity.
    """
    model_config = ConfigDict(
        populate_by_name=True,
        from_attributes=True
    )

    entity_id: str = Field(description="Identifier of the entity (user or account)")
    deviation_score: float = Field(
        ge=0.0,
        le=100.0,
        description="Calculated behavioral deviation score between 0.0 and 100.0"
    )
    behavior_status: BehaviorStatus = Field(
        description="Behavioral assessment: NORMAL, SUSPICIOUS, or HIGH_RISK"
    )
    reasons: List[str] = Field(
        default_factory=list,
        description="List of specific behavioral deviation factors and triggers"
    )
    evaluated_events_count: int = Field(
        default=0,
        description="Number of recent events evaluated for this entity"
    )
    baseline_events_count: int = Field(
        default=0,
        description="Number of historical events establishing the baseline profile"
    )
    details: Dict[str, Any] = Field(
        default_factory=dict,
        description="Detailed feature breakdowns and profile statistics"
    )


class BehaviorAnalysisRequest(BaseModel):
    """Request schema for POST /behavior/analyze."""
    entity_id: Optional[str] = Field(
        default=None,
        description="Specific user or account ID to analyze. If omitted, analyzes all known entities."
    )
    limit: int = Field(
        default=100,
        ge=1,
        le=1000,
        description="Maximum number of recent events to analyze per entity."
    )
    baseline_window: Optional[int] = Field(
        default=None,
        ge=1,
        description="Number of historical events to consider for baseline profile calculation. None uses all available."
    )


class BehaviorAnalysisResponse(BaseModel):
    """Response schema for POST /behavior/analyze."""
    status: str
    total_entities_analyzed: int
    high_risk_entities: int
    suspicious_entities: int
    results: List[EntityBehaviorResult]




# ──────────────────────────────────────────────────────────────────────────────
# Phase 4 — Risk Engine Models
# ──────────────────────────────────────────────────────────────────────────────

class RiskLevel(str, Enum):
    """
    Four-band severity classification produced by the Risk Engine.

    Thresholds are heuristic defaults defined in RiskFusionConfig and are
    NOT statistically calibrated unless explicitly documented otherwise.

    Default bands using 25-point intervals:
        LOW      - risk_score in [0, 25)
        MEDIUM   - risk_score in [25, 50)
        HIGH     - risk_score in [50, 75)
        CRITICAL - risk_score in [75, 100]
    """
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ContributingScores(BaseModel):
    """
    Breakdown of individual component scores and their weighted contributions.
    Preserves distinct identities of anomaly_score, deviation_score, risk_score.
    """
    model_config = ConfigDict(populate_by_name=True, from_attributes=True)

    anomaly_score: float = Field(ge=0.0, le=100.0,
        description="Effective ML anomaly score used in the fusion (0-100). May be a fallback.")
    deviation_score: float = Field(ge=0.0, le=100.0,
        description="Effective behavioral deviation score used in the fusion (0-100). May be a fallback.")
    detection_weight: float = Field(ge=0.0, le=1.0,
        description="Configured weight applied to the anomaly_score.")
    behavioral_weight: float = Field(ge=0.0, le=1.0,
        description="Configured weight applied to the deviation_score.")
    anomaly_contribution: float = Field(
        description="anomaly_score x detection_weight (additive component of risk_score).")
    deviation_contribution: float = Field(
        description="deviation_score x behavioral_weight (additive component of risk_score).")
    detection_score_was_missing: bool = Field(default=False,
        description="True when no detection result was available and a fallback was used.")
    behavioral_score_was_missing: bool = Field(default=False,
        description="True when no behavioral result was available and a fallback was used.")


class RiskAssessment(BaseModel):
    """
    Complete risk assessment output for a single event (Phase 4).

    NOTE: risk_score is a heuristic weighted combination and is NOT a
    calibrated probability estimate.
    """
    model_config = ConfigDict(populate_by_name=True, from_attributes=True)

    event_id: str = Field(description="Identifier of the assessed event.")
    risk_score: float = Field(ge=0.0, le=100.0,
        description="Fused composite risk score (0-100). Higher = higher assessed risk. NOT a calibrated probability.")
    severity: RiskLevel = Field(
        description="Severity band derived from risk_score using configured thresholds.")
    risk_factors: List[str] = Field(default_factory=list,
        description="Human-readable list of factors contributing to the risk score.")
    contributing_scores: ContributingScores = Field(
        description="Breakdown of component scores and their weighted contributions.")
    explanation: str = Field(
        description="Plain-language explanation of how the risk_score was computed.")
    detection_classification: Optional[str] = Field(default=None,
        description="Classification label from the detection model (e.g. ANOMALOUS, NORMAL).")
    behavior_status: Optional[str] = Field(default=None,
        description="Behavioral status string (NORMAL, SUSPICIOUS, HIGH_RISK).")


class RiskRequest(BaseModel):
    """Request schema for POST /risk/assess."""
    event_ids: List[str] = Field(
        description="One or more event IDs to assess. Must be stored in the database.")


class RiskResponse(BaseModel):
    """Response schema for risk assessment endpoints."""
    status: str = Field(description="Operation status.")
    total_assessed: int = Field(description="Total number of events assessed.")
    critical_count: int = Field(description="Events classified as CRITICAL.")
    high_count: int = Field(description="Events classified as HIGH.")
    medium_count: int = Field(description="Events classified as MEDIUM.")
    low_count: int = Field(description="Events classified as LOW.")
    results: List[RiskAssessment] = Field(description="Per-event risk assessments.")


# ──────────────────────────────────────────────────────────────────────────────
# Phase 5 — Attack Graph Models
# ──────────────────────────────────────────────────────────────────────────────

class GraphUpdateRequest(BaseModel):
    """Request schema for POST /graph/update."""
    rebuild: bool = Field(
        default=False,
        description=(
            "If True, clears the current in-memory graph and rebuilds it "
            "from all events stored in SQLite. "
            "If False, processes only the event_ids listed below (or the most "
            "recent stored events up to 'limit' if event_ids is omitted)."
        ),
    )
    event_ids: Optional[List[str]] = Field(
        default=None,
        description="Specific event IDs to process into the graph. Ignored when rebuild=True.",
    )
    limit: int = Field(
        default=500,
        ge=1,
        le=10000,
        description="Maximum number of stored events to process when event_ids is omitted.",
    )


class GraphUpdateResponse(BaseModel):
    """Response schema for POST /graph/update."""
    status: str
    events_processed: int
    nodes_touched: int
    edges_touched: int
    graph_summary: Dict[str, Any]


class GraphEntityResponse(BaseModel):
    """Response schema for GET /graph/entity/{entity_id}."""
    entity_id: str
    found: bool
    entity_type: Optional[str] = None
    risk_score: float = 0.0
    severity: Optional[str] = None
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    event_ids: List[str] = Field(default_factory=list)
    event_count: int = 0
    neighbors: List[str] = Field(default_factory=list)
    properties: Dict[str, Any] = Field(default_factory=dict)


class GraphNeighborhoodResponse(BaseModel):
    """Response schema for GET /graph/neighborhood/{entity_id}."""
    entity_id: str
    found: bool
    entity_type: Optional[str] = None
    risk_score: float = 0.0
    severity: Optional[str] = None
    neighbors: List[Dict[str, Any]] = Field(default_factory=list)
    edges: List[Dict[str, Any]] = Field(default_factory=list)
    node_count: int = 0
    edge_count: int = 0


class GraphPathResponse(BaseModel):
    """Response schema for GET /graph/path."""
    source_id: str
    target_id: str
    path_found: bool
    path: List[str] = Field(default_factory=list)
    length: int = 0
    all_paths_count: int = 0
    suspicious_paths: List[Dict[str, Any]] = Field(default_factory=list)
    risk_threshold_used: float = 50.0
    disclaimer: str = ""


class GraphCentralityResponse(BaseModel):
    """Response schema for GET /graph/centrality/{entity_id}."""
    entity_id: str
    found: bool
    entity_type: Optional[str] = None
    degree_centrality: float = 0.0
    betweenness_centrality: float = 0.0
    graph_node_count: int = 0
    disclaimer: str = ""


class GraphSummaryResponse(BaseModel):
    """Response schema for GET /graph/summary."""
    status: str
    node_count: int
    edge_count: int
    entity_type_counts: Dict[str, int] = Field(default_factory=dict)
    relationship_type_counts: Dict[str, int] = Field(default_factory=dict)
    is_connected: bool = False


# --- Phase 6: Explainability ---
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

class FeatureContribution(BaseModel):
    feature_name: str
    feature_value: float
    contribution: float

class ExplainRequest(BaseModel):
    event_id: str
    model_name: Optional[str] = None

class ExplainResponse(BaseModel):
    status: str
    message: Optional[str] = None
    event_id: str
    model_name: str
    prediction: str
    prediction_score: float
    features: Dict[str, float] = Field(default_factory=dict)
    feature_contributions: List[FeatureContribution] = Field(default_factory=list)
    top_positive_factors: List[FeatureContribution] = Field(default_factory=list)
    top_negative_factors: List[FeatureContribution] = Field(default_factory=list)
    explanation_summary: str = ""
    disclaimer: str = (
        "Explanation is based on SHAP feature contributions to the specific model's output. "
        "It indicates correlation and model sensitivity, NOT definitive real-world causality."
    )


# --- Phase 7: Alert Management ---
import json
from enum import Enum
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
from pydantic import BaseModel, Field

class AlertStatus(str, Enum):
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"

class Alert(BaseModel):
    alert_id: str
    title: str
    description: str
    severity: SeverityLevel
    risk_score: float
    status: AlertStatus = AlertStatus.NEW
    created_at: datetime
    updated_at: datetime
    primary_entity_id: str
    primary_entity_type: str
    related_event_ids: List[str] = Field(default_factory=list)
    detection_summary: Optional[str] = None
    behavioral_summary: Optional[str] = None
    risk_factors: List[str] = Field(default_factory=list)
    explanation_summary: Optional[str] = None

class CorrelateRequest(BaseModel):
    event_ids: Optional[List[str]] = None
    limit: int = 100

class AlertFilter(BaseModel):
    severity: Optional[str] = None
    status: Optional[str] = None
    entity_id: Optional[str] = None
    
class AlertStatusUpdateRequest(BaseModel):
    status: AlertStatus

class AlertResponse(BaseModel):
    status: str
    alert: Optional[Alert] = None
    message: Optional[str] = None

class AlertListResponse(BaseModel):
    status: str
    alerts: List[Alert]
    total_count: int

class AlertStatsResponse(BaseModel):
    status: str
    total_alerts: int
    by_severity: Dict[str, int]
    by_status: Dict[str, int]


# --- Phase 8: Copilot ---
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class CopilotQueryRequest(BaseModel):
    query: str

class CopilotResponse(BaseModel):
    status: str
    answer: str
    confidence: str = "HIGH"
    context_status: Optional[str] = None
    sources: List[str] = Field(default_factory=list)
    relevant_alert_ids: List[str] = Field(default_factory=list)
    relevant_event_ids: List[str] = Field(default_factory=list)
    relevant_entity_ids: List[str] = Field(default_factory=list)
    relevant_graph_paths: List[Dict[str, Any]] = Field(default_factory=list)
    explanation_factors: List[str] = Field(default_factory=list)
    recommendations: List[str] = Field(default_factory=list)
    error_message: Optional[str] = None


# --- Phase 9: Response Engine ---
from enum import Enum
from typing import List, Optional
from pydantic import BaseModel, Field
from datetime import datetime, timezone
import uuid

class ActionType(str, Enum):
    BLOCK_IP = "BLOCK_IP"
    DISABLE_ACCOUNT = "DISABLE_ACCOUNT"
    ISOLATE_DEVICE = "ISOLATE_DEVICE"
    TERMINATE_SESSION = "TERMINATE_SESSION"
    REQUIRE_REAUTHENTICATION = "REQUIRE_REAUTHENTICATION"
    ESCALATE_ALERT = "ESCALATE_ALERT"

class ActionStatus(str, Enum):
    RECOMMENDED = "RECOMMENDED"
    APPROVED = "APPROVED"
    SIMULATED = "SIMULATED"
    REJECTED = "REJECTED"

class ResponseAction(BaseModel):
    action_id: str = Field(default_factory=lambda: f"ACT-{uuid.uuid4().hex[:8].upper()}")
    alert_id: str
    action_type: ActionType
    target_entity: str
    reason: str
    risk_score: float
    severity: str
    status: ActionStatus = ActionStatus.RECOMMENDED
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    simulated: bool = True
    requires_approval: bool = True

class AuditLogEntry(BaseModel):
    log_id: str = Field(default_factory=lambda: f"LOG-{uuid.uuid4().hex[:8].upper()}")
    action_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    prev_status: Optional[ActionStatus]
    new_status: ActionStatus
    reason: str

class ResponseStatusUpdateRequest(BaseModel):
    status: ActionStatus
    reason: str = "Status updated via API"

class ResponseActionDetail(BaseModel):
    action: ResponseAction
    audit_trail: List[AuditLogEntry]


# --- Phase 10: Automated Reports ---
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from datetime import datetime, timezone
import uuid

class TimelineEvent(BaseModel):
    timestamp: datetime
    event_type: str
    description: str

class IncidentReport(BaseModel):
    report_id: str = Field(default_factory=lambda: f"REP-{uuid.uuid4().hex[:8].upper()}")
    alert_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    title: str
    executive_summary: str
    severity: str
    risk_score: float
    primary_entity: str
    related_event_ids: List[str]
    timeline: List[TimelineEvent]
    detection_findings: List[str]
    behavioral_findings: List[str]
    risk_analysis: List[str]
    attack_graph_findings: List[str]
    explainability_findings: List[str]
    response_actions: List[Dict[str, Any]]
    limitations: List[str]
    filepath: Optional[str] = None
