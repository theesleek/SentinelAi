from dotenv import load_dotenv
load_dotenv()
import logging
from datetime import datetime, timezone
from typing import List, Optional
from fastapi import FastAPI, File, HTTPException, Query, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from backend.app.database import check_db_health, count_events, get_all_events, init_db, save_events
from backend.app.ingestion import process_csv_content
from backend.app.models import (
    BehaviorAnalysisRequest,
    BehaviorAnalysisResponse,
    CanonicalEvent,
    DetectRequest,
    DetectResponse,
    DetectionResult,
    EntityBehaviorResult,
    GraphCentralityResponse,
    GraphEntityResponse,
    GraphNeighborhoodResponse,
    GraphPathResponse,
    GraphSummaryResponse,
    GraphUpdateRequest,
    GraphUpdateResponse,
    HealthResponse,
    IngestResponse,
    RiskRequest,
    RiskResponse,
)
from backend.ml.behavioral import default_behavioral_service
from backend.ml.service import default_detection_service
from backend.ml.risk import default_risk_service
from backend.ml.graph import default_graph_service



from contextlib import asynccontextmanager

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s"
)
logger = logging.getLogger("sentinelai-x")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initializes system resources such as the SQLite database schema on startup."""
    logger.info("Initializing SentinelAI X platform database...")
    init_db()
    logger.info("SentinelAI X database initialized successfully.")
    yield


app = FastAPI(
    title="SentinelAI X - Unified Threat, Fraud & Intelligence Platform",
    description="Unified API for ingesting, detecting, correlating, and analyzing cybersecurity and financial fraud telemetry.",
    version="0.1.0",
    lifespan=lifespan
)

# Enable CORS for frontend integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health_check():
    """
    Returns platform health status, version, and SQLite database connectivity.
    """
    db_status = check_db_health()
    overall_status = "healthy" if db_status.get("connected") else "degraded"

    return HealthResponse(
        status=overall_status,
        version="0.1.0",
        service="SentinelAI X Core Engine",
        timestamp=datetime.now(timezone.utc),
        database=db_status
    )


@app.post("/ingest", response_model=IngestResponse, status_code=status.HTTP_201_CREATED, tags=["Ingestion"])
async def ingest_csv(
    file: UploadFile = File(..., description="Raw CSV log or transaction dataset to ingest"),
    source: Optional[str] = Query(None, description="Optional override/default for the event source category")
):
    """
    Ingests raw heterogeneous CSV data (security logs, financial/UPI transactions),
    normalizes records into CanonicalEvent objects, and persists them into SQLite.
    """
    filename = file.filename or "unknown.csv"

    # Validate file extension
    if not filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid file format: '{filename}'. Only CSV files (.csv) are supported."
        )

    try:
        content_bytes = await file.read()
    except Exception as read_err:
        logger.error(f"Error reading uploaded file '{filename}': {read_err}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to read file payload: {str(read_err)}"
        )

    if not content_bytes or len(content_bytes.strip()) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded CSV file is completely empty."
        )

    # Decode file content (UTF-8 with fallback)
    try:
        content_str = content_bytes.decode("utf-8")
    except UnicodeDecodeError:
        try:
            content_str = content_bytes.decode("latin-1")
        except Exception as decode_err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unable to decode CSV text: {str(decode_err)}"
            )

    default_src = source.strip() if source and source.strip() else "csv_upload"

    try:
        events, errors = process_csv_content(content_str, default_source=default_src)
    except ValueError as ve:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(ve)
        )
    except Exception as parse_err:
        logger.error(f"Unexpected error parsing CSV: {parse_err}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Internal ingestion parsing error: {str(parse_err)}"
        )

    # Persist normalized events in SQLite
    ingested_count = 0
    if events:
        try:
            ingested_count = save_events(events)
        except Exception as db_err:
            logger.error(f"Database error while saving events: {db_err}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Database persistence failure: {str(db_err)}"
            )

    response_status = "success" if not errors else ("partial_success" if events else "failed")
    message = f"Successfully normalized and ingested {ingested_count} events from {filename}."

    return IngestResponse(
        status=response_status,
        message=message,
        filename=filename,
        total_records=len(events) + len(errors),
        ingested_count=ingested_count,
        failed_count=len(errors),
        errors=errors,
        sample_events=events[:3]
    )


@app.get("/events", response_model=List[CanonicalEvent], tags=["Events"])
def get_events(
    limit: int = Query(50, ge=1, le=1000, description="Max number of events to return"),
    offset: int = Query(0, ge=0, description="Offset for pagination")
):
    """
    Retrieves stored normalized CanonicalEvents from SQLite with pagination.
    """
    return get_all_events(limit=limit, offset=offset)


@app.post("/detect", response_model=DetectResponse, tags=["Detection"])
def run_detection(
    request: Optional[DetectRequest] = None
):
    """
    Runs threat and fraud detection on stored events.
    Supports baseline anomaly detection via Isolation Forest and extensible model selection.
    """
    req = request or DetectRequest()
    try:
        response = default_detection_service.detect_stored_events(
            limit=req.limit,
            event_ids=req.event_ids,
            model_name=req.model_name,
            update_status=req.update_status
        )
        return response
    except KeyError as ke:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(ke)
        )
    except Exception as exc:
        logger.error(f"Error during detection run: {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Detection execution failed: {str(exc)}"
        )


@app.get("/detect/models", tags=["Detection"])
def list_detection_models():
    """
    Lists metadata and operational status for all registered detection models.
    """
    return {
        "models": default_detection_service.list_models()
    }


@app.post("/behavior/analyze", response_model=BehaviorAnalysisResponse, tags=["Behavioral Analytics"])
def analyze_behavior(
    request: Optional[BehaviorAnalysisRequest] = None
):
    """
    Performs behavioral anomaly analysis against established baseline profiles for users and accounts.
    Calculates interpretable deviation scores and reasons based on documented behavioral assumptions.
    """
    req = request or BehaviorAnalysisRequest()
    try:
        if req.entity_id:
            res = default_behavioral_service.analyze_stored_entity(
                entity_id=req.entity_id,
                limit=req.limit,
                baseline_window=req.baseline_window
            )
            high_risk = 1 if res.behavior_status.value == "HIGH_RISK" else 0
            suspicious = 1 if res.behavior_status.value == "SUSPICIOUS" else 0
            return BehaviorAnalysisResponse(
                status="success",
                total_entities_analyzed=1 if res.evaluated_events_count > 0 else 0,
                high_risk_entities=high_risk,
                suspicious_entities=suspicious,
                results=[res] if res.evaluated_events_count > 0 else []
            )

        return default_behavioral_service.analyze_all_stored_entities(
            limit_per_entity=req.limit,
            baseline_window=req.baseline_window
        )
    except Exception as exc:
        logger.error(f"Error during behavioral analysis: {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Behavioral analysis execution failed: {str(exc)}"
        )


@app.get("/behavior/profiles", tags=["Behavioral Analytics"])
def list_behavioral_profiles():
    """
    Retrieves summary profiles of all known entities based on historical stored events.
    """
    profiles = default_behavioral_service.get_all_profiles()
    return {
        "status": "success",
        "total_profiles": len(profiles),
        "profiles": profiles
    }




@app.post("/risk/assess", response_model=RiskResponse, tags=["Risk Engine"])
def assess_risk(request: RiskRequest):
    """
    Computes a fused RiskAssessment for one or more stored events.

    For each event the Risk Engine:
      1. Runs ML anomaly detection to obtain an anomaly_score.
      2. Identifies the entity (user_id or account_id) and runs behavioral
         analysis to obtain a deviation_score.
      3. Fuses both scores using a transparent configurable weighted sum into
         a risk_score (0-100) with severity band (LOW/MEDIUM/HIGH/CRITICAL).

    The three scores remain distinct in the response:
        anomaly_score (detection), deviation_score (behavioral), risk_score (fused).

    NOTE: risk_score is a heuristic estimate, NOT a calibrated probability.
    """
    try:
        assessments = default_risk_service.assess_events_batch(
            event_ids=request.event_ids
        )
        return default_risk_service.build_risk_response(assessments)
    except Exception as exc:
        logger.error(f"Risk assessment failed: {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Risk assessment execution failed: {str(exc)}"
        )


@app.get("/risk/entity/{entity_id}", response_model=RiskResponse, tags=["Risk Engine"])
def assess_entity_risk(
    entity_id: str,
    limit: int = Query(100, ge=1, le=1000, description="Max recent events to assess per entity.")
):
    """
    Computes a RiskAssessment for every recent stored event belonging to an entity.

    Behavioral analysis is run once for the entity; detection is run per event.
    Returns a RiskResponse with per-event assessments and severity summary counts.
    """
    try:
        assessments = default_risk_service.assess_entity(
            entity_id=entity_id,
            limit=limit
        )
        if not assessments:
            return RiskResponse(
                status="success",
                total_assessed=0,
                critical_count=0,
                high_count=0,
                medium_count=0,
                low_count=0,
                results=[]
            )
        return default_risk_service.build_risk_response(assessments)
    except Exception as exc:
        logger.error(f"Entity risk assessment failed for entity {entity_id!r}: {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Entity risk assessment failed: {str(exc)}"
        )


# ──────────────────────────────────────────────────────────────────────────────
# Phase 5 — Attack Graph API endpoints
# ──────────────────────────────────────────────────────────────────────────────

@app.post("/graph/update", response_model=GraphUpdateResponse, tags=["Attack Graph"])
def graph_update(request: Optional[GraphUpdateRequest] = None):
    """
    Populates or updates the in-memory attack graph from stored events.

    Two modes:
      rebuild=True  — clears the current graph and rebuilds from all SQLite events.
      rebuild=False — processes specific event_ids or the most recent 'limit' events.

    Upsert semantics ensure that re-processing an event does not create
    duplicate nodes or edges.
    """
    req = request or GraphUpdateRequest()
    try:
        if req.rebuild:
            result = default_graph_service.rebuild_from_db(limit=req.limit)
        else:
            if req.event_ids:
                from backend.app.database import get_event_by_id
                events = [
                    e for eid in req.event_ids
                    if (e := get_event_by_id(eid)) is not None
                ]
            else:
                events = get_all_events(limit=req.limit)
            result = default_graph_service.process_events(events)
        return GraphUpdateResponse(**result)
    except Exception as exc:
        logger.error(f"Graph update failed: {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Graph update failed: {str(exc)}"
        )


@app.get("/graph/entity/{entity_id}", response_model=GraphEntityResponse, tags=["Attack Graph"])
def graph_get_entity(entity_id: str):
    """
    Returns metadata for a graph entity including its type, risk score,
    first/last seen timestamps, and a list of immediate neighbor entity IDs.

    Returns found=False if the entity is not yet in the graph.
    Build the graph first via POST /graph/update.
    """
    try:
        result = default_graph_service.get_entity(entity_id)
        return GraphEntityResponse(**result)
    except Exception as exc:
        logger.error(f"Graph entity lookup failed for '{entity_id}': {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Graph entity lookup failed: {str(exc)}"
        )


@app.get("/graph/neighborhood/{entity_id}", response_model=GraphNeighborhoodResponse, tags=["Attack Graph"])
def graph_get_neighborhood(
    entity_id: str,
    depth: int = Query(1, ge=1, le=5, description="Number of hops from the focal entity.")
):
    """
    Returns the ego-network of an entity up to `depth` hops.

    Includes neighbor node metadata and all edges within the subgraph.
    """
    try:
        result = default_graph_service.get_neighborhood(entity_id, depth=depth)
        return GraphNeighborhoodResponse(**result)
    except Exception as exc:
        logger.error(f"Graph neighborhood failed for '{entity_id}': {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Graph neighborhood failed: {str(exc)}"
        )


@app.get("/graph/path", response_model=GraphPathResponse, tags=["Attack Graph"])
def graph_find_path(
    source: str = Query(..., description="Source entity ID."),
    target: str = Query(..., description="Target entity ID."),
    risk_threshold: float = Query(
        50.0, ge=0.0, le=100.0,
        description=(
            "Risk score threshold above which a path is labeled potentially suspicious. "
            "This is a HEURISTIC — it does NOT confirm malicious activity."
        )
    )
):
    """
    Finds the shortest path between two graph entities and identifies
    potentially suspicious connections along that path.

    HEURISTIC DISCLAIMER:
        A 'suspicious path' is one where any node or edge has a risk_score
        at or above risk_threshold.  This does NOT confirm a real attack.
    """
    try:
        result = default_graph_service.find_path(source, target, risk_threshold=risk_threshold)
        return GraphPathResponse(**result)
    except Exception as exc:
        logger.error(f"Graph path failed between '{source}' and '{target}': {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Graph path lookup failed: {str(exc)}"
        )


@app.get("/graph/centrality/{entity_id}", response_model=GraphCentralityResponse, tags=["Attack Graph"])
def graph_get_centrality(entity_id: str):
    """
    Returns degree and betweenness centrality for a single entity.

    Centrality is computed on the undirected projection and normalized to [0, 1].
    Higher betweenness indicates the entity appears frequently on shortest paths
    between other entities — a potential indicator of a pivoting node.
    """
    try:
        result = default_graph_service.get_centrality(entity_id)
        return GraphCentralityResponse(**result)
    except Exception as exc:
        logger.error(f"Graph centrality failed for '{entity_id}': {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Graph centrality failed: {str(exc)}"
        )


@app.get("/graph/summary", tags=["Attack Graph"])
def graph_summary():
    """
    Returns a summary of the current in-memory attack graph:
    node count, edge count, entity type distribution,
    relationship type distribution, and connectivity.
    """
    try:
        return default_graph_service.get_graph_summary()
    except Exception as exc:
        logger.error(f"Graph summary failed: {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Graph summary failed: {str(exc)}"
        )


# --- Phase 6: Explainability ---
from fastapi import APIRouter

from backend.app.models import ExplainRequest, ExplainResponse
from backend.ml.explain.service import default_explain_service
from backend.app.database import DEFAULT_DB_PATH

@app.post("/explain", response_model=ExplainResponse, tags=["Explainability"])
def explain_prediction(request: ExplainRequest):
    """
    Provides feature-level explainability (using SHAP) for a detection model's prediction 
    on a specific event.
    """
    return default_explain_service.explain(request, db_path=DEFAULT_DB_PATH)



# --- Phase 7: Alert Management ---
from fastapi import APIRouter, HTTPException, Query
from typing import List, Optional

from backend.app.models import (
    CorrelateRequest, AlertResponse, AlertListResponse, 
    AlertStatsResponse, AlertStatusUpdateRequest
)
from backend.ml.alerts.service import default_alert_service
from backend.app.database import DEFAULT_DB_PATH

@app.get("/alerts", response_model=AlertListResponse, tags=["Alerts"])
def get_alerts_endpoint(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    entity_id: Optional[str] = None,
    limit: int = Query(100, le=1000)
):
    """Retrieve security alerts filtered by severity, status, or entity."""
    alerts = default_alert_service.get_alerts_filtered(
        severity=severity,
        status=status,
        entity_id=entity_id,
        limit=limit,
        db_path=DEFAULT_DB_PATH
    )
    return AlertListResponse(status="success", alerts=alerts, total_count=len(alerts))

@app.get("/alerts/stats", response_model=AlertStatsResponse, tags=["Alerts"])
def get_alerts_stats_endpoint():
    """Retrieve summary statistics for alerts."""
    stats = default_alert_service.get_stats(db_path=DEFAULT_DB_PATH)
    return AlertStatsResponse(status="success", **stats)

@app.get("/alerts/{alert_id}", response_model=AlertResponse, tags=["Alerts"])
def get_alert_endpoint(alert_id: str):
    """Retrieve a specific alert by ID."""
    alert = default_alert_service.get_alert(alert_id, db_path=DEFAULT_DB_PATH)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return AlertResponse(status="success", alert=alert)

@app.post("/alerts/correlate", response_model=AlertListResponse, tags=["Alerts"])
def correlate_events_endpoint(request: CorrelateRequest):
    """
    Triggers the alert correlation engine on specific events or the latest events.
    Useful for batch processing or testing.
    """
    alerts = default_alert_service.correlate_events(
        event_ids=request.event_ids, 
        limit=request.limit, 
        db_path=DEFAULT_DB_PATH
    )
    return AlertListResponse(status="success", alerts=alerts, total_count=len(alerts))

@app.patch("/alerts/{alert_id}/status", response_model=AlertResponse, tags=["Alerts"])
def update_alert_status_endpoint(alert_id: str, request: AlertStatusUpdateRequest):
    """Update the status of an existing alert (e.g., NEW -> INVESTIGATING)."""
    alert = default_alert_service.update_status(alert_id, request.status, db_path=DEFAULT_DB_PATH)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return AlertResponse(status="success", alert=alert)


# --- Phase 8: Copilot ---
from fastapi import APIRouter
from backend.app.models import CopilotQueryRequest, CopilotResponse
from backend.ml.copilot.service import default_copilot_service
from backend.app.database import DEFAULT_DB_PATH

@app.post("/copilot/query", response_model=CopilotResponse, tags=["Copilot"])
def copilot_query_endpoint(request: CopilotQueryRequest):
    """
    Ask the AI Security Copilot a question. 
    The Copilot securely retrieves context from alerts, events, and graphs before answering.
    """
    return default_copilot_service.query(request, db_path=DEFAULT_DB_PATH)


# --- Phase 9: Response Engine ---
from fastapi import APIRouter, HTTPException
from typing import List
from backend.app.models import ResponseAction, ResponseActionDetail, ResponseStatusUpdateRequest, ActionStatus
from backend.ml.response.service import default_response_service
from backend.app.database import DEFAULT_DB_PATH

@app.post("/response/recommend/{alert_id}", response_model=List[ResponseAction], tags=["Response"])
def recommend_response_actions(alert_id: str):
    """Generates simulated response action recommendations for an alert."""
    actions = default_response_service.recommend_actions(alert_id, db_path=DEFAULT_DB_PATH)
    return actions

@app.get("/response/actions", response_model=List[ResponseAction], tags=["Response"])
def get_response_actions(alert_id: str = None):
    """Retrieve response actions, optionally filtered by alert_id."""
    return default_response_service.get_all_actions(alert_id=alert_id, db_path=DEFAULT_DB_PATH)

@app.get("/response/actions/{action_id}", response_model=ResponseActionDetail, tags=["Response"])
def get_response_action_detail(action_id: str):
    """Retrieve detailed audit history and status for a response action."""
    detail = default_response_service.get_action_detail(action_id, db_path=DEFAULT_DB_PATH)
    if not detail:
        raise HTTPException(status_code=404, detail="Response action not found")
    return detail

@app.patch("/response/actions/{action_id}/status", response_model=ResponseAction, tags=["Response"])
def update_response_status(action_id: str, request: ResponseStatusUpdateRequest):
    """Approve or reject a response action prior to simulation."""
    action = default_response_service.update_action_status(
        action_id, request.status, request.reason, db_path=DEFAULT_DB_PATH
    )
    if not action:
        raise HTTPException(status_code=404, detail="Response action not found")
    return action

@app.post("/response/simulate/{action_id}", response_model=ResponseActionDetail, tags=["Response"])
def simulate_response_action(action_id: str):
    """Executes a simulated, disconnected response workflow. The action must be APPROVED first."""
    try:
        detail = default_response_service.simulate_action(action_id, db_path=DEFAULT_DB_PATH)
        return detail
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# --- Phase 10: Reports Engine ---
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from typing import List
from backend.app.models import IncidentReport
from backend.ml.reports.service import default_report_service
from backend.app.database import DEFAULT_DB_PATH
import os

@app.post("/reports/generate/{alert_id}", response_model=IncidentReport, tags=["Reports"])
def generate_incident_report(alert_id: str):
    """Generates an automated incident report and PDF for a given alert."""
    report = default_report_service.generate_report(alert_id, db_path=DEFAULT_DB_PATH)
    if not report:
        raise HTTPException(status_code=404, detail="Alert not found")
    return report

@app.get("/reports", response_model=List[IncidentReport], tags=["Reports"])
def get_reports(alert_id: str = None):
    """List all generated incident reports."""
    return default_report_service.get_all_reports(alert_id=alert_id, db_path=DEFAULT_DB_PATH)

@app.get("/reports/{report_id}", response_model=IncidentReport, tags=["Reports"])
def get_report_detail(report_id: str):
    """Retrieve metadata and content of a specific incident report."""
    report = default_report_service.get_report(report_id, db_path=DEFAULT_DB_PATH)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report

@app.get("/reports/{report_id}/download", tags=["Reports"])
def download_report_pdf(report_id: str):
    """Download the generated PDF for a specific incident report."""
    report = default_report_service.get_report(report_id, db_path=DEFAULT_DB_PATH)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
        
    if not report.filepath or not os.path.exists(report.filepath):
        raise HTTPException(status_code=404, detail="PDF file not found on server")
        
    # Security: ensure no path traversal by serving exact tracked filepath
    # and ensuring the filename matches exactly the expected report_id base
    expected_filename = os.path.basename(report_id) + ".pdf"
    if os.path.basename(report.filepath) != expected_filename:
        raise HTTPException(status_code=400, detail="Invalid filepath configuration")
        
    return FileResponse(
        report.filepath,
        media_type="application/pdf",
        filename=expected_filename
    )
