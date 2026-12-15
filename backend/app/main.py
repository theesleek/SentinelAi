from dotenv import load_dotenv
load_dotenv()
import json
import logging
import os
import time
from collections import deque
from datetime import datetime, timezone
from threading import Lock
from typing import List, Optional
from urllib.parse import urlparse
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile, status
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from backend.app.auth import (
    AuthenticatedUser,
    get_auth0_settings,
    get_current_user,
    require_permission,
)
from backend.app.database import DEFAULT_DB_PATH, bind_tenant_database, check_db_health, count_events, get_all_events, get_scoped_db_path, init_db, save_events
from backend.app.ingestion import process_csv_content
from backend.app.models import (
    BehaviorAnalysisRequest,
    BehaviorAnalysisResponse,
    CanonicalEvent,
    CICIDS2017PredictionRequest,
    CICIDS2017PredictionResponse,
    CICIDS2017ReadinessResponse,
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
    IncidentAuditResponse,
    IncidentCreateRequest,
    IncidentEvidenceRequest,
    IncidentListResponse,
    IncidentResponse,
    IncidentTimelineRequest,
    IncidentUpdateRequest,
    RiskRequest,
    RiskResponse,
)
from backend.ml.behavioral import default_behavioral_service
from backend.ml.service import default_detection_service
from backend.ml.risk import default_risk_service
from backend.ml.graph import default_graph_service
from backend.ml.cicids2017_artifact import (
    ArtifactPreparationError,
    prepare_cicids2017_artifact,
)
from backend.app.database_engine import dispose_database_engine
from backend.app.postgres_events import read_postgres_events
from sqlalchemy.exc import SQLAlchemyError
from backend.app.database_engine import DatabaseConfigurationError, TenantContextError



from contextlib import asynccontextmanager

class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=True)


logger = logging.getLogger("sentinelai-x")
logger.setLevel(logging.INFO)
if not logger.handlers:
    _log_handler = logging.StreamHandler()
    _log_handler.setFormatter(JsonLogFormatter())
    logger.addHandler(_log_handler)
logger.propagate = False

_copilot_rate_lock = Lock()
_copilot_requests: dict[str, deque[float]] = {}


def _user_db_path(user: AuthenticatedUser) -> str:
    try:
        db_path = get_scoped_db_path(user.subject)
        if os.getenv("SENTINEL_DATA_ISOLATION_MODE", "single_operator").strip().lower() == "tenant":
            bind_tenant_database(db_path, user.subject)
        return db_path
    except ValueError as exc:
        raise HTTPException(status_code=503, detail="Tenant database binding is invalid.") from exc


def _enforce_copilot_rate_limit(subject: str) -> None:
    """Apply a bounded per-subject sliding-window limit to provider-backed queries."""
    try:
        limit = int(os.getenv("COPILOT_RATE_LIMIT_PER_MINUTE", "60"))
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Copilot rate limit configuration is invalid.",
        ) from exc
    if limit < 1:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Copilot rate limit configuration is invalid.",
        )

    now = time.monotonic()
    cutoff = now - 60.0
    with _copilot_rate_lock:
        # Remove idle subjects as well as expired timestamps. Without this sweep,
        # every distinct authenticated subject leaves a permanent dictionary key.
        for tracked_subject, tracked_requests in list(_copilot_requests.items()):
            while tracked_requests and tracked_requests[0] <= cutoff:
                tracked_requests.popleft()
            if not tracked_requests:
                del _copilot_requests[tracked_subject]

        requests = _copilot_requests.setdefault(subject, deque())
        if len(requests) >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Copilot query rate limit exceeded. Try again later.",
                headers={"Retry-After": "60"},
            )
        requests.append(now)


def _configured_size_limits_mb() -> tuple[int, int]:
    def positive_limit(name: str, default: int) -> int:
        try:
            value = int(os.getenv(name, str(default)))
        except ValueError as exc:
            raise RuntimeError(f"{name} must be a positive integer.") from exc
        if value < 1:
            raise RuntimeError(f"{name} must be a positive integer.")
        return value

    upload_limit = positive_limit("MAX_UPLOAD_SIZE_MB", 10)
    request_limit = positive_limit(
        "MAX_REQUEST_SIZE_MB", max(12, upload_limit + 1)
    )
    if request_limit <= upload_limit:
        raise RuntimeError("MAX_REQUEST_SIZE_MB must exceed MAX_UPLOAD_SIZE_MB.")
    return upload_limit, request_limit


def _validate_production_origins() -> None:
    origins = [
        origin.strip()
        for origin in os.getenv("ALLOWED_ORIGINS", "").split(",")
        if origin.strip()
    ]
    if not origins or "*" in origins:
        raise RuntimeError(
            "ALLOWED_ORIGINS must contain the exact HTTPS frontend origin(s)."
        )

    for origin in origins:
        try:
            parsed = urlparse(origin)
            hostname = parsed.hostname
            has_valid_port = parsed.port is None or 1 <= parsed.port <= 65535
        except ValueError as exc:
            raise RuntimeError(
                "ALLOWED_ORIGINS must contain the exact HTTPS frontend origin(s)."
            ) from exc
        if (
            parsed.scheme != "https"
            or not hostname
            or parsed.path
            or parsed.query
            or parsed.fragment
            or parsed.username
            or parsed.password
            or not has_valid_port
        ):
            raise RuntimeError(
                "ALLOWED_ORIGINS must contain the exact HTTPS frontend origin(s)."
            )


class MaxRequestBodySizeMiddleware:
    """Enforce request-size limits without buffering the complete body in memory."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        _, request_limit_mb = _configured_size_limits_mb()
        max_bytes = request_limit_mb * 1024 * 1024
        content_lengths = [
            value
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if len(set(content_lengths)) > 1:
            await self._send_invalid_content_length(send)
            return

        if content_lengths:
            try:
                raw_length = content_lengths[0].decode("ascii").strip()
                if not raw_length or not raw_length.isdecimal():
                    raise ValueError("Content-Length must be a non-negative integer.")
                declared_size = int(raw_length)
            except (UnicodeDecodeError, ValueError):
                await self._send_invalid_content_length(send)
                return
            if declared_size > max_bytes:
                await self._send_too_large(send)
                return

        received_bytes = 0
        oversized = False

        async def limited_receive():
            nonlocal received_bytes, oversized
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > max_bytes:
                    oversized = True
                    # Stop downstream request parsing. The application must not
                    # execute a route handler against a truncated request body.
                    await self._send_too_large(send)
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message):
            # The downstream parser may reject the deliberately truncated body.
            # Suppress any follow-up response because the 413 is already sent.
            if not oversized:
                await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            if not oversized:
                raise
            # The downstream request parser may raise on http.disconnect. The
            # 413 has already been sent, so do not turn this into an app error.

    @staticmethod
    async def _send_invalid_content_length(send):
        response_body = b'{"detail":"Invalid Content-Length header."}'
        await send({
            "type": "http.response.start",
            "status": 400,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(response_body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": response_body})

    @staticmethod
    async def _send_too_large(send):
        response_body = b'{"detail":"Request body exceeds the configured size limit."}'
        await send({
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(response_body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": response_body})


class SecurityHeadersMiddleware:
    """Add browser-facing security headers without changing API behavior."""

    _HEADERS = (
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"strict-origin-when-cross-origin"),
        (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
        (b"strict-transport-security", b"max-age=31536000"),
    )

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def send_with_security_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {name.lower() for name, _ in headers}
                for name, value in self._HEADERS:
                    if name not in present:
                        headers.append((name, value))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_security_headers)


@asynccontextmanager
async def _application_lifespan(app: FastAPI):
    """Initializes persisted system resources on startup."""
    _configured_size_limits_mb()
    sentinel_env = os.getenv("SENTINEL_ENV", "").strip().lower()
    isolation_mode = os.getenv("SENTINEL_DATA_ISOLATION_MODE", "single_operator").strip().lower()
    if sentinel_env != "development":
        try:
            get_auth0_settings()
        except HTTPException as exc:
            raise RuntimeError(exc.detail) from exc
        if isolation_mode not in {"single_operator", "tenant"}:
            raise RuntimeError("SENTINEL_DATA_ISOLATION_MODE must be single_operator or tenant.")
        if isolation_mode == "single_operator" and not os.getenv("SENTINEL_OPERATOR_SUBJECT", "").strip():
            raise RuntimeError(
                "SENTINEL_OPERATOR_SUBJECT must be configured for staging or production."
            )
        _validate_production_origins()
    app.state.cicids2017_model = None
    app.state.cicids2017_model_error = None
    model = None
    try:
        _, model = prepare_cicids2017_artifact()
    except ArtifactPreparationError as exc:
        logger.error("CIC-IDS2017 model preparation failed: %s", exc)
        if sentinel_env in {"staging", "production"}:
            app.state.cicids2017_model_error = "CIC-IDS2017 model is unavailable."
        else:
            raise RuntimeError(str(exc)) from exc
    if model is not None:
        app.state.cicids2017_model = model
        logger.info("Loaded verified CIC-IDS2017 binary model.")
    logger.info("Initializing SentinelAI X platform database...")
    init_db()
    if isolation_mode != "tenant":
        try:
            default_graph_service.rebuild_from_db(limit=5000, db_path=DEFAULT_DB_PATH)
            logger.info("SentinelAI X attack graph rebuilt from persisted events.")
        except Exception as exc:
            logger.warning("Attack graph rebuild failed; graph will remain empty until retried: %s", exc)
    else:
        logger.info("Tenant mode enabled; tenant graphs rebuild lazily after authenticated access.")
    logger.info("SentinelAI X database initialized successfully.")
    yield


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Run startup/shutdown while always disposing the SQLAlchemy engine."""
    try:
        async with _application_lifespan(app):
            yield
    finally:
        dispose_database_engine()


app = FastAPI(
    title="SentinelAI X - Unified Threat, Fraud & Intelligence Platform",
    description="Unified API for ingesting, detecting, correlating, and analyzing cybersecurity and financial fraud telemetry.",
    version="0.1.0",
    lifespan=lifespan
)
app.add_middleware(MaxRequestBodySizeMiddleware)


@app.exception_handler(RequestValidationError)
async def handle_request_validation_error(
    request: Request,
    exc: RequestValidationError,
):
    if request.url.path == "/cicids2017/predict":
        return JSONResponse(
            status_code=422,
            content={"detail": "Invalid CIC-IDS2017 prediction request."},
        )
    return await request_validation_exception_handler(request, exc)


# Configure CORS without wildcard origins in production.
_configured_origins = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
]
if _configured_origins:
    allowed_origins = [origin for origin in _configured_origins if origin != "*"]
else:
    allowed_origins = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Accept", "Authorization", "Content-Type"],
)
# Outer-most middleware so API errors and CORS preflight responses also receive headers.
app.add_middleware(SecurityHeadersMiddleware)


@app.api_route("/", methods=["GET", "HEAD"], tags=["System"])
def root():
    """Return a small public service identity response for platform probes."""
    return {"service": "SentinelAI X", "status": "ok"}


@app.get("/health/live", tags=["System"])
def liveness_check():
    """Return process liveness without touching application dependencies."""
    return {"service": "SentinelAI X", "status": "alive"}


@app.get("/health", response_model=HealthResponse, tags=["System"])
def health_check():
    """
    Returns platform health status, version, and SQLite database connectivity.
    """
    db_status = check_db_health()
    if not db_status.get("connected"):
        logger.error("Database health check failed.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is unavailable.",
        )
    safe_db_status = {
        "connected": db_status.get("connected", False),
        # Health probes are public. Keep dataset cardinality local-only.
        "total_events": (
            db_status.get("total_events", 0)
            if os.getenv("SENTINEL_ENV", "development").strip().lower() == "development"
            else 0
        ),
    }

    return HealthResponse(
        status="healthy",
        version="0.1.0",
        service="SentinelAI X Core Engine",
        timestamp=datetime.now(timezone.utc),
        database=safe_db_status
    )


@app.get("/samples/{filename}", tags=["Ingestion"])
def download_sample_csv(filename: str):
    """Returns an existing repository sample CSV from the supported allowlist."""
    allowed_samples = {
        "sample_auth_logs.csv",
        "sample_upi_transactions.csv",
    }
    if filename not in allowed_samples:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample dataset not found")

    project_root = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
    sample_path = os.path.join(project_root, "data", "synthetic", filename)
    if not os.path.isfile(sample_path):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Sample dataset not found")

    return FileResponse(sample_path, media_type="text/csv", filename=filename)


@app.post("/ingest", response_model=IngestResponse, status_code=status.HTTP_201_CREATED, tags=["Ingestion"])
async def ingest_csv(
    file: UploadFile = File(..., description="Raw CSV log or transaction dataset to ingest"),
    source: Optional[str] = Query(None, description="Optional override/default for the event source category"),
    user: AuthenticatedUser = Depends(require_permission("ingest:write")),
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

    max_upload_mb, _ = _configured_size_limits_mb()
    max_upload_bytes = max_upload_mb * 1024 * 1024

    try:
        content_bytes = await file.read(max_upload_bytes + 1)
    except Exception:
        logger.exception("Error reading uploaded CSV.")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to read uploaded CSV."
        )

    if len(content_bytes) > max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"CSV upload exceeds the {max_upload_mb} MB size limit."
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
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unable to decode uploaded CSV."
            )

    default_src = source.strip() if source and source.strip() else "csv_upload"

    try:
        events, errors = process_csv_content(content_str, default_source=default_src)
    except ValueError as ve:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(ve)
        )
    except Exception:
        logger.exception("Unexpected error parsing uploaded CSV.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="CSV ingestion failed."
        )

    db_path = _user_db_path(user)
    # Persist normalized events in the authenticated tenant database.
    ingested_count = 0
    if events:
        try:
            ingested_count = save_events(events, db_path=db_path)
        except Exception:
            logger.exception("Database error while saving ingested events.")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Database persistence failed."
            )

        # Keep the in-memory graph current as part of ingestion. Graph failures
        # must not roll back a successful event write; the explicit graph
        # update endpoint remains available for recovery/rebuild.
        try:
            default_graph_service.process_events(events, db_path=db_path)
        except Exception:
            logger.exception("Attack graph update failed after ingestion.")

    response_status = "success" if not errors else ("partial_success" if events else "failed")
    duplicate_count = max(0, len(events) - ingested_count)
    message = (
        f"Normalized {len(events)} valid records from {filename}; "
        f"inserted {ingested_count} and skipped {duplicate_count} duplicate event IDs."
    )

    return IngestResponse(
        status=response_status,
        message=message,
        filename=filename,
        total_records=len(events) + len(errors),
        ingested_count=ingested_count,
        failed_count=len(errors),
        duplicate_count=duplicate_count,
        event_ids=[event.event_id for event in events],
        errors=errors,
        sample_events=events[:3]
    )


@app.get("/events", response_model=List[CanonicalEvent], tags=["Events"])
def get_events(
    limit: int = Query(50, ge=1, le=1000, description="Max number of events to return"),
    offset: int = Query(0, ge=0, description="Offset for pagination"),
    user: AuthenticatedUser = Depends(require_permission("events:read")),
):
    """
    Retrieves stored normalized CanonicalEvents from SQLite with pagination.
    """
    return get_all_events(limit=limit, offset=offset, db_path=_user_db_path(user))


@app.get(
    "/pilot/postgres/events",
    response_model=List[CanonicalEvent],
    tags=["PostgreSQL pilot"],
    summary="Read tenant-scoped events from PostgreSQL",
)
def get_postgres_pilot_events(
    limit: int = Query(50, ge=1, le=1000, description="Max number of events to return"),
    offset: int = Query(0, ge=0, description="Offset for pagination"),
    user: AuthenticatedUser = Depends(require_permission("events:read")),
):
    """Read tenant-scoped PostgreSQL events without changing the SQLite /events route."""
    try:
        return read_postgres_events(user, limit=limit, offset=offset)
    except (DatabaseConfigurationError, TenantContextError, SQLAlchemyError, ValueError) as exc:
        logger.warning("PostgreSQL events pilot failed closed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="PostgreSQL events pilot is unavailable.",
        ) from exc


@app.post("/detect", response_model=DetectResponse, tags=["Detection"])
def run_detection(
    request: Optional[DetectRequest] = None,
    user: AuthenticatedUser = Depends(require_permission("detection:run")),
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
            update_status=req.update_status,
            db_path=_user_db_path(user),
        )
        return response
    except KeyError as ke:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(ke)
        )
    except Exception:
        logger.exception("Detection execution failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Detection execution failed."
        )


@app.get("/detect/models", tags=["Detection"])
def list_detection_models(
    _: AuthenticatedUser = Depends(require_permission("detection:read")),
):
    """
    Lists metadata and operational status for all registered detection models.
    """
    return {
        "models": default_detection_service.list_models()
    }


@app.post(
    "/cicids2017/predict",
    response_model=CICIDS2017PredictionResponse,
    tags=["CIC-IDS2017"],
)
def predict_cicids2017(
    payload: CICIDS2017PredictionRequest,
    request: Request,
    _: AuthenticatedUser = Depends(require_permission("cicids2017:predict")),
):
    """Run isolated binary inference on explicitly supplied CIC-IDS2017 flow features."""
    model = getattr(request.app.state, "cicids2017_model", None)
    if getattr(request.app.state, "cicids2017_model_error", None):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="CIC-IDS2017 model is unavailable.",
        )
    if model is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="CIC-IDS2017 inference is not enabled on this service.",
        )

    expected_features = set(model.feature_names)
    for row_index, row in enumerate(payload.rows):
        provided_features = set(row)
        missing_features = sorted(expected_features - provided_features)
        extra_features = sorted(provided_features - expected_features)
        if missing_features or extra_features:
            raise HTTPException(
                status_code=422,
                detail={
                    "row": row_index,
                    "missing_features": missing_features,
                    "extra_features": extra_features,
                },
            )

    predictions = model.predict(payload.rows)
    return CICIDS2017PredictionResponse(
        model_version=model.metadata["model_version"],
        feature_count=len(model.feature_names),
        predictions=predictions,
    )


@app.get(
    "/cicids2017/ready",
    response_model=CICIDS2017ReadinessResponse,
    tags=["CIC-IDS2017"],
)
def cicids2017_readiness(request: Request):
    """Report readiness only when the optional CIC model is loaded and valid."""
    db_status = check_db_health()
    if not db_status.get("connected"):
        logger.error("Database readiness check failed.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is unavailable.",
        )
    model = getattr(request.app.state, "cicids2017_model", None)
    if getattr(request.app.state, "cicids2017_model_error", None):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="CIC-IDS2017 model is unavailable.",
        )
    if model is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="CIC-IDS2017 model is not loaded.",
        )
    return CICIDS2017ReadinessResponse(
        status="ready",
        model_version=model.metadata["model_version"],
        feature_count=len(model.feature_names),
    )


@app.post("/behavior/analyze", response_model=BehaviorAnalysisResponse, tags=["Behavioral Analytics"])
def analyze_behavior(
    request: Optional[BehaviorAnalysisRequest] = None,
    user: AuthenticatedUser = Depends(require_permission("analytics:run")),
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
                baseline_window=req.baseline_window,
                db_path=_user_db_path(user),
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
            baseline_window=req.baseline_window,
            db_path=_user_db_path(user),
        )
    except Exception:
        logger.exception("Behavioral analysis failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Behavioral analysis execution failed."
        )


@app.get("/behavior/profiles", tags=["Behavioral Analytics"])
def list_behavioral_profiles(
    user: AuthenticatedUser = Depends(require_permission("analytics:read")),
):
    """
    Retrieves summary profiles of all known entities based on historical stored events.
    """
    profiles = default_behavioral_service.get_all_profiles(db_path=_user_db_path(user))
    return {
        "status": "success",
        "total_profiles": len(profiles),
        "profiles": profiles
    }




@app.post("/risk/assess", response_model=RiskResponse, tags=["Risk Engine"])
def assess_risk(
    request: RiskRequest,
    user: AuthenticatedUser = Depends(require_permission("risk:run")),
):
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
            event_ids=request.event_ids,
            db_path=_user_db_path(user),
        )
        return default_risk_service.build_risk_response(assessments)
    except Exception:
        logger.exception("Risk assessment failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Risk assessment execution failed."
        )


@app.get("/risk/entity/{entity_id}", response_model=RiskResponse, tags=["Risk Engine"])
def assess_entity_risk(
    entity_id: str,
    limit: int = Query(100, ge=1, le=1000, description="Max recent events to assess per entity."),
    user: AuthenticatedUser = Depends(require_permission("risk:run")),
):
    """
    Computes a RiskAssessment for every recent stored event belonging to an entity.

    Behavioral analysis is run once for the entity; detection is run per event.
    Returns a RiskResponse with per-event assessments and severity summary counts.
    """
    try:
        assessments = default_risk_service.assess_entity(
            entity_id=entity_id,
            limit=limit,
            db_path=_user_db_path(user),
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
    except Exception:
        logger.exception("Entity risk assessment failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Entity risk assessment failed."
        )


# ──────────────────────────────────────────────────────────────────────────────
# Phase 5 — Attack Graph API endpoints
# ──────────────────────────────────────────────────────────────────────────────

@app.post("/graph/update", response_model=GraphUpdateResponse, tags=["Attack Graph"])
def graph_update(
    request: Optional[GraphUpdateRequest] = None,
    user: AuthenticatedUser = Depends(require_permission("graph:write")),
):
    """
    Populates or updates the in-memory attack graph from stored events.

    Two modes:
      rebuild=True  — clears the current graph and rebuilds from all SQLite events.
      rebuild=False — processes specific event_ids or the most recent 'limit' events.

    Upsert semantics ensure that re-processing an event does not create
    duplicate nodes or edges.
    """
    req = request or GraphUpdateRequest()
    db_path = _user_db_path(user)
    try:
        if req.rebuild:
            result = default_graph_service.rebuild_from_db(limit=req.limit, db_path=db_path)
        else:
            if req.event_ids:
                from backend.app.database import get_event_by_id
                events = [
                    e for eid in req.event_ids
                    if (e := get_event_by_id(eid, db_path=db_path)) is not None
                ]
            else:
                events = get_all_events(limit=req.limit, db_path=db_path)
            result = default_graph_service.process_events(events, db_path=db_path)
        return GraphUpdateResponse(**result)
    except Exception:
        logger.exception("Graph update failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Graph update failed."
        )


@app.get("/graph/entity/{entity_id}", response_model=GraphEntityResponse, tags=["Attack Graph"])
def graph_get_entity(
    entity_id: str,
    user: AuthenticatedUser = Depends(require_permission("graph:read")),
):
    """
    Returns metadata for a graph entity including its type, risk score,
    first/last seen timestamps, and a list of immediate neighbor entity IDs.

    Returns found=False if the entity is not yet in the graph.
    Build the graph first via POST /graph/update.
    """
    try:
        result = default_graph_service.get_entity(entity_id, db_path=_user_db_path(user))
        return GraphEntityResponse(**result)
    except Exception:
        logger.exception("Graph entity lookup failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Graph entity lookup failed."
        )


@app.get("/graph/neighborhood/{entity_id}", response_model=GraphNeighborhoodResponse, tags=["Attack Graph"])
def graph_get_neighborhood(
    entity_id: str,
    depth: int = Query(1, ge=1, le=5, description="Number of hops from the focal entity."),
    user: AuthenticatedUser = Depends(require_permission("graph:read")),
):
    """
    Returns the ego-network of an entity up to `depth` hops.

    Includes neighbor node metadata and all edges within the subgraph.
    """
    try:
        result = default_graph_service.get_neighborhood(entity_id, depth=depth, db_path=_user_db_path(user))
        return GraphNeighborhoodResponse(**result)
    except Exception:
        logger.exception("Graph neighborhood failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Graph neighborhood failed."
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
    ),
    user: AuthenticatedUser = Depends(require_permission("graph:read")),
):
    """
    Finds the shortest path between two graph entities and identifies
    potentially suspicious connections along that path.

    HEURISTIC DISCLAIMER:
        A 'suspicious path' is one where any node or edge has a risk_score
        at or above risk_threshold.  This does NOT confirm a real attack.
    """
    try:
        result = default_graph_service.find_path(source, target, risk_threshold=risk_threshold, db_path=_user_db_path(user))
        return GraphPathResponse(**result)
    except Exception:
        logger.exception("Graph path lookup failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Graph path lookup failed."
        )


@app.get("/graph/centrality/{entity_id}", response_model=GraphCentralityResponse, tags=["Attack Graph"])
def graph_get_centrality(
    entity_id: str,
    user: AuthenticatedUser = Depends(require_permission("graph:read")),
):
    """
    Returns degree and betweenness centrality for a single entity.

    Centrality is computed on the undirected projection and normalized to [0, 1].
    Higher betweenness indicates the entity appears frequently on shortest paths
    between other entities — a potential indicator of a pivoting node.
    """
    try:
        result = default_graph_service.get_centrality(entity_id, db_path=_user_db_path(user))
        return GraphCentralityResponse(**result)
    except Exception:
        logger.exception("Graph centrality failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Graph centrality calculation failed."
        )


@app.get("/graph/summary", tags=["Attack Graph"])
def graph_summary(
    user: AuthenticatedUser = Depends(require_permission("graph:read")),
):
    """
    Returns a summary of the current in-memory attack graph:
    node count, edge count, entity type distribution,
    relationship type distribution, and connectivity.
    """
    try:
        return default_graph_service.get_graph_summary(db_path=_user_db_path(user))
    except Exception:
        logger.exception("Graph summary failed.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Graph summary failed."
        )


# --- Phase 6: Explainability ---
from fastapi import APIRouter

from backend.app.models import ExplainRequest, ExplainResponse
from backend.ml.explain.service import default_explain_service
from backend.app.database import DEFAULT_DB_PATH

@app.post("/explain", response_model=ExplainResponse, tags=["Explainability"])
def explain_prediction(
    request: ExplainRequest,
    user: AuthenticatedUser = Depends(require_permission("explain:read")),
):
    """
    Provides feature-level explainability (using SHAP) for a detection model's prediction 
    on a specific event.
    """
    return default_explain_service.explain(request, db_path=_user_db_path(user))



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
    limit: int = Query(100, le=1000),
    user: AuthenticatedUser = Depends(require_permission("alerts:read")),
):
    """Retrieve security alerts filtered by severity, status, or entity."""
    alerts = default_alert_service.get_alerts_filtered(
        severity=severity,
        status=status,
        entity_id=entity_id,
        limit=limit,
        db_path=_user_db_path(user)
    )
    return AlertListResponse(status="success", alerts=alerts, total_count=len(alerts))

@app.get("/alerts/stats", response_model=AlertStatsResponse, tags=["Alerts"])
def get_alerts_stats_endpoint(
    user: AuthenticatedUser = Depends(require_permission("alerts:read")),
):
    """Retrieve summary statistics for alerts."""
    stats = default_alert_service.get_stats(db_path=_user_db_path(user))
    return AlertStatsResponse(status="success", **stats)

@app.get("/alerts/{alert_id}", response_model=AlertResponse, tags=["Alerts"])
def get_alert_endpoint(
    alert_id: str,
    user: AuthenticatedUser = Depends(require_permission("alerts:read")),
):
    """Retrieve a specific alert by ID."""
    alert = default_alert_service.get_alert(alert_id, db_path=_user_db_path(user))
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return AlertResponse(status="success", alert=alert)

@app.post("/alerts/correlate", response_model=AlertListResponse, tags=["Alerts"])
def correlate_events_endpoint(
    request: CorrelateRequest,
    user: AuthenticatedUser = Depends(require_permission("alerts:manage")),
):
    """
    Triggers the alert correlation engine on specific events or the latest events.
    Useful for batch processing or testing.
    """
    alerts = default_alert_service.correlate_events(
        event_ids=request.event_ids, 
        limit=request.limit, 
        db_path=_user_db_path(user)
    )
    return AlertListResponse(status="success", alerts=alerts, total_count=len(alerts))

@app.patch("/alerts/{alert_id}/status", response_model=AlertResponse, tags=["Alerts"])
def update_alert_status_endpoint(
    alert_id: str,
    request: AlertStatusUpdateRequest,
    user: AuthenticatedUser = Depends(require_permission("alerts:manage")),
):
    """Update the status of an existing alert (e.g., NEW -> INVESTIGATING)."""
    alert = default_alert_service.update_status(alert_id, request.status, db_path=_user_db_path(user))
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return AlertResponse(status="success", alert=alert)


# --- Phase 11: Persisted Incident / Case Management ---
from backend.ml.incidents.service import default_incident_service


@app.post(
    "/incidents",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Incidents"],
)
def create_incident_endpoint(
    request: IncidentCreateRequest,
    user: AuthenticatedUser = Depends(require_permission("incidents:write")),
):
    """Create a persisted incident linked to existing alerts and/or events."""
    try:
        incident = default_incident_service.create(
            request,
            actor=user.subject,
            db_path=_user_db_path(user),
        )
        return IncidentResponse(status="success", incident=incident)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.get("/incidents", response_model=IncidentListResponse, tags=["Incidents"])
def get_incidents_endpoint(
    incident_status: Optional[str] = Query(None, alias="status"),
    severity: Optional[str] = None,
    owner: Optional[str] = None,
    limit: int = Query(100, ge=1, le=200),
    user: AuthenticatedUser = Depends(require_permission("incidents:read")),
):
    """List persisted incidents with bounded lifecycle filters."""
    incidents = default_incident_service.list(
        status=incident_status,
        severity=severity,
        owner=owner,
        limit=limit,
        db_path=_user_db_path(user),
    )
    return IncidentListResponse(status="success", incidents=incidents, total_count=len(incidents))


@app.get("/incidents/{incident_id}/audit", response_model=IncidentAuditResponse, tags=["Incidents"])
def get_incident_audit_endpoint(
    incident_id: str,
    user: AuthenticatedUser = Depends(require_permission("incidents:read")),
):
    """Return the immutable-style audit history recorded for an incident."""
    incident = default_incident_service.get(incident_id, db_path=_user_db_path(user))
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return IncidentAuditResponse(status="success", audit_history=incident.audit_history)


@app.get("/incidents/{incident_id}", response_model=IncidentResponse, tags=["Incidents"])
def get_incident_endpoint(
    incident_id: str,
    user: AuthenticatedUser = Depends(require_permission("incidents:read")),
):
    incident = default_incident_service.get(incident_id, db_path=_user_db_path(user))
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return IncidentResponse(status="success", incident=incident)


@app.patch("/incidents/{incident_id}", response_model=IncidentResponse, tags=["Incidents"])
def update_incident_endpoint(
    incident_id: str,
    request: IncidentUpdateRequest,
    user: AuthenticatedUser = Depends(require_permission("incidents:write")),
):
    try:
        incident = default_incident_service.update(
            incident_id,
            request,
            actor=user.subject,
            db_path=_user_db_path(user),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return IncidentResponse(status="success", incident=incident)


@app.post("/incidents/{incident_id}/evidence", response_model=IncidentResponse, tags=["Incidents"])
def add_incident_evidence_endpoint(
    incident_id: str,
    request: IncidentEvidenceRequest,
    user: AuthenticatedUser = Depends(require_permission("incidents:write")),
):
    try:
        incident = default_incident_service.add_evidence(
            incident_id,
            request,
            actor=user.subject,
            db_path=_user_db_path(user),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return IncidentResponse(status="success", incident=incident)


@app.post("/incidents/{incident_id}/timeline", response_model=IncidentResponse, tags=["Incidents"])
def add_incident_timeline_endpoint(
    incident_id: str,
    request: IncidentTimelineRequest,
    user: AuthenticatedUser = Depends(require_permission("incidents:write")),
):
    incident = default_incident_service.add_timeline(
        incident_id,
        request,
        actor=user.subject,
        db_path=_user_db_path(user),
    )
    if not incident:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return IncidentResponse(status="success", incident=incident)


# --- Phase 8: Copilot ---
from fastapi import APIRouter
from backend.app.models import CopilotQueryRequest, CopilotResponse
from backend.ml.copilot.service import default_copilot_service
from backend.app.database import DEFAULT_DB_PATH

@app.post("/copilot/query", response_model=CopilotResponse, tags=["Copilot"])
def copilot_query_endpoint(
    request: CopilotQueryRequest,
    user: AuthenticatedUser = Depends(require_permission("copilot:query")),
):
    """
    Ask the AI Security Copilot a question. 
    The Copilot securely retrieves context from alerts, events, and graphs before answering.
    """
    _enforce_copilot_rate_limit(user.subject)
    return default_copilot_service.query(request, db_path=_user_db_path(user))


# --- Phase 9: Response Engine ---
from fastapi import APIRouter, HTTPException
from typing import List
from backend.app.models import ResponseAction, ResponseActionDetail, ResponseStatusUpdateRequest, ActionStatus
from backend.ml.response.service import default_response_service
from backend.app.database import DEFAULT_DB_PATH

@app.post("/response/recommend/{alert_id}", response_model=List[ResponseAction], tags=["Response"])
def recommend_response_actions(
    alert_id: str,
    user: AuthenticatedUser = Depends(require_permission("response:manage")),
):
    """Generates simulated response action recommendations for an alert."""
    actions = default_response_service.recommend_actions(alert_id, db_path=_user_db_path(user))
    return actions

@app.get("/response/actions", response_model=List[ResponseAction], tags=["Response"])
def get_response_actions(
    alert_id: str = None,
    user: AuthenticatedUser = Depends(require_permission("response:read")),
):
    """Retrieve response actions, optionally filtered by alert_id."""
    return default_response_service.get_all_actions(alert_id=alert_id, db_path=_user_db_path(user))

@app.get("/response/actions/{action_id}", response_model=ResponseActionDetail, tags=["Response"])
def get_response_action_detail(
    action_id: str,
    user: AuthenticatedUser = Depends(require_permission("response:read")),
):
    """Retrieve detailed audit history and status for a response action."""
    detail = default_response_service.get_action_detail(action_id, db_path=_user_db_path(user))
    if not detail:
        raise HTTPException(status_code=404, detail="Response action not found")
    return detail

@app.patch("/response/actions/{action_id}/status", response_model=ResponseAction, tags=["Response"])
def update_response_status(
    action_id: str,
    request: ResponseStatusUpdateRequest,
    user: AuthenticatedUser = Depends(require_permission("response:manage")),
):
    """Approve or reject a response action prior to simulation."""
    action = default_response_service.update_action_status(
        action_id, request.status, request.reason, db_path=_user_db_path(user)
    )
    if not action:
        raise HTTPException(status_code=404, detail="Response action not found")
    return action

@app.post("/response/simulate/{action_id}", response_model=ResponseActionDetail, tags=["Response"])
def simulate_response_action(
    action_id: str,
    user: AuthenticatedUser = Depends(require_permission("response:manage")),
):
    """Executes a simulated, disconnected response workflow. The action must be APPROVED first."""
    try:
        detail = default_response_service.simulate_action(action_id, db_path=_user_db_path(user))
        return detail
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


# --- Phase 10: Reports Engine ---
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from typing import List
from backend.app.models import IncidentReport
from backend.ml.reports.service import default_report_service
from backend.ml.reports import pdf_generator as report_pdf_generator
from backend.app.database import DEFAULT_DB_PATH
import os

@app.post("/reports/generate/{alert_id}", response_model=IncidentReport, tags=["Reports"])
def generate_incident_report(
    alert_id: str,
    user: AuthenticatedUser = Depends(require_permission("reports:write")),
):
    """Generates an automated incident report and PDF for a given alert."""
    report = default_report_service.generate_report(alert_id, db_path=_user_db_path(user))
    if not report:
        raise HTTPException(status_code=404, detail="Alert not found")
    return report


@app.post("/reports/generate/incident/{incident_id}", response_model=IncidentReport, tags=["Reports"])
def generate_incident_case_report(
    incident_id: str,
    user: AuthenticatedUser = Depends(require_permission("reports:write")),
):
    """Generate a report from the persisted incident and its primary alert."""
    report = default_report_service.generate_incident_report(
        incident_id, db_path=_user_db_path(user)
    )
    if not report:
        raise HTTPException(status_code=404, detail="Incident not found or has no linked alert")
    return report

@app.get("/reports", response_model=List[IncidentReport], tags=["Reports"])
def get_reports(
    alert_id: str = None,
    user: AuthenticatedUser = Depends(require_permission("reports:read")),
):
    """List all generated incident reports."""
    return default_report_service.get_all_reports(alert_id=alert_id, db_path=_user_db_path(user))

@app.get("/reports/{report_id}", response_model=IncidentReport, tags=["Reports"])
def get_report_detail(
    report_id: str,
    user: AuthenticatedUser = Depends(require_permission("reports:read")),
):
    """Retrieve metadata and content of a specific incident report."""
    report = default_report_service.get_report(report_id, db_path=_user_db_path(user))
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report

@app.get("/reports/{report_id}/download", tags=["Reports"])
def download_report_pdf(
    report_id: str,
    user: AuthenticatedUser = Depends(require_permission("reports:read")),
):
    """Download the generated PDF for a specific incident report."""
    report = default_report_service.get_report(report_id, db_path=_user_db_path(user))
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
        
    if not report.filepath or not os.path.exists(report.filepath):
        raise HTTPException(status_code=404, detail="PDF file not found on server")
        
    # Security: serve only a generated PDF inside the configured reports root.
    expected_filename = os.path.basename(report_id) + ".pdf"
    if os.path.basename(report.filepath) != expected_filename:
        raise HTTPException(status_code=400, detail="Invalid filepath configuration")
    reports_root = os.path.realpath(report_pdf_generator.REPORTS_DIR)
    report_path = os.path.realpath(report.filepath)
    try:
        is_within_reports_root = os.path.commonpath([reports_root, report_path]) == reports_root
    except ValueError:
        is_within_reports_root = False
    if not is_within_reports_root:
        raise HTTPException(status_code=400, detail="Invalid filepath configuration")
        
    return FileResponse(
        report.filepath,
        media_type="application/pdf",
        filename=expected_filename
    )
