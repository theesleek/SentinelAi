# SentinelAI X — Unified Threat, Fraud & Intelligence Platform

> *One Platform. Every Threat. Smarter Intelligence.*

SentinelAI X is a modular intelligence platform uniting cybersecurity log analysis, financial/UPI fraud detection, behavioral analytics, attack graph correlation, and AI-assisted investigation.

---

## Project Team

- [Rishi Srivastava](https://github.com/theesleek)
- Rishab
- Anshika

---

## Phase 1: Repository Foundation & Ingestion Engine

This repository represents the initial foundation and data ingestion layer of SentinelAI X. It provides:
1. **Heterogeneous CSV Ingestion**: Parses cybersecurity logs, network events, and financial/UPI transaction datasets.
2. **Canonical Normalization**: Standardizes diverse schemas into a unified `CanonicalEvent` model without losing raw source attributes (preserved in `metadata`).
3. **Database Access Layer**: Local SQLite storage with auto-indexing and ACID-compliant batch transactions.
4. **FastAPI Backend**: Production-ready asynchronous endpoints for health monitoring, data ingestion, and event retrieval.
5. **Comprehensive Test Suite**: Automated unit and integration tests covering API endpoints, data validation, and database persistence.

---

## Project Structure

```text
SentinelAi/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py            # FastAPI entrypoint (endpoints: /health, /ingest, /events, /detect)
│   │   ├── models.py          # Pydantic models (CanonicalEvent, DetectionResult, DetectRequest, etc.)
│   │   ├── database.py        # SQLite database access layer & schema management
│   │   └── ingestion.py       # Header synonym mapping, timestamp parsing & normalization
│   ├── ml/                    # Detection Engine & Machine Learning Pipelines
│   │   ├── __init__.py
│   │   ├── base.py            # BaseDetector abstract interface
│   │   ├── feature_extractor.py # Tabular feature extraction (DictVectorizer + StandardScaler)
│   │   ├── anomaly_detector.py # Isolation Forest unsupervised anomaly detector
│   │   ├── supervised_classifier.py # Random Forest supervised threat classifier interface
│   │   ├── service.py         # DetectionService orchestrator & model registry
│   │   ├── train.py           # Training pipeline script
│   │   ├── evaluate.py        # Empirical evaluation script
│   │   ├── artifacts/         # Persisted model binaries (.joblib)
│   │   │   └── isolation_forest.joblib
│   │   ├── behavioral/        # [Phase 3] User & Entity Behavior Analytics (UEBA)
│   │   │   ├── __init__.py
│   │   │   ├── config.py      # Configurable assumptions, weights, and thresholds
│   │   │   ├── profiler.py    # EntityProfile & EntityProfiler historical baseline builder
│   │   │   ├── analyzer.py    # BehavioralAnalyzer deviation calculation
│   │   │   └── service.py     # BehavioralService orchestrator
│   │   └── README.md
│   └── tests/                 # Automated pytest suite
│       ├── __init__.py
│       ├── conftest.py        # Fixtures and temporary database setup
│       ├── test_health.py     # Health endpoint verification
│       ├── test_ingest.py     # CSV ingestion and error handling tests
│       ├── test_models.py     # CanonicalEvent validation tests
│       ├── test_database.py   # SQLite CRUD and persistence tests
│       ├── test_ml_models.py  # Model training, inference, and serialization tests
│       ├── test_detection.py  # Detection service & /detect endpoint integration tests
│       └── test_behavioral.py # Behavioral profiling, deviation, and UEBA API tests
├── frontend/                  # [Phase 3] Reserved for React + Cytoscape.js dashboard UI
│   └── README.md
├── data/
│   ├── raw/                   # Raw incoming datasets
│   ├── processed/             # Processed datasets and SQLite database (sentinelai.db)
│   └── synthetic/             # Sample datasets for demonstration
│       ├── sample_auth_logs.csv
│       └── sample_upi_transactions.csv
├── requirements.txt           # Python dependencies
└── README.md
```

---

## Canonical Event Model

All heterogeneous records are mapped into the shared `CanonicalEvent` schema:

| Field | Type | Description |
|---|---|---|
| `event_id` | `str` (UUID) | Unique identifier for each event |
| `timestamp` | `datetime` (UTC) | ISO 8601 standardized timestamp |
| `source` | `str` | Log source (e.g., `auth_logs`, `upi_gateway`, `network`) |
| `event_type` | `str` | Event classification (`login`, `transfer`, `file_access`) |
| `user_id` | `Optional[str]` | Normalized user/username |
| `account_id` | `Optional[str]` | Bank account, card number, or UPI ID |
| `device_id` | `Optional[str]` | Machine host, device ID, or endpoint |
| `ip_address` | `Optional[str]` | IPv4 / IPv6 address |
| `location` | `Optional[str]` | Geographic region or city |
| `amount` | `Optional[float]` | Financial transaction value |
| `action` | `Optional[str]` | Outcome (`SUCCESS`, `FAILED`, `ALLOW`, `BLOCK`) |
| `risk_score` | `float` (0–100) | Initial or calculated risk score |
| `severity` | `enum` | `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `status` | `enum` | `NEW`, `PENDING`, `PROCESSED`, `FLAGGED`, `RESOLVED` |
| `metadata` | `dict` | Preserves all unmapped source-specific attributes |

---

## Quickstart Guide

### 1. Prerequisites
- Python 3.10+ (Tested on Python 3.14)
- `pip`

### 2. Installation

Clone or open the repository, then install required dependencies:
```bash
pip install -r requirements.txt
```

### 3. Run the Backend Server

Start the FastAPI server using Uvicorn:
```bash
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```
Interactive Swagger API documentation will be available at:
**http://127.0.0.1:8000/docs**

---

## API Endpoints

### 1. Health Check
`GET /health`

**Example cURL:**
```bash
curl -X GET http://127.0.0.1:8000/health
```

---

### 2. Ingest CSV Dataset
`POST /ingest`

Accepts a `.csv` file via `multipart/form-data`. Optionally accepts a `source` query parameter to categorize the stream.

**Example cURL (Ingest Security Logs):**
```bash
curl -X POST "http://127.0.0.1:8000/ingest?source=auth_service" \
  -F "file=@data/synthetic/sample_auth_logs.csv"
```

---

### 3. List Stored Events
`GET /events?limit=50&offset=0`

**Example cURL:**
```bash
curl -X GET "http://127.0.0.1:8000/events?limit=10"
```

---

### 4. Run Threat & Fraud Detection
`POST /detect`

Evaluates stored events using registered detection models (default: `IsolationForest_Baseline_v1`).

**Example Request:**
```bash
curl -X POST "http://127.0.0.1:8000/detect" \
  -H "Content-Type: application/json" \
  -d '{"limit": 50, "update_status": true}'
```

**Example Response:**
```json
{
  "status": "success",
  "model_name": "IsolationForest_Baseline_v1",
  "total_evaluated": 10,
  "anomalies_detected": 1,
  "results": [
    {
      "event_id": "a95c3b12-d922-4467-b5bf-40bf6c337b51",
      "anomaly_score": 78.42,
      "classification": "ANOMALOUS",
      "confidence": 0.5684,
      "model_name": "IsolationForest_Baseline_v1",
      "timestamp": "2026-09-20T10:15:30Z",
      "details": {
        "raw_decision_score": -0.129,
        "isolation_outlier": true,
        "source": "auth_service",
        "event_type": "login"
      }
    }
  ]
}
```

---

### 5. List Detection Models
`GET /detect/models`

Lists all registered detection models and their fitting status.

```bash
curl -X GET "http://127.0.0.1:8000/detect/models"
```

---

### 6. Run Behavioral Analytics (UEBA)
`POST /behavior/analyze`

Calculates deviation from baseline profiles across users/accounts.

**Example Request (Analyze All Stored Entities):**
```bash
curl -X POST "http://127.0.0.1:8000/behavior/analyze" \
  -H "Content-Type: application/json" \
  -d '{"limit": 50}'
```

**Example Request (Analyze Specific Entity):**
```bash
curl -X POST "http://127.0.0.1:8000/behavior/analyze" \
  -H "Content-Type: application/json" \
  -d '{"entity_id": "rishi"}'
```

**Example Response:**
```json
{
  "status": "success",
  "total_entities_analyzed": 1,
  "high_risk_entities": 1,
  "suspicious_entities": 0,
  "results": [
    {
      "entity_id": "alice",
      "deviation_score": 85.0,
      "behavior_status": "HIGH_RISK",
      "reasons": [
        "Activity from unobserved device: 'DEV-UNKNOWN-ATTACKER'",
        "Connection from unobserved IP address: '198.51.100.88'",
        "Activity from unobserved geographic location: 'Moscow'",
        "Activity at unusual hour (03:00 UTC), outside typical operating hours",
        "Transaction amount (50000.00) significantly deviates from baseline (mean: 165.00, max: 180.00)",
        "Action failure or denial recorded: 'FAILED'"
      ],
      "evaluated_events_count": 1,
      "baseline_events_count": 4,
      "details": {
        "thresholds": {
          "suspicious": 30.0,
          "high_risk": 70.0
        }
      }
    }
  ]
}
```

---

### 7. View Behavioral Profiles
`GET /behavior/profiles`

Returns historical baseline profiles (known devices, known IPs, locations, typical hours, transaction stats) for all entities.

```bash
curl -X GET "http://127.0.0.1:8000/behavior/profiles"
```

---

## Phase 5: Attack Graph & Graph Analytics

The Attack Graph engine converts normalized CanonicalEvents into a queryable graph structure using `NetworkX` as the backing engine. This enables discovering connections between disparate entities (users, devices, IPs) and finding potentially suspicious paths across the environment.

### Supported Entities (Nodes)
- `user`, `account`, `device`, `ip_address`, `server`, `domain`, `transaction`

### Supported Relationships (Edges)
- `logged_into`, `connected_to`, `accessed`, `transferred_to`, `associated_with`

### Graph Analytics Endpoints

#### 1. Rebuild / Update Graph
`POST /graph/update`
Clears and rebuilds the in-memory graph from all stored events (or incrementally processes specific events).

#### 2. Get Entity Node
`GET /graph/entity/{entity_id}`
Returns node metadata (risk score, first/last seen) and immediate neighbors.

#### 3. Get Ego-Neighborhood
`GET /graph/neighborhood/{entity_id}?depth=2`
Returns the local subgraph around an entity up to `depth` hops.

#### 4. Find Suspicious Paths
`GET /graph/path?source={src}&target={tgt}`
Finds shortest paths between two entities and flags them as potentially suspicious based on heuristic risk score thresholds.

#### 5. Centrality Metrics
`GET /graph/centrality/{entity_id}`
Returns Degree and Betweenness centrality (computed on the undirected projection).

#### 6. Graph Summary
`GET /graph/summary`
Returns total node/edge counts and entity distribution.

### Assumptions and Limitations
- The graph lives in-memory. A graph database (e.g., Neo4j) can replace the backing engine in future phases without changing the API layer.
- Ingestion updates the graph incrementally, while startup and `POST /graph/update` can rebuild it from persisted SQLite events. Nodes and edges retain linked event IDs and relationship provenance (`derived` or `heuristic`) for investigation.
- "Suspicious path" detection is a **heuristic** that flags paths where any node or edge exceeds a risk threshold. It does not definitively confirm a real attack.
- Centrality is computed on the undirected projection to account for sparse security telemetry relationships.

---

## Phase 6: Explainability (SHAP)

The Explainability module provides human-readable, feature-level insights into why a machine learning model flagged a specific event. It uses `shap.TreeExplainer` under the hood to calculate the precise contribution of each feature to the model's decision.

### Supported Models
- **Isolation Forest**: Explains how much each feature shortened the isolation path (thus contributing to an anomaly).
- **Random Forest Classifier**: Explains the feature impact on the probability of the positive (Threat) class.

### Explainability Endpoints

#### 1. Explain Event Prediction
`POST /explain`
```json
{
  "event_id": "evt-1234",
  "model_name": "IsolationForest_Baseline_v1" 
}
```
*Note: `model_name` is optional and defaults to the active anomaly detector.*

#### Example Output:
```json
{
  "status": "success",
  "event_id": "evt-1234",
  "model_name": "IsolationForest_Baseline_v1",
  "prediction": "ANOMALOUS",
  "prediction_score": 92.5,
  "feature_contributions": [
    {"feature_name": "amount", "feature_value": 50000.0, "contribution": 3.4},
    {"feature_name": "is_failed_action", "feature_value": 1.0, "contribution": 1.2}
  ],
  "top_positive_factors": [
    {"feature_name": "amount", "feature_value": 50000.0, "contribution": 3.4}
  ],
  "explanation_summary": "The strongest contributing factors driving the ANOMALOUS classification were amount, is_failed_action.",
  "disclaimer": "Explanation is based on SHAP feature contributions... NOT definitive real-world causality."
}
```

### Limitations & Considerations
- **Correlation vs. Causality**: SHAP values indicate how sensitive the model is to a feature and how that feature shifts the output relative to the expected baseline. They do *not* prove real-world causality.
- **Unfitted Models**: Explanations can only be generated for models that have been fitted on data, as SHAP requires the learned tree structures and baselines.

---

## Phase 7: Alert Management & Correlation

The Alert Correlation layer bridges the gap between raw events and human analysts by turning highly suspicious activity into meaningful security incidents. It acts continuously, examining high-risk events (e.g., Risk Score >= 75) to group logically related activities into actionable alerts.

### Key Capabilities
- **Deterministic Correlation**: Events are dynamically grouped by their primary entities (User ID, Account ID, Device ID, or IP Address). 
- **Time Window**: Alert correlation operates within a configurable time window (`correlation_window_seconds`, defaulting to 1 hour). If related high-risk activity persists or reoccurs within that window, the existing alert is seamlessly enriched rather than generating noisy duplicates.
- **Enrichment**: Alerts automatically ingest Context and Explainability summaries, including the primary detection factors, behavioral anomalies, and top SHAP feature contributions for the underlying events.
- **Alert Lifecycle**: Alerts can transition through states (`NEW`, `ACKNOWLEDGED`, `INVESTIGATING`, `RESOLVED`, `CLOSED`), mimicking a standard incident management workflow.

### Alert Architecture & Endpoints

#### 1. Retrieve Active Alerts
`GET /alerts?status=NEW&severity=CRITICAL`

Retrieves and filters correlated alerts, summarizing multiple underlying events into a single payload.

#### 2. Alert Detail View
`GET /alerts/{alert_id}`

Example output segment for a correlated alert:
```json
{
  "alert_id": "ALT-1A2B3C4D",
  "title": "Security Alert for user test_user_123",
  "severity": "CRITICAL",
  "risk_score": 92.5,
  "status": "NEW",
  "primary_entity_id": "test_user_123",
  "related_event_ids": ["evt-1", "evt-2"],
  "detection_summary": "ANOMALOUS",
  "behavioral_summary": "HIGH_DEVIATION",
  "explanation_summary": "The strongest contributing factors driving the ANOMALOUS classification were amount, ip_address."
}
```

#### 3. Manual Alert Correlation
`POST /alerts/correlate`
Accepts a list of `event_ids` to force the correlation engine to evaluate those specific events and update or generate alerts.

#### 4. Alert Status Management
`PATCH /alerts/{alert_id}/status`
```json
{
  "status": "INVESTIGATING"
}
```

### Assumptions and Limitations
- The correlation engine currently relies on exact-match entity identifiers to correlate events. Cross-entity graph-based correlation (e.g., matching a user to an IP without an explicit event link) is deferred for future enhancement.
- Time windows are evaluated purely based on `updated_at` time-diffs for active (non-closed) alerts.

---

## Phase 8: AI Security Copilot

The AI Security Copilot provides analyst-oriented natural-language responses using bounded deterministic retrieval over SentinelAI X data. It is not a full semantic/vector-search RAG system, and generated text is not guaranteed to be correct or fully grounded.

### Copilot Architecture
1. **API Layer**: Exposes `POST /copilot/query` to receive natural language questions.
2. **Context Builder**: Deterministically parses queries for known entity formats (Alert IDs, Event IDs, User/Device/IP IDs) or keywords. It pulls structured intelligence—risk assessments, explainability summaries, behavioral deviations, and attack graph relationships—from existing modules.
3. **LLM Provider Abstraction**: A clean interface (`BaseLLMProvider`) abstracts away the LLM backend. Currently powered by `GroqProvider` (using Llama-3, for instance), while a `MockLLMProvider` ensures unit tests execute flawlessly without consuming API credits.
4. **Structured Response**: Returns a `CopilotResponse` payload containing the LLM's answer alongside retrieved evidence, incident IDs, sources, alert IDs, event IDs, and graph paths. These references identify records used for context; they do not independently verify every generated claim.
5. **Bounded Operations**: Conversation history, evidence, context size, provider retries, and API requests are bounded. The provider-backed endpoint has a per-subject sliding-window rate limit.

### Context Retrieval Strategy
The Copilot currently employs a lightweight, deterministic retrieval strategy (without requiring a bulky vector database). It scans the user prompt for:
- Alert patterns (e.g., `ALT-[A-Z0-9]+`)
- Event patterns (e.g., `evt-...`)
- Entity patterns (e.g., `user_...`, `ip_address...`)
- Incident patterns (e.g., `INC-...`) and their linked alert/event evidence
- Graph paths (if multiple entities are mentioned, it automatically checks the Attack Graph for connections).

### Grounding & Safety Mechanisms
- **Context Guidance**: The system prompt instructs the LLM to use the provided structured context. This is a prompt-level safeguard, not a guarantee against hallucination; returned references identify retrieved records and do not prove every generated statement.
- **Insufficient Data Checks**: If the context builder finds nothing relevant, the API immediately short-circuits to an "insufficient data" response before even consulting the LLM.
- **No Action Execution**: The Copilot cannot autonomously isolate hosts, reset passwords, or modify records. It provides read-only analyst recommendations.
- **Secret Protection**: API Keys are isolated in environment variables.
- **Prompt-Injection Boundary**: Retrieved database and analyst text is passed as untrusted evidence; the system prompt explicitly rejects instructions embedded in records.
- **Provider Failure Handling**: Missing keys, timeouts, rate limits, malformed responses, and provider HTTP errors return a bounded local evidence summary and an explicit provider status.

### Groq Configuration & Environment Setup
To enable the Copilot, you must configure the LLM provider via a local `.env` file.

1. Create a file named `.env` in the root of the project (`d:\SentinelAi\.env`).
2. Add your Groq API Key and Model setting:
   ```env
   GROQ_API_KEY=gsk_your_real_api_key_here
   GROQ_MODEL=llama-3.1-8b-instant
   ```
3. Restart the backend:
   ```bash
   uvicorn backend.app.main:app --reload
   ```

*Note: The `.env` file is included in `.gitignore` and must never be committed to source control.*

### Copilot Endpoints

#### `POST /copilot/query`

**Request:**
```json
{
  "query": "Is there a connection between user_123 and 192.168.1.1? Summarize any active alerts."
}
```

**Response:**
```json
{
  "status": "success",
  "answer": "Based on the Attack Graph, user_123 connected to 192.168.1.1. There is an active CRITICAL alert (ALT-XYZ) highlighting anomalous volume.",
  "confidence": "UNASSESSED",
  "sources": [
    "GraphPath:user_123->192.168.1.1",
    "Alert:ALT-XYZ"
  ],
  "relevant_alert_ids": ["ALT-XYZ"],
  "relevant_event_ids": [],
  "relevant_entity_ids": ["user_123", "192.168.1.1"],
  "relevant_graph_paths": [
    {
      "source_id": "user_123",
      "target_id": "192.168.1.1",
      "path_found": true
    }
  ],
  "recommendations": []
}
```

### Known Limitations
- Conversation history is accepted per request for follow-up grounding but is not persisted server-side across sessions.
- Retrieval relies on deterministic ID extraction and structured keywords; complex semantic search and vector embeddings are not implemented. The current evidence-oriented workflow does not yet justify the operational cost of a vector index, and Copilot confidence is not calibrated.

---

## Persisted Incident / Case Management

Alerts remain the correlation output; incidents are the persisted analyst case layer built from one or more alerts and/or events. Incidents store lifecycle state, severity, risk score, owner, linked evidence, timeline entries, and audit history in normalized SQLite tables.

### Incident Endpoints

- `POST /incidents` creates a case from existing `alert_ids` and/or `event_ids`.
- `GET /incidents` lists cases with bounded status, severity, owner, and limit filters.
- `GET /incidents/{incident_id}` retrieves the complete case and evidence.
- `PATCH /incidents/{incident_id}` updates title, description, owner, severity, or validated lifecycle status.
- `POST /incidents/{incident_id}/evidence` adds an alert, event, graph, Copilot, report, or analyst-note evidence link.
- `POST /incidents/{incident_id}/timeline` records an analyst timeline event.
- `GET /incidents/{incident_id}/audit` retrieves lifecycle and evidence-change history.
- `POST /reports/generate/incident/{incident_id}` exports a report from the persisted case, including its case timeline and evidence context.

Valid status transitions are enforced. Incident endpoints require separate `incidents:read` and `incidents:write` permissions. Set `SENTINEL_DATA_ISOLATION_MODE=tenant` to route each verified Auth0 subject to an independently bound SQLite database; `single_operator` preserves the legacy shared database and requires `SENTINEL_OPERATOR_SUBJECT` outside development.

---

## Phase 9: Automated Response (SOAR Simulation)

The Automated Response module acts as a safe, deterministic SOAR (Security Orchestration, Automation, and Response) layer. It continuously evaluates correlated security alerts against a set of predefined policy rules to recommend response actions. **Crucially, this phase is 100% simulated.** It will never automatically execute destructive commands, modify firewalls, suspend real accounts, or alter cloud resources.

### Response Architecture & Approval Boundary
1. **Policy Evaluation**: The `ActionPolicyEngine` consumes an `Alert` along with its enriched context (Risk Score, Severity, Entity Type, Behavioral Deviations).
2. **Recommended Actions**: Deterministic response actions are generated with a default status of `RECOMMENDED`.
3. **Approval Boundary**: A strict human-in-the-loop requirement prevents actions from progressing automatically. Analysts must review and patch the status to `APPROVED`.
4. **Simulation**: The `/response/simulate` endpoint executes the approved action *in simulation mode only*, logging the success internally and updating the state to `SIMULATED`.
5. **Audit Logging**: Every state transition (`RECOMMENDED` -> `APPROVED` -> `SIMULATED`, or `REJECTED`) is recorded in an immutable SQLite audit trail.

### Supported Action Types & Rules
- `BLOCK_IP`: Recommended for `CRITICAL` alerts where the primary entity is an IP Address.
- `DISABLE_ACCOUNT`: Recommended for `CRITICAL` alerts targeting a user or account.
- `ISOLATE_DEVICE`: Recommended for `HIGH` or `CRITICAL` alerts targeting a specific device.
- `TERMINATE_SESSION` / `REQUIRE_REAUTHENTICATION`: Recommended when the behavioral analysis surfaces an authentication anomaly (`HIGH_DEVIATION`).
- `ESCALATE_ALERT`: The default fallback escalation for any `HIGH` or `CRITICAL` incident.

### Copilot Isolation
The AI Security Copilot (Phase 8) operates in a strictly read-only advisory capacity. It is structurally prohibited from triggering the response API, ensuring that generative AI cannot inadvertently isolate hosts or terminate sessions.

### Endpoints

#### 1. Generate Recommendations
`POST /response/recommend/{alert_id}`

Evaluates an alert and persists the recommended actions to the database.

#### 2. Review and Filter Actions
`GET /response/actions`
`GET /response/actions/{action_id}` (includes full audit trail)

#### 3. Analyst Approval (Human Boundary)
`PATCH /response/actions/{action_id}/status`
```json
{
  "status": "APPROVED",
  "reason": "Verified anomalous authentication. Approving session termination."
}
```

#### 4. Execute Simulation
`POST /response/simulate/{action_id}`

Safely "executes" the action in the mock environment and returns the final `SIMULATED` state. If called before approval, this endpoint forcefully rejects the request.

---

## Phase 10: Automated Incident Reports (PDF)

The Reports module acts as the final fusion layer for SentinelAI X, automatically synthesizing all intelligence (Detection, UEBA, Graph, Explainability, and Response) into structured, professional PDF incident reports.

### Report Generation Architecture
1. **Intelligence Collection**: The `ReportService` queries all existing modules without duplicating risk calculations or re-running detection models.
2. **Timeline Construction**: It builds a chronological timeline incorporating the alert creation, the underlying causal events, and the simulated response actions.
3. **Structured Compilation**: Findings are assembled into an `IncidentReport` model, documenting detection summaries, behavioral deviations, attack graph paths, and SHAP explainability summaries.
4. **PDF Engine**: Uses `reportlab` to render a clean, professional PDF containing tabular metadata, executive summaries, and distinct sections for each intelligence vertical.
5. **Safe Storage**: Report metadata is saved in SQLite, while the PDF is safely persisted to `backend/reports_output/`. Path traversal is strictly prevented by generating safe, system-assigned filenames.

### Endpoints

#### 1. Generate Report & PDF
`POST /reports/generate/{alert_id}`

Triggers the full intelligence collection, builds the timeline, saves metadata to the DB, and generates the PDF on disk. Returns the structured JSON representation of the report.

#### 2. List Reports
`GET /reports`
`GET /reports?alert_id={alert_id}`

Lists the metadata of previously generated reports.

#### 3. Fetch Report Details
`GET /reports/{report_id}`

Returns the full JSON metadata of a specific report.

#### 4. Download PDF
`GET /reports/{report_id}/download`

Returns the generated PDF file stream via `FileResponse`.

---

## Model Training & Evaluation CLI

### Train Baseline Isolation Forest
```bash
python -m backend.ml.train --model anomaly --contamination 0.15
```

### Empirical Evaluation
```bash
python -m backend.ml.evaluate --artifact backend/ml/artifacts/isolation_forest.joblib
```

---

## Running the Automated Test Suite

Run the full backend pytest suite:
```bash
python -m pytest backend/tests -v
```
