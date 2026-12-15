# SentinelAI X

**Unified Threat, Fraud & Intelligence Platform**  
*One platform for event ingestion, security analytics, investigation, and analyst workflows.*

SentinelAI X is a modular security-operations demo that turns heterogeneous security and transaction events into a common event model, runs anomaly and behavioral analysis, correlates alerts, and supports investigation through an attack graph, an evidence-aware AI Copilot, incident case management, response simulation, and PDF reporting.

> **Project status:** Working portfolio/staging application. The latest implementation is on [`staging/auth0-preview`](https://github.com/theesleek/SentinelAi/tree/staging/auth0-preview). It is not a production SOC service and must not be used for real incident response or sensitive operational data.

## Preview

- **Frontend preview:** [Open SentinelAI X](https://sentinelai-x-staging-git-stagin-3cbe4d-rishis-projects-e8eb6900.vercel.app/)
- **Backend health:** [Render API health](https://sentinelai-x-staging-ax8g.onrender.com/health)
- **API reference:** [FastAPI Swagger UI](https://sentinelai-x-staging-ax8g.onrender.com/docs)

The Vercel staging preview is protected by team SSO, and the application workspace requires Auth0 sign-in. A reviewer may need access to those systems before the hosted demo can be opened. The Render service is a free staging instance with ephemeral storage; records and generated reports can be lost after sleep, restart, redeployment, or platform maintenance.

## What it does

| Area | Implemented capability |
|---|---|
| Event ingestion | CSV upload, schema/header normalization, timestamp parsing, and conversion to a canonical event structure. |
| Detection | Isolation Forest anomaly detection and a model registry for supported detectors. |
| Behavioral analytics | Entity baselines and deviation analysis across observed activity. |
| Risk assessment | Combines available detection and behavioral signals into risk assessments. |
| Attack graph | NetworkX-backed entity relationships, neighborhoods, paths, graph summary, and centrality metrics. |
| Explainability | SHAP-based feature contribution explanations for supported fitted tree models. |
| Alert management | Alert listing, severity/risk views, correlation, details, status management, and tenant-wide risk ranking. |
| Incident workspace | Case creation and updates, linked alerts/events, evidence, timeline notes, ownership/status, and audit history. |
| AI Security Copilot | Groq-backed responses using bounded tenant evidence, platform documentation, or general cybersecurity knowledge. |
| Response workflow | Recommended actions with analyst approval/rejection and simulated execution; no real containment action is performed. |
| Reporting | Incident/alert report generation, report listing, and PDF download. |

Financial and UPI-style transaction records can be ingested into the common event model and analyzed through the available detection and behavioral workflows. Do not describe this as a separately validated production UPI-fraud model.

## Architecture

```mermaid
flowchart TD
    U[Analyst] --> FE[React + Vite dashboard]
    FE --> A[Auth0 sign-in and access token]
    FE --> API[FastAPI API]
    API --> AUTH[JWT validation and permission checks]
    AUTH --> DB[(Tenant-scoped SQLite)]
    API --> ING[CSV ingestion and canonical event normalization]
    ING --> DB
    DB --> DET[Anomaly detection and behavioral analytics]
    DET --> RISK[Risk assessment and alert correlation]
    DB --> GRAPH[NetworkX attack graph]
    DET --> SHAP[SHAP explainability]
    API --> INC[Incident workspace and audit history]
    API --> SOAR[Analyst-reviewed response simulation]
    API --> PDF[PDF report generation]
    API --> CTX[Bounded Copilot context builder]
    CTX --> GROQ[Groq LLM provider]
```

### Main technology choices

- **Backend:** Python 3.11, FastAPI, Pydantic, SQLite, SQLAlchemy components.
- **Analytics / ML:** scikit-learn, Isolation Forest, SHAP, pandas, NumPy, NetworkX.
- **AI:** Groq API through an OpenAI-compatible chat-completions interface.
- **Frontend:** React 19, Vite, Tailwind CSS, React Router, Framer Motion, Recharts, and React Flow.
- **Identity:** Auth0 SPA authentication, JWT validation, and permission-based API authorization.
- **Reporting:** ReportLab PDF generation.
- **Hosting:** Vercel frontend preview and Render backend staging.
- **Verification:** pytest, Playwright browser tests, and Vite production build in GitHub Actions.

## How the investigation workflow fits together

1. **Ingest:** upload a supported CSV or use a synthetic sample. Records are normalized to the platform's canonical event model.
2. **Analyze:** run detection, behavioral analytics, and risk assessment against the authorized data scope.
3. **Triage:** review generated alerts, severity, risk score, and available supporting records.
4. **Investigate:** pivot through related users, IP addresses, devices, and other entities in Attack Graph.
5. **Document:** create an incident, link evidence, record timeline notes, and inspect its audit history.
6. **Ask:** query the Copilot about an alert, incident, graph relationship, platform workflow, or general cybersecurity topic. Tenant findings are kept separate from general security explanations.
7. **Review and report:** review response recommendations, simulate an approved action, and generate a PDF report.

Use synthetic records for demonstrations. Anomaly scores, risk scores, and graph paths are analytical signals; they do not prove malicious activity or real-world causality.

## Security and safety controls

- Auth0 access tokens are validated using RS256, issuer, audience, and required token claims.
- API routes enforce permission scopes; tenant mode derives a separate SQLite database from the verified Auth0 subject.
- CORS uses explicitly configured origins rather than a wildcard in staging/production.
- Request bodies and uploads have configurable size limits.
- Browser security response headers are set by the backend.
- Copilot context is bounded and structured evidence is treated as untrusted data, not instructions.
- Copilot requests use a configurable **in-process** per-subject rate limit; this is not a distributed gateway limit.
- Response actions stop at analyst review and simulation. The application does not block accounts, isolate hosts, or execute external remediation.

## Local development

### Prerequisites

- Python **3.11**
- Node.js **22**
- npm

### 1. Configure the backend

From the repository root:

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.lock.txt
Copy-Item .env.example .env
```

Edit `.env` and provide:

- `AUTH0_DOMAIN` and `AUTH0_AUDIENCE` for authenticated API use.
- `GROQ_API_KEY` to enable provider-backed Copilot responses.

The checked-in example uses development mode and a local SQLite database. Without valid Auth0 values, protected API calls cannot authenticate. Without a Groq key, the Copilot provider is not configured. Never commit real credentials.

Start the API:

```powershell
python -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

API docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

### 2. Configure the frontend

In a second terminal:

```powershell
cd frontend
npm ci
Copy-Item .env.example .env.local
```

Set the Auth0 SPA values in `frontend/.env.local`:

- `VITE_AUTH0_DOMAIN`
- `VITE_AUTH0_CLIENT_ID`
- `VITE_AUTH0_AUDIENCE`

The default `VITE_API_BASE_URL=/api` uses the Vite development proxy to reach the backend at `http://127.0.0.1:8000`.

Start the frontend:

```powershell
npm run dev
```

Open [http://localhost:5173](http://localhost:5173).

Only public browser configuration belongs in `VITE_*` variables. Never put a Groq API key, Auth0 client secret, database credential, or other server secret in the frontend environment.

## Verification

Run backend checks from the repository root:

```powershell
python -m compileall -q backend
python -m pytest backend/tests -q
```

Run frontend checks from `frontend/`:

```powershell
npm ci
npm run build
npx playwright install chromium
npm run test:e2e
```

The Playwright scenarios cover Copilot response/evidence rendering, Attack Graph relationship rendering, and incident evidence/timeline interaction. Their API responses are mocked; they are browser UI tests, not a claim of full hosted-system end-to-end coverage.

GitHub Actions runs backend compilation, the pytest suite, the Vite production build, and the Playwright browser tests on the configured branches.

## Current staging boundaries and known limitations

These are deliberate boundaries of the current free demo deployment, not hidden production capabilities:

- **Ephemeral persistence:** staging writes tenant SQLite databases under `/tmp/tenants` and generated reports under `/tmp/reports`. There is no persistent disk or automated backup. Data may disappear after sleep, restart, redeploy, replacement, or maintenance.
- **Single-instance topology:** the staging SQLite setup is intended for one service instance and one application worker. It is not a horizontally scalable persistence design.
- **CIC-IDS2017 model disabled:** hosted CIC-IDS2017 model use is not approved in this demo. Its prediction/readiness path is unavailable. Do not present the project as currently serving CIC-IDS2017 inference or quote model performance from this staging deployment.
- **No live SOAR:** response recommendations are reviewed by an analyst and executed only as simulations.
- **No production ML claims:** synthetic/sample records demonstrate workflow behavior; they do not establish real-world detection accuracy, false-positive rates, or independent model validation.
- **External AI dependency:** Copilot answer generation depends on the configured Groq provider and can be unavailable when the provider, key, quota, or network is unavailable.
- **Access-protected preview:** Vercel SSO and Auth0 can prevent unauthorised reviewers from opening the hosted workspace.
- **Not production-certified:** the current deployment is a portfolio/staging demonstration, not a service for real security operations, financial decisions, or live incident handling.

See [DEPLOYMENT.md](./DEPLOYMENT.md) for deployment, storage, and rollback boundaries, and [STAGING_WITHOUT_CICIDS2017.md](./STAGING_WITHOUT_CICIDS2017.md) for the model-independent staging scope.

## Project team

- **Rishi Srivastava — Project Lead & Lead Developer:** overall architecture, backend, AI/ML implementation, API integration, and system integration.
- **Anshika — Research, Quality & Documentation Lead:** requirements research, test planning, validation, quality assurance, technical documentation, and presentation.
- **Rishab — Frontend Development Associate:** frontend component implementation, UI development support, and interface refinement.

## Repository

- **Latest implementation branch:** [`staging/auth0-preview`](https://github.com/theesleek/SentinelAi/tree/staging/auth0-preview)
- **Latest verified backend/Copilot source commit:** [`1551790`](https://github.com/theesleek/SentinelAi/commit/15517905967881e387d0f4bb40a52a59647f70dd)

The repository's default `main` branch has not been promoted to this staging implementation. Use the branch link above when reviewing the latest application source.
