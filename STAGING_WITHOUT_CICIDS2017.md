# SentinelAI X — staging without CIC-IDS2017

## Verdict

**MODEL-INDEPENDENT FREE DEMO STAGING READY LOCALLY**

The application process can start without the CIC-IDS2017 model. The current [render.staging.yaml](./render.staging.yaml) uses `/health/live` as its service liveness check, while `/health` remains the database/application readiness endpoint and `/cicids2017/ready` remains an explicit model-readiness endpoint that intentionally returns `503` when the model is unavailable. The current free demo does not require model readiness or inference.

## Independent features

The following capabilities do not load or require the CIC-IDS2017 artifact:

- Auth0 authentication, JWT validation, permissions, and tenant identity derivation.
- Tenant-scoped SQLite initialization and database readiness.
- Event ingestion and persisted event retrieval.
- Existing detection workflows and their configured detection models.
- UEBA/behavioral analytics and risk scoring.
- Alert listing, status updates, and correlation.
- Incident creation, updates, evidence, timeline, ownership, and audit history.
- Attack Graph updates, entity/neighborhood/path/summary queries, and graph inspection based on persisted events.
- Copilot evidence retrieval and conversation handling. LLM-generated answers remain dependent on the configured provider; provider-unavailable behavior is separate from CIC-IDS2017.
- Response recommendations and simulated response records.
- Incident report generation, report listing, and PDF download.
- Frontend navigation and pages for ingestion, command center, alerts, incidents, graph, Copilot, and reports, subject to Auth0/API/provider configuration.

These features must be tested with synthetic records and must not be described as CIC-IDS2017 predictions.

## Model-dependent features

Only the explicit CIC-IDS2017 path depends on the artifact:

- `POST /cicids2017/predict`, protected by `cicids2017:predict`.
- `GET /cicids2017/ready`, when model readiness is required.
- The CIC-IDS2017 model preparation invoked during FastAPI lifespan startup.
- The CIC-IDS2017 benchmark/evaluation tooling and any client that explicitly calls the prediction endpoint.

The endpoint accepts pre-extracted feature JSON and is not a raw-PCAP or live-traffic interface. The expected model contract remains version `cicids2017-binary-v1`, 77 features, and the configured checksum `E72FCC44A8DD999B67D19D7561DA1FBD51D5E1039E7AC92C07F1F574E6C7D8FD`.

No frontend component currently calls `/cicids2017/predict` or renders CIC-IDS2017 readiness. The frontend includes the `cicids2017:predict` permission in its authorization configuration, but model-specific UI behavior is not present.

## Startup and model-gate behavior

In [backend/app/main.py](./backend/app/main.py), the lifespan calls `prepare_cicids2017_artifact()`. With `SENTINEL_ENV=staging` and `CICIDS2017_MODEL_HOSTED_USE_APPROVED=false`, the artifact helper raises a controlled preparation error. The lifespan catches that error, stores a generic model-unavailable state, initializes the database, and continues application startup.

The API then fails closed:

- `/cicids2017/predict` returns `503` with a generic model-unavailable response.
- `/cicids2017/ready` returns `503` with a generic model-unavailable response.
- `/health` checks core/database readiness independently.

The existing focused tests verify this behavior: `19 passed` for `backend/tests/test_cicids2017_api.py` and `backend/tests/test_health.py`.

There is no hidden model deserialization requirement for the other routes. The model helper returns without loading an artifact when no model configuration exists, and staging errors are isolated to model state. The remaining deployment blocker is the Render health-check path, not application lifespan startup.

## Frontend behavior

The frontend API layer handles authentication failures and individual pages handle request failures with user-visible error states. Since no current frontend component invokes the CIC-IDS2017 endpoints, model-unavailable `503` responses do not block the existing screens.

If model controls are added later, they must explicitly render an unavailable/disabled state for `503`, must not present unavailable predictions as benign results, and must not expose model paths, artifact URLs, checksums, or credentials.

## Required configuration for model-independent staging

The following remains required even when CIC-IDS2017 is disabled:

- `SENTINEL_ENV=staging`.
- `SENTINEL_DATA_ISOLATION_MODE=tenant`.
- Ephemeral `/tmp` storage for tenant databases and reports; no Render disk.
- Single Render instance and single application worker for SQLite.
- `SENTINEL_DB_PATH=/tmp/sentinelai-staging.db`.
- `SENTINEL_TENANT_DB_DIR=/tmp/tenants`.
- `SENTINEL_REPORTS_DIR=/tmp/reports`.
- Valid `AUTH0_DOMAIN`, `AUTH0_AUDIENCE`, and exact `ALLOWED_ORIGINS`.
- Auth0 RBAC/permissions and separate staging test identities.
- Frontend `VITE_API_BASE_URL`, `VITE_AUTH0_DOMAIN`, `VITE_AUTH0_CLIENT_ID`, and `VITE_AUTH0_AUDIENCE`.
- `CICIDS2017_MODEL_HOSTED_USE_APPROVED=false`.

For a model-independent deployment, model URL, token, and allowlist must not be used to bypass the approval gate. The local model artifact must remain ignored and untracked.

## Safe test plan

Free demo staging can be tested without CIC-IDS2017 as follows:

1. Start the backend with staging environment validation, tenant mode, temporary paths, valid Auth0 settings, and the model gate false.
2. Confirm `/health` returns database health; `/cicids2017/ready` may return `503` without leaking model configuration and is not a free-demo acceptance requirement.
3. Confirm protected routes reject unauthenticated, expired, wrong-issuer, wrong-audience, and insufficient-permission requests.
4. Authenticate two separate synthetic users and prove event, alert, incident, evidence, graph, Copilot, report, and PDF isolation by ID, filter, search, and modified parameters.
5. Execute the synthetic workflow: ingestion → detection → alerts → correlation → incident → graph → Copilot evidence retrieval → report/PDF. Clearly label all data as synthetic and omit CIC-IDS2017 prediction claims.
6. Treat tenant databases, incidents, graph state, reports, audit history, and in-memory state as disposable; do not require persistence after restart or redeployment.
7. Exercise provider failure, rate limits, malformed requests, empty states, unauthorized states, and report/download failures.
8. Verify frontend logout/account switching does not retain tenant-scoped data.

## Known limitations

- CIC-IDS2017 prediction and model readiness remain unavailable by design while hosted use is not approved.
- Free staging uses `/health/live` as the service liveness check and `/health` for database readiness; model readiness remains unavailable unless separately approved.
- Copilot answer generation still depends on the configured Groq provider; evidence retrieval can be tested independently, but provider-backed answers may be unavailable.
- Synthetic/sample data demonstrates application workflow only. It is not independent ML validation and must not be presented as real CIC-IDS2017 performance.
- SQLite uses the documented single-instance/single-worker topology and ephemeral storage; data loss after restart or redeployment is expected.
- Auth0 hosted verification and Render/Vercel deployment verification remain external activities.

## Deployment prerequisites

Before model-independent staging can proceed, the project owner/operator must:

1. Confirm the free Render service uses `/health/live`, no disk, temporary paths, and the model gate false.
2. Configure staging Auth0/Vercel values and exact CORS origin.
3. Confirm single-instance SQLite topology and document ephemeral data loss.
4. Obtain explicit staging deployment authorization.
5. Run the model-independent acceptance tests above.

No model ownership, redistribution, or hosted-use approval is required to test the non-model workflows, but no model artifact may be loaded, uploaded, or hosted. The hosted model approval flag remains disabled and production configuration is out of scope.
