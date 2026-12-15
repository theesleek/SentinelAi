# SentinelAI X staging operator checklist

This checklist prepares a controlled staging configuration. It does not authorize deployment, create infrastructure, or grant model rights. Do not place secrets, tokens, signed URLs, or private artifact contents in Git, frontend variables, tickets, or logs.

## Approval gates

Complete these gates in order and retain the written approvals outside the repository:

1. **Hosted model use:** written permission from the project owner and rights holder, if different, to use the CIC-IDS2017 model in a private hosted staging service. This is a hard blocker before setting `CICIDS2017_MODEL_HOSTED_USE_APPROVED=true`.
2. **Ownership and provenance:** confirmation of who trained the model, the source dataset/version, training pipeline, and the recorded SHA-256. This is a hard blocker for an approved hosted artifact.
3. **License and redistribution:** legal/rights-holder determination covering the dataset and trained artifact. Private hosting does not establish public redistribution permission. This is a hard blocker for any public distribution.
4. **Private storage:** infrastructure authorization for a private HTTPS artifact location, access policy, token handling, retention, and rotation. This is a hard blocker for hosted model startup.
5. **Infrastructure configuration:** operator approval of the Render Free service with no disk, environment variables, Auth0 application/API settings, Vercel project settings, and CORS origin. This is a hard blocker for staging configuration.
6. **Deployment:** explicit staging deployment authorization from the project owner. This task does not provide that authorization.

## Render staging configuration

Configure these only on the staging backend service. Values marked `sync:false` in `render.staging.yaml` must be supplied through the Render dashboard or an approved secret-management process. Verify values by checking names, effective non-secret configuration, health responses, and deployment logs; never print secret values.

| Variable or setting | Required value/action | Owner | Hard blocker | Safe verification |
|---|---|---|---|---|
| `PYTHON_VERSION` | Keep the version declared by `render.staging.yaml`. | Infrastructure operator | Yes | Confirm runtime version in non-sensitive startup diagnostics. |
| `SENTINEL_ENV` | `staging`. | Infrastructure operator | Yes | Confirm a sanitized environment label only. |
| `SENTINEL_DATA_ISOLATION_MODE` | `tenant`. | Project owner/operator | Yes | Run two-user isolation tests. |
| `SENTINEL_DB_PATH` | `/tmp/sentinelai-staging.db` for the free demo. | Infrastructure operator | Yes | Confirm temporary path; do not claim restart persistence. |
| `SENTINEL_TENANT_DB_DIR` | `/tmp/tenants` for the free demo. | Infrastructure operator | Yes | Run cross-tenant negative tests during the current instance lifetime. |
| `SENTINEL_REPORTS_DIR` | `/tmp/reports` for the free demo. | Infrastructure operator | Yes | Generate and download a report during the current instance lifetime. |
| `MAX_UPLOAD_SIZE_MB`, `MAX_REQUEST_SIZE_MB` | Retain approved bounded values from the staging configuration. | Project owner/operator | Yes | Submit boundary and oversized requests without exposing payload data. |
| `ALLOWED_ORIGINS` | Exact deployed Vercel staging origin(s), comma-separated as supported; no wildcard. | Infrastructure operator | Yes | Preflight from the approved origin succeeds; an unapproved origin fails. |
| `AUTH0_DOMAIN` | Auth0 tenant domain for staging. | Auth0/project operator | Yes | Validate issuer without logging tokens. |
| `AUTH0_AUDIENCE` | Exact audience of the registered SentinelAI API. | Auth0/project operator | Yes | Test valid and wrong-audience tokens; record status codes only. |
| `SENTINEL_OPERATOR_SUBJECT` | Leave unset/unused in tenant mode unless the documented compatibility mode is explicitly selected. | Project owner/operator | No in tenant mode | Confirm tenant mode derives identity from the verified JWT subject. |
| `CICIDS2017_MODEL_HOSTED_USE_APPROVED` | Keep `false` until written hosted-use approval is complete; set `true` only after that approval. | Project owner + rights holder | Yes for model features | With false/missing approval, readiness and prediction remain safely unavailable. |
| `CICIDS2017_MODEL_URL` | Private HTTPS artifact URL supplied by the storage operator; never a public Git URL. | Infrastructure operator | Yes if model is enabled | Check scheme and host policy without displaying the URL or query parameters. |
| `CICIDS2017_MODEL_TOKEN` | Backend-only secret, if the artifact store requires bearer authentication. | Infrastructure operator | Conditional | Confirm configured/not configured and test download without logging headers. |
| `CICIDS2017_MODEL_ALLOWED_HOSTS` | Exact normalized hostname(s) for the approved artifact service; no suffix or wildcard matching. | Infrastructure operator | Yes if model is enabled | Compare sanitized host configuration and verify rejected lookalike/internal hosts. |
| `CICIDS2017_MODEL_PATH` | Persistent path under `/var/data/models/`. | Infrastructure operator | Yes if model is enabled | Verify only the sanitized path class and readiness result. |
| `CICIDS2017_MODEL_CACHE_DIR` | Persistent model cache directory under `/var/data/models/`. | Infrastructure operator | Yes if model is enabled | Confirm cache survives restart and invalid cache fails closed. |
| `CICIDS2017_MODEL_SHA256` | Independently verified expected checksum: `E72FCC44A8DD999B67D19D7561DA1FBD51D5E1039E7AC92C07F1F574E6C7D8FD`. | Rights holder + project owner | Yes if model is enabled | Compare checksum out of band; do not deserialize or print model data. |
| `CICIDS2017_MODEL_MAX_BYTES` | Approved finite maximum large enough for the authorized artifact. | Project owner/operator | Yes if model is enabled | Exercise size enforcement with a test response or known test fixture. |
| Model timeout/retry settings | Keep bounded connection/read timeout and retry values from staging configuration. | Infrastructure operator | Yes if model is enabled | Test timeout and transient failure handling with mocks before deployment. |
| `GROQ_API_KEY` | Must remain unset; Groq-backed Copilot is disabled for strict ₹0/month staging. | Project owner/operator | Yes | Confirm absent without printing environment values. |
| `GROQ_MODEL` | `groq/compound` may remain non-secret; it does not enable Copilot. | Project owner | No | Confirm no key is configured. |
| Render disk | No disk; use the free plan and temporary `/tmp` paths. | Infrastructure operator | Yes | Confirm no disk, no paid plan, and no horizontal scaling. |
| Start and health checks | Preserve the locked install, Uvicorn start command, `/health/live` Render liveness check, and `/health` database readiness check; use `/cicids2017/ready` separately for model readiness. | Infrastructure operator | Yes | Inspect deployment settings and query `/health/live` plus `/health`; query `/cicids2017/ready` only when model readiness is approved. |

SQLite databases and reports use ephemeral `/tmp` paths in the current free demo. The current architecture is single-instance/single-worker for SQLite safety; data may disappear after sleep, restart, redeployment, replacement, or platform maintenance. Do not scale horizontally without a separately approved database architecture.

## Vercel frontend configuration

Only public frontend configuration belongs in Vercel/Vite variables. None of these values is a secret, and no backend token, artifact URL, signed query string, Groq key, or model approval credential may use a `VITE_*` variable.

| Variable | Required value/action | Owner | Hard blocker | Safe verification |
|---|---|---|---|---|
| `VITE_API_BASE_URL` | Exact SentinelAI staging backend origin. Do not use a localhost URL. | Infrastructure operator | Yes | Inspect the built public configuration for the intended origin only. |
| `VITE_AUTH0_DOMAIN` | Same staging Auth0 domain used by the backend issuer. | Auth0/project operator | Yes | Complete login/logout and inspect issuer metadata, not tokens. |
| `VITE_AUTH0_CLIENT_ID` | SPA client ID for the staging frontend. | Auth0/project operator | Yes | Confirm login uses the intended client; client IDs are public identifiers. |
| `VITE_AUTH0_AUDIENCE` | Same API audience configured on the backend. | Auth0/project operator | Yes | Call a protected endpoint with a valid staging session. |
| Frontend build | Use `frontend/.env.production.example` as the variable-name reference and the existing Vercel SPA rewrite. | Infrastructure operator | Yes | Run the production build and open protected/unprotected routes. |

## Auth0 setup and authorization

The Auth0 operator must configure a staging SPA application and SentinelAI API, use the exact staging frontend origin in callback/logout/web-origin settings, and configure RBAC/permissions for the API. Do not invent domains here; substitute the actual approved staging origin in the operator console.

Verify at least:

- Login, logout, callback, and silent token renewal work in the staging browser origin.
- Issuer, audience, signature, expiration, and required permissions are enforced.
- Unauthenticated, expired, wrong-issuer, wrong-audience, and insufficient-permission requests fail without sensitive error details.
- The API derives tenant identity only from the verified JWT subject; no request parameter, header, query value, or frontend setting can override it.
- The permission set matches the backend route requirements documented in `DEPLOYMENT.md`.

Auth0 configuration is supplied by the Auth0/project operator. The project owner must approve the permission model; the infrastructure operator must verify CORS and deployment wiring.

## Safe deployment runbook

The following order is mandatory. Steps 4 onward are preparation instructions only and were **not executed** by this task.

1. Obtain written hosted-use, ownership/provenance, and license/redistribution decisions from the project owner and rights holder/legal reviewer.
2. Confirm the model identity, feature contract, version `cicids2017-binary-v1`, class mapping, and SHA-256 out of band.
3. Obtain infrastructure/operator authorization for staging and for the private artifact storage design.
4. Provision the approved private artifact storage outside this task; use HTTPS, exact-host access control, least privilege, retention, and secret rotation.
5. Configure staging-only Render variables and temporary paths; do not add a disk or paid plan. Keep hosted model approval false and `GROQ_API_KEY` unset.
6. Configure the Auth0 staging SPA/API and Vercel public variables.
7. Verify exact CORS origins, issuer/audience validation, permissions, and browser callback/logout origins.
8. Obtain explicit staging deployment authorization.
9. Deploy the staging service through the approved operator workflow. No deployment was performed here.
10. Run the acceptance tests below and retain status-only evidence without tokens, signed URLs, prompts, or private data.
11. Prepare rollback: record the previous service version, database backup/checksum procedures, artifact checksum, disk snapshot/backup plan, and the operator who can restore them.

## Staging acceptance tests

Run only after deployment authorization and configuration are complete:

1. Query `/health/live` and `/health`; confirm process liveness and database readiness. Query `/cicids2017/ready` only when approved, verified model readiness is in scope.
2. Confirm protected routes reject unauthenticated requests and malformed/expired/wrong-issuer/wrong-audience tokens.
3. Authenticate two distinct users. Ingest data for each and prove that events, alerts, incidents, evidence, graphs, Copilot retrieval, exports, reports, and PDFs cannot cross tenant boundaries by ID, filter, search, or modified request parameters.
4. Exercise ingestion, detection, alert correlation, incident lifecycle, evidence attachment, graph refresh/inspection, Copilot grounding, report generation, and PDF download.
5. Restart the service and repeat persistence and isolation checks.
6. Confirm invalid model artifacts, missing approval, failed downloads, redirects, wrong checksum, and oversized responses leave readiness/prediction unavailable without leaking paths, tokens, or signed URLs.
7. Exercise rate limits, malformed payloads, empty states, provider failure, and frontend loading/error/unauthorized states.
8. Confirm frontend logout/account switching does not retain tenant-scoped data in browser state.

## Backup, rollback, and incident handling

- Back up tenant SQLite databases and reports using an approved operator procedure before first staging data is collected and before upgrades.
- Record backup timestamps, service version, schema version, model checksum, and artifact version without storing secrets in the repository.
- Keep the service single-instance. Free-demo data is disposable; restoration procedures apply only to a future durable deployment.
- On model download/checksum failure, leave hosted approval disabled or revert it to disabled; do not substitute an unchecked file.
- On application regression, roll back to the last approved service version. Preserve validated backups only for a future durable deployment.
- Rotate artifact and provider credentials through the secret manager if exposure is suspected; do not paste replacement credentials into logs or issues.

## Current execution status

This checklist was prepared locally. No Render/Vercel/Auth0 configuration, private storage, deployment, external resource, credential, or live data was accessed or changed. The next action is for the project owner to obtain the written rights/provenance decisions and separately authorize the infrastructure operator to configure staging; deployment remains unauthorized until those approvals are recorded.
