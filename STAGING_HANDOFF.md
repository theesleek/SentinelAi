# SentinelAI X — staging operator handoff

This document is an operator handoff for configuring a separate staging environment. It is not deployment authorization. Production is explicitly out of scope.

## 1. Architecture and topology

SentinelAI X consists of:

- A FastAPI/Python backend started with `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`.
- A React/Vite frontend deployed separately as a Vercel SPA using the rewrite in `frontend/vercel.json`.
- Auth0 as the JWT issuer for the SPA and API. Tenant identity is derived from the verified JWT subject.
- SQLite persistence in tenant mode, with one database per authenticated subject.
- Reports and tenant databases on the Render Free ephemeral filesystem under `/tmp`.
- Groq-backed Copilot disabled for strict ₹0/month staging; leave `GROQ_API_KEY` unset.

Use `render.staging.yaml` for a separate Render Free web service named `sentinelai-x-staging`, with no disk and `autoDeploy: false`. The service is configured as a single instance; SQLite must not be used with multiple service instances or application workers. The frontend must point only to the approved staging backend origin.

## 2. Render staging requirements

Configure these on the staging backend only. Do not copy values from production and do not expose backend secrets through Vercel or `VITE_*` variables.

| Variable/setting | Required staging configuration |
|---|---|
| `PYTHON_VERSION` | `3.11.9` |
| `SENTINEL_ENV` | `staging` |
| `SENTINEL_DATA_ISOLATION_MODE` | `tenant` |
| `SENTINEL_DB_PATH` | `/tmp/sentinelai-staging.db` (legacy compatibility path; tenant records use the tenant directory) |
| `SENTINEL_TENANT_DB_DIR` | `/tmp/tenants` |
| `SENTINEL_REPORTS_DIR` | `/tmp/reports` |
| `ALLOWED_ORIGINS` | Exact HTTPS Vercel staging origin(s), with no wildcard or URL path |
| `AUTH0_DOMAIN` | Auth0 staging tenant domain, without scheme or path |
| `AUTH0_AUDIENCE` | Exact Auth0 API identifier |
| `SENTINEL_OPERATOR_SUBJECT` | Leave unused in tenant mode; it is only for legacy `single_operator` compatibility |
| `MAX_UPLOAD_SIZE_MB` | `10` |
| `MAX_REQUEST_SIZE_MB` | `12` |
| `GROQ_API_KEY` | Must remain unset for strict ₹0/month staging; Copilot is disabled |
| `GROQ_MODEL` | `groq/compound` may remain as a non-secret value; it does not enable Copilot |

The Render service must retain the configuration from [render.staging.yaml](./render.staging.yaml): locked dependency installation with `pip install -r requirements.lock.txt`, the Uvicorn start command above, `plan: free`, `autoDeploy: false`, liveness check `/health/live`, database readiness check `/health`, no disk, and temporary `/tmp` paths. Query `/cicids2017/ready` separately only when model readiness is approved; it is not required for the current free demo. Data and reports may disappear after sleep, restart, redeployment, replacement, or platform maintenance.

### Model gate and private artifact

Keep `CICIDS2017_MODEL_HOSTED_USE_APPROVED=false`. Do not enable hosted model use during this handoff. Setting it to `true` requires written approval from the project owner and rights holder, plus the separate storage and infrastructure approvals described below.

If those approvals are later obtained, the backend-only variables are:

- `CICIDS2017_MODEL_URL`: private HTTPS artifact URL; never a public Git URL.
- `CICIDS2017_MODEL_TOKEN`: optional backend-only bearer credential.
- `CICIDS2017_MODEL_ALLOWED_HOSTS`: exact normalized artifact hostname; no suffix or wildcard matching.
- `CICIDS2017_MODEL_PATH`: `/var/data/models/cicids2017-binary-v1/model.joblib`.
- `CICIDS2017_MODEL_CACHE_DIR`: `/var/data/models/cicids2017-binary-v1`.
- `CICIDS2017_MODEL_SHA256`: `E72FCC44A8DD999B67D19D7561DA1FBD51D5E1039E7AC92C07F1F574E6C7D8FD`.
- `CICIDS2017_MODEL_MAX_BYTES`: `20971520`.
- `CICIDS2017_MODEL_DOWNLOAD_TIMEOUT_SECONDS`: `30`.
- `CICIDS2017_MODEL_DOWNLOAD_RETRIES`: `2`.

The downloader rejects non-HTTPS staging URLs, IP/internal hosts, fragments, userinfo, non-default ports, hosts outside the exact allowlist, and redirects. It streams the artifact, enforces the size limit, verifies SHA-256 before deserialization, validates the model schema, and atomically replaces the persistent cache. Failed preparation leaves `/cicids2017/ready` and prediction unavailable. Never log the URL, signed query parameters, token, or authorization header.

## 3. Vercel and Auth0 requirements

Set only these public frontend build variables, using the exact staging values supplied by the operator:

| Variable | Requirement |
|---|---|
| `VITE_API_BASE_URL` | Staging backend origin, without `/api`; never localhost for staging |
| `VITE_AUTH0_DOMAIN` | Same bare Auth0 domain used by backend `AUTH0_DOMAIN` |
| `VITE_AUTH0_CLIENT_ID` | Staging SPA client ID |
| `VITE_AUTH0_AUDIENCE` | Same API audience used by backend `AUTH0_AUDIENCE` |

No artifact URL, token, signed URL, Groq key, or model approval setting may appear in a `VITE_*` variable.

In Auth0, the operator must:

1. Register the frontend as a Single Page Application and register the API using the exact audience.
2. Enable API RBAC and include granted permissions in access tokens.
3. Add the exact deployed frontend origin, scheme and host without a path, to Allowed Callback URLs, Allowed Logout URLs, and Allowed Web Origins.
4. Grant only the permissions required by the intended staging users/roles. The backend permission names are: `events:read`, `ingest:write`, `detection:read`, `detection:run`, `cicids2017:predict`, `analytics:read`, `analytics:run`, `risk:run`, `graph:read`, `graph:write`, `explain:read`, `alerts:read`, `alerts:manage`, `incidents:read`, `incidents:write`, `copilot:query`, `response:read`, `response:manage`, `reports:read`, and `reports:write`.

Verify issuer, audience, signature, expiry, permissions, login, logout, callback, and silent renewal without printing tokens. Verify CORS from the approved frontend origin and rejection of an unapproved origin.

## 4. Required approvals and ownership

These are separate gates; private storage does not establish model rights:

| Approval | Required provider | Blocker |
|---|---|---|
| Written permission for private hosted model use | Project owner and model rights holder, if different | Yes before enabling hosted model use |
| Model ownership and provenance confirmation | Model creator/rights holder and project owner | Yes for an approved artifact |
| Dataset/model license and redistribution determination | Rights holder and legal reviewer | Yes for any public redistribution; required for rights clearance |
| Private artifact storage authorization | Infrastructure operator/project owner | Yes for hosted model startup |
| Render/Auth0/Vercel configuration approval | Infrastructure operator and project owner | Yes before configuration |
| Explicit staging deployment authorization | Project owner | Yes before deployment |

The model’s public-Git redistribution status remains unresolved. Do not publish or upload the local artifact until the rights holder/legal decision is recorded.

## 5. Ordered setup and deployment procedure

The following is the safe order. No step in this procedure was executed by this handoff.

1. Obtain written hosted-use, ownership/provenance, and licensing decisions.
2. Confirm model version `cicids2017-binary-v1`, 77-feature schema, class mapping, and SHA-256 out of band.
3. Obtain infrastructure authorization for a separate free staging service with no disk, Auth0 application/API, Vercel project, and any future private artifact design.
4. Provision the authorized private HTTPS artifact storage outside this task, with least-privilege access and rotation.
5. Configure only staging Render variables and temporary `/tmp` paths. Keep the hosted-use flag false and leave `GROQ_API_KEY` unset for the free demo unless a separately approved non-free environment is being configured.
6. Configure Auth0 staging origins/RBAC and the four public Vercel variables.
7. Verify exact CORS, issuer/audience validation, callback/logout behavior, and permission enforcement.
8. Obtain explicit deployment authorization.
9. Deploy the staging service through the approved operator workflow.
10. Run the acceptance tests below and retain status-only evidence.
11. Record backup, release, and rollback details before collecting meaningful staging data.

## 6. Smoke-test acceptance criteria

Staging is accepted only if all applicable checks pass:

- `/health/live` reports process liveness, `/health` reports database connectivity, and `/cicids2017/ready` reports model readiness only when database and approved model requirements are satisfied.
- Unauthenticated, expired, wrong-issuer, wrong-audience, invalid-signature, and insufficient-permission requests are rejected safely.
- Two authenticated users can ingest and retrieve their own data but cannot access or modify the other user’s events, alerts, incidents, evidence, graph data, Copilot context, reports, or PDFs through IDs, filters, searches, or altered parameters.
- Ingestion, detection, alert correlation, incident lifecycle, evidence links, graph refresh/inspection, Copilot grounding, report generation, and PDF download work for authorized data.
- Free-demo tenant data and reports may be lost across restart or redeployment; durable persistence is not an acceptance requirement.
- With hosted model approval false or missing, model readiness and prediction return safe unsuccessful responses; no cached model is reused or downloaded.
- Approved model failures, checksum mismatch, redirect, oversized response, timeout, and malformed input do not leak paths, credentials, signed URLs, or model contents.
- Frontend loading, empty, error, unauthorized, login/logout, account-switching, and backend-failure states behave correctly.
- Rate limiting and provider failure handling are observed without exposing secrets.

## 7. Backup and rollback

Before schema or release changes, quiesce writes and use the SQLite backup API for each tenant database; do not copy a live database file directly. Store backups outside the live database path, verify `PRAGMA integrity_check` returns `ok`, and separately preserve required reports. Record the application version, schema version, artifact version, and checksum without storing secrets in Git.

For a future durable deployment, preserve the current tenant databases and report directory, restore only from a verified compatible backup, run integrity checks, roll back the service to the prior approved release, and then re-run `/health`, authenticated data access, report downloads, and readiness checks. Free demo staging has no guaranteed recovery after ephemeral storage loss. Do not perform an in-place schema rollback without confirming compatibility. The application does not provide an automated backup schedule; the operator must establish one for durable deployments.

## 8. Production boundary and current blockers

Production is out of scope. Do not modify or deploy [render.yaml](./render.yaml), reuse production disks, origins, Auth0 applications, secrets, databases, or artifact configuration.

Current blockers are external: rights-holder/project-owner approval for hosted model use, provenance and licensing confirmation, private artifact storage authorization, infrastructure configuration approval, and explicit staging deployment authorization. This document supplies no URLs, credentials, resource IDs, or approvals.

Reference material: [STAGING_OPERATOR_CHECKLIST.md](./STAGING_OPERATOR_CHECKLIST.md) and [DEPLOYMENT.md](./DEPLOYMENT.md).
