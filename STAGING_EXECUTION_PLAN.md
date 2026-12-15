# SentinelAI X — staging execution plan

This plan is the final operator-readiness gap assessment for staging. It is based on [STAGING_OPERATOR_CHECKLIST.md](./STAGING_OPERATOR_CHECKLIST.md), [STAGING_HANDOFF.md](./STAGING_HANDOFF.md), [DEPLOYMENT.md](./DEPLOYMENT.md), [render.staging.yaml](./render.staging.yaml), [frontend/.env.production.example](./frontend/.env.production.example), and the current backend configuration. No deployment or infrastructure provisioning is authorized by this document.

## Current configuration baseline

The repository defines a separate Render staging service, `sentinelai-x-staging`, with Python `3.11.9`, locked dependency installation, the Uvicorn command `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT`, `autoDeploy: false`, and liveness check `/health/live`. `/health` remains the database/application readiness endpoint and `/cicids2017/ready` remains the separate model-readiness endpoint.

Staging uses tenant isolation with ephemeral SQLite databases and reports on the Render Free local filesystem:

- `SENTINEL_DB_PATH=/tmp/sentinelai-staging.db`
- `SENTINEL_TENANT_DB_DIR=/tmp/tenants`
- `SENTINEL_REPORTS_DIR=/tmp/reports`
- No model cache/path is configured while hosted model use is disabled.

The current free demo has no Render disk. Tenant databases, reports, and in-memory state may disappear on sleep, restart, redeployment, replacement, or platform maintenance. Durable storage and model cache paths belong to a future separately approved deployment.

The service must remain single-instance/single-worker because it uses SQLite. The model gate is currently and intentionally disabled: `CICIDS2017_MODEL_HOSTED_USE_APPROVED=false`. Do not change it during ordinary operator setup.

## Prerequisites by responsible party

### Project owner

| Action | Required input/approval | Verification | Order/dependency | Status |
|---|---|---|---|---|
| Approve a separate free staging service, Auth0 application/API, and Vercel project | Written infrastructure and staging authorization | Retain approval outside Git; compare configured resources with `render.staging.yaml` and confirm no disk | Before infrastructure setup | Blocking |
| Decide whether model-backed staging is required for the acceptance scope | Product decision; no model approval is implied | Record whether acceptance excludes model features or waits for rights clearance | Before model/storage setup | Blocking for model scope; otherwise non-blocking |
| Approve tenant-mode operation and the permission assignments for test users | Operational/security approval | Run two-user negative authorization tests | Before Auth0 user testing | Blocking |
| Authorize the final staging deployment | Explicit deployment approval | Record approval before the deploy action | After configuration review | Blocking |
| Define whether disposable demo data is acceptable | Operator and data-owner agreement | Confirm no durability or restart-persistence claim is made for free staging | Before meaningful staging data | Blocking for durable-data acceptance only |

### Legal reviewer / model rights holder

| Action | Required input/approval | Verification | Order/dependency | Status |
|---|---|---|---|---|
| Confirm model ownership and creator/training provenance | Written provenance statement for `cicids2017-binary-v1` | Compare version, 77-feature schema, class mapping, and checksum out of band | Before private hosting | Blocking |
| Approve private hosted use of the trained model | Written permission from rights holder and project owner | Store approval outside repository; do not infer it from dataset availability | Before setting hosted-use flag true | Blocking for model-backed staging |
| Determine dataset/model license and redistribution rights | Legal/rights-holder determination | Record whether public Git publication is permitted | Before any public distribution | Blocking for publication; private storage does not resolve it |

### Infrastructure operator

| Action | Required input/approval | Verification | Order/dependency | Status |
|---|---|---|---|---|
| Provision or select the separate Render Free staging service with no disk | Project-owner infrastructure approval; Render account access | Confirm service name, free plan, no disk, single instance, and no production resource reuse | After owner authorization | Blocking |
| Configure staging backend variables | Approved values from the blueprint and operator-managed secrets | Check variable names and sanitized effective settings; leave `GROQ_API_KEY` unset; never print secret values | After free service setup | Blocking |
| Set `ALLOWED_ORIGINS` to the exact Vercel staging origin | Actual deployed frontend origin | CORS preflight succeeds only from that origin; wildcard/path rejected | After Vercel origin is known | Blocking |
| Configure `AUTH0_DOMAIN` and `AUTH0_AUDIENCE` | Auth0 operator’s staging tenant/API values | Test issuer and audience validation without logging tokens | After Auth0 setup | Blocking |
| Keep `CICIDS2017_MODEL_HOSTED_USE_APPROVED=false` | No action beyond preserving the default | Confirm readiness/prediction fail safely if model is unavailable | Before and during initial deployment | Blocking for model enablement; non-blocking for non-model deployment |
| If model use is approved, configure private artifact variables | Authorized HTTPS URL, exact host allowlist, optional token, approved checksum and limits | Confirm no URL/token exposure; exercise checksum, size, redirect, and cache behavior | Only after rights and storage approvals | Blocking for model enablement |
| Define durable backup and rollback records | Approved backup destination/procedure and prior release reference | SQLite `PRAGMA integrity_check` returns `ok`; restore test completes | Only for a future durable deployment | Blocking for durable-data acceptance |

### Developer

| Action | Required input/approval | Verification | Order/dependency | Status |
|---|---|---|---|---|
| Supply the approved release to the staging workflow | Owner’s deployment authorization | Verify release identifier and unchanged production configuration | After operator configuration review | Blocking |
| Provide test identities/data and acceptance scripts | Auth0 test users and synthetic fixtures, no real sensitive data | Record status-only test results | After Auth0 and service configuration | Blocking |
| Verify frontend build configuration | Vercel values for `VITE_API_BASE_URL`, `VITE_AUTH0_DOMAIN`, `VITE_AUTH0_CLIENT_ID`, `VITE_AUTH0_AUDIENCE` | Production build and browser login/API connectivity pass; no backend secret in build | Before frontend deployment | Blocking |
| Investigate and remediate any failed acceptance test | Failure evidence without tokens/secrets | Re-run the affected test and the regression suite | As needed | Blocking if security/data-integrity related |

## Sequential execution procedure

1. Obtain written ownership, provenance, hosted-use, and licensing decisions. Keep the model gate false while these are pending.
2. Confirm the model identity and checksum out of band if model-backed staging is required. The configured checksum is `E72FCC44A8DD999B67D19D7561DA1FBD51D5E1039E7AC92C07F1F574E6C7D8FD`.
3. Obtain the project owner’s infrastructure and deployment authorizations.
4. Provision the separate private artifact storage only if model use is approved. It must provide HTTPS, exact-host access, least privilege, token rotation, and a retrieval path compatible with the backend downloader. No storage was provisioned here.
5. Create/configure the separate Render Free staging service with no disk. Apply the values in [render.staging.yaml](./render.staging.yaml); preserve single-instance/single-worker SQLite constraints and `/tmp` ephemeral paths.
6. Configure staging backend variables. Leave `CICIDS2017_MODEL_HOSTED_USE_APPROVED=false` unless the written rights gate is complete and the owner explicitly authorizes model-backed staging.
7. Configure the Auth0 staging SPA/API, exact callback/logout/web origins, API RBAC, and intended permissions.
8. Configure Vercel with only `VITE_API_BASE_URL`, `VITE_AUTH0_DOMAIN`, `VITE_AUTH0_CLIENT_ID`, and `VITE_AUTH0_AUDIENCE`. Do not place backend secrets or artifact settings in frontend variables.
9. Set `ALLOWED_ORIGINS` to the actual Vercel staging origin and verify CORS, issuer, audience, expiry, signature, and permission enforcement.
10. Build and deploy the backend/frontend only after explicit deployment authorization. These actions were not executed.
11. Run authentication and tenant-isolation tests with two separate Auth0 identities.
12. Run transient-storage, health, tenant-isolation, and model-gate behavior tests. Do not require SQLite/report persistence after restart; verify that data-loss behavior is documented.
13. Run feature smoke tests for ingestion, detection, alerts, correlation, incidents, graph, Copilot, reports, and PDF download.
14. Validate backup restoration and rollback only for a separately approved durable deployment; they are not free-demo acceptance requirements.

## Acceptance criteria

Staging passes only when all applicable criteria are objectively demonstrated:

- Render staging is separate from production, uses the free plan with no disk, and runs one SQLite-backed instance/worker.
- `/health/live` confirms process liveness; `/health` confirms database connectivity; `/cicids2017/ready` is checked only when hosted-model readiness is separately approved.
- Auth0 validates issuer, audience, signature, expiry, and permissions; unauthenticated and invalid-token requests fail safely.
- Two authenticated users cannot read, modify, search, correlate, graph, retrieve through Copilot, export, or download reports/PDFs belonging to the other user.
- Tenant data, reports, and in-memory state are explicitly disposable in free staging and may be lost after restart or redeployment; durable survival is not claimed.
- With the hosted model gate false or unset, no hosted model cache is reused or downloaded and model readiness/prediction fail safely.
- If model-backed staging is approved, the artifact is retrieved only from an approved private HTTPS host, verified against the configured SHA-256 before deserialization, and rejected on redirect, size, timeout, checksum, or validation failure.
- Frontend login/logout, callback, account switching, loading, empty, unauthorized, API-error, and normal feature flows work from the configured origin only.
- Ingestion through report/PDF export completes for synthetic data, with audit/ownership boundaries intact.
- Backup integrity and rollback procedures are demonstrated, not merely documented.

## Explicit failure conditions

Stop the execution and do not declare staging accepted if any of the following occurs:

- Any rights, ownership, provenance, licensing, infrastructure, or deployment approval is missing.
- The model gate is enabled without written hosted-use approval.
- A model URL is public Git, non-HTTPS, outside the exact allowlist, redirects, exposes credentials, or fails checksum/schema validation.
- Any backend secret appears in Vercel/Vite configuration, frontend output, logs, errors, or browser requests.
- CORS accepts an unapproved origin, or Auth0 accepts an invalid issuer/audience/signature/expiry/permission.
- A tenant can access another tenant’s records, graph, Copilot evidence, report, PDF, or response action.
- SQLite requires the declared single-instance/single-worker topology; an unexpected paid resource, disk, multiple worker, or multiple instance is a failure of the free-demo configuration.
- `/health/live`, `/health`, or `/cicids2017/ready` is misleading, exposes sensitive details, or reports readiness while required dependencies are unavailable.
- Any required smoke test or rollback validation fails.

## Production protection

Leave [render.yaml](./render.yaml), production disks, production databases, production Auth0 applications, production origins, production secrets, and production model settings untouched. Do not reuse staging data, credentials, disks, artifact URLs, or test identities in production. Production deployment and production acceptance are outside this plan.

## Current conclusion

The documentation and repository configuration are consistent for operator preparation. Staging is not yet ready for execution because external approvals, infrastructure access, actual environment values, and deployment authorization are absent. No infrastructure or deployment action was performed.
