# SentinelAI X deployment and recovery runbook

This runbook covers the separate production (`render.yaml`) and staging (`render.staging.yaml`) Render services. It is not approval to deploy, and does not certify the experimental CIC-IDS2017 model for operational use.

## Auth0 and frontend configuration

Configure these values in the Render dashboard for **both** services. The blueprints declare them as unsynchronized environment variables; supply real tenant values rather than committing them:

- `AUTH0_DOMAIN`: your Auth0 tenant domain, without a scheme or path, such as the domain shown in your Auth0 tenant settings. Use the same bare domain in `VITE_AUTH0_DOMAIN`; the backend constructs the HTTPS issuer as `https://<domain>/`.
- `AUTH0_AUDIENCE`: the exact identifier configured for the Auth0 API. The backend requires this exact audience in the access token.
- `ALLOWED_ORIGINS`: comma-separated, exact HTTPS frontend origin(s), with no wildcard and no URL path. The backend rejects missing, non-HTTPS, wildcard, or malformed production/staging origins at startup.
- `SENTINEL_DATA_ISOLATION_MODE`: use `tenant` for per-subject SQLite database isolation, or `single_operator` for the legacy shared database. Tenant mode derives the database boundary only from the verified JWT `sub` claim and binds it in `tenant_metadata`.
- `SENTINEL_TENANT_DB_DIR`: persistent directory for tenant databases, such as `/var/data/tenants`.
- `SENTINEL_OPERATOR_SUBJECT`: required only for `single_operator` staging/production deployments; it is ignored as an ownership selector in tenant mode.

Configure the frontend build environment with `VITE_AUTH0_DOMAIN`, `VITE_AUTH0_CLIENT_ID`, `VITE_AUTH0_AUDIENCE`, and `VITE_API_BASE_URL`. Set the first three to the same Auth0 tenant/API values (plus the SPA application's client ID); set the API URL to the backend origin, without `/api`. Build the frontend separately and retain the SPA rewrite in `frontend/vercel.json`.

In the Auth0 dashboard:

1. Register the frontend as a **Single Page Application** and the API using the exact `AUTH0_AUDIENCE` identifier. Enable API RBAC and include granted permissions in access tokens.
2. Add each deployed frontend origin (scheme and host, no path) to **Allowed Callback URLs**, **Allowed Logout URLs**, and **Allowed Web Origins**. The app uses `window.location.origin` for the callback and logout return URL. Include local development origins only in a development Auth0 application, not the production tenant configuration.
3. Configure and grant these API permissions to the intended users/roles. Names must match exactly:
   `events:read`, `ingest:write`, `detection:read`, `detection:run`, `cicids2017:predict`, `analytics:read`, `analytics:run`, `risk:run`, `graph:read`, `graph:write`, `explain:read`, `alerts:read`, `alerts:manage`, `incidents:read`, `incidents:write`, `copilot:query`, `response:read`, `response:manage`, `reports:read`, `reports:write`.

The browser requests these permissions; backend route authorization checks the corresponding permission claim (or granted scope). Never add secrets to `VITE_*` variables: they are public build-time values. Keep `GROQ_API_KEY` in the backend hosting environment only, and set it only if Copilot is required.

## Staging prerequisites

1. Use a separate Render service and disk by selecting `render.staging.yaml`; do not reuse the service or disk in `render.yaml`.
2. Provision the exact versioned model artifact in an authorized private HTTPS artifact store only after written hosted-use approval. Set `CICIDS2017_MODEL_HOSTED_USE_APPROVED=true` explicitly in the backend environment; its default is false. Configure `CICIDS2017_MODEL_URL`, optional `CICIDS2017_MODEL_TOKEN`, and the exact normalized hostname in `CICIDS2017_MODEL_ALLOWED_HOSTS` only in the Render backend environment. Staging and production reject HTTP, IP literals, localhost, private/internal hostnames, URL userinfo, fragments, and hosts outside the exact allowlist. Redirects are disabled. The service downloads into `/var/data/models/cicids2017-binary-v1/model.joblib` only when no valid persistent cache exists, streams it under the configured size limit, verifies `CICIDS2017_MODEL_SHA256`, validates the 77-feature binary schema, and atomically replaces the cache only after validation. The URL, token, and signed query parameters are never logged or exposed to the frontend.
   The staging blueprint pins the currently verified artifact checksum in `CICIDS2017_MODEL_SHA256`; startup refuses a mismatch, failed download, invalid model, or incomplete configuration. Update the artifact version, URL, path, and checksum together only through an authorized release process. The model is intentionally excluded from public Git until redistribution rights are verified.
3. Both blueprints pin Python 3.11.9 and install the exact versions in `requirements.lock.txt`. The lock was exercised with the backend suite under Python 3.11.9, and Linux wheel availability was checked for the Render target; the actual Render Linux build and hosted inference remain unverified.
4. Keep `MAX_REQUEST_SIZE_MB` greater than `MAX_UPLOAD_SIZE_MB` for multipart overhead. The body cap also applies to streamed requests without `Content-Length`.
5. Set `CICIDS2017_MODEL_MAX_BYTES`, `CICIDS2017_MODEL_DOWNLOAD_TIMEOUT_SECONDS`, and `CICIDS2017_MODEL_DOWNLOAD_RETRIES` to bounded operational values. Set `COPILOT_RATE_LIMIT_PER_MINUTE` to an operationally appropriate value when enabling the Groq-backed Copilot. The default is 60 requests per authenticated subject per minute; this is an in-process limit and is not a substitute for a distributed gateway limit.

Development mode remains local: `SENTINEL_ENV=development` uses the local CORS defaults and does not require Auth0 configuration for application startup. Staging and production always require Auth0 configuration. `single_operator` additionally requires `SENTINEL_OPERATOR_SUBJECT`; tenant mode permits multiple verified subjects and isolates their databases.

`/health` checks database connectivity and is the Render health check for staging. `/cicids2017/ready` is the separate model-readiness endpoint and returns ready only after the configured model is loaded and the database is available. Neither endpoint replaces authenticated API smoke tests or host-level checks.
The public `/health` response reports event cardinality only in development; staging and production return connectivity without dataset size.

## Persistent data, backups, and rollback

The staging blueprint stores tenant SQLite databases under `/var/data/tenants` and generated reports under `/var/data/reports`, both on its dedicated persistent disk. `/var/data/sentinelai-staging.db` remains the legacy `single_operator` path and is not used for tenant-owned records when `SENTINEL_DATA_ISOLATION_MODE=tenant`. Verify the hosting plan's disk support, capacity, and single-instance restrictions before creation. SQLite is suitable only for this single-instance staging configuration; do not add multiple application workers or service instances without a database migration.

The schema is initialized with `CREATE TABLE IF NOT EXISTS`; the project has no versioned migration framework or automated backup schedule. Before schema-changing releases:

The CIC model cache is persistent under `/var/data/models`. If hosted use is not explicitly approved, the model remains unavailable even if a cache or URL is present. If approval is enabled and the cache is missing or corrupted, startup downloads a fresh copy from the private URL and verifies it before replacement. If the private URL, token, checksum, download, or model validation fails, the service does not load the model and `/cicids2017/ready` cannot report ready. Do not put artifact credentials in `VITE_*` variables, source files, logs, or frontend requests. Hosted-use approval and public redistribution rights are separate decisions.

The allowlist is an exact hostname comparison after lowercase/IDNA normalization; suffix matches and lookalikes are rejected, and staging/production use the default HTTPS port only. DNS rebinding and a compromised approved hostname remain network-level risks and require private-network controls or provider-side egress restrictions. Local development may use explicit loopback URLs; non-loopback development URLs still require the allowlist.

Tenant mode uses one SQLite database per verified Auth0 subject under `SENTINEL_TENANT_DB_DIR`; the subject binding is stored in each database and is checked on access. Existing records in the legacy shared database are never silently assigned to a tenant. Keep `single_operator` for an existing shared database until its records have been deliberately migrated by an approved data-owner process.

1. Stop or quiesce writes and use the Python SQLite backup API from the service shell to create a backup outside the live database path (do not copy a live database file directly):
   ```python
   import sqlite3
   source = sqlite3.connect("/var/data/tenants/tenant-<subject-sha256>.db")
   target = sqlite3.connect("/var/data/tenants/tenant-<subject-sha256>.backup.db")
   source.backup(target)
   target.close()
   source.close()
   ```
2. Store the backup outside the service disk, and separately preserve generated PDFs if they are required.
3. Verify the backup by running `PRAGMA integrity_check`; it must return `ok`.
4. Record the deployed application and model artifact versions alongside the backup.

To recover, stop the service, preserve the current tenant database and report directory, and use the SQLite backup API in reverse (open the verified backup as `source`, open the configured tenant database path as `target`, then call `source.backup(target)`). Run `PRAGMA integrity_check` on the restored database before restart; then verify `/health`, authenticated event retrieval, report downloads, and model readiness. Do not attempt an in-place rollback across an unreviewed schema change; a code rollback is safe only when the older code supports the current database schema.

Rollback the staging release through the hosting provider to the prior known-good application release and restore the matching model artifact if needed. Keep production and staging databases, disks, origins, and secrets separate. No database or report backup is currently automated by the application.

## Release smoke checks

Before calling a staging release accepted:

- Confirm startup succeeds with the pinned Python version and dependencies, model checksum and metadata.
- Confirm `/health` is healthy. Confirm `/cicids2017/ready` separately only when hosted model readiness is part of the approved staging scope.
- Confirm an unauthenticated protected request returns 401, a valid Auth0 access token with the required permission succeeds, and invalid issuer, audience, signature, expiration, or permission cannot authorize access.
- Exercise valid single-row and bounded-batch inference, malformed/non-finite features, missing and extra features, and a request over the configured body limit.
- Exercise CSV upload below and above its configured limit, event persistence after restart, and report creation/download.
- Confirm the deployed frontend can reach the API from only the configured origin; test network failures and expired/invalid credentials.
- Load-test only the isolated staging service, measure resource use and network-level latency, and define the operational limit before any wider rollout.

The current local test/build and benchmark results are not a substitute for these deployed checks. Independent-capture validation of the CIC model is also outstanding; staging must remain non-operational and must not drive live blocking or response actions.
