# SentinelAI X deployment and recovery runbook

This runbook covers the separate production (`render.yaml`) and staging (`render.staging.yaml`) Render services. It is not approval to deploy, and does not certify the experimental CIC-IDS2017 model for operational use.

The Phase 2A database foundation adds a backend-only SQLAlchemy/Alembic path. Local development continues to use the existing SQLite defaults when `DATABASE_URL` is absent. PostgreSQL is selected only when `DATABASE_URL` is configured; application repositories remain on the existing SQLite implementation until the follow-up schema/repository migration is complete. Do not add a real database URL to source control or frontend variables.

The database foundation accepts bounded backend-only pool settings: `DATABASE_POOL_SIZE` (default 2, maximum 10), `DATABASE_MAX_OVERFLOW` (default 1, maximum 10), `DATABASE_POOL_TIMEOUT_SECONDS` (default 10), and `DATABASE_POOL_RECYCLE_SECONDS` (default 1800). These settings configure the new SQLAlchemy engine only; the existing SQLite persistence callers are not yet migrated.

The Alembic revision `0001_database_foundation` is an explicit schema-only baseline for Phase 2A.1. It creates no application tables and must not be treated as a complete schema migration. Revision `0002_application_schema` creates the tenant-aware PostgreSQL application schema; it does not migrate existing SQLite data or enable Row-Level Security. Do not run these migrations against a live database until the PostgreSQL repository and data-migration phases are approved.

For an empty PostgreSQL database, the planned command is `alembic upgrade head` after the PostgreSQL environment is explicitly configured. Existing databases must be inspected and migrated through an approved procedure; the application does not automatically stamp or overwrite existing schemas. PostgreSQL integration tests require an isolated disposable PostgreSQL instance and must not use Neon credentials.

The registry transition is additive and ordered: `0003_registry_preparation` preserves the Phase 2B `public.tenant_metadata.tenant_id` value in `legacy_tenant_id`, moves the existing table into `sentinel_registry`, and leaves existing tenants suspended until explicitly mapped. `0004_tenant_uuid_conversion` requires every tenant and child row to have an approved UUID mapping; it aborts on unmapped or ambiguous data and does not infer ownership. `0005_registry_controls` adds trusted issuers, identity mappings, provisioning audit integrity, validation functions, and controlled grants. The required `NOLOGIN` roles (`sentinel_registry_table_owner`, `sentinel_registry_function_owner`, `sentinel_schema_owner`, `sentinel_runtime`, and `sentinel_admin`) must be provisioned by the database operator before that revision; the application never creates roles.

The runtime role receives no direct registry-table privileges. It receives only schema usage and execute permission on approved resolver/status functions. The resolver validates the exact operator-trusted issuer and lowercase SHA-256 subject hash, provisions tenant and identity records atomically with a mandatory audit row, and does not independently verify Auth0. Transaction-local tenant context and Row-Level Security remain deferred security/repository phases; PostgreSQL must not be enabled for application persistence before those phases are complete.

Migration safety and recovery: `0001_database_foundation` is a no-op baseline. `0002_application_schema` creates PostgreSQL tables and its downgrade drops those tables and their data. `0003_registry_preparation` moves `tenant_metadata` into `sentinel_registry`; its downgrade removes the added UUID, lifecycle, and legacy-ID columns and drops the registry schema. `0004_tenant_uuid_conversion` is forward-only because it replaces legacy tenant keys and its downgrade is blocked. `0005_registry_controls` is forward-only because it creates registry tables, security-definer functions, ownership, and grants; its downgrade is blocked rather than partially removing those controls. `0006_tenant_rls` is forward-only because its downgrade is blocked and RLS recovery requires restoration of the pre-RLS state. Every production migration requires an operator-approved, verified backup and a tested recovery plan before execution. Do not use destructive downgrades as a rollback mechanism; production migration and recovery require explicit database-operator approval.

Phase 2C.2 adds the PostgreSQL tenant-isolation foundation without cutting application repositories over from SQLite. A trusted internal tenant UUID is placed in the transaction-local `sentinel.tenant_id` setting through the SQLAlchemy `DatabaseManager.tenant_transaction()` API, or through `resolved_tenant_transaction()` when the existing Phase 2C.1 resolver should run on that same transaction. These APIs do not accept a request tenant selector; the resolver-backed API still expects issuer and subject-hash values derived from verified authentication and does not implement Auth0 verification. The UUID API rejects malformed identifiers and both APIs reject nested tenant transactions. Context setup and protected queries use the same connection and transaction, so commit, rollback, and pool return clear the context.

Alembic revision `0006_tenant_rls` creates the fail-closed `public.sentinel_current_tenant_id()` helper and enables `FORCE ROW LEVEL SECURITY` on all 11 tenant-owned application tables: `events`, `alerts`, `incidents`, `incident_alerts`, `incident_events`, `incident_evidence`, `incident_timeline`, `incident_audit`, `response_actions`, `response_audit_logs`, and `incident_reports`. Each table has `USING` and `WITH CHECK` policies keyed to the transaction-local UUID. The internal `sentinel_registry` tables remain protected by the Phase 2C.1 resolver and are not covered by these application RLS policies.

The `sentinel_runtime` role receives only the application schema/table privileges required for this foundation and execute permission for the safe tenant-context helper. It must remain a non-superuser, non-`BYPASSRLS` role and must not own protected tables. Migration and table-owner roles remain separate; the migration fails if the runtime role is unsafe. The isolated PostgreSQL test environment must already contain the documented test roles and `pgcrypto` extension before applying revisions `0005` and `0006`; migrations never create production roles.

The custom GUC and RLS policies protect against omitted tenant predicates, accidental cross-tenant ORM queries, and ordinary application query mistakes. They are not a cryptographic boundary against arbitrary SQL executed with compromised runtime credentials: a sufficiently privileged connection may set a custom GUC itself. Parameterized SQL, verified identity resolution, restricted database privileges, and application security remain required. Auth0 JWT verification remains the application integration boundary; this phase does not invent or replace it. Full SQLite-to-PostgreSQL repository cutover, production data migration, and production deployment remain deferred.

Phase 2C.4 adds one authenticated, read-only PostgreSQL pilot endpoint: `GET /pilot/postgres/events`. It requires the existing `events:read` permission, uses the issuer and subject from the verified Auth0 JWT, hashes the subject server-side as lowercase SHA-256 hex, invokes the existing registry resolver, and reads events through the same transaction-local tenant context and RLS-protected connection. It never accepts a tenant UUID or tenant selector from the client. PostgreSQL or resolver failures return 503 and never fall back to SQLite.

The existing `GET /events` route, all writes, and all other application routes remain on SQLite. The pilot does not migrate data, create PostgreSQL write repositories, or establish production readiness. The isolated pilot test requires an existing PostgreSQL database at `0006_tenant_rls`, the documented registry roles, `pgcrypto`, and a trusted issuer configured in that test database. The current test role is `NOLOGIN`; therefore tests using `SET ROLE` do not replace a future independent non-superuser login verification.

Phase 2C.4.2 requires a separate PostgreSQL application login role, `sentinel_runtime_login`, which inherits the existing `sentinel_runtime` privilege role. The inherited role remains `NOLOGIN`; `sentinel_runtime_login` must be `LOGIN`, `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`, and `NOREPLICATION`, and must not own protected objects. Configure the pilot with `SENTINEL_RUNTIME_DATABASE_URL` and, when needed, `SENTINEL_RUNTIME_DB_ROLE=sentinel_runtime_login`; do not use the migration/admin `DATABASE_URL` for application requests. The runtime engine validates `current_user`, `session_user`, `rolsuper`, and `rolbypassrls` on connection and fails closed if the configured principal is not the restricted login. Migration/admin connections remain separate and are never used by the pilot endpoint.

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
