# SentinelAI X deployment and recovery runbook

This runbook covers the separate production (`render.yaml`) and staging (`render.staging.yaml`) Render services. It is not approval to deploy, and does not certify the experimental CIC-IDS2017 model for operational use.

## Free demo staging

The staging blueprint is intentionally a strict $0/month demo configuration: Vercel Hobby serves the static frontend and one Render Free instance serves the FastAPI backend. The staging service follows the `staging/auth0-preview` branch, has `plan: free`, `autoDeploy: false`, and no Render disk. Do not add a paid plan, persistent disk, managed database, resource upgrade, or billing change for this configuration.

Free staging uses SQLite tenant databases under `/tmp/tenants`, the legacy SQLite path `/tmp/sentinelai-staging.db`, and generated reports under `/tmp/reports`. Tenant isolation remains enabled through the verified Auth0 subject and immutable per-database subject binding. These files are ephemeral: Render sleep, restart, redeployment, replacement, or platform maintenance can remove them. Free staging is therefore suitable for demonstrations and smoke checks only; it is not durable storage and must not be used as production persistence.

Render Free cold starts and sleep/resume behavior can make the first request slow or unavailable while the instance starts. Free-tier runtime hours, memory/CPU, request timeout, bandwidth, and monthly usage limits are provider-controlled and may change; verify the current Render Free terms before provisioning. They are not a durability or availability guarantee. The free demo has one backend instance and no shared filesystem, so it must not be scaled to multiple instances while SQLite remains the application store.

The strict ₹0/month boundary requires `GROQ_API_KEY` to remain unset and Groq-backed Copilot functionality to remain disabled. No paid Groq/API usage, Auth0 upgrades or paid features, custom paid domains, hosting or provider upgrades, persistent disks, managed databases, overages, paid third-party integrations, or other billable integrations are permitted without explicit approval. Use only accounts, quotas, and features explicitly eligible for the selected free tiers. Verify Vercel Hobby eligibility and the current Vercel, Render, Auth0, Groq, and other provider terms, quotas, regional availability, and account restrictions before enabling any integration; this repository does not authorize billing changes.

The free staging blueprint keeps `CICIDS2017_MODEL_HOSTED_USE_APPROVED=false` and does not configure a model URL, token, cache, checksum, or hosted artifact path. Startup therefore does not download, upload, or host the CIC-IDS2017 model; `/cicids2017/ready` is not an approved staging capability. `GROQ_MODEL=groq/compound` may remain as a non-secret configuration value, but the Groq-backed Copilot must remain disabled because `GROQ_API_KEY` is intentionally unset. No Groq key is committed or exposed to the frontend.

The free staging blueprint deliberately does not configure `DATABASE_URL` or `SENTINEL_RUNTIME_DATABASE_URL`. PostgreSQL application persistence is not implemented, no Alembic migration is run by deployment, and no PostgreSQL role is provisioned. The PostgreSQL pilot remains disabled and fail-closed: requests to `GET /pilot/postgres/events` return an unavailable response when its restricted runtime configuration is absent. Existing SQLite routes and tenant isolation remain the staging application path.

After confirming Vercel Hobby eligibility and the current applicable free-tier terms, quotas, regional availability, and account restrictions, provision the Render service and Vercel project and enter the exact values in their provider dashboards. On Render, set `AUTH0_DOMAIN`, `AUTH0_AUDIENCE`, and `ALLOWED_ORIGINS` as unsynchronized environment variables; `ALLOWED_ORIGINS` must be the exact HTTPS Vercel origin with no path, wildcard, or trailing path component. On Vercel, set `VITE_AUTH0_DOMAIN`, `VITE_AUTH0_CLIENT_ID`, `VITE_AUTH0_AUDIENCE`, and `VITE_API_BASE_URL`; `VITE_API_BASE_URL` must be the exact backend origin without `/api`. The frontend already reads `VITE_API_BASE_URL`, and the backend exact-origin CORS allowlist must contain the corresponding Vercel origin. Do not place database URLs, Groq keys, or other secrets in Vercel variables.

This free demo staging configuration is separate from durable production. Durable production requires an explicitly approved persistence design, backups, recovery procedures, and separately managed secrets; those prerequisites are not supplied by Render Free, Vercel Hobby, or this blueprint.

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

Phase 2C.4.2 requires a separate PostgreSQL application login role, `sentinel_runtime_login`, which inherits the existing `sentinel_runtime` privilege role. The inherited role remains `NOLOGIN`; `sentinel_runtime_login` must be `LOGIN`, `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`, and `NOREPLICATION`, and must not own protected objects. Configure the pilot with `SENTINEL_RUNTIME_DATABASE_URL` and, when needed, `SENTINEL_RUNTIME_DB_ROLE=sentinel_runtime_login`; do not use the migration/admin `DATABASE_URL` for application requests. The runtime engine validates `current_user`, `session_user`, `rolsuper`, `rolbypassrls`, `rolcreatedb`, `rolcreaterole`, and `rolreplication` on connection and fails closed if the configured principal is not the restricted login. Migration/admin connections remain separate and are never used by the pilot endpoint.

## Auth0 and frontend configuration

Configure these values in the Render dashboard for each Render backend service separately when that service is deployed. The current free staging architecture has one Render backend service; its frontend is the separate Vercel Hobby SPA. The blueprints declare backend secret/configuration values as unsynchronized environment variables; supply real tenant values rather than committing them:

- `AUTH0_DOMAIN`: your Auth0 tenant domain, without a scheme or path, such as the domain shown in your Auth0 tenant settings. Use the same bare domain in `VITE_AUTH0_DOMAIN`; the backend constructs the HTTPS issuer as `https://<domain>/`.
- `AUTH0_AUDIENCE`: the exact identifier configured for the Auth0 API. The backend requires this exact audience in the access token.
- `ALLOWED_ORIGINS`: comma-separated, exact HTTPS frontend origin(s), with no wildcard and no URL path. The backend rejects missing, non-HTTPS, wildcard, or malformed production/staging origins at startup.
- `SENTINEL_DATA_ISOLATION_MODE`: use `tenant` for per-subject SQLite database isolation, or `single_operator` for the legacy shared database. Tenant mode derives the database boundary only from the verified JWT `sub` claim and binds it in `tenant_metadata`.
- `SENTINEL_TENANT_DB_DIR`: directory for tenant databases. Free staging uses the ephemeral `/tmp/tenants` path; durable deployments must provide an explicitly managed persistent location.
- `SENTINEL_OPERATOR_SUBJECT`: required only for `single_operator` staging/production deployments; it is ignored as an ownership selector in tenant mode.

Configure the frontend build environment with `VITE_AUTH0_DOMAIN`, `VITE_AUTH0_CLIENT_ID`, `VITE_AUTH0_AUDIENCE`, and `VITE_API_BASE_URL`. Set the first three to the same Auth0 tenant/API values (plus the SPA application's client ID); set the API URL to the backend origin, without `/api`. Build the frontend separately and retain the SPA rewrite in `frontend/vercel.json`.

In the Auth0 dashboard:

1. Register the frontend as a **Single Page Application** and the API using the exact `AUTH0_AUDIENCE` identifier. Enable API RBAC and include granted permissions in access tokens.
2. Add each deployed frontend origin (scheme and host, no path) to **Allowed Callback URLs**, **Allowed Logout URLs**, and **Allowed Web Origins**. The app uses `window.location.origin` for the callback and logout return URL. Include local development origins only in a development Auth0 application, not the production tenant configuration.
3. Configure and grant these API permissions to the intended users/roles. Names must match exactly:
   `events:read`, `ingest:write`, `detection:read`, `detection:run`, `cicids2017:predict`, `analytics:read`, `analytics:run`, `risk:run`, `graph:read`, `graph:write`, `explain:read`, `alerts:read`, `alerts:manage`, `incidents:read`, `incidents:write`, `copilot:query`, `response:read`, `response:manage`, `reports:read`, `reports:write`.

The browser requests these permissions; backend route authorization checks the corresponding permission claim (or granted scope). Never add secrets to `VITE_*` variables: they are public build-time values. Keep `GROQ_API_KEY` in the backend hosting environment only. Strict ₹0/month free staging must leave it unset and keep Groq-backed Copilot disabled; enabling it in any other environment requires separate approval and verification of the applicable provider terms and billing boundary.

## Staging prerequisites

1. Use the free Render service in `render.staging.yaml`; it has no disk and must not be changed to a paid plan for this demo.
2. Keep `CICIDS2017_MODEL_HOSTED_USE_APPROVED=false`. Do not configure a model URL, token, allowlist, cache, checksum, or hosted artifact path for free staging. The model is intentionally unavailable until a separately approved artifact and hosting plan exist.
3. Both blueprints pin Python 3.11.9 and install the exact versions in `requirements.lock.txt`. The lock was exercised with the backend suite under Python 3.11.9, and Linux wheel availability was checked for the Render target; the actual Render Linux build remains unverified.
4. Keep `MAX_REQUEST_SIZE_MB` greater than `MAX_UPLOAD_SIZE_MB` for multipart overhead. The body cap also applies to streamed requests without `Content-Length`.
5. Set `COPILOT_RATE_LIMIT_PER_MINUTE` to an operationally appropriate value when enabling the Groq-backed Copilot. The default is 60 requests per authenticated subject per minute; this is an in-process limit and is not a substitute for a distributed gateway limit.

Development mode remains local: `SENTINEL_ENV=development` uses the local CORS defaults and does not require Auth0 configuration for application startup. Staging and production always require Auth0 configuration. `single_operator` additionally requires `SENTINEL_OPERATOR_SUBJECT`; tenant mode permits multiple verified subjects and isolates their databases.

`/health/live` is the lightweight Render liveness check and does not depend on SQLite, Auth0, Groq, model downloads, or external services. `/health` checks database connectivity and remains the deeper application readiness check, returning `503` when SQLite is unavailable. `/cicids2017/ready` is the separate model-readiness endpoint and returns ready only after the configured model is loaded and the database is available. None of these endpoints replaces authenticated API smoke tests or host-level checks.
The public `/health` response reports event cardinality only in development; staging and production return connectivity without dataset size.

## Data durability, backups, and rollback

Free staging stores tenant SQLite databases under `/tmp/tenants`, the legacy `single_operator` path at `/tmp/sentinelai-staging.db`, and generated reports under `/tmp/reports`. These paths are temporary and may disappear on sleep, restart, redeployment, replacement, or platform maintenance. `/tmp` is not a backup location. SQLite is suitable only for this single-instance, ephemeral demo configuration; do not add multiple application workers or service instances without a durable database migration.

The schema is initialized with `CREATE TABLE IF NOT EXISTS`; the project has no automated backup schedule for free staging. Do not represent ephemeral demo data as durable, and do not attempt to recover it after the platform has discarded the instance filesystem.

The free blueprint has no model cache or hosted model configuration. If a future separately approved deployment enables hosted inference, its artifact, checksum, permissions, and recovery process must be documented independently; do not add those settings to this $0 demo by default.

The allowlist is an exact hostname comparison after lowercase/IDNA normalization; suffix matches and lookalikes are rejected, and staging/production use the default HTTPS port only. DNS rebinding and a compromised approved hostname remain network-level risks and require private-network controls or provider-side egress restrictions. Local development may use explicit loopback URLs; non-loopback development URLs still require the allowlist.

Tenant mode uses one SQLite database per verified Auth0 subject under `SENTINEL_TENANT_DB_DIR`; the subject binding is stored in each database and is checked on access. Existing records in the legacy shared database are never silently assigned to a tenant. Keep `single_operator` for an existing shared database until its records have been deliberately migrated by an approved data-owner process.

For a future durable SQLite deployment, stop or quiesce writes and use the Python SQLite backup API from the service shell to create a backup outside the live database path (do not copy a live database file directly):
   ```python
   import sqlite3
   source = sqlite3.connect("/durable/path/tenant-<subject-sha256>.db")
   target = sqlite3.connect("/durable/backup/tenant-<subject-sha256>.backup.db")
   source.backup(target)
   target.close()
   source.close()
   ```
Store the backup outside the service disk, separately preserve generated PDFs if required, verify it with `PRAGMA integrity_check`, and record the deployed application version alongside it. These procedures do not make free staging durable.

For a future durable deployment, recover by stopping the service, preserving the current tenant database and report directory, and using the SQLite backup API in reverse. Run `PRAGMA integrity_check` before restart, then verify `/health`, authenticated event retrieval, report downloads, and model readiness. Free staging has no guaranteed recovery after ephemeral storage loss. Do not attempt an in-place rollback across an unreviewed schema change; a code rollback is safe only when the older code supports the current database schema.

Rollback the free staging release through the hosting provider to the prior known-good application release. Keep production and staging databases, origins, and secrets separate. No database or report backup is automated by the application, and no durable database is configured for this demo.

## Release smoke checks

Before calling the current free demo staging release accepted:

- Confirm startup succeeds with the pinned Python version, dependencies, Auth0 configuration, exact CORS origin, temporary storage paths, and model hosting disabled.
- Confirm `/health/live` is healthy for process liveness and `/health` is healthy for database/application readiness. Do not require `/cicids2017/ready`, model checksum or metadata validation, or CIC-IDS2017 inference while hosted-model configuration is not separately approved.
- Confirm an unauthenticated protected request returns 401, a valid Auth0 access token with the required permission succeeds, and invalid issuer, audience, signature, expiration, or permission cannot authorize access.
- Exercise CSV upload below and above its configured limit, request-size enforcement, tenant isolation, and report creation/download during the current instance lifetime.
- Do not require event or report persistence after restart. Explicitly treat SQLite tenant databases, generated reports, and any in-memory state as disposable and potentially lost after sleep, restart, redeployment, replacement, or platform maintenance.
- Confirm the deployed frontend can reach the API from only the configured origin; test network failures and expired/invalid credentials.
- Exercise only within the applicable free-tier quotas; do not load-test in a way that incurs billing or exhausts an account allowance.

For a separately approved hosted-model staging or production deployment, additionally confirm the model checksum and metadata, `/cicids2017/ready`, valid single-row and bounded-batch inference, malformed/non-finite features, missing and extra features, and the configured model request/body limits. These checks do not apply to the current $0 demo blueprint.

The current local test/build and benchmark results are not a substitute for these deployed checks. Independent-capture validation of the CIC model is also outstanding; staging must remain non-operational and must not drive live blocking or response actions.
