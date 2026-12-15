# SentinelAI X — staging approval requests

This document contains approval templates for the separate SentinelAI X staging environment. It does not grant approval, authorize deployment, establish model ownership, or determine legal rights. Complete responses should be retained outside the repository and referenced in the register without recording secrets.

The current staging target is the strict ₹0/month free demo: one Render Free backend, no disk, ephemeral `/tmp` SQLite/report paths, Vercel Hobby frontend, disabled Groq Copilot, and no PostgreSQL application persistence. Any persistent disk, paid plan, paid integration, or durable/model-backed staging request below is for a future separately approved deployment and does not describe the current free demo.

The hosted model gate remains disabled. Do not set `CICIDS2017_MODEL_HOSTED_USE_APPROVED=true` unless the required written approvals have been obtained and the project owner separately authorizes that change.

## 1. Model owner / rights holder request

**Subject:** SentinelAI X CIC-IDS2017 model ownership, provenance, and staging-use request

Please provide a written response to each item below for the artifact identified in the repository documentation as `cicids2017-binary-v1`, with the recorded SHA-256:

`E72FCC44A8DD999B67D19D7561DA1FBD51D5E1039E7AC92C07F1F574E6C7D8FD`

1. **Ownership:** Confirm who owns the trained model artifact and who has authority to grant the permissions below. Identify the creator/training party without assuming that repository authorship establishes ownership.
2. **Training-data provenance:** Identify the exact source, version, acquisition route, and relevant provenance of the training data. Confirm whether the available training scripts, preprocessing, feature definitions, labels, and split/evaluation records are sufficient to reproduce the artifact.
3. **Private hosted use:** Confirm or reject permission to use this exact trained artifact in a private, access-controlled SentinelAI staging service. State any conditions, users, environments, duration, or restrictions.
4. **Dataset and derivative-model licensing:** Identify the license or permission governing the underlying CIC-IDS2017 data and the resulting trained artifact. State whether the dataset terms permit creation and private hosting of a derivative model.
5. **Attribution:** Specify the attribution, notice, citation, or other acknowledgements required for private hosted use and any permitted distribution.
6. **Public redistribution:** Separately confirm or reject permission to publish, redistribute, or include the trained artifact in public Git, public build output, containers, or public downloads. Public availability of a dataset must not be treated as permission to redistribute a derivative model.
7. **Restrictions and expiry:** Identify any use restrictions, takedown requirements, retention limits, geographic limits, or approval expiry.

**Requested decision:**

- [ ] Private hosted staging use approved, subject to the conditions stated above.
- [ ] Private hosted staging use rejected.
- [ ] More evidence is required before deciding.

**Response supplied by:** `[rights holder / authorized representative — to be completed]`

**Written evidence reference:** `[document or approval reference — to be completed]`

**Date:** `[to be completed]`

Public redistribution is a separate decision and remains unapproved unless explicitly confirmed in writing.

## 2. Infrastructure operator request

**Subject:** SentinelAI X private artifact storage and Render staging authorization request

Please confirm whether the infrastructure operator is authorized to perform the following actions for a separate staging environment. No production resource or configuration is included.

1. **Private artifact storage:** Authorize configuration of a private artifact location for the model only after the model owner/rights holder has approved private hosted use. The location must not be public Git or a public unauthenticated download.
2. **HTTPS and hostname policy:** Approve an HTTPS endpoint and provide the exact hostname to place in backend-only `CICIDS2017_MODEL_ALLOWED_HOSTS`. The downloader requires exact normalized hostname matching and rejects redirects, IP literals, internal hosts, userinfo, fragments, and unsupported ports.
3. **Credential handling:** If required, authorize a backend-only `CICIDS2017_MODEL_TOKEN` stored through the approved secret-management path. Do not place it in `VITE_*` variables, Git, logs, tickets, or frontend requests.
4. **Future durable staging storage:** If a future non-free deployment is proposed, authorize its separate Render service and persistent disk, mounted at `/var/data`, with tenant databases, reports, and model cache under approved paths. This is not part of the current free demo.
5. **SQLite topology:** Confirm the service will remain single-instance/single-worker. Do not add horizontal replicas or multiple application workers for this SQLite deployment.
6. **Access control:** Confirm least-privilege artifact access, restricted disk/file permissions, secret rotation, and separation from production resources.
7. **Backups:** Confirm who owns backups for tenant SQLite databases and reports, where backups are stored outside the live database path, and how `PRAGMA integrity_check` and restore tests will be recorded.
8. **Rollback:** Confirm a prior known-good application release, artifact checksum/version record, persistent-disk recovery procedure, and operator able to execute rollback.

**Requested decision:**

- [ ] Infrastructure configuration authorized, subject to the stated model-rights approval.
- [ ] Infrastructure configuration rejected.
- [ ] More infrastructure or rights information is required.

**Operator supplied by:** `[infrastructure operator — to be completed]`

**Written evidence reference:** `[infrastructure authorization/runbook reference — to be completed]`

**Date:** `[to be completed]`

The operator must not enable `CICIDS2017_MODEL_HOSTED_USE_APPROVED` based on storage authorization alone.

## 3. Project owner request

**Subject:** SentinelAI X staging configuration and deployment authorization request

Please approve or reject the following project decisions for staging only:

1. **Staging configuration:** Approve use of the separate `sentinelai-x-staging` Render Free service with no disk, ephemeral tenant-mode SQLite paths, bounded request limits, `/health/live` liveness check, and `/health` database readiness check as defined in `render.staging.yaml`.
2. **Auth0 configuration:** Approve a separate staging Auth0 SPA/API configuration, exact issuer/audience values, callback/logout/web origins, API RBAC, and permissions for test users. No production Auth0 application or origin should be reused without explicit approval.
3. **Vercel configuration:** Approve a separate staging frontend using only `VITE_API_BASE_URL`, `VITE_AUTH0_DOMAIN`, `VITE_AUTH0_CLIENT_ID`, and `VITE_AUTH0_AUDIENCE`. Confirm that no backend secret or artifact credential is exposed through Vite variables.
4. **Model gate:** Confirm that hosted model use remains disabled by default. Separately approve enabling it only if the model owner/rights holder has supplied the written private-hosting permission and the infrastructure operator has completed the private-storage controls.
5. **Contact details:** Confirm whether the personal contact information currently present in the contact page may be published in the intended staging/public-facing product. No replacement or publication decision is assumed by this request.
6. **Deployment:** Explicitly authorize deployment to staging after all required approvals, environment configuration, and acceptance tests are complete.
7. **Acceptance scope:** Confirm whether staging acceptance may proceed without model-backed inference while the model-rights gate is pending, or whether model readiness is a mandatory acceptance criterion.

**Requested decision:**

- [ ] Staging configuration approved.
- [ ] Staging deployment approved after listed prerequisites pass.
- [ ] Hosted model use approved separately, subject to rights-holder evidence.
- [ ] Publication of the contact details approved.
- [ ] Rejected or deferred pending additional evidence.

**Decision supplied by:** `[project owner — to be completed]`

**Written evidence reference:** `[owner decision/reference — to be completed]`

**Date:** `[to be completed]`

This request does not authorize production changes. `render.yaml`, production storage, production credentials, production Auth0 settings, and production data must remain untouched.

## 4. Approval tracking register

Use one row per decision. Keep evidence references outside the repository when they contain confidential material. Status must be exactly `PENDING`, `APPROVED`, or `REJECTED`; do not mark an item approved based on verbal or inferred consent.

| Approval item | Responsible party | Evidence required | Status | Date | Written-evidence reference |
|---|---|---|---|---|---|
| Model ownership confirmed | Model owner / rights holder | Written ownership or authority statement for `cicids2017-binary-v1` | `PENDING` | `[ ]` | `[ ]` |
| Training-data provenance confirmed | Model owner / rights holder | Source, version, acquisition, training and split provenance | `PENDING` | `[ ]` | `[ ]` |
| Private hosted model use approved | Model owner / rights holder + project owner | Explicit permission for private staging use and conditions | `PENDING` | `[ ]` | `[ ]` |
| Dataset and derivative-model licensing determined | Rights holder / legal reviewer | Written license/permission determination | `PENDING` | `[ ]` | `[ ]` |
| Attribution requirements recorded | Rights holder / legal reviewer | Required notices, citations, or acknowledgements | `PENDING` | `[ ]` | `[ ]` |
| Public redistribution separately approved or rejected | Rights holder / legal reviewer | Explicit public-distribution decision | `PENDING` | `[ ]` | `[ ]` |
| Private artifact storage authorized | Infrastructure operator + project owner | Storage authorization and access-control design | `PENDING` | `[ ]` | `[ ]` |
| HTTPS endpoint and exact hostname allowlist approved | Infrastructure operator | Approved endpoint/hostname record; no secret value in this register | `PENDING` | `[ ]` | `[ ]` |
| Render Free staging no-disk SQLite topology approved | Infrastructure operator | Free plan, no disk, temporary paths, and single-instance confirmation | `PENDING` | `[ ]` | `[ ]` |
| Backup and rollback arrangements approved | Infrastructure operator + project owner | Backup location/procedure, integrity test, rollback runbook | `PENDING` | `[ ]` | `[ ]` |
| Auth0 staging configuration approved | Project owner + Auth0 operator | SPA/API, audience, origins, RBAC, and permission configuration record | `PENDING` | `[ ]` | `[ ]` |
| Vercel staging configuration approved | Project owner + infrastructure operator | Public variable names/values and build verification | `PENDING` | `[ ]` | `[ ]` |
| Contact details publication approved | Project owner | Explicit publication decision for personal contact information | `PENDING` | `[ ]` | `[ ]` |
| Staging deployment authorized | Project owner | Explicit deployment authorization | `PENDING` | `[ ]` | `[ ]` |

## Evidence required before staging configuration can proceed

At minimum, the project owner must obtain:

1. Written model ownership/provenance and dataset/model licensing evidence.
2. A separate written decision on private hosted use of the trained artifact.
3. Infrastructure authorization for private artifact storage or any future durable storage, access control, backups, and rollback.
4. Approved staging Auth0/Vercel configuration and exact frontend origin.
5. A project-owner decision on contact-detail publication and staging acceptance scope.
6. Explicit deployment authorization after configuration review.

Until these are supplied, keep `CICIDS2017_MODEL_HOSTED_USE_APPROVED=false`, do not provision storage, and do not deploy.
