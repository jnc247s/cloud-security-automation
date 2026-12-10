# Cloud Security Control Plane

Assess AWS configuration, investigate findings and verify human-approved remediation.
The Python scanner reads AWS configuration and evaluates deterministic security controls.
PostgreSQL preserves the evidence behind each result. Explore it through the authenticated
FastAPI service or the optional dashboard.

The project performs **NIST CSF 2.0-aligned AWS technical security assessments**. It does not
provide certification or claim organization-wide NIST compliance.

[Local setup](#local-python-setup) · [Docker Compose](#docker-compose) · [Run a scan](#run-an-inventory-or-scan) · [Dashboard](#dashboard) · [API](docs/api.md) · [Documentation](#documentation)

## Status

Sprints 0 through 7 are complete. **Sprint 8 is COMPLETE** within its offline scope.
**Sprint 9 is NEXT** (Hardening / Scanner Validation). Implementation has not started and
requires a separate preflight. See the [roadmap](ROADMAP.md#current-state).

The [Sprint 8 closeout audit](https://github.com/jnc247s/cloud-security-automation/pull/76#issuecomment-7539163860) verified 4,616 backend tests
(including 784 PostgreSQL cases), 295 frontend tests and 85 journeys each in Chromium and Firefox.
Live AWS execution, provider integration and production deployment remain unverified.

<details>
<summary>Sprint 8 milestones and evidence</summary>

- 8A is COMPLETE for proposals and human decisions.
- 8B is COMPLETE and 8B3 is COMPLETE. 8B1 covers admission and 8B2 covers the isolated worker.
- 8B3.1 is COMPLETE. 8B3.2 is COMPLETE; 8B3.3 is COMPLETE; 8C is COMPLETE.
- 8C1 is COMPLETE for linked verification. 8C2 is COMPLETE across all retained policy generations.
  8C2 deep acceptance is COMPLETE for fault and restart cases.
- 8D1 is COMPLETE for history and navigation. Browser writes/recovery belong to 8D2.
- 8D2 is COMPLETE for manual workflows. 8D3 is COMPLETE for integrated browser acceptance.
- 8D is COMPLETE. 8E is COMPLETE. See the [acceptance matrix](docs/sprint-8e-acceptance.md)
  and [archived plan](docs/exec-plans/completed/sprint-8.md) for review history, failures and limits.

</details>

## How it works

1. Read-only collectors capture AWS configuration. Rules evaluate normalized evidence against
   a versioned policy. Missing required evidence yields `INSUFFICIENT_EVIDENCE`.
2. PostgreSQL retains each scan, resource snapshots and assessment evidence. Findings track
   issues over time. An exception changes handling without changing the technical result.
3. Investigate a scan through the API or dashboard. NIST mappings provide reporting context.
4. For `EC2-004` only, three distinct people can propose, approve and request execution.
   A separately launched worker can enable EBS encryption by default for future volumes and
   snapshot copies in the approved account and Region. Existing volumes stay unchanged.
   Verification requires a separate read-only rescan under the original policy.

Use one API process and one Region per request. All recognized roles can read the deployment's
security data. Account filters do not enforce tenant isolation. Review the
[operating limits](docs/operations/known-limitations.md) before configuring access.

## Local Python setup

Python 3.12 or later is required.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

On macOS/Linux, activate with `source .venv/bin/activate` and copy with
`test -f .env || cp .env.example .env`.

Confirm that `DATABASE_URL` targets your local development database. Start PostgreSQL, wait for
it to become healthy, apply migrations and run the API.

```powershell
docker compose up -d --wait db
alembic upgrade head
uvicorn app.main:app --reload
```

- Liveness: [http://localhost:8000/health](http://localhost:8000/health)
- Readiness: [http://localhost:8000/ready](http://localhost:8000/ready)
- OpenAPI: [http://localhost:8000/docs](http://localhost:8000/docs)

Every `/api/v1` operation needs a bearer token. With the example local-only configuration, select
**Authorize** in OpenAPI and enter `local-development`. Production must use the OIDC settings in
[the API guide](docs/api.md#authentication).

`/ready` checks database connectivity only. Apply migrations before using persistence; startup
does not create tables automatically.

## Docker Compose

For a local container setup, verify the database settings before starting the migration service.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
docker compose up --build
```

Compose waits for PostgreSQL, runs `alembic upgrade head`, and then starts one API process. API and
database ports bind to loopback by default. Example passwords are local placeholders and must not
be reused in production.

Compose deliberately does not mount host AWS credentials. An API scan requires an explicitly
supplied read-only workload credential chain. The supplied Compose file does not forward
`ASSESSMENT_PROFILE_FILE` or the execution admission and verification settings. Read
[known limitations](docs/operations/known-limitations.md) before changing topology or policy
settings.

Stop with `docker compose down`. The PostgreSQL volume remains. Use
`docker compose down --volumes` only when intentionally deleting local database data.

## Run an inventory or scan

For an independent read-only inventory check with IAM Identity Center:

```powershell
aws sso login --profile security-audit
$env:AWS_PROFILE = "security-audit"
$env:AWS_REGION = "us-east-1"
aws sts get-caller-identity --profile security-audit
python scripts/run_inventory.py
```

The command prints a sanitized aggregate summary; it does not evaluate controls or persist data.
See [AWS inventory operations](docs/operations/aws-inventory.md) for the exact calls and policy.

For a local API scan, set the profile and Region **before** starting Uvicorn in the same shell.
Use a second PowerShell window to submit a scan with the local development `ADMIN` marker.

```powershell
$headers = @{ Authorization = "Bearer local-development" }
$scan = Invoke-RestMethod -Method Post `
  -Uri http://localhost:8000/api/v1/scans `
  -Headers $headers -ContentType application/json `
  -Body '{"region":"us-east-1"}'
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/scans/$($scan.scan_id)" -Headers $headers
```

The POST returns HTTP 202 after persisting the scan identity. The account always comes from STS.
Poll the scan, then query resources, assessments, and findings through the documented API.

<a id="read-only-dashboard"></a>
## Dashboard

The dashboard is off by default. With OIDC and server-side sessions configured, users can
select a historical scan, inspect evidence and relationships, explore NIST technical context
and read finding, exception and remediation history. There is no general scan-start button.

`DASHBOARD_REMEDIATION_ENABLED` separately enables manual preparation, confirmation and
same-session recovery. Execution admission and verification have independent, default-off
settings. Neither the dashboard nor the API starts the write worker. An acknowledgment
alone cannot establish a technical pass or resolve a finding.

Follow [dashboard operation](docs/operations/dashboard.md) for pinned frontend tooling,
asset builds, explicit OIDC/origin/session configuration and controlled local validation.
Enabling the dashboard does not permit development-bearer fallback or validate a live Cognito
pool, MFA, ingress/TLS or production deployment. Live registration and production operations
require separate authorization; do not expose the controlled test issuer publicly.

## Tests and quality

For the full pipeline, install Docker, the Python development dependencies, Node 24.19.0,
pnpm 11.19.0 and the Chromium/Firefox builds described in
[dashboard validation](docs/operations/dashboard.md#reproducible-validation):

```powershell
pnpm --dir frontend install --frozen-lockfile
pnpm --dir frontend exec playwright install chromium firefox
python -m scripts.validate --dashboard
```

The runner always performs Ruff, formatting, the full regression (including PostgreSQL and
Markdown/link contracts), whitespace checks, Compose validation and the image build.
`--dashboard` also runs frontend typecheck/lint/unit/build and real controlled-issuer browser
acceptance; omitting it runs the backend/container pipeline only. It creates
its own loopback-only PostgreSQL 16 container with a random password and temporary memory-backed
storage; it never uses your configured database URL. The test container is removed on success or
ordinary failure, and failures return a nonzero exit status. Your application/database containers
are untouched. The local `cloud-security-automation:validation` image/cache is retained.
Force-killing the runner or losing the Docker daemon can prevent cleanup; the uniquely named
`cloudsec-validation-*` container is labeled with its exact name for manual identification.
Do not use broad Docker cleanup commands. This command does not commit, push, merge or deploy.

Default tests use fake AWS clients and migrated SQLite databases. PostgreSQL tests run only when
`TEST_DATABASE_URL` points to a dedicated disposable test database; CI supplies PostgreSQL 16.

```powershell
python -m ruff check .
python -m ruff format --check .
python -m pytest
docker compose config --quiet
```

The PostgreSQL role used by integration tests must be able to create/drop its isolated generated
schema. Never point `TEST_DATABASE_URL` at production. See
[persistence tests](docs/persistence.md#tests).

For a quick documentation and repository contract check, run `python -m pytest tests/unit/contracts -q`.
The Sprint 8 Windows rehearsal stalled during HTTP test client startup. Full acceptance used
Linux CI. Native Windows and operator-environment validation remain outstanding.

## Control catalogs

Latest opt-in catalog `0.13.0` includes all 25 core controls plus legacy `S3-900`.
The default catalog remains `aws-cloud-security-controls/0.2.1` with `IAM-001`, `LOG-001`,
`NET-001`, `NET-002`, and legacy non-core `S3-900`. New Sprint 6 controls are available only
through explicit, versioned catalog/profile selection. The opt-in releases are cumulative.

| Catalog | Controls added | State |
| --- | --- | --- |
| `0.3.0` | `IAM-002`, `IAM-003`, `IAM-005`, `IAM-006` | Accepted |
| `0.4.0` | `IAM-004` | Accepted |
| `0.5.0` | `EC2-001` through `EC2-004` | Accepted |
| `0.6.0` | `NET-003`, `NET-004`, `NET-005` | Accepted |
| `0.7.0` | `NET-006` | Accepted |
| `0.8.0` | `S3-001`, `S3-003` | Accepted |
| `0.9.0` | `S3-002` | Accepted |
| `0.10.0` | `S3-004` | Accepted |
| `0.11.0` | `LOG-002`, `LOG-003` | Accepted through PR #37; merged-main CI passed |
| `0.12.0` | `LOG-004` | Accepted through PR #38; merged-main CI passed |
| `0.13.0` | `GOV-001` | Accepted through PR #39; merged-main CI passed |

See the [control catalog](docs/controls/catalog.md) for authoritative meanings, versions, evidence
contracts, and policy boundaries. Access Analyzer findings remain supplementary facts and do not
decide `S3-002`. LOG-002/003 are accepted and require explicit opt-in selection;
see [6F.1 metadata](docs/controls/sprint-6f1-metadata.md). `LOG-004` is accepted;
`GOV-001` is accepted in opt-in catalog `0.13.0`. It checks the exact required
`Owner` and `Environment` tags across 11 explicitly governed resource families, with complete
source proofs; see [6G metadata](docs/controls/sprint-6g-metadata.md) and the
[initial opt-in profile](docs/controls/examples/sprint-6g-initial-profile.json).
LOG-004 composes only a validated same-scan S3-002
assessment for the exact destination bucket; missing/disabled dependencies cannot pass.
See [6F.2 metadata](docs/controls/sprint-6f2-metadata.md). Existing `LOG-001` behavior is unchanged.
The [6H acceptance record](docs/controls/sprint-6h-acceptance.md) records accepted combined-control,
historical-release recovery and authenticated API validation and documentary closure.

## Configuration safety

Application/scanner configuration comes from environment variables and optional local `.env`;
the example documents those fields. The separate worker uses environment-only settings described
in [remediation operations](docs/operations/remediation.md), never shared `.env` or scanner settings.
Never put AWS keys, bearer tokens, OIDC secrets, database production passwords, or
other credentials in `.env` or Git.

With `ASSESSMENT_PROFILE_FILE` unset, `ASSESSMENT_PROFILE_VERSION` selects the immutable `default`
policy definition built from the environment and must be a numeric `X.Y.Z` value. An existing
deployment with unchanged `REQUIRED_TAGS` and `STALE_ACCESS_KEY_DAYS` can retain version `1.0.0`.
Whenever either policy setting changes, choose and deploy a new reviewed profile version at the
same time—for example, move from `1.0.0` to `1.1.0`. Reusing an existing version with different
policy content is rejected with a sanitized HTTP 409 response; stored profiles and historical
scans are never overwritten.

Pending scans retain the exact profile selected when they were created. A restarted executor
loads that persisted definition instead of rebuilding it from the deployment's current
environment.

The current Alembic head is `20261013_0010`. Verification history requires it even when
admission is disabled. Apply migrations before updating readers and coordinate clients for
both v1 and v2 execution events. Populated remediation history blocks downgrade across its
schema boundaries. Follow [migration and recovery guidance](docs/operations/known-limitations.md)
before any authorized operator maintenance.

When `ASSESSMENT_PROFILE_FILE` is unset, the service retains the legacy-compatible default catalog
`0.2.1`. In file mode, a protected local envelope selects an exact registered catalog and contains
a complete checksum-bearing profile whose embedded version must match
`ASSESSMENT_PROFILE_VERSION`. Legacy and schema-2 profiles are supported, but controls that need
extension policy—including S3-004—require schema 2. Use a new immutable profile version whenever
policy content or enabled-control membership changes. The file wholly owns its policy inputs;
`REQUIRED_TAGS` and `STALE_ACCESS_KEY_DAYS` do not merge into it. See
[versioned assessment configuration](docs/assessment-foundation.md) for the complete contract.

## Documentation

| Source | Responsibility |
| --- | --- |
| [AGENTS.md](AGENTS.md) | Permanent development, validation, Git, and safety rules |
| [ROADMAP.md](ROADMAP.md) | Canonical sprint state and transition protocol |
| [PRODUCT_REQUIREMENTS.md](PRODUCT_REQUIREMENTS.md) | Stable product requirements and non-goals |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Accepted technical architecture and current boundaries |
| [SECURITY.md](SECURITY.md) | Authentication, authorization, secrets, least privilege, and production safety |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Threats, controls, assumptions, and residual risks |
| [CHANGELOG.md](CHANGELOG.md) | Accepted implementation history |
| [docs/api.md](docs/api.md) | Authoritative API behavior, filters, lifecycle, and errors |
| [docs/assessment-framework.md](docs/assessment-framework.md) | Assessment, evidence, profile, and control contracts |
| [docs/frameworks/nist-csf-2.0.md](docs/frameworks/nist-csf-2.0.md) | NIST source and mapping integrity |
| [docs/controls/catalog.md](docs/controls/catalog.md) | Implemented controls and permanent control-ID meanings |
| [docs/persistence.md](docs/persistence.md) | Data model, history, transactions, and migrations |
| [docs/operations/aws-inventory.md](docs/operations/aws-inventory.md) | AWS permissions and inventory operation |
| [docs/operations/dashboard.md](docs/operations/dashboard.md) | Opt-in dashboard configuration, sessions, investigation, and browser validation |
| [docs/operations/remediation.md](docs/operations/remediation.md) | Remediation authority, isolated worker, identity separation, recovery and acceptance limits |
| [docs/operations/known-limitations.md](docs/operations/known-limitations.md) | Accepted limitations requiring follow-up |
| [docs/sprint-7e-acceptance.md](docs/sprint-7e-acceptance.md) | Whole-Sprint-7 acceptance evidence, review/merge receipts, and validation limits |
| [Assessment configuration](docs/assessment-foundation.md) | Immutable policy versions and catalog selection |
| [Sprint 8 acceptance](docs/sprint-8e-acceptance.md) | Offline workflow, tests and deployment limits |
| [Sprint 8 archive](docs/exec-plans/completed/sprint-8.md) | Predictions, decisions, review history and failures |

## Repository structure

- [Application](app/) and [dashboard frontend](frontend/)
- [Database migrations](alembic/versions/) and [operations scripts](scripts/)
- [Tests](tests/) and [CI workflow](.github/workflows/ci.yml)
- [Terraform](terraform/) is a placeholder. No deployment is provisioned.
