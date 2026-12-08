# Dashboard operation

The opt-in shell and investigation are accepted through PR #43 and PR #45/46,
with independent review and green merged-main CI; neither is a production deployment or
live-provider validation. They support login, exact scan selection, historical scope/lifecycle,
report availability and the exact-scan investigation below. Client-only 7D NIST hierarchy/counts
are accepted through PR #48 with exact-head independent review and green merged-main CI.
7E whole-Sprint-7 acceptance is COMPLETE through PR #50 with exact-head independent review and
green main CI; mutations and scan execution remain excluded. Acceptance is offline/scoped,
not live Cognito/MFA/TLS/production validation or formal accessibility certification.
The documentary closeout is accepted through
[PR #51](https://github.com/jnc247s/cloud-security-automation/pull/51), with exact-head review,
both green final-head CI runs and green
[final main CI](https://github.com/jnc247s/cloud-security-automation/actions/runs/37268875724).
All 7A--7E states are COMPLETE and the plan is archived. Sprint 8 was NEXT at that closeout;
it is now IN PROGRESS with accepted 8A/8B/8C backend authority, isolated worker and linked
verification through PR #69 and complete exact-main CI 38523209002. Those backend capabilities
remain default off where configured and grant no live-operation or deployment authority.
The accepted baseline investigation remains READ-only. Accepted 8D1 adds six typed remediation
history GETs and the navigation changes below, through PR #70 and complete exact-main CI
38794113567. The user approved D1--D3 after the separate 8D preflight. Browser mutations/recovery
belong to separately default-off accepted 8D2 below. No public worker-launch route or general scan-start
browser action exists.
[ROADMAP.md](../../ROADMAP.md) owns status and the [completed plan](../exec-plans/completed/sprint-7.md)
records authority and exact validation. Never reuse development/test identities in production.

## Configuration and startup

Accepted 8D2 adds `DASHBOARD_REMEDIATION_ENABLED=false` in Settings, the example and
Compose. True requires the enabled OIDC dashboard; it does not enable backend execution or
verification, infer account/Region scope or launch a worker. No operator configuration is
changed by this implementation. The accepted legacy browser fixture and validation runner
explicitly keep this new boundary off. The manual UI is implemented and all 90 signed
browser journeys passed. The two new flag-enabled three-human workflows use a separately owned
test process/schema; they do not reorder accepted fixture history. Full 8D2 review/delivery gates
passed through PR #71 and complete exact-main CI 38833846226. Verification requests use a
recording executor in those native workflows, not the 8D3 installed-worker/
managed-reader UI acceptance path.

Authenticated bootstrap adds verified `issuer` and non-authorizing `features.remediation`.
Closed preparation/confirmation and same-session GET recovery are specified in the
[API contract](../api.md#sprint-8d2-preparation-boundary-local-candidate). Prepared operations
expire without renewing authority. After forwarding, timeout, logout or expiry is not
cancellation; a confirmed request is not worker execution or a verification verdict. Same-session
reload can recover at most 16 operations; no Web Storage or raw response cache is used. Process
or session loss requires signing in and manually checking immutable history before a replacement
intent. An empty new-session list cannot prove the earlier request had no effect.

With the independently enabled workflow, open an exact retained completed EC2-004 FAIL and
choose **Remediation history for this finding**, then **Prepare proposal** with a reason.
Preparation moves focus to **Manual remediation operations**; its header link also reaches
that panel independently of the selected scan/finding. Review the frozen IDs, reason, actor,
action/risk and available digest/approval references, check the review acknowledgment, then
choose **Confirm and submit request**. Preparation alone writes no authoritative proposal or grant.

A different APPROVE identity can prepare an approval or rejection from proposal detail. Current
blockers disable approval but do not hide stale rejection. Any APPROVE identity may prepare
revocation, including a proposer with that capability. A third distinct EXECUTE identity can
prepare admission when there is no existing execution. This grants bounded authority to a
separately operated worker; it does not launch that worker. From normal ACKNOWLEDGED history,
explicit linked verification may queue a read-only scan. Expired/revoked write authority does
not itself prevent observation; quarantine/late ACK and attempt/active bounds still apply.

Reload recovers the same-session coordination list with GET only. **Refresh same-session
operations** never submits. **Explicitly retry original request** retains its ID/body and needs
another review acknowledgment. Unresolved same-target preparation cannot silently replace a key.
A missing/regressed recovery response blocks new preparation rather than claiming no effect.
Browser uncertainty is displayed alongside the last server coordination state, not as an
invented worker phase or dispatch count. Confirmed requests refresh READ history only; verdicts,
technical results and finding handling remain separate. Operation content stays below scan
selection to preserve the existing stable selection controls. These instructions describe the
accepted default-off code, not deployment or live operation authority.

Accepted 8D1 changes no configuration/default or schema. Open an exact retained assessment,
then select **Remediation history for this finding**. EC2-004 history lists proposals for the
bound finding; a proposal from another occurrence is explicitly labeled, never substituted for
the selected assessment. Details load on demand: proposal/decision, execution journal, then
verification intent/receipt. Lists default to 25 and cap at 100 through the existing READ adapter.
Unsupported versions/identities fail closed. This is not browser mutation or worker operation.

Historical approval and current server-derived blockers are separate. Execution admission/ACK
is not verification. VERIFICATION may remain INCONCLUSIVE despite technical PASS; finding handling
remains a separate current view. Validity timestamps describe separate reads, not a frozen mixed
report or a browser-computed grant. Displayed digests are provenance references, not independent
verification of absent source bytes. Quarantine/late ACK never authorizes resend or verification.

Use **Back to scan selection** to clear the report and return focus to the UUID input. Selection
and page controls remain above the changing history list. Browser Back/deep links and the current
history offset remain intact; the latest scan is never selected automatically. An empty page
does not prove an empty database. No saved scans returned at offset zero directs the operator
to the existing EXECUTE-only bearer scan API, without automatically creating or retrying a scan.

8D3 preserves the report on repeated selection of that same scan: the UUID form and history
row retain its current report, read error or pending read instead of clearing it without a new
request. Use **Refresh** to deliberately reread the same scan. This adds no automatic request or
submission and changes no URL, Back, identity or authorization contract. The [final audit](../exec-plans/completed/sprint-8.md#accepted-8d3-and-dashboard-workflow)
records offline acceptance.

Defaults are unchanged: `DASHBOARD_ENABLED=false` adds no dashboard routes or session handling.
When enabled, set these through trusted operator configuration, never browser input:

| Setting | Requirement |
| --- | --- |
| AUTH_MODE and APP_ENV | oidc; production requires HTTPS; no development-marker fallback |
| OIDC_ISSUER and OIDC_JWKS_URL | Exact trusted user-pool issuer and advertised JWKS; discovery issuer/JWKS must agree |
| OIDC_AUDIENCE | Exact URL-formatted API resource identifier, distinct from client ID |
| OIDC_ALGORITHMS | Explicit asymmetric allowlist; Cognito uses RS256 |
| OIDC_ROLES_CLAIM | cognito:groups for the initial dedicated Cognito pool |
| DASHBOARD_ENABLED | Explicit true |
| DASHBOARD_ORIGIN | Exact HTTPS scheme/host/port with no path, credentials, query or trailing slash |
| DASHBOARD_CLIENT_ID | Confidential app client's non-secret identifier |
| DASHBOARD_CLIENT_SECRET | Server-only credential supplied securely; never put it in Git, chat or frontend build variables |
| DASHBOARD_SCOPES | openid, plus explicitly registered required scopes; offline_access is rejected |
| DASHBOARD_STATIC_DIR | Built index.html and assets directory; defaults to frontend/dist |

Run `pnpm --dir frontend install --frozen-lockfile` then `pnpm --dir frontend build` before local
Python startup. The multi-stage Dockerfile builds those same assets into the non-root image.
No runtime Node process or external asset CDN is used. Compose passes opt-in configuration and
still binds loopback; production ingress, TLS, secret delivery and deployment are separate work.

The backend supports HTTP only with `OIDC_ALLOW_INSECURE_HTTP=true`, loopback endpoints and an
explicit local/test APP_ENV. This is for controlled protocol tests, not production authentication.
For Vite editing, use loopback port 5173 and DASHBOARD_ORIGIN=http://127.0.0.1:5173 with the same
local-only gate; its narrow proxy preserves that origin through the backend on port 8000.
Never expose the controlled issuer or development proxy publicly.

## Cognito registration requirements

The selected production target is Cognito User Pools Essentials with managed login. Live pool,
app-client, group, MFA, secret and IAM changes require separate human authorization. None is
created by code implementation or validation. Use a dedicated invite-only pool, required MFA,
one confidential BFF client and exactly VIEWER, ANALYST, APPROVER and ADMIN application groups.
These are not IAM roles; do not attach an identity pool or give browser users AWS credentials.

Register the exact callback DASHBOARD_ORIGIN/dashboard/auth/callback and enable authorization
code flow with S256 PKCE. The server requests `resource=OIDC_AUDIENCE`; Cognito access-token
`aud` is present only with resource binding. Never substitute client_id or an ID token for API
audience verification. Allow only required scopes and administratively assigned application roles.
Additional/unrecognized groups fail closed; Cognito federation can add groups automatically, so
federation requires a separate reviewed claims contract, not an implicit production-ready feature.
[Authorization endpoint](https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html),
[access-token claims](https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-access-token.html),
[groups](https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-user-groups.html).

Do not log callback query strings at an external ingress either. The application removes them
from its ASGI access-log scope and returns a clean fixed redirect with no-referrer/no-store.
Malformed state/CSRF is safely rejected. Unexpected dashboard errors return a fixed 500 with
the same security headers and callback-query redaction; server programming errors remain observable.
Provider tokens never enter browser JavaScript, cookies, URLs, Web Storage, IndexedDB or test traces.
No refresh token is kept. Cognito may retain its own login session after dashboard expiry/logout;
local logout does not claim global revocation or mandatory IdP reauthentication.

## Session and READ behavior

Login/session requests use a random browser-bound one-time state, library-validated nonce/PKCE,
opaque HttpOnly cookies, exact Origin and CSRF checks. Sessions expire at 15 idle minutes,
60 absolute minutes or token expiry. The process-local store has 100 login/1,000 session caps,
rejects exhaustion rather than evicting other users and is cleared on process exit/restart.
Operate one process; shared or durable sessions are deliberately not implemented.

7B forwards scan list/detail/technical-posture GETs; accepted 7C adds only explicit investigation
GETs documented in [the API contract](../api.md#7c-investigation-reads--accepted).
All cross the real bearer API and READ dependencies. Each requires `X-Dashboard-Context` matching the public `session_context` returned
by the authenticated session bootstrap. The value is correlation, not authority; it cannot
replace the opaque cookie, bearer verification or READ. A stale tab gets 401 before forwarding
under another session. Supported Chromium/Firefox use ephemeral same-origin BroadcastChannel
invalidation to clear old identity/data and abort pending reads across tabs before logout
completes, then rebootstrap when the session changes. Notifications contain only a public
context and event type, never tokens, CSRF, identity or report data; no Web Storage is introduced.
Cookie-only `/api/v1` calls remain unauthorized. The shell never selects latest
implicitly, claims account isolation, infers PASS from missing evidence, or displays a compliance
score. Pending/no-bundle reports have unavailable counts, not zero. Partial/failed retained facts
remain visible with explicit coverage limitations. Client guards require exact lifecycle enums
and all four finite nonnegative integer counts for available reports (including legitimate zero),
while unavailable counts remain null. The accepted 7B/7C shell did not add a counts/score view;
the accepted 7D extension below adds technical counts, never a score. Offset pages are not frozen snapshots.

## Exact-scan investigation — accepted 7C

Select an explicit retained scan, then open assessment details on demand. The 25-row assessment
page filters technical state/resource/control UUIDs; source and relationship pages filter their
states and resource identities. Historical detail shows the exact assessed snapshot, control
definition/checksum, profile/version IDs, reason, missing evidence and structured evidence.
Stable owner/identity and first-seen ARN are separately labeled. Never substitute latest config.
Only known typed proofs link to scan/artifact/digest-bound source facts or directional observations.
Unknown/legacy proofs remain text; unresolved targets have no fabricated resource/snapshot button.
Partial facts and unassessed/missing targets do not imply PASS or NOT_APPLICABLE.

Open current findings/exceptions separately. They are retrieved mutable handling, not scan-time
state. Stored ACTIVE and ACCEPTED_RISK never rewrite FAIL. Eligibility is evaluated at the
successful BFF response's server UTC `X-Dashboard-Read-At`, never browser wall time; expiry equality
is expired. Missing/naive/invalid timestamps or reference display eligibility unavailable.
Refresh retrieves new handling; mixed page/detail reads are not an atomic or perpetual report.

Payload disclosures use text only and explicit bounded display truncation (depth 8, 2,000 nodes,
100 entries per collection, 4,096 characters per string and 12,000 displayed JSON characters).
These limits are not network-payload bounds, exports or proof of full evidence review.
Resource detail still hydrates all snapshot history internally; optional finding occurrence
detail still returns all occurrences/exceptions without pagination. Both are on-demand, not
per-row requests or client aggregates. READ still spans one trusted organization.
Selection/identity/logout/expiry changes clear details and ignore or abort late reads.
No persistence, credentials, migration, default catalog/profile or production setup changes.

## NIST technical context — accepted 7D

Open an exact retained scan, then explicitly select a mapped framework release by key/version
and UUID. Expand native Function/Category/Subcategory disclosures and contributing controls
to inspect retained mapping rationale/source/version/verification time/checksum. Selection and
expansion use the existing report only, without further reads or a latest-version fallback.
The separate headline counts each historical assessment once. Parent rows union control versions;
overlapping reference rows and releases are not additive global totals. Catalog/profile coverage
is separate from mapped-reference coverage, not a count of the full CSF Core.

Unavailable counts remain null; partial/failed retained facts retain collection-gap warnings.
Disabled/unmapped/unassessed/manual-unsupported context never implies a passing NIST outcome.
Current findings/exceptions cannot rewrite counts. A nested consistency error clears this view
without blocking valid investigation. Refresh/scan/session changes reset release/disclosure state.
Metadata URLs are text, not links; checksums are provenance, not verification of absent bytes.
Bounded text truncation is explicit: 2,048 characters per value, 512 per disclosure summary and
256 per release-label prefix; IDs/checksums/counts remain intact. Upstream payload size is unchanged.
No score, export, storage, telemetry, backend/schema/dependency/default or production setup change.

## Reproducible validation

Node 24.19.0 and pnpm 11.19.0 are pinned; frontend dependencies use exact versions and a lockfile.
Run typecheck, lint, test and build scripts in frontend. Install the pinned Playwright browsers
with `pnpm --dir frontend exec playwright install chromium firefox`.
The pinned Playwright 1.63 / Firefox build 1543 test launcher restores normal desktop site
isolation with `fission.webContentIsolationStrategy=1`. This avoids the upstream
[COOP same-process channel collision](https://github.com/microsoft/playwright/issues/42731)
without disabling application security headers, changing dependencies, weakening navigation or
security assertions, adding retries or increasing timeouts. It changes test launch configuration,
not application runtime policy. Chromium configuration is unchanged.
Then run `python scripts/validate.py --dashboard --focused tests/api/test_dashboard_api.py
tests/unit/security tests/unit/test_config.py tests/api/test_technical_posture_api.py tests/unit/contracts`
as one command. The harness creates its own disposable PostgreSQL container on loopback, supplies
its generated TEST_DATABASE_URL, tests real signed OIDC/READ/browser/database boundaries,
then runs full regression and container gates and removes only that created database container.
It never reuses an operator database. The browser fixture is test-only and excluded from the image.
Browser traces/videos/screenshots are disabled for automated authenticated journeys to avoid
retaining credentials/evidence. A separately requested local visual check must use synthetic data.
Pagination acceptance now correlates the new exact GET to its limit/offset, validates its bounded
page, and awaits the ordered Scan history UUID list and disappearance of loading before the next
native selection. A controlled held-response regression requires no selection or report reads
before settlement. That earlier synchronization did not change layout: a diagnostic probe showed
that a history response between pointer-down/up could move Open scan and lose submission.
Accepted 8D1 subsequently placed selection controls above changing history, removing that source
of layout movement. Neither the diagnostic nor later passing tests establishes the cause of the
artifact-free failed main CI recorded in the Sprint 8 plan.
The held-response test uses a test-only cleanup guard: it always attempts gate/route cleanup,
preserves the first body failure if cleanup also fails, and fails on cleanup-only errors. A
secondary diagnostic is a fixed classification, never an exception payload; diagnostic failure
cannot replace the primary error. Permanent unit tests cover these paths and falsy thrown values.
The combined expiry journey logs only sanitized boundary labels, response codes, an authenticated
boolean and sign-in button counts. It observes a current-refresh 401 and explicit signed-out
session recovery before checking Sign in; these diagnostics never contain headers, cookies,
URLs, identities, CSRF tokens or evidence payloads.
For 7C include focused `tests/unit/services/test_investigation_history.py`,
`tests/api/test_dashboard_investigation_api.py` and `tests/integration/test_investigation_postgres.py`.
The browser suite covers retained history/proofs/relationships/current exceptions across the
controlled issuer, bearer API and disposable PostgreSQL, including adverse substitutions,
stale reads, keyboard/mobile behavior and logout/expiry clearing. AWS is forbidden in the fixture.

For accepted 7E whole-story coverage, include `tests/api/test_sprint7_acceptance.py` and
`tests/integration/test_sprint7_acceptance_postgres.py` with the existing reporting/history/
security/contract targets. The new `frontend/e2e/sprint7.spec.ts` runs in both browser projects.
See the [7E evidence matrix](../sprint-7e-acceptance.md) for exact accepted whole-sprint review,
local/full/browser/CI/merge gates, preserved failed attempts and explicit validation limits.

Independent review and publication/merge approvals remain mandatory. Controlled-issuer acceptance
does not prove a live Cognito tenant, MFA enrollment, ingress/TLS or production operational setup.
