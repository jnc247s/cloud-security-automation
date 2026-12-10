# Changelog

This project has no tagged releases yet. Until versioned releases begin, accepted sprint merges
record the development history. Sprint state itself is authoritative only in
[ROADMAP.md](ROADMAP.md).

## Unreleased

### Sprint 8 human-approved remediation

- [PR #76](https://github.com/jnc247s/cloud-security-automation/pull/76#issuecomment-7539163860) archived the plan after offline acceptance.
  The [first PR run](https://github.com/jnc247s/cloud-security-automation/pull/76#issuecomment-7534266067) timed out in Chromium
  on scan history and Firefox on the proposal reason. Both passed on the unchanged second
  attempt and on merged main. The original cause remains undetermined.

- Offline acceptance covers three distinct human authorities, the isolated EC2-004 worker,
  and a separate read-only verification. The original assessment, evidence and finding remain
  readable after either verification outcome. Migration `20261013_0010` remains the schema head.
- The [acceptance matrix](docs/sprint-8e-acceptance.md) links the cases, results and operating limits.

### Sprint 8D3 integrated dashboard acceptance

- Selecting the same scan preserves the report, read error or pending request. Refresh explicitly reloads it.
- Across Chromium and Firefox, 80 integrated journeys cover the installed offline worker and managed read-only verification alongside 90 retained journeys. [PR #72](https://github.com/jnc247s/cloud-security-automation/pull/72) and its merged-main [CI 47029518591](https://github.com/jnc247s/cloud-security-automation/actions/runs/47029518591) complete 8D. The later PR #74 repair passed merged-main CI 47264943514.

<a name="sprint-8d2-local-candidate"></a>
### Sprint 8D2 manual remediation workflow

- Adds independently default-off typed preparation/confirmation and bounded same-session
  coordination, fresh verified issuer/feature hints and immutable READ reference confirmation.
- Preserves same actor/key/body on explicit retry and keeps unknown forwarded effects
  unconfirmed, including accepted verification submission failures. No scanner/worker authority,
  domain API/schema/migration, live operation or ordinary browser Start scan change.
- Adds guarded same-session UI recovery and all five manual action forms, separate frozen-input
  review/confirmation and explicit original-key retry. Missing hints preserve READ-only behavior;
  logout/401 clears private data without a cancellation claim. No Web Storage or automatic POST.
- Expanded server checks passed 490 cases, including 18 disposable PostgreSQL journeys. Local
  frontend type/lint/build and 289 unit cases passed. All 90 signed browser journeys passed,
  preserving 88 accepted journeys and adding two isolated three-human workflows. Ten additional
  adverse API/database cases passed, including five on PostgreSQL. Complete local regression
  passed 4,007 cases/169 files, including 714 PostgreSQL cases/34 files without skips. Its 22
  warnings are 19 existing SQLite warnings plus three JUnit-report compatibility warnings from
  existing record_property tests. Ruff, Compose/image/startup/default-off and owned cleanup
  passed. Accepted through [PR #71](https://github.com/jnc247s/cloud-security-automation/pull/71)
  at `f97cf7bb`, corrected-head REVIEW_PASS at `b61dfa8`, both complete first-attempt candidate
  audits, ordinary guarded merge and
  [exact-main CI 38833846226](https://github.com/jnc247s/cloud-security-automation/actions/runs/38833846226).
  Each CI run passed 4,007 backend cases (714 PostgreSQL), 289 frontend cases, all 90 browser
  journeys and all 18 quality/image/cleanup steps without skips/retries, with 19 existing SQLite
  warnings. The LOW API overview finding is closed; original failures remain historical.
  The 8D3 entry above records subsequent integrated dashboard acceptance.

<a name="sprint-8d1-remediation-history-candidate"></a>
### Sprint 8D1 remediation history

- Adds six fixed authenticated dashboard history reads and on-demand, runtime-validated
  proposal/decision, human/worker execution and verification views with separate statuses.
- Adds explicit Back to scan selection/focus return, stable selection/paging placement and
  informative empty history. No automatic latest selection or browser scan-start operation.
- Complete local regression passed 3,812 backend cases (696 PostgreSQL), 208 frontend cases
  and all 88 browser journeys on recheck, plus quality/Compose/image/startup/default-off gates.
  The first browser run's session-recovery timeout remains retained with cause unconfirmed.
  Accepted through [PR #70](https://github.com/jnc247s/cloud-security-automation/pull/70) at
  `d6a37658`, corrected-head REVIEW_PASS at `f2a83bb`, both complete first-attempt candidate
  audits, ordinary guarded merge and complete
  [exact-main CI 38794113567](https://github.com/jnc247s/cloud-security-automation/actions/runs/38794113567).
  Each CI run passed 3,812 backend cases (696 PostgreSQL), 208 frontend cases, all 88 browser
  journeys and all 18 quality/image/cleanup steps without skips/retries. The LOW API wording
  finding is independently closed; original failed receipts remain. No browser mutation, schema, capability,
  credentials, worker launch, live AWS or production change.

<a name="sprint-8c2-integrated-verification-acceptance-candidate"></a>
### Sprint 8C2 integrated verification acceptance

- Adds signed authority, installed write/reader, exact retained-policy, fault/race/restart and
  immutable receipt acceptance coverage: 68 new PostgreSQL journeys and 40 independent reader
  harness guards. No scanner write identity, API/schema/default change or operator migration.
- Repairs a cached RUNNING scan read after an atomic terminal scan/receipt commit. The bounded
  refresh adds no writes, row locks, caller commit/rollback or changed verdict semantics.
- Accepted through [PR #69](https://github.com/jnc247s/cloud-security-automation/pull/69) at
  `599e1550`, exact-commit REVIEW_PASS at `d7d421e`, both complete first-attempt candidate
  audits, ordinary guarded merge and complete
  [exact-main CI 38523209002](https://github.com/jnc247s/cloud-security-automation/actions/runs/38523209002).
  Every CI run passed 3,755 backend cases (696 PostgreSQL), 139 frontend cases, all 76 browser
  journeys and all 18 quality/image/cleanup steps without skips/retries. 8C is COMPLETE;
  Sprint 8 remains IN PROGRESS, with 8D/8E still required. No live operation or deployment.

<a name="sprint-8c1-linked-verification-candidate--in-progress"></a>
### Sprint 8C1 linked verification

- Approved R1--R3 design adds manual current-EXECUTE exact-policy read-only scans after normal
  ACKNOWLEDGED history, independent default-off account/Region enablement, immutable audited
  requests and separate sealed VERIFIED/NOT_VERIFIED/INCONCLUSIVE receipts.
- Accepted migration `20261013_0010`, three explicit attempts/one active, actor/key replay,
  before-collection scanner identity checks and atomic result/failure/receipt persistence.
  Scanner credentials, worker/quarantine semantics, technical results and findings stay separate.
- Accepted through [PR #68](https://github.com/jnc247s/cloud-security-automation/pull/68) at
  `76e0f786`, corrected-head REVIEW_PASS at `bbb0f6a`, both complete first-attempt candidate audits,
  ordinary guarded merge and complete [exact-main CI 38483896952](https://github.com/jnc247s/cloud-security-automation/actions/runs/38483896952).
  Every run passed 3,646 backend cases (628 PostgreSQL), 139 frontend cases, 76 browser journeys
  and all 18 steps without skips/retries. Historical failures and unproven browser causes remain.
- Default off and undeployed; 8C2 deep acceptance is complete. Dashboard workflow remains 8D;
  no general scan-start browser action is included. Sprint 9+ and live operations are unstarted.

### Sprint 8B documentary closeout

- Accepted through [PR #67](https://github.com/jnc247s/cloud-security-automation/pull/67) at
  `771d630c`, exact corrected-head REVIEW_PASS at `098111b7`, both first-attempt candidate
  primary audits, ordinary guarded merge and complete
  [exact-main CI 38423060289](https://github.com/jnc247s/cloud-security-automation/actions/runs/38423060289).
  Each run passed 3,567 backend cases (597 PostgreSQL, no skips), 139 frontend cases,
  76 unique browser journeys and all 18 quality/image/cleanup steps. The LOW attribution
  finding is independently closed; original failed receipts remain preserved.
- Reconciles owning documents/current-stage contracts only. Runtime `7a36ddde`, migration
  0009, interfaces, scanner permissions and default-off worker boundaries remain unchanged.
  Sprint 8 stays IN PROGRESS; 8C--8E remain required and PLANNED. No live-operation authority.

### Sprint 8B3.3 — accepted installed process and security tests

- Accepted through [PR #66](https://github.com/jnc247s/cloud-security-automation/pull/66) at
  `d3380402`, exact-head REVIEW_PASS at `5909ffdd`, both first-attempt candidate CI audits,
  ordinary guarded merge and complete
  [exact-main CI 38346013358](https://github.com/jnc247s/cloud-security-automation/actions/runs/38346013358).
  Each run passed 3,567 backend cases (597 PostgreSQL, no skips), 139 frontend cases,
  76 browser journeys (38 Chromium/38 Firefox, one worker/zero retries) and all 18 job steps.
- Adds installed-image/separate-process signed authority journeys, strict synthetic transport,
  independent committed audit/lock/source/runtime proofs, credential/configuration negatives,
  fresh-process conservative recovery and packaged API no-writer startup. The 119 integration
  cases include parent-only proof negatives and API startup, not 119 worker journeys.
- Closes offline 8B acceptance with owning-document/stage-contract reconciliation; that closeout
  retains its own gates before 8C preflight. Runtime, schema, API, authentication, dependencies,
  frontend, scanner privileges and recovery semantics are unchanged. Worker/admission remain
  default off; no deployed isolation, key/workload compatibility, live-provider or production
  proof. Acknowledgment/readback remains unverified; finding/technical lifecycles are separate.
- Historical failures and unfixed dashboard interactions remain recorded. Sprint 8 stays
  IN PROGRESS; linked verification, browser mutation and whole-sprint acceptance remain 8C--8E.
  No live operation, IAM/secret/deployment change, operator migration or Sprint 9+ is authorized.

<a name="sprint-8b32--local-fault-and-recovery-test-candidate-not-accepted"></a>

### Sprint 8B3.2 — accepted combined fault and recovery tests

- Accepted through [PR #63](https://github.com/jnc247s/cloud-security-automation/pull/63) and
  bounded test-only repair [PR #64](https://github.com/jnc247s/cloud-security-automation/pull/64)
  at `9c3df32`, after exact repair-head REVIEW_PASS, both first-attempt candidate CI runs,
  guarded ordinary merge and green
  [exact merged-main CI 38294459508](https://github.com/jnc247s/cloud-security-automation/actions/runs/38294459508).
  All three final CI runs passed 3,330 backend cases (478 PostgreSQL, no skips), 139 frontend
  cases, all 76 browser journeys and quality/image/cleanup gates. All three MEDIUM fault-test
  guards and the LOW cleanup-masking issue are independently closed.
- Runtime, schema, API, authentication, scanner credentials and accepted recovery semantics are
  unchanged. At 8B3.2 acceptance, installed-process acceptance remained later; it is now accepted
  above. Linked verification, dashboard workflow and whole Sprint 8 remain incomplete;
  no live operation is authorized.

#### Historical preparation and failed validation

The checkpoints below predate final acceptance. Their predictions and failures are retained,
not current pending gates or evidence of a repaired application layout.

- Adds signed authority-to-worker fault journeys using real migrated SQLite/PostgreSQL,
  the unchanged driver/ECS-only adapter and entirely intercepted real SDK transport/parsing.
  Covers pre-intent stale/expired/revoked authority, one-attempt timeout/503/malformed receipts,
  simulated death and both rolled-back/lost committed acknowledgment returns, fenced reclaim,
  persistent readback limits, sticky late receipts and actual target/32-slot capacity retention.
- Adds deterministic PostgreSQL competing-owner and expiry/governance/signed-revocation lock
  races. Authorized READ/replay and denied access retain immutable v1/v2 history, exact paired
  human/service audit and unchanged findings/technical evidence; no rescan or verification.
- Preserves the existing seven signed acceptance cases and strict default audit assertions.
  Local targeted/full PostgreSQL regression, quality, Compose/image and cleanup passed as
  recorded in the active plan; independent review, both final-head CI suites, guarded merge
  and exact-main CI remain gates.
- Independent review found three medium guard gaps in the first frozen candidate, not runtime
  defects. The bounded test-only repair distinguishes strictly newer/equal-time evidence, allows
  exact fixture audit deltas, and requires complete no-change state on failed admission; negative
  regressions require rejection of the injected effects. Fresh repaired validation passed all
  3,330 backend tests, including 478 PostgreSQL cases without skips; exact repair review and
  delivery/main-CI gates remain required.
- Corrected `0f34006` received exact-head REVIEW_PASS and both first-attempt candidate CI passes,
  then merged through [PR #63](https://github.com/jnc247s/cloud-security-automation/pull/63).
  Exact merged-main [CI 38215419817](https://github.com/jnc247s/cloud-security-automation/actions/runs/38215419817)
  failed one Firefox lifecycle journey. The 3,330 backend tests, all 478 PostgreSQL cases and
  133 frontend tests passed, but 73/74 browser journeys passed and the image step was skipped.
  This is not acceptance. A bounded browser-test repair waits for exact pagination response
  and rendered UUID list, retaining native clicks and every original assertion; a held-response
  regression prevents early subsequent selection. Validation and exact repair review are pending.
- Addresses a preliminary LOW test-cleanup finding: cleanup cannot replace the original failed
  assertion; cleanup-only failure still fails, and secondary diagnostic failure cannot hide the
  primary error. Six permanent unit regressions cover success, primary/cleanup/both errors,
  diagnostic failure and falsy thrown values. Fresh validation passed all 3,330 backend cases
  (478 PostgreSQL), 139 client tests and 76 browser journeys; quality, Compose/image and cleanup
  passed. Exact-commit review and fresh delivery/main-CI gates remain required, not acceptance.
- Controlled offline timing probes demonstrate a pagination/layout lost-click mechanism, not
  the unrecorded historical CI cause or a repaired user experience. Application layout remains
  unchanged. No application, schema, API, authentication, scanner credential, dependency or CI
  change. 8B3.3/8C--8E and whole Sprint 8 remain incomplete; no live operation is authorized.

<a name="sprint-8b31--local-integrated-offline-acceptance-candidate-not-accepted"></a>

### Sprint 8B3.1 — accepted integrated offline tests

- Adds signed three-human proposal/approval/admission -> real migrated SQLite/PostgreSQL ->
  existing worker/closed ECS-only SDK adapter -> authenticated v1/v2 history/replay tests.
  Covers exact expected-absence, ARN/legacy key context and changed-precondition no-write cases.
- Intercepts every synthetic credential/AWS transport, checks durable intent/paired service audit
  before enable, closed transactions/separate PostgreSQL lock probes, and unchanged protected
  evidence, scan, assessment, findings, exceptions and governance. READ/replay never dispatches.
- Accepted through [PR #61](https://github.com/jnc247s/cloud-security-automation/pull/61) at
  `eea2f0c`, with exact final-head independent REVIEW_PASS, both first-attempt candidate CI runs,
  guarded ordinary merge and green exact merged-main CI. All three CI runs passed 3,274 backend
  tests (448 PostgreSQL cases, no skips), 133 frontend tests, 74 Chromium/Firefox journeys and
  quality/image/cleanup gates. The active plan owns detailed acceptance receipts.
- No application, schema, interface, authentication, scanner credential, dependency, frontend or
  CI change. At 8B3.1 acceptance, combined fault/recovery and enabled separate-process acceptance
  remained later slices; 8B3.2 and installed-process acceptance are now accepted above.
  Linked rescan, dashboard and whole Sprint 8 remain incomplete. No live or production operation
  is authorized.

<a name="sprint-8b2--local-isolated-worker-candidate-acceptance-pending"></a>

### Sprint 8B2 — accepted isolated-worker code, not deployed

- Adds a separate default-off single-job process with explicit account/Region/role/database scope,
  exclusive ECS task-role temporary credentials, strict fresh regional preconditions and one SDK
  enable-default invocation. Scanner credentials and retry behavior remain read-only/unchanged.
- Accepted revision `20261008_0009` adds private pre-intent fencing/bounded durable read budgets,
  version-2 paired service history and immutable post-intent ownership. Conservative read-only
  recovery retains unknown-effect quarantine/reservation even after true observations or late ACK.
  Version-1 human authority/event bytes, findings, assessments and protected defaults are retained.
- Accepted through [PR #59](https://github.com/jnc247s/cloud-security-automation/pull/59) at
  `7a36ddde20aafc60712b38165acd25460418ab92`, with exact-commit REVIEW_PASS, both final-head
  first-attempt CI runs and [exact main CI 37864100728](https://github.com/jnc247s/cloud-security-automation/actions/runs/37864100728)
  passed: 3,254 backend tests (441 PostgreSQL, no skips), 133 frontend units, all 74 Chromium/
  Firefox journeys and quality/image/cleanup gates. Owning documents record compatibility and
  deployment/incident limits; documentary reconciliation retains its own gates.
- Updated execution-history readers require 0009 before code rollout even with the worker off;
  strict clients must support both event versions and expanded phases before enablement. No
  automatic operator migration, live AWS, IAM/secret/deployment, production operation, rescan,
  dashboard mutation, 8B3/later slice or later sprint is started. Sprint 8/8B remain IN PROGRESS.

<a name="sprint-8b1--approved-local-execution-admission-candidate-pending-acceptance"></a>

### Sprint 8B1 — accepted execution-admission foundation

- Adds a disabled-by-default, explicit account/Region-scoped third-human EXECUTE request and
  READ history API, retaining old 8A responses and findings/technical results. Exact unrevoked
  approval, retained provenance/governance and newer/equal assessment checks apply. Identical
  authorized retries return original authority without renewal; grant is capped at five minutes.
- Additive migration `20261007_0008` adds immutable request/linked journal and paired audit,
  protected singleton/target coordinates, one request per proposal/target and 32 globally under
  short guard-first transactions. Only no-dispatch QUEUED history can be EXPIRED/BLOCKED/released;
  populated whole-path downgrade refuses before DDL. Owning documents record the accepted boundary.
- No AWS worker/call, credentials, rescan, dashboard mutation or later-sprint implementation.
  Accepted through [PR #55](https://github.com/jnc247s/cloud-security-automation/pull/55) at
  `0c6005827ae765fe2b2669e4f503af6ca58cdc15`, with exact-commit REVIEW_PASS, both final-head CI
  and green exact main CI 37726113041. Sprint 8/8B are still IN PROGRESS, not deployment-ready.

<a name="sprint-8a--local-implementation-pending-acceptance"></a>

### Sprint 8A — accepted proposal/approval foundation

- Added closed EC2-004 proposal-only action metadata, immutable digest-bound proposals and
  approval/rejection/revocation, authenticated generic APIs, actor/operation-scoped UUID
  idempotency and atomic full-identity audit. ADMIN cannot self-decide; approvals revalidate
  exact history, 24-hour expiry, newer/equal target-control assessments and governance.
- Added migration `20261006_0007` after unchanged accepted head 0006, append-only authority
  guards/indexes, preserved audit history and pre-DDL populated-downgrade refusal on both backends.
  Updated owning API/persistence/architecture/security/threat/operations documents and active plan.
- Preserved existing API bodies, roles/authentication, scanner read-only permissions, profiles,
  controls, findings/technical results and dashboard. No AWS execution, writer credentials, worker,
  rescan, UI mutation or later-sprint work. Accepted through PR #53 at
  `691d8814c785feafc0d9d3b3b43d7d1af89542a0`
  with exact-commit REVIEW_PASS, both final-head CI and green exact main CI 37693245169.
  Sprint 8 remains IN PROGRESS; this entry does not declare the whole sprint complete.
- Applied separately approved repairs for the initial review's two MEDIUM findings: governance
  binds append-only finding event IDs so status round trips cannot revive authority; list/detail
  READ rejects pending caller work and suppresses autoflush without ending clean transactions.
  Added SQLite/PostgreSQL regressions. No schema/API-field changes; pre-repair local proposals
  require new intent. Repairs pass local revalidation and independently authorized repaired-tree
  review (156 tests, including 65 PostgreSQL cases; no skips). Exact-commit review and accepted
  delivery subsequently passed. Main CI passed 2,900 backend tests (352 PostgreSQL, no skips),
  130 frontend units, all 74 Chromium/Firefox checks and the image build. Historical failed
  receipts remain intact; documentary closeout gates precede 8B preflight.

### Documentation

- Established permanent repository governance, source-of-truth ownership, roadmap transitions,
  architecture, product requirements, API documentation, security policy, threat model,
  execution-plan locations, and an explicit known-limitations register.

### Sprint 7E — 2026-10-05

- Completed whole-Sprint-7 offline acceptance through
  [PR #50](https://github.com/jnc247s/cloud-security-automation/pull/50) at
  `7998e12786b817aa6de3abd63b37d22b5c4a99b6`, with zero unresolved exact-head independent-review
  findings, both green final-head CI runs, guarded ordinary merge and green merged-main CI.
  Acceptance passed 267 focused checks, 2,741 backend tests (287 PostgreSQL, no skips), 130 frontend
  units, 74 Chromium/Firefox journeys and quality/container gates; 40 original multi-tab repetitions
  also passed. Added combined signed-HTTP/browser retained-data, session-clearing, request-budget
  and scoped accessibility evidence. Restored normal Firefox site isolation only in the pinned
  test launcher; ineffective wait experiments were reverted and failed CI was not waived.
- Preserved application/API/auth/schema/dependencies, catalogs/defaults, mappings and migration
  `20261001_0006`. Reconciled README/domain owners, archived the plan with original predictions
  and updated the normative completion/path guard in a separately gated documentary closeout.
  Sprint 7 is COMPLETE; at that closeout Sprint 8 was NEXT only, not started. Offline/scoped evidence is not live
  Cognito/AWS/MFA/TLS/production validation or formal accessibility certification. No live operation.
- Accepted the separate documentary closeout through
  [PR #51](https://github.com/jnc247s/cloud-security-automation/pull/51) at
  `b90bf08eeb79ba56d5308f19a942c6c10bf41b28`, after zero-unresolved-finding exact-head review,
  both green final-head CI runs and guarded ordinary merge. Final main CI passed 2,741 backend
  tests (287 PostgreSQL, no skips), 130 frontend units, 74 browser journeys and quality/image gates.
  The plan is archived and all 7A--7E states are COMPLETE; at that checkpoint Sprint 8 remained NEXT only.

### Sprint 7D — 2026-10-04

- Added a client-only exact-scan NIST mapped-subset view with explicit historical release
  selection, separate four-state counts/control coverage, lazy hierarchy/contributor/mapping
  provenance disclosures, strict graph/identity/count validation and bounded escaped text.
  Framework selection/expansion adds no network calls. No score, full-Core/compliance outcome,
  manual attestation or exception-based result rewrite is introduced.
- Preserved API/BFF/session/bearer READ contracts, backend queries, mappings, dependencies,
  defaults and migration `20261001_0006`. Added synthetic/real-browser display, lifecycle,
  security, historical, malformed-response and deterministic scaling coverage. Accepted through
  [PR #48](https://github.com/jnc247s/cloud-security-automation/pull/48) at
  `8f58b2716a726fcefc5d89567b0dff882f7502ea`, with exact-head REVIEW_PASS and zero unresolved
  findings. Both final-head CI runs and merged-main CI passed 2,731 backend tests (283 PostgreSQL,
  no skips), 130 frontend units, 54 Chromium/Firefox journeys and quality/image gates.
  7D is COMPLETE; Sprint 7 remains IN PROGRESS. 7E and later work are not started; no live operation.

### Sprint 7C — 2026-10-04

- Accepted read-only exact-scan investigation through
  [PR #45](https://github.com/jnc247s/cloud-security-automation/pull/45) and
  [test-only CI repair PR #46](https://github.com/jnc247s/cloud-security-automation/pull/46) at
  `f10c450478cce3ec962d2f45d249f57147443c32`, with zero unresolved exact-head review findings,
  both green final-head CI runs, explicit guarded merge approval and green merged-main CI.
  Acceptance passed 2,728 backend tests (283 PostgreSQL, no skips), 54 frontend units,
  32 Chromium/Firefox journeys and quality/image gates; 20 repeated expiry journeys also passed.
- Added on-demand assessment, version/checksum-bound control and historical snapshot/evidence
  detail, known typed source/relationship navigation and separately labeled current findings/
  server-reference-time exception eligibility. Missing evidence remains insufficient; exceptions
  and ACCEPTED_RISK do not rewrite FAIL. Unresolved endpoints and unknown proofs have no inferred links.
- Added an optional exact-scan resource-history filter using the existing unique index and an
  explicit typed GET-only BFF allowlist. Preserved generic services, existing schemas and omitted
  behavior, bearer/READ/session boundaries, dependencies, defaults and migration `20261001_0006`.
  No live IdP/AWS/production work, NIST hierarchy, mutations, remediation or 7D+ implementation.
  Sprint 7 remains IN PROGRESS; 7D/7E remain PLANNED.

### Sprint 7B — 2026-10-04

- Accepted the opt-in authenticated, read-only dashboard shell through
  [PR #43](https://github.com/jnc247s/cloud-security-automation/pull/43) at
  `9ace4e65f15be678d3f05c4b5ef3a9896d4ea187`, after explicit user merge approval,
  exact-head independent REVIEW_PASS with zero unresolved findings, both final-head CI runs
  and green merged-main CI. Main passed all 2,676 tests (277 PostgreSQL, no skips,
  19 existing warnings), 15 frontend units, 14 Chromium/Firefox journeys and quality/image gates.
- Added exact historical scan selection, retained scope/lifecycle and report availability,
  with same-origin server-side OIDC tokens, opaque HttpOnly sessions, CSRF/Origin protection,
  expiry/logout and expected-session/cross-tab invalidation. All reads use the real bearer/READ API.
- Preserved existing API schemas, roles/capabilities, catalogs/profiles/framework artifacts,
  persistence and migration head `20261001_0006`; dashboard enablement remains explicit and
  disabled by default. No live Cognito/MFA/TLS/production validation, investigation/NIST views,
  remediation or 7C+ implementation is included. Sprint 7 itself remains IN PROGRESS.

### Sprint 7A — 2026-10-03

- Accepted exact-scan READ technical-posture reporting through
  [PR #42](https://github.com/jnc247s/cloud-security-automation/pull/42), manually merged at
  `bd639f48095ef63e658abd284ce25c927998c0fb`. Exact-head review passed with zero unresolved
  findings; both branch/PR CI and merged-main CI passed all 2,601 tests, including 277 PostgreSQL
  cases, with no skips and all quality/image gates.
- Added four-state unique assessment counts, explicit control/target coverage, retained
  profile/catalog/control/framework provenance and deduplicated mapped technical context.
  Reports do not evaluate rules, call AWS, write transactions, expose evidence payloads, rewrite
  results through exceptions or claim compliance. Existing APIs, defaults, migrations and
  bearer/capability authorization remain unchanged. This is reporting foundation, not a browser
  client or completion of Sprint 7.

### Sprint 6 — 2026-10-01

- Accepted the versioned assessment foundation and opt-in IAM, EC2, network, and S3 controls
  through slices 6A--6E. The default five-control catalog remains `0.2.1`; cumulative opt-in
  catalog `0.10.0` adds S3-004 after the preceding releases.
- S3-004 merged in pull request #35 at
  `c861713a665669da09d5bc7b5b282b04c16cac1d`. Its merged-main workflow passed on the unchanged
  retry after a transient dependency-download timeout.
- Accepted 6F.1 LOG-002/003 in opt-in catalog `0.11.0` through
  [pull request #37](https://github.com/jnc247s/cloud-security-automation/pull/37), merged at
  `3a053ff396a2c112aa254842cb25730fe3879ecc`. Exact source-bound coverage/integrity proofs and
  strict JSON scalar checks preserve previous catalog behavior. The separately approved
  migration `20261001_0005` retains unresolved regional references without inventing identity;
  complete identities and guarded downgrade remain strict. Merged-main CI passed 2,125 tests,
  including 171 PostgreSQL cases, with no skips, plus quality/image gates.
- Accepted 6F.2 LOG-004 in opt-in `0.12.0` through
  [pull request #38](https://github.com/jnc247s/cloud-security-automation/pull/38), merged at
  `3e5963fc57ca95041618dd0e571b1237892baadf`. Exact same-invocation S3-002 destination composition
  preserves historical/default behavior without new AWS calls, permissions or migrations.
  Local acceptance and merged-main CI passed 2,212 tests, including 201 PostgreSQL cases,
  no skips and all quality/container gates; exact final-head review passed with zero findings.
- Accepted 6G GOV-001 in opt-in `0.13.0` through
  [pull request #39](https://github.com/jnc247s/cloud-security-automation/pull/39), merged at
  `5043f61b384c8c4499710d2033f7636676705deb`. Exact required tags across all 11 canonical families
  use closed profile/source-bound proofs, explicit empty/failed population coverage, and bounded
  private indexes. The approved additive governance category and migration `20261001_0006`
  preserve history, constraints, triggers and guarded downgrade. Local and merged-main gates
  passed 2,491 tests including 238 PostgreSQL cases, no skips; final-head independent review had
  zero unresolved findings. Default/historical catalogs and operator policy remain unchanged.
- Accepted whole-sprint 6H through
  [pull request #40](https://github.com/jnc247s/cloud-security-automation/pull/40), merged at
  `19c4cd10d0e22ca526fb9a6e94af967cc8ff0a97`. Added all-26 combined-control, immutable catalog /
  historical rollforward, every-supported-release restart and real bearer-authenticated generic
  API acceptance on SQLite and disposable PostgreSQL; only AWS is offline. Local and merged-main
  gates passed 2,533 tests, including 252 PostgreSQL cases, no skips and all quality/image gates.
  Exact-head independent review had zero unresolved findings after two LOW documentary fixes.
  No application, migration, default, operator policy, permission or security behavior changed.
- Archived the completed Sprint 6 plan with its original predictions and implemented differences,
  updated README/owners, marked Sprint 6 COMPLETE and promoted Sprint 7 NEXT without implementing it.

## Sprint 5 — 2026-09-23

- Added the shared, versioned source-outcome and relationship evidence graph, immutable history,
  generic authenticated read APIs, and Alembic revision `20260915_0003` with guarded rollback.
- Added fact-only EC2/EBS, VPC/network, IAM account/policy, Access Analyzer, S3/referenced-KMS,
  and CloudTrail evidence, with explicit ownership/scope, source uncertainty, provenance, and
  compatible persisted scan intent. All 25 planned control evidence prerequisites are current.
- Completed 5G closure with behavior-preserving target/provenance indexes, deterministic
  operation-count gates, constant PostgreSQL query counts, and the existing authenticated
  HTTP-to-persistence acceptance using offline AWS fakes.
- Closure merged in [pull request #25](https://github.com/jnc247s/cloud-security-automation/pull/25)
  at `ef4543d439ed3a33064c6bcf383db201a94d2881`. Merged-main CI passed all 1,396 tests, including
  20 PostgreSQL integration tests, Ruff, formatting, and the API image build. Independent review
  has no unresolved findings.
- Archived the [completed execution plan](docs/exec-plans/completed/sprint-5.md). No new Sprint 6
  rule, remediation, dashboard, production deployment, or AI functionality was implemented.

## Sprint 4 — 2026-09-05

- Added OIDC/JWT and explicitly constrained development authentication.
- Added role/capability authorization and authenticated `/api/v1` services for scans, resources,
  history, assessments, findings, controls, frameworks, and exceptions.
- Added durable HTTP 202 scan creation and a bounded, recoverable in-process `ScanExecutor`.
- Added the pending-scan migration and API, service, authentication, authorization, migration,
  and PostgreSQL coverage.
- Merged by pull request #5 at `1e190720c5c33a4edfc1cebe44c652e2ee17424f`.

## Sprint 3 — 2026-09-04

- Added Alembic-managed historical persistence for scans, scope, resources/snapshots,
  assessments, evidence, findings/occurrences, exceptions, and audit events.
- Added version/content integrity, finding reconciliation, transactional governance operations,
  and PostgreSQL integration tests.
- Merged by pull request #4 at `d9cda921911ae2cb476d5f3a0f03bcf051cf4edf`.

## Sprint 2.1 — 2026-09-03

- Added four-state assessment contracts, immutable evidence provenance, versioned organization
  profiles, technical control contracts, and validated NIST CSF 2.0 mappings.
- Reserved canonical S3 identifiers and moved legacy encryption behavior to `S3-900` before
  persistence.
- Merged by pull request #3 at `f2c884c2590a17f5608c62d90f5e50f2ceb6e46c`.

## Sprint 2 — 2026-09-02

- Added the deterministic, side-effect-free security rule engine and the initial five technical
  checks with offline tests.
- Merged by pull request #2 at `97549451c730b112965b213bc472aa59e5808af9`.

## Sprint 1 — 2026-09-02

- Added standard-chain AWS sessions/clients, STS identity, fact-only IAM, security-group, S3, and
  CloudTrail collectors, normalized inventory, CLI operation, and faked collector tests.
- Merged by pull request #1 at `529c41c5589a44fcbbb7ac9b8d7817441f7a1904`.

## Sprint 0 — 2026-09-02

- Established the FastAPI, configuration, SQLAlchemy/PostgreSQL, Docker Compose, pytest, Ruff,
  GitHub Actions, documentation, and Git repository foundation.
- Initial commit: `b1560ff1d3f54371014cc98a1a30a708e6528d11`.
