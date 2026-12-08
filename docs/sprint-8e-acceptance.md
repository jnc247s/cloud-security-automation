# Sprint 8E whole-sprint acceptance

The accepted action is `aws.ec2.enable-ebs-encryption-by-default` version `1.0.0` for EC2-004.
8E checks the complete offline workflow and the interfaces that existed before remediation.
The starting code is the [PR #74 merge](https://github.com/jnc247s/cloud-security-automation/pull/74#issuecomment-7403280719)
at `6c4b630f8e50d5afd330a899beaca1145d998250`. That merge passed 4,615 backend cases
(including 784 PostgreSQL cases), 295 frontend cases and 170 browser journeys in
[CI 47264943514](https://github.com/jnc247s/cloud-security-automation/actions/runs/47264943514).
Its prior failures and repairs are preserved in the Sprint 8 plan.

| Boundary | Required observable behavior | Executable evidence |
| --- | --- | --- |
| Human authority and governance | Three distinct verified issuer/subject pairs. Self-approval and self-admission fail even for ADMIN. New evidence, an exception, revocation or an expired grant prevents new authority at the applicable decision point. Replays retain the original intent and audit identity. | [Signed proposal and decision API](../tests/api/test_remediations.py), [execution admission](../tests/unit/database/test_remediation_execution.py), [PostgreSQL authority and races](../tests/integration/test_remediation_worker_fault_http_postgres.py) |
| Worker isolation and uncertain effects | Only the separately enabled installed worker can invoke the fixed action. It checks the target and KMS context before dispatch. An ambiguous write stays quarantined. Recovery cannot repeat the write. | [Installed worker and restart](../tests/integration/test_remediation_worker_process_postgres.py), [closed AWS adapter](../tests/unit/test_remediation_worker_aws.py), [durable intent and quarantine](../tests/unit/services/test_remediation_worker.py) |
| Verification and immutable history | Acknowledgment alone proves no technical result. The managed reader uses the original policy and seals a separate receipt. A viewer can retrieve the original FAIL with its bound evidence IDs, payload digests and occurrence after verification, and can retrieve the distinct verification assessment by the ID in the receipt, for both PASS and FAIL. | [Signed end-to-end PostgreSQL journey](../tests/integration/test_remediation_verification_acceptance_postgres.py), [retained policy generations](../tests/integration/test_remediation_verification_policy_postgres.py), [faults and historical findings](../tests/integration/test_remediation_verification_faults_postgres.py) |
| Dashboard and retained readers | Read-only navigation and existing scan investigation work across both browsers. The separately enabled manual workflow binds each operation to its session and requires explicit submission. Session loss, duplicate requests and adverse outcomes preserve durable history. | [Sprint 7 retained story](../tests/api/test_sprint7_acceptance.py), [Sprint 8D3 acceptance matrix](sprint-8d3-acceptance-matrix.md), [native integrated journeys](../frontend/e2e/remediation-integrated.spec.ts) |
| Defaults, migrations and prior contracts | API startup cannot dispatch a queued action. Disabled verification admits no new scan. Predecessor upgrades preserve rows and incompatible populated downgrades fail before destructive DDL. The scanner remains read-only. | [Default-off installed reader](../tests/integration/test_remediation_verification_process_postgres.py), [legacy PostgreSQL history](../tests/integration/test_remediation_postgres.py), [verification migration](../tests/unit/database/test_remediation_verification_migration.py), [worker process](../tests/unit/test_remediation_worker_process.py) |

The whole-sprint gate requires independent review of the candidate and complete push, pull-request
and merged-main CI. Inspect the actual revision, backend and PostgreSQL collections, frontend
cases, Chromium and Firefox journeys, image build and cleanup on each run. The accepted migration
head is `20261013_0010`. Physical ECS/IAM/network isolation, live identity-provider and AWS
behavior, and operator deployment remain outside this offline acceptance.

The [Sprint 8 acceptance record](exec-plans/completed/sprint-8.md#sprint-8-offline-acceptance)
records the reviewed change, CI results, and Windows validation limitation.
