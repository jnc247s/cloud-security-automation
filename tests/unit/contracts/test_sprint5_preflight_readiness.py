"""Guard the approved Sprint 5 preflight contracts and repository boundary."""

import re
from pathlib import Path

import pytest

from app.assessment.controls import build_default_control_catalog
from app.assessment.relationships import RelationshipType
from app.assessment.source_outcomes import EvidenceSourceState

ROOT = Path(__file__).resolve().parents[3]
MATRIX_PATH = ROOT / "docs" / "controls" / "sprint-5-evidence-readiness.md"
CATALOG_PATH = ROOT / "docs" / "controls" / "catalog.md"
SPRINT_PLAN_PATH = ROOT / "docs" / "exec-plans" / "completed" / "sprint-5.md"
ROADMAP_PATH = ROOT / "ROADMAP.md"
RELATIONSHIP_ADR_PATH = (
    ROOT / "docs" / "design-decisions" / "0001-generic-resource-relationships.md"
)

EXPECTED_CONTROL_IDS = {
    "EC2-001",
    "EC2-002",
    "EC2-003",
    "EC2-004",
    "GOV-001",
    "IAM-001",
    "IAM-002",
    "IAM-003",
    "IAM-004",
    "IAM-005",
    "IAM-006",
    "LOG-001",
    "LOG-002",
    "LOG-003",
    "LOG-004",
    "NET-001",
    "NET-002",
    "NET-003",
    "NET-004",
    "NET-005",
    "NET-006",
    "S3-001",
    "S3-002",
    "S3-003",
    "S3-004",
}
EXECUTABLE_CONTROL_IDS = {"IAM-001", "LOG-001", "NET-001", "NET-002", "S3-900"}
PLANNED_CATALOG_IDS = {
    "EC2-001",
    "EC2-002",
    "EC2-003",
    "EC2-004",
    "GOV-001",
    "IAM-002",
    "IAM-003",
    "IAM-004",
    "IAM-005",
    "IAM-006",
    "LOG-002",
    "LOG-003",
    "LOG-004",
    "NET-003",
    "NET-004",
    "NET-005",
    "NET-006",
}
REQUIRED_RELATIONSHIP_TYPES = {
    "attached_inline_policy",
    "attached_managed_policy",
    "attached_to_security_group",
    "contains_subnet",
    "delivers_to_bucket",
    "encrypted_with",
    "has_access_key",
    "has_flow_log",
    "has_mfa_device",
    "in_subnet",
    "in_vpc",
    "member_of_group",
    "permissions_boundary",
    "references_resource",
    "selects_default_version",
    "uses_volume",
}
REQUIRED_CONTRACT_FIELDS = {
    "Status",
    "Scope/resource type",
    "Required evidence",
    "Relationships",
    "Assessment Profile",
    "PASS",
    "FAIL",
    "NOT_APPLICABLE",
    "INSUFFICIENT_EVIDENCE",
    "Limitations",
}
ALLOWED_MATRIX_STATES = {"CONTRACT_READY", "CURRENT", "EXPAND"}
CURRENT_CONTROL_IDS = {
    "EC2-001",
    "EC2-002",
    "EC2-003",
    "EC2-004",
    "GOV-001",
    "IAM-001",
    "IAM-002",
    "IAM-003",
    "IAM-004",
    "IAM-005",
    "IAM-006",
    "LOG-001",
    "LOG-002",
    "LOG-003",
    "LOG-004",
    "NET-001",
    "NET-002",
    "NET-003",
    "NET-004",
    "NET-005",
    "NET-006",
    "S3-001",
    "S3-002",
    "S3-003",
    "S3-004",
}
CONTRACT_READY_CONTROL_IDS: set[str] = set()
EXPECTED_MATRIX_STATES = {
    control_id: (
        "CURRENT"
        if control_id in CURRENT_CONTROL_IDS
        else "CONTRACT_READY"
        if control_id in CONTRACT_READY_CONTROL_IDS
        else "EXPAND"
    )
    for control_id in EXPECTED_CONTROL_IDS
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _matrix_rows() -> dict[str, tuple[str, ...]]:
    rows: dict[str, tuple[str, ...]] = {}
    for line in _read(MATRIX_PATH).splitlines():
        if not re.match(r"^\| `[A-Z0-9]+-\d{3}` \|", line):
            continue
        cells = tuple(cell.strip() for cell in line.strip().strip("|").split("|"))
        assert len(cells) == 6, f"matrix row must have six cells: {line}"
        control_id = cells[0].strip("`")
        assert control_id not in rows, f"duplicate matrix control: {control_id}"
        rows[control_id] = cells[1:]
    return rows


def _matrix_state(state_cell: str) -> str:
    match = re.fullmatch(
        r"[^|`]+ / `(?P<state>CURRENT|EXPAND|CONTRACT_READY)`",
        state_cell,
    )
    if match is None:
        raise ValueError(f"invalid matrix state cell: {state_cell}")
    return match.group("state")


def _planned_catalog_sections() -> dict[str, str]:
    catalog = _read(CATALOG_PATH)
    sections: dict[str, str] = {}
    pattern = re.compile(r"(?ms)^### `(?P<control_id>[A-Z0-9]+-\d{3})`.*?(?=^### |^## Evaluation)")
    for match in pattern.finditer(catalog):
        sections[match.group("control_id")] = match.group(0)
    return sections


def test_evidence_matrix_contains_exactly_25_unique_controls() -> None:
    rows = _matrix_rows()

    assert len(rows) == 25
    assert set(rows) == EXPECTED_CONTROL_IDS


def test_every_matrix_row_has_api_permission_scope_evidence_failure_and_state() -> None:
    for control_id, cells in _matrix_rows().items():
        api_permissions, scope, evidence, failure, state = cells
        assert all(cells), f"{control_id} has an empty readiness field"
        assert ":" in api_permissions or "matching read permissions" in api_permissions, (
            f"{control_id} lacks a named read-permission source"
        )
        assert "TBD" not in " ".join(cells)
        assert "BLOCKED" not in state
        assert scope != "unknown"
        assert evidence != "unknown"
        assert failure != "unknown"


def test_matrix_uses_closed_and_exact_per_control_state_vocabulary() -> None:
    states = {control_id: _matrix_state(cells[-1]) for control_id, cells in _matrix_rows().items()}

    assert set(states.values()) <= ALLOWED_MATRIX_STATES
    assert states == EXPECTED_MATRIX_STATES
    with pytest.raises(ValueError, match="invalid matrix state cell"):
        _matrix_state("5Z / `GIBBERISH`")

    matrix = _read(MATRIX_PATH)
    for required_text in (
        "closed",
        "Only that fact is current",
        "collector, persistence, and integration work has not been implemented",
        "This is not an implementation-completion state",
        "`CONTRACT_READY` is orthogonal to evidence implementation",
        "No other matrix state is valid",
    ):
        assert required_text in matrix


def test_matrix_defines_common_provenance_failure_and_relationship_contracts() -> None:
    matrix = _read(MATRIX_PATH)

    for required_text in (
        "preallocated scan ID",
        "verified 12-digit collection account",
        "stable resource identity",
        "collector name",
        "AWS service/API source",
        "timezone-aware collection time",
        "schema/version",
        "collector outcome",
        "`INSUFFICIENT_EVIDENCE`, never `PASS`",
        "## Relationship requirements",
        "missing, incomplete, or unresolved required edge",
    ):
        assert required_text in matrix


def test_planned_catalog_contracts_keep_every_required_field() -> None:
    sections = _planned_catalog_sections()

    assert set(sections) == PLANNED_CATALOG_IDS
    for control_id, section in sections.items():
        for field in REQUIRED_CONTRACT_FIELDS:
            assert f"**{field}:**" in section, f"{control_id} lacks {field}"


def test_s3_contract_links_and_reserved_meanings_remain_canonical() -> None:
    catalog = _read(CATALOG_PATH)

    assert "`S3-002` | Unapproved public/external bucket exposure" in catalog
    assert "`S3-004` | Sensitive-data KMS requirement not met" in catalog
    assert "[S3-002 public and external exposure aggregation]" in catalog
    assert "[S3-004 sensitive-bucket classifier]" in catalog
    assert "obsolete prototype meaning" in catalog


def test_s3_exact_policy_entries_bind_full_stable_bucket_identity() -> None:
    matrix = _read(MATRIX_PATH)
    exposure_contract = _read(ROOT / "docs" / "controls" / "s3-002-exposure-aggregation.md")
    classifier_contract = _read(
        ROOT / "docs" / "controls" / "s3-004-sensitive-bucket-classifier.md"
    )

    for required_text in (
        "aws_account_id: exact 12-digit owner account",
        "bucket_region: authoritative bucket home Region",
        "stable_resource_id: canonical UUID derived from account, Region, and bucket name",
        "omit owner account and home Region",
        "S3ExposureApprovalPolicyHistory",
    ):
        assert required_text in exposure_contract
    for required_text in (
        "strict `S3BucketIdentity`",
        "owner account, authoritative bucket home Region",
        "`SensitiveBucketClassifierHistory`",
        "changing only account or home Region changes artifact identity",
        "reject a missing or mismatched checksum",
    ):
        assert required_text in classifier_contract
    assert "exact account/Region/ARN/stable bucket identity" in matrix


def test_s3_004_classifier_readiness_does_not_invent_sprint_6_kms_policy() -> None:
    matrix = _read(MATRIX_PATH)
    catalog = _read(CATALOG_PATH)
    sprint_plan = _read(SPRINT_PLAN_PATH)
    classifier_contract = _read(
        ROOT / "docs" / "controls" / "s3-004-sensitive-bucket-classifier.md"
    )

    for factual_state in (
        "no-explicit-configuration",
        "`AES256`",
        "AWS-managed KMS",
        "customer-managed KMS",
        "unavailable",
        "malformed",
    ):
        assert factual_state in matrix
    assert "refers only to this" in matrix
    assert "evidence-facing classifier prerequisite" in matrix
    assert "No encryption state maps to Sprint 6 `PASS`/`FAIL`" in matrix
    assert "does not" in catalog
    assert "whether an AWS-managed or only a customer-managed KMS key" in catalog
    assert "not an invented final Sprint 6 KMS result policy" in sprint_plan
    assert "intentionally does not decide whether" in classifier_contract
    assert "false `restricted_data_requires_kms` setting yields" in classifier_contract


def test_result_sensitive_source_outcome_contract_is_closed_and_foundation_only() -> None:
    matrix = _read(MATRIX_PATH)
    sprint_plan = _read(SPRINT_PLAN_PATH)
    adr = _read(ROOT / "docs" / "design-decisions" / "0002-result-sensitive-evidence-outcomes.md")

    assert {state.value for state in EvidenceSourceState} == {
        "PRESENT",
        "EXPECTED_ABSENCE",
        "UNAVAILABLE",
        "MALFORMED",
        "CONFLICT",
        "RESOURCE_DISAPPEARED",
    }
    assert "`PARTIAL` is never a generic completeness bypass" in matrix
    assert "Remaining graphless Sprint 0--4 collector" in sprint_plan
    assert "paths retain all-or-nothing behavior" in sprint_plan
    assert "Sprint 0--4 legacy collectors retain their accepted" in adr
    assert "graphless behavior" in adr
    assert "no Sprint 6 rule" in adr
    assert "consumes source outcomes yet" in adr
    for required_text in (
        "verified 12-digit collection account",
        "resource owner may be",
        "AWS-managed IAM policies",
        "controlled `aws` owner sentinel",
        "U+001F unit separator",
    ):
        assert required_text in adr


def test_required_relationship_vocabulary_is_controlled_and_documented() -> None:
    relationship_types = {item.value for item in RelationshipType}
    adr = _read(RELATIONSHIP_ADR_PATH)

    assert relationship_types == REQUIRED_RELATIONSHIP_TYPES
    for relationship_type in REQUIRED_RELATIONSHIP_TYPES:
        assert f"`{relationship_type}`" in adr
    for required_text in (
        "relationship_id",
        "observation_id",
        "collection_account_id",
        "source endpoint",
        "target endpoint",
        "collection time",
        "AWS API",
        "evidence",
        "schema version",
    ):
        assert required_text in adr
    assert "verified 12-digit collection account ID" in adr
    assert "closed scope map" in adr
    assert "AWS-managed IAM policies use the" in adr
    for persistence_contract in (
        "current blanket",
        "same-account persistence check",
        "unproven different owner",
        "Relaxing either the Python guard",
    ):
        assert persistence_contract in adr


def test_resolved_edges_require_top_level_resource_snapshot_endpoints() -> None:
    matrix_rows = _matrix_rows()
    matrix = _read(MATRIX_PATH)
    catalog = _read(CATALOG_PATH)
    adr = _read(RELATIONSHIP_ADR_PATH)

    for control_id in ("IAM-001", "IAM-002", "IAM-003", "IAM-004"):
        assert "`Resource` + `ResourceSnapshot`" in matrix_rows[control_id][2]

    assert "child evidence" not in matrix
    assert "may remain structured child evidence" not in catalog
    for required_text in (
        "Every endpoint of a persisted `RESOLVED` relationship is a top-level normalized",
        "none is a canonical edge endpoint when present only as an embedded child object",
        "Accepted Sprint 0--4 embedded IAM configuration remains available",
    ):
        assert required_text in matrix

    for required_text in (
        "every endpoint of a `RESOLVED` relationship must reference a",
        "top-level normalized `Resource` and its exact `ResourceSnapshot`",
        "including IAM access keys, MFA devices",
        "cannot substitute for either persisted endpoint",
        "target_stable_resource_id, target_resource_snapshot_id",
        "including IAM types, is exempt",
    ):
        assert required_text in adr

    assert "an access key present only inside legacy embedded user configuration" in catalog
    assert "device object alone is not a canonical relationship endpoint" in catalog


def test_accepted_5f_and_5g_closure_preserve_sprint6_boundary() -> None:
    executable_ids = {contract.control_id for contract in build_default_control_catalog().controls}
    roadmap = _read(ROADMAP_PATH)
    sprint_plan = _read(SPRINT_PLAN_PATH)
    matrix = _read(MATRIX_PATH)
    runtime = "\n".join(
        path.read_text(encoding="utf-8") for path in sorted((ROOT / "app").rglob("*.py"))
    )

    assert executable_ids == EXECUTABLE_CONTROL_IDS
    assert executable_ids.isdisjoint({"GOV-001", "LOG-002", "LOG-003", "LOG-004"})
    assert "| Sprint 5 | AWS Evidence Expansion | **COMPLETE** |" in roadmap
    assert "| Sprint 6 | Production Security Controls | **COMPLETE** |" in roadmap
    # Accepted remediation and its archived plan must agree with the roadmap.
    assert "| Sprint 7 | Dashboard / NIST Technical Posture | **COMPLETE** |" in roadmap
    assert "| Sprint 8 | Human-Approved Remediation | **COMPLETE** |" in roadmap
    sprint7 = _read(ROOT / "docs/exec-plans/completed/sprint-7.md")
    assert not (ROOT / "docs/exec-plans/active/sprint-7.md").exists()
    sprint8 = _read(ROOT / "docs/exec-plans/completed/sprint-8.md")
    assert not (ROOT / "docs/exec-plans/active/sprint-8.md").exists()
    assert (
        "| 8A | Durable proposals, approvals/rejections/revocation and authenticated API | "
        "COMPLETE |" in sprint8
    )
    assert "**8A is COMPLETE**" in roadmap
    assert (
        "| 8B | Isolated single-action worker, fresh preconditions, recovery | COMPLETE |"
        in sprint8
    )
    assert "**8B is COMPLETE**" in roadmap
    assert "| 8B1 | COMPLETE |" in sprint8
    assert "**8B1 is COMPLETE**" in roadmap
    assert "| 8B2 | COMPLETE |" in sprint8
    assert "**8B2 is COMPLETE**" in roadmap
    assert "Accepted migration head is `20261013_0010`" in roadmap
    assert "0009 requirement." in roadmap
    assert "ECS task-role-only credentials" in sprint8
    assert "| 8B3 | COMPLETE |" in sprint8
    assert "**8B3 is COMPLETE**" in roadmap
    current_8b3 = sprint8.rsplit("### Current 8B3 acceptance status", 1)[1].split(
        "\n\nThe user requested", 1
    )[0]
    assert "| 8B3.1 | COMPLETE |" in current_8b3
    assert "**8B3.1 is COMPLETE**" in roadmap
    assert "| 8B3.2 | COMPLETE |" in current_8b3
    assert "**8B3.2 is COMPLETE**" in roadmap
    assert "| 8B3.3 | COMPLETE |" in current_8b3
    assert "IN PROGRESS" not in current_8b3
    assert "**8B3.3 is COMPLETE**" in roadmap
    assert "`d338040260de3954065a46041118504134bc320c`" in roadmap
    assert "CI 38346013358" in roadmap
    readme_status = (
        _read(ROOT / "README.md").split("## Status\n", 1)[1].split("Latest opt-in catalog", 1)[0]
    )
    assert "8B is COMPLETE and 8B3 is COMPLETE" in readme_status
    assert "8B3.1 is COMPLETE" in readme_status
    assert "8B3.2 is COMPLETE; 8B3.3 is COMPLETE; 8C is COMPLETE" in readme_status
    assert "8D is COMPLETE. 8E is COMPLETE" in readme_status
    assert "Browser writes/recovery belong to 8D2" in readme_status
    assert "8B3 is IN PROGRESS" not in readme_status
    assert "8B3.3 is IN PROGRESS" not in readme_status
    assert "Sprint 8 is COMPLETE" in readme_status
    assert "Sprint 9 is NEXT" in readme_status
    assert "Sprint 8 remains IN PROGRESS" not in readme_status
    assert "8B3.2 is IN PROGRESS" not in readme_status
    assert "8B3.2/8B3.3 and 8C--8E remain PLANNED" not in readme_status
    assert "8B3 and 8C--8E remain PLANNED" not in readme_status
    assert "| 8C | Linked exact-policy read-only verification scan | COMPLETE |" in sprint8
    assert "| 8C1 | Complete linked-verification vertical path | COMPLETE |" in sprint8
    assert (
        "| 8C2 | Integrated fault/restart, policy and historical-scope acceptance | COMPLETE |"
        in sprint8
    )
    assert "**8C1 is COMPLETE**" in roadmap
    assert "`76e0f7866dddb41d3ccd61913fbbeb36d594808e`" in roadmap
    assert "CI 38483896952" in roadmap
    assert "8C1 is COMPLETE" in readme_status
    assert "**8C2 is COMPLETE**" in roadmap
    assert "8C2 deep acceptance is COMPLETE" in readme_status
    assert "`599e155090b654f09987f3d48e8c431b116ba7c4`" in roadmap
    assert "CI 38523209002" in roadmap
    assert "### Accepted 8C2 integrated verification acceptance" in sprint8
    assert "8C2 is COMPLETE" in readme_status
    assert "### Approved 8C predictions" in sprint8
    assert "**8C is COMPLETE**" in roadmap
    assert "| 8D | Authenticated dashboard workflow | COMPLETE |" in sprint8
    assert "## Approved 8D predictions" in sprint8
    # Preserve the original predictions, but bind current state to the accepted top-level rows.
    assert "**8D1 IN PROGRESS:**" in sprint8
    assert "**8D2 PLANNED:**" in sprint8 and "**8D3 PLANNED:**" in sprint8
    assert "**8D1 is COMPLETE**" in roadmap
    assert "| 8D1 | READ remediation history and bounded scan navigation | COMPLETE |" in sprint8
    assert (
        "| 8D2 | Default-off manual preparation, confirmation and session recovery | COMPLETE |"
        in sprint8
    )
    assert (
        "| 8D3 | Integrated adverse UI/installed-worker/read-only verification acceptance | "
        "COMPLETE |" in sprint8
    )
    assert "### Accepted 8D1 history and navigation 2026-10-15" in sprint8
    assert "8D1 is COMPLETE" in readme_status
    assert "`d6a37658f2d34f94d26a475d91b95ef7a511d940`" in roadmap
    assert "CI 38794113567" in roadmap
    assert "**8D2 is COMPLETE**" in roadmap
    assert "8D2 is COMPLETE" in readme_status
    assert "### Accepted 8D2 manual workflow 2026-10-16" in sprint8
    assert "`f97cf7bb44a3695e514ef9aaf64dedb70a463cdc`" in roadmap
    assert "CI 38833846226" in roadmap
    assert "38827126839" in sprint8 and "38827142770" in sprint8
    assert "**8D3 is COMPLETE**" in roadmap and "**8D is COMPLETE**" in roadmap
    assert "8D3 is COMPLETE" in readme_status
    assert "### Accepted 8D3 and dashboard workflow" in sprint8
    assert "CI 47029518591" in roadmap and "CI 47029518591" in sprint8
    assert (ROOT / "docs/sprint-8d3-preflight.md").is_file()
    assert "Ordinary Start scan remains excluded" in sprint8
    assert (
        "| 8E | Whole-sprint security/compatibility acceptance and closeout | COMPLETE |" in sprint8
    )
    assert "**8E is COMPLETE**" in roadmap
    assert (ROOT / "docs/sprint-8e-acceptance.md").is_file()
    assert "| Sprint 9 | Hardening / Scanner Validation | **NEXT** |" in roadmap
    assert "| Sprint 10 | AWS Deployment / v1.0 | **PLANNED** |" in roadmap
    assert "local 8A implementation only" in sprint8
    current_plan_state = next(
        line for line in sprint7.splitlines() if line.startswith("Plan state:")
    )
    assert (
        current_plan_state
        == "Plan state: 7A COMPLETE; 7B COMPLETE; 7C COMPLETE; 7D COMPLETE; 7E COMPLETE."
    )
    assert "| 7A reporting foundation | COMPLETE |" in sprint7
    assert "| 7B authenticated shell | COMPLETE |" in sprint7
    assert "| 7C investigation views | COMPLETE |" in sprint7
    assert "| 7D NIST context views | COMPLETE |" in sprint7
    assert "| 7E acceptance and closeout | COMPLETE |" in sprint7
    assert (ROOT / "docs/exec-plans/completed/sprint-6.md").is_file()
    assert not (ROOT / "docs/exec-plans/active/sprint-6.md").exists()
    assert "`ef4543d439ed3a33064c6bcf383db201a94d2881`" in roadmap
    assert "Final slice: **5G closure — COMPLETE**" in sprint_plan
    assert "Status: **COMPLETE**" in sprint_plan
    assert not (ROOT / "docs" / "exec-plans" / "active" / "sprint-5.md").exists()
    assert "5D IAM Access Analyzer evidence slices" in roadmap
    assert "accepted on `main`" in roadmap
    assert "FOUNDATION_READY_FOR_5A" in sprint_plan
    assert "**5A EC2 and EBS evidence — COMPLETE**" in sprint_plan
    assert "**5B VPC, subnet, Flow Log, and network evidence — COMPLETE**" in sprint_plan
    assert "**5C IAM account and IAM policy evidence — COMPLETE**" in sprint_plan
    assert "**5D IAM Access Analyzer evidence — COMPLETE**" in sprint_plan
    assert "**5E S3 evidence expansion — COMPLETE**" in sprint_plan
    assert "**5F CloudTrail evidence expansion — COMPLETE**" in sprint_plan
    assert "pull request 22" in sprint_plan
    assert "pull request 24" in sprint_plan
    assert "## Accepted 5F implementation state" in sprint_plan
    assert (
        "Implementation started from the merged preflight baseline at `main` commit" in sprint_plan
    )
    assert "`349f57ebe8fb8ad6c4e4e6e01a8d6262394f8805`" in sprint_plan
    assert "Slice 5F is **COMPLETE**" in sprint_plan
    assert "## Approved 5G closure scope" in sprint_plan
    assert "## Post-merge closeout — 2026-09-23" in sprint_plan
    assert "`ef4543d439ed3a33064c6bcf383db201a94d2881`" in sprint_plan
    assert "not a wall-clock SLA" in sprint_plan
    assert "representative synthetic graphs of size `N` and `2N`" in sprint_plan
    assert "constant two SQL statements" in sprint_plan
    assert "Sprint 6 is **NEXT**, not started" in sprint_plan
    assert "supplemental Regional discovery only for the controlled Access Analyzer" in sprint_plan
    assert "evidence remains supplementary and non-decisive" in sprint_plan
    assert "bucket-Region discovery makes Analyzer coverage incomplete" in sprint_plan
    assert "complete `ListBuckets` enumeration" in matrix
    assert "honor each pending scan's persisted `requested_services`" in sprint_plan
    assert "resume with the accepted pre-5D collector set" in sprint_plan
    assert "completed pre-5D source manifests and evidence graphs valid" in sprint_plan
    assert "persisted readback coverage" in sprint_plan
    assert "explicitly triaged accepted limitations" in sprint_plan
    assert "must be resolved before any multi-tenant deployment" in sprint_plan
    for required_5e_contract in (
        '`("access-analyzer", "cloudtrail", "ec2", "iam", "kms", "s3")`',
        "Unknown tuples must fail before AWS work",
        "`s3_evidence` operational outcome",
        "whole `s3_buckets` rollup for new 5E scans",
        "authoritative same-scan S3",
        "`allows_supplemental_region` flag is not sufficient proof",
        "validated `DescribeKey.KeyMetadata.Arn`",
        "null `LocationConstraint` to `us-east-1`",
        "legacy `EU` value to `eu-west-1`",
        "An unrelated policy",
        "must not make otherwise complete\n  `S3-900` encryption evidence unavailable",
        "Do not register `S3-001` through `S3-004`",
    ):
        assert required_5e_contract in sprint_plan

    for required_5f_contract in (
        '`("access-analyzer", "cloudtrail", "cloudtrail-evidence", "ec2", "iam", "kms", "s3")`',
        "persisted execution-version marker, not an AWS service or permission",
        "accepted 5E tuple without that marker remains a distinct pre-5F path",
        "Preserve the accepted `cloudtrail_trails` collector name",
        "separate `cloudtrail_evidence` operational outcome",
        "direct\n  pre-5F collector path remains unchanged",
        "omitted from both resource projections",
        "no unsupported shadow-trail filter is supplied",
        "non-paginated\n  `GetEventSelectors` outcomes",
        "submit no more than 20 ARNs",
        "collection account separate from actual trail ownership",
        "It is not a new persisted\n  generic resource relationship",
        "mark the affected account coverage incomplete",
        "accepted 5E bucket identity and snapshot",
        "does not add a\n  second unconditional `DescribeKey` producer",
        "Do not register `LOG-002` through `LOG-004`",
    ):
        assert required_5f_contract in sprint_plan

    assert "complete collection-account trail coverage set (not a persisted relationship)" in matrix
    assert _matrix_state(_matrix_rows()["LOG-004"][-1]) == "CURRENT"
    assert "accepted 5A through 5F evidence producers" in matrix
    assert "`ListTrails(IncludeShadowTrails=False)`" not in sprint_plan
    assert "accepted 5E tuple remains a distinct path and makes no new selector call" in sprint_plan
    assert "Direct and persisted pre-5F paths retain their accepted" in sprint_plan
    assert '"cloudtrail-evidence"' in runtime
    assert 'collector_name = "cloudtrail_evidence"' in runtime
    assert "class CloudTrailCollectionBundle" in runtime


@pytest.mark.parametrize("owner", ["ARCHITECTURE.md", "SECURITY.md", "THREAT_MODEL.md"])
def test_worker_owner_opening_matches_authoritative_baseline(owner: str) -> None:
    roadmap = _read(ROADMAP_PATH)
    baseline = re.search(
        r"Current accepted implementation baseline:\s*`main` at\s*`([0-9a-f]{40})`",
        roadmap,
    )
    assert baseline is not None
    opening = "\n".join(_read(ROOT / owner).splitlines()[:16])
    assert baseline.group(1) in opening
    assert "8B2" in opening


def test_worker_limitations_register_includes_accepted_code_not_deployment() -> None:
    limitations = _read(ROOT / "docs/operations/known-limitations.md")
    assert "8B2" in "\n".join(limitations.splitlines()[:10])
    deferred = limitations.split("## Deferred by design", 1)[1].lower()
    assert "accepted isolated worker code" in deferred
    assert "disabled" in deferred
    assert "undeployed" in deferred


def test_worker_audit_attribution_is_distinct_from_human_authority() -> None:
    operations = _read(ROOT / "docs/operations/remediation.md")
    audit_section = operations.split("## Migration, data and acceptance gates", 1)[1].split(
        "Before any separately authorized downgrade", 1
    )[0]
    assert "Human authority/admission audit" in audit_section
    assert 'actor_type="service"' in audit_section
    for field in ("WorkerActor", "service_id", "expected_role_arn"):
        assert field in audit_section
    assert "without human roles or capability" in audit_section
