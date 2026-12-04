from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid

import pytest

from app.correlation.engine import (
    CorrelationEngine,
    CorrelationEvidenceUnavailableError,
)
from app.correlation.models import (
    CorrelationConfidence,
    GenerationOutcomeKind,
    ProvenanceStatus,
)
from app.core.repository import (
    AssessmentRepository,
    CorrelationRepository,
    ExploitationRepository,
    FindingRepository,
    PlanRepository,
    ReconnaissanceRepository,
    VulnerabilityAnalysisRepository,
)
from app.models.assessment import AssessmentRecord
from app.models.exploitation import (
    ValidationEvidence,
    ValidationOutcome,
    ValidationReport,
    ValidationTransaction,
)
from app.models.finding import FindingRecord
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
    ProhibitedAction,
)
from app.models.reconnaissance import DiscoveredEndpoint, ReconnaissanceReport
from app.models.vulnerability import (
    CandidateVulnerabilityRecord,
    ConfidenceLevel,
    ObservationRef,
    VulnerabilityAnalysisReport,
    VulnerabilityCategory,
    VulnerabilitySeverity,
)

TARGET_ORIGIN = "https://app.example.test"
TARGET_URL = f"{TARGET_ORIGIN}/"


def _plan(assessment_id: uuid.UUID, plan_id: uuid.UUID) -> AssessmentPlanRecord:
    return AssessmentPlanRecord(
        plan_id=plan_id,
        assessment_id=assessment_id,
        target_url=TARGET_URL,
        allowed_scheme="https",
        allowed_host="app.example.test",
        allowed_port=443,
        allowed_origin=TARGET_ORIGIN,
        allowed_hosts=["app.example.test"],
        allowed_categories=[AssessmentCategory.INPUT_VALIDATION],
        stages=[
            PlanStage(
                stage_number=1,
                name="Correlation evidence",
                description="Use stored observations only",
                allowed_actions=[],
            )
        ],
        status=PlanStatus.READY,
        authorization_confirmed=True,
        operator_authorization_declaration="Authorized",
    )


def _recon(
    assessment_id: uuid.UUID, plan_id: uuid.UUID, endpoint_url: str
) -> ReconnaissanceReport:
    return ReconnaissanceReport(
        assessment_id=assessment_id,
        plan_id=plan_id,
        target_origin=TARGET_ORIGIN,
        endpoints_discovered=[
            DiscoveredEndpoint(
                url=endpoint_url,
                method="GET",
                status_code=200,
                response_size_bytes=100,
            )
        ],
    )


def _candidate(
    assessment_id: uuid.UUID,
    plan_id: uuid.UUID,
    finding_id: uuid.UUID,
    endpoint_url: str,
    evidence_value: str = "observed",
) -> CandidateVulnerabilityRecord:
    return CandidateVulnerabilityRecord(
        candidate_id=finding_id,
        assessment_id=assessment_id,
        plan_id=plan_id,
        category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
        title="Runtime candidate",
        description="A suspected runtime candidate.",
        rationale=evidence_value,
        severity=VulnerabilitySeverity.MEDIUM,
        confidence=ConfidenceLevel.MEDIUM,
        affected_endpoint=endpoint_url,
        supporting_observations=[
            ObservationRef(
                endpoint_url=endpoint_url,
                observation_type="endpoint",
                evidence_key="path",
                evidence_value=evidence_value,
            )
        ],
    )


def _setup(tmp_path: Path, endpoint_path: str = "/items/123"):
    source_path = tmp_path / "source"
    source_path.mkdir()
    (source_path / "app.py").write_text(
        """from fastapi import FastAPI

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: str):
    source_sink = item_id
    return source_sink
""",
        encoding="utf-8",
    )

    assessment_id = uuid.uuid4()
    plan_id = uuid.uuid4()
    source_finding_id = uuid.uuid4()
    runtime_finding_id = uuid.uuid4()
    endpoint_url = f"{TARGET_ORIGIN}{endpoint_path}"

    assessments = AssessmentRepository()
    plans = PlanRepository()
    findings = FindingRepository()
    reconnaissance = ReconnaissanceRepository()
    vulnerability_reports = VulnerabilityAnalysisRepository()
    exploitation = ExploitationRepository()
    correlations = CorrelationRepository()

    assessments.create(
        AssessmentRecord(
            assessment_id=assessment_id,
            source_path=str(source_path),
            authorization_confirmed=True,
        )
    )
    plan = _plan(assessment_id, plan_id)
    plans.create_or_update(plan)
    recon_report = _recon(assessment_id, plan_id, endpoint_url)
    reconnaissance.create_or_update(recon_report)
    candidate = _candidate(
        assessment_id, plan_id, runtime_finding_id, endpoint_url
    )
    analysis_report = VulnerabilityAnalysisReport(
        assessment_id=assessment_id,
        plan_id=plan_id,
        recon_report_id=recon_report.report_id,
        candidates=[candidate],
    )
    vulnerability_reports.create_or_update(analysis_report)

    source_finding = FindingRecord(
        finding_id=source_finding_id,
        assessment_id=assessment_id,
        tool="semgrep",
        rule_id="python.security.test",
        title="Source finding",
        message="Source issue in an endpoint handler.",
        file_path="app.py",
        line_start=7,
        line_end=7,
        origin="source",
    )
    runtime_finding = FindingRecord(
        finding_id=runtime_finding_id,
        assessment_id=assessment_id,
        tool="vulnerability_analysis",
        rule_id="VIGIL-RUNTIME-TEST",
        title="Runtime finding",
        message="Runtime observation.",
        file_path=endpoint_url,
        origin="runtime",
        runtime_metadata={
            "candidate_id": str(runtime_finding_id),
            "plan_id": str(plan_id),
        },
    )
    findings.add_findings(
        assessment_id, [source_finding, runtime_finding]
    )
    engine = CorrelationEngine(
        assessments,
        plans,
        findings,
        reconnaissance,
        vulnerability_reports,
        exploitation,
        correlations,
    )
    return {
        "assessment_id": assessment_id,
        "plan": plan,
        "source_finding": source_finding,
        "runtime_finding": runtime_finding,
        "recon_report": recon_report,
        "analysis_report": analysis_report,
        "candidate": candidate,
        "assessments": assessments,
        "plans": plans,
        "findings": findings,
        "reconnaissance": reconnaissance,
        "vulnerability_reports": vulnerability_reports,
        "exploitation": exploitation,
        "correlations": correlations,
        "engine": engine,
    }


@pytest.mark.anyio
async def test_generation_creates_medium_route_association_without_mutating_findings(
    tmp_path: Path,
):
    env = _setup(tmp_path)
    before = [
        finding.model_dump(mode="python")
        for finding in env["findings"].get_by_assessment_id(env["assessment_id"])
    ]

    result = await env["engine"].generate(env["assessment_id"])
    after = [
        finding.model_dump(mode="python")
        for finding in env["findings"].get_by_assessment_id(env["assessment_id"])
    ]

    assert len(result.outcomes) == 1
    outcome = result.outcomes[0]
    assert outcome.outcome is GenerationOutcomeKind.CREATED
    assert outcome.correlation.correlation.confidence is CorrelationConfidence.MEDIUM
    assert outcome.correlation.provenance_status is ProvenanceStatus.CURRENT
    assert outcome.correlation.correlation.plan_id == env["plan"].plan_id
    assert outcome.correlation.correlation.analysis_report_id == (
        env["analysis_report"].report_id
    )
    assert outcome.correlation.correlation.reconnaissance_report_id == (
        env["recon_report"].report_id
    )
    assert {
        evidence.kind for evidence in outcome.correlation.correlation.evidence
    } == {"route_mapping", "source_handler", "runtime_endpoint"}
    assert before == after


@pytest.mark.anyio
async def test_same_plan_generation_updates_in_place_and_preserves_created_at(
    tmp_path: Path,
):
    env = _setup(tmp_path)

    first = await env["engine"].generate(env["assessment_id"])
    first_record = first.outcomes[0].correlation.correlation
    second = await env["engine"].generate(env["assessment_id"])
    second_record = second.outcomes[0].correlation.correlation

    assert second.outcomes[0].outcome is GenerationOutcomeKind.UPDATED
    assert second_record.correlation_id == first_record.correlation_id
    assert second_record.created_at == first_record.created_at
    assert second_record.updated_at > first_record.updated_at
    assert len(env["correlations"].get_by_assessment_id(env["assessment_id"])) == 1


@pytest.mark.anyio
async def test_different_plan_preserves_original_record_and_evidence(tmp_path: Path):
    env = _setup(tmp_path)
    first = await env["engine"].generate(env["assessment_id"])
    original = first.outcomes[0].correlation.correlation

    new_plan = _plan(env["assessment_id"], uuid.uuid4())
    env["plans"].create_or_update(new_plan)
    new_endpoint = f"{TARGET_ORIGIN}/items/456"
    new_recon = _recon(env["assessment_id"], new_plan.plan_id, new_endpoint)
    env["reconnaissance"].create_or_update(new_recon)
    new_candidate = _candidate(
        env["assessment_id"],
        new_plan.plan_id,
        env["runtime_finding"].finding_id,
        new_endpoint,
        evidence_value="new-plan-only",
    )
    new_report = VulnerabilityAnalysisReport(
        assessment_id=env["assessment_id"],
        plan_id=new_plan.plan_id,
        recon_report_id=new_recon.report_id,
        candidates=[new_candidate],
    )
    env["vulnerability_reports"].create_or_update(new_report)
    changed_runtime = env["runtime_finding"].model_copy(
        update={
            "file_path": new_endpoint,
            "runtime_metadata": {
                "candidate_id": str(env["runtime_finding"].finding_id),
                "plan_id": str(new_plan.plan_id),
            },
        }
    )
    env["findings"].update_finding(env["assessment_id"], changed_runtime)

    result = await env["engine"].generate(env["assessment_id"])
    returned = result.outcomes[0].correlation.correlation
    stored = env["correlations"].get_by_id(original.correlation_id)

    assert result.outcomes[0].outcome is GenerationOutcomeKind.PRESERVED_EXISTING
    assert result.outcomes[0].correlation.provenance_status is ProvenanceStatus.STALE
    assert result.outcomes[0].correlation.current_plan_id == new_plan.plan_id
    assert returned == original
    assert stored == original
    assert all(
        getattr(evidence, "endpoint_url", None) != new_endpoint
        for evidence in stored.evidence
    )


@pytest.mark.anyio
async def test_matching_validation_evidence_allows_high_confidence(tmp_path: Path):
    env = _setup(tmp_path)
    now = datetime.now(timezone.utc)
    transaction = ValidationTransaction(
        probe_type="baseline",
        method="GET",
        url=f"{TARGET_ORIGIN}/items/123",
        parameter_probed="item_id",
        payload_applied="baseline",
        response_status=200,
        response_time_ms=12.0,
        response_size_bytes=100,
    )
    evidence = ValidationEvidence(
        validator_name="SqlInjectionValidator",
        outcome=ValidationOutcome.VALIDATED,
        confidence_level=ConfidenceLevel.HIGH,
        rationale="A reproducible validation outcome.",
        transactions=[transaction],
        started_at=now,
        completed_at=now + timedelta(seconds=1),
    )
    env["exploitation"].create(
        ValidationReport(
            assessment_id=env["assessment_id"],
            plan_id=env["plan"].plan_id,
            evidence_records={env["runtime_finding"].finding_id: evidence},
            started_at=now,
            completed_at=now + timedelta(seconds=1),
        )
    )

    result = await env["engine"].generate(env["assessment_id"])

    assert result.outcomes[0].correlation.correlation.confidence is (
        CorrelationConfidence.HIGH
    )
    assert any(
        item.kind == "validation"
        for item in result.outcomes[0].correlation.correlation.evidence
    )


@pytest.mark.anyio
async def test_generation_requires_current_matching_report_provenance(tmp_path: Path):
    env = _setup(tmp_path)
    new_plan = _plan(env["assessment_id"], uuid.uuid4())
    env["plans"].create_or_update(new_plan)

    with pytest.raises(
        CorrelationEvidenceUnavailableError, match="Current-plan"
    ):
        await env["engine"].generate(env["assessment_id"])


@pytest.mark.anyio
async def test_dependency_findings_are_not_correlated(tmp_path: Path):
    env = _setup(tmp_path)
    dependency_finding = FindingRecord(
        assessment_id=env["assessment_id"],
        tool="pip-audit",
        rule_id="CVE-test",
        title="Dependency finding",
        message="Dependency issue.",
        origin="dependency",
    )
    env["findings"].add_findings(
        env["assessment_id"], [dependency_finding]
    )

    result = await env["engine"].generate(env["assessment_id"])

    assert len(result.outcomes) == 1
    assert result.outcomes[0].correlation.correlation.source_finding_id == (
        env["source_finding"].finding_id
    )

