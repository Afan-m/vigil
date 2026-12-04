import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient
from fastapi.responses import JSONResponse

from app.api.correlations import router
from app.correlation.models import GenerationOutcomeKind, ProvenanceStatus
from app.core.repository import (
    AssessmentRepository,
    CorrelationPersistenceError,
    CorrelationRepository,
    ExploitationRepository,
    FindingRepository,
    PlanRepository,
    ReconnaissanceRepository,
    VulnerabilityAnalysisRepository,
    get_assessment_repository,
    get_correlation_repository,
    get_exploitation_repository,
    get_finding_repository,
    get_plan_repository,
    get_reconnaissance_repository,
    get_vulnerability_analysis_repository,
)
from app.models.assessment import AssessmentRecord
from app.models.finding import FindingRecord
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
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


class FailingCorrelationRepository(CorrelationRepository):
    def create_or_update(self, correlation):
        del correlation
        raise CorrelationPersistenceError("database secret must not be exposed")


def repository_override(repository):
    def override():
        return repository

    return override


def make_plan(assessment_id, plan_id):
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


def make_api_environment(tmp_path, correlation_repo=None):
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
    assessment_repo = AssessmentRepository()
    plan_repo = PlanRepository()
    finding_repo = FindingRepository()
    reconnaissance_repo = ReconnaissanceRepository()
    vulnerability_repo = VulnerabilityAnalysisRepository()
    exploitation_repo = ExploitationRepository()
    correlation_repo = correlation_repo or CorrelationRepository()

    assessment_repo.create(
        AssessmentRecord(
            assessment_id=assessment_id,
            source_path=str(source_path),
            authorization_confirmed=True,
        )
    )
    plan = make_plan(assessment_id, plan_id)
    plan_repo.create_or_update(plan)
    endpoint_url = f"{TARGET_ORIGIN}/items/123"
    recon_report = ReconnaissanceReport(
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
    reconnaissance_repo.create_or_update(recon_report)
    candidate = CandidateVulnerabilityRecord(
        candidate_id=runtime_finding_id,
        assessment_id=assessment_id,
        plan_id=plan_id,
        category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
        title="Runtime candidate",
        description="A suspected runtime candidate.",
        rationale="Stored observation.",
        severity=VulnerabilitySeverity.MEDIUM,
        confidence=ConfidenceLevel.MEDIUM,
        affected_endpoint=endpoint_url,
        supporting_observations=[
            ObservationRef(
                endpoint_url=endpoint_url,
                observation_type="endpoint",
                evidence_key="path",
                evidence_value="observed",
            )
        ],
    )
    analysis_report = VulnerabilityAnalysisReport(
        assessment_id=assessment_id,
        plan_id=plan_id,
        recon_report_id=recon_report.report_id,
        candidates=[candidate],
    )
    vulnerability_repo.create_or_update(analysis_report)
    finding_repo.add_findings(
        assessment_id,
        [
            FindingRecord(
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
            ),
            FindingRecord(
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
            ),
        ],
    )

    app = FastAPI()
    app.include_router(router, prefix="/api")
    def correlation_persistence_handler(_request, _exc):
        del _request, _exc
        return JSONResponse(
            status_code=503,
            content={"detail": "Correlation persistence is temporarily unavailable."},
        )

    app.add_exception_handler(
        CorrelationPersistenceError, correlation_persistence_handler
    )
    dependencies = {
        get_assessment_repository: assessment_repo,
        get_plan_repository: plan_repo,
        get_finding_repository: finding_repo,
        get_reconnaissance_repository: reconnaissance_repo,
        get_vulnerability_analysis_repository: vulnerability_repo,
        get_exploitation_repository: exploitation_repo,
        get_correlation_repository: correlation_repo,
    }
    for dependency, repository in dependencies.items():
        app.dependency_overrides[dependency] = repository_override(repository)

    return {
        "app": app,
        "client": TestClient(app),
        "assessment_id": assessment_id,
        "plan": plan,
        "assessment_repo": assessment_repo,
        "plan_repo": plan_repo,
        "finding_repo": finding_repo,
        "reconnaissance_repo": reconnaissance_repo,
        "vulnerability_repo": vulnerability_repo,
        "correlation_repo": correlation_repo,
        "exploitation_repo": exploitation_repo,
        "runtime_finding_id": runtime_finding_id,
        "endpoint_url": endpoint_url,
    }


def test_get_correlations_returns_current_plan_provenance(tmp_path):
    env = make_api_environment(tmp_path)
    response = env["client"].post(
        f"/api/assessments/{env['assessment_id']}/correlations/generate"
    )

    assert response.status_code == 200
    assert len(response.json()["outcomes"]) == 1
    correlation = response.json()["outcomes"][0]["correlation"]
    assert correlation["provenance_status"] == ProvenanceStatus.CURRENT.value
    assert correlation["current_plan_id"] == str(env["plan"].plan_id)

    fetched = env["client"].get(
        f"/api/assessments/{env['assessment_id']}/correlations"
    )
    assert fetched.status_code == 200
    assert fetched.json() == [correlation]


def test_generate_returns_preserved_existing_for_pair_under_different_plan(
    tmp_path,
):
    env = make_api_environment(tmp_path)
    path = f"/api/assessments/{env['assessment_id']}/correlations/generate"
    first_response = env["client"].post(path)
    original = first_response.json()["outcomes"][0]["correlation"]["correlation"]

    new_plan = make_plan(env["assessment_id"], uuid.uuid4())
    env["plan_repo"].create_or_update(new_plan)
    new_recon = ReconnaissanceReport(
        assessment_id=env["assessment_id"],
        plan_id=new_plan.plan_id,
        target_origin=TARGET_ORIGIN,
        endpoints_discovered=[
            DiscoveredEndpoint(
                url=env["endpoint_url"],
                method="GET",
                status_code=200,
                response_size_bytes=100,
            )
        ],
    )
    env["reconnaissance_repo"].create_or_update(new_recon)
    candidate = CandidateVulnerabilityRecord(
        candidate_id=env["runtime_finding_id"],
        assessment_id=env["assessment_id"],
        plan_id=new_plan.plan_id,
        category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
        title="New-plan candidate",
        description="New plan evidence.",
        rationale="New plan evidence.",
        severity=VulnerabilitySeverity.MEDIUM,
        confidence=ConfidenceLevel.MEDIUM,
        affected_endpoint=env["endpoint_url"],
        supporting_observations=[
            ObservationRef(
                endpoint_url=env["endpoint_url"],
                observation_type="endpoint",
                evidence_key="path",
                evidence_value="new-plan",
            )
        ],
    )
    env["vulnerability_repo"].create_or_update(
        VulnerabilityAnalysisReport(
            assessment_id=env["assessment_id"],
            plan_id=new_plan.plan_id,
            recon_report_id=new_recon.report_id,
            candidates=[candidate],
        )
    )
    runtime_finding = env["finding_repo"].get_finding(
        env["assessment_id"], env["runtime_finding_id"]
    )
    runtime_finding.runtime_metadata["plan_id"] = str(new_plan.plan_id)
    env["finding_repo"].update_finding(
        env["assessment_id"], runtime_finding
    )

    response = env["client"].post(path)

    assert response.status_code == 200
    outcome = response.json()["outcomes"][0]
    assert outcome["outcome"] == GenerationOutcomeKind.PRESERVED_EXISTING.value
    view = outcome["correlation"]
    assert view["correlation"] == original
    assert view["correlation"]["plan_id"] == str(env["plan"].plan_id)
    assert view["current_plan_id"] == str(new_plan.plan_id)
    assert view["provenance_status"] == ProvenanceStatus.STALE.value


def test_generate_returns_sanitized_503_when_persistence_fails(tmp_path):
    env = make_api_environment(
        tmp_path, correlation_repo=FailingCorrelationRepository()
    )

    response = env["client"].post(
        f"/api/assessments/{env['assessment_id']}/correlations/generate"
    )

    assert response.status_code == 503
    assert response.json() == {
        "detail": "Correlation persistence is temporarily unavailable."
    }
    assert "secret" not in response.text


def test_get_correlations_returns_404_for_missing_assessment(tmp_path):
    env = make_api_environment(tmp_path)
    response = env["client"].get(f"/api/assessments/{uuid.uuid4()}/correlations")

    assert response.status_code == 404

