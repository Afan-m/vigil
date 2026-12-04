from datetime import datetime, timezone
import uuid

from fastapi.testclient import TestClient
import pytest

from app.core.repository import (
    AssessmentRepository,
    CorrelationRepository,
    ExploitationRepository,
    FindingRepository,
    PlanRepository,
    ReconnaissanceRepository,
    VulnerabilityAnalysisRepository,
)
from app.main import app
from app.models.assessment import AssessmentRecord
from app.models.finding import FindingRecord
from app.models.execution import (
    AssessmentExecutionRecord,
    ExecutionStageResult,
    ExecutionStageStatus,
)
from app.models.reconnaissance import (
    ReconnaissanceCompletionStatus,
    ReconnaissanceReport,
    ReconnaissanceTerminationReason,
)
from app.reporting.models import (
    ConsolidatedAssessmentReport,
    ReportCounts,
    ReportVerdict,
)
from app.reporting.rendering import render_report_html
from app.reporting.repository import AssessmentReportRepository
from app.reporting.snapshot import AssessmentReportBuilder


def _builder(
    assessment_repo,
    finding_repo,
    plan_repo=None,
    reconnaissance_repo=None,
    vulnerability_repo=None,
    exploitation_repo=None,
    correlation_repo=None,
    execution_repo=None,
):
    return AssessmentReportBuilder(
        assessment_repo=assessment_repo,
        finding_repo=finding_repo,
        plan_repo=plan_repo or PlanRepository(),
        reconnaissance_repo=reconnaissance_repo or ReconnaissanceRepository(),
        vulnerability_report_repo=(
            vulnerability_repo or VulnerabilityAnalysisRepository()
        ),
        exploitation_repo=exploitation_repo or ExploitationRepository(),
        correlation_repo=correlation_repo or CorrelationRepository(),
        execution_repo=execution_repo,
    )


@pytest.mark.anyio
async def test_report_builder_marks_scan_coverage_unknown_and_reports_validated_findings():
    assessment_repo = AssessmentRepository()
    finding_repo = FindingRepository()
    assessment = AssessmentRecord(
        source_path="C:\\code\\app",
        target_url="https://example.test/?token=do-not-export",
        authorization_confirmed=True,
    )
    assessment_repo.create(assessment)
    finding = FindingRecord(
        assessment_id=assessment.assessment_id,
        title="Validated issue",
        message="Authorization: Bearer abcdefghijklmnop",
        validation_status="validated",
        runtime_metadata={
            "Authorization": "Bearer abcdefghijklmnop",
            "note": "<script>alert(1)</script>",
        },
    )
    finding_repo.add_findings(assessment.assessment_id, [finding])

    report = await _builder(assessment_repo, finding_repo).build(
        assessment.assessment_id
    )

    assert report.verdict == ReportVerdict.AT_RISK
    assert report.counts.validated == 1
    assert report.assessment.target_url == "https://example.test/?token=%5BREDACTED%5D"
    assert report.findings[0].message.endswith("[REDACTED]")
    assert report.findings[0].runtime_metadata == {
        "Authorization": "[REDACTED]",
        "note": "<script>alert(1)</script>",
    }
    assert finding.runtime_metadata["Authorization"] == "Bearer abcdefghijklmnop"
    assert {
        phase.phase: phase.status.value for phase in report.coverage
    }["source_scan"] == "unknown"
    assert {
        phase.phase: phase.status.value for phase in report.coverage
    }["dependency_scan"] == "unknown"


@pytest.mark.anyio
async def test_report_builder_distinguishes_manifest_and_environment_coverage():
    assessment_repo = AssessmentRepository()
    finding_repo = FindingRepository()
    assessment = AssessmentRecord(
        source_path="C:\\code\\app",
        target_url=None,
        authorization_confirmed=False,
    )
    assessment_repo.create(assessment)
    finding_repo.add_findings(
        assessment.assessment_id,
        [
            FindingRecord(
                assessment_id=assessment.assessment_id,
                tool="pip-audit",
                origin="dependency",
                title="Manifest advisory",
                message="Manifest advisory match.",
                package_name="pip",
                installed_version="24.2",
                vulnerability_id="CVE-2026-1703",
                fixed_version="26.0",
                file_path="requirements.txt",
                runtime_metadata={
                    "ecosystem": "pypi",
                    "evidence_source": "dependency_manifest",
                    "evidence_source_detail": "requirements.txt",
                    "applicability_status": "version_match",
                    "exploitability_status": "not_confirmed",
                },
            ),
            FindingRecord(
                assessment_id=assessment.assessment_id,
                tool="pip-audit",
                origin="dependency",
                title="Environment advisory",
                message="Environment advisory match.",
                package_name="pip",
                installed_version="24.2",
                vulnerability_id="CVE-2026-1703",
                fixed_version="26.0",
                runtime_metadata={
                    "ecosystem": "pypi",
                    "evidence_source": "installed_environment",
                    "evidence_source_detail": "venv",
                    "environment_python": "venv/Scripts/python.exe",
                    "applicability_status": "version_match",
                    "exploitability_status": "not_confirmed",
                },
            ),
        ],
    )

    execution = AssessmentExecutionRecord(
        assessment_id=assessment.assessment_id,
        stages={
            "source_scan": ExecutionStageResult(
                status=ExecutionStageStatus.COMPLETED
            ),
            "dependency_scan": ExecutionStageResult(
                status=ExecutionStageStatus.PARTIAL,
                detail="Manifest completed; environment unavailable.",
            ),
            "dependency_manifest_scan": ExecutionStageResult(
                status=ExecutionStageStatus.COMPLETED,
                detail="Manifest audit completed.",
            ),
            "dependency_environment_scan": ExecutionStageResult(
                status=ExecutionStageStatus.FAILED,
                detail="The project Python environment could not be inspected.",
            ),
        },
    )

    class ExecutionLookup:
        def get_by_assessment_id(self, assessment_id):
            return execution if assessment_id == assessment.assessment_id else None

    report = await _builder(
        assessment_repo,
        finding_repo,
        execution_repo=ExecutionLookup(),
    ).build(assessment.assessment_id)

    phases = {phase.phase: phase for phase in report.coverage}
    assert phases["dependency_scan"].status.value == "partial"
    assert phases["dependency_manifest_scan"].status.value == "complete"
    assert phases["dependency_environment_scan"].status.value == "failed"
    assert "could not be inspected" in (
        phases["dependency_environment_scan"].detail
    )
    evidence_sources = {
        finding.runtime_metadata["evidence_source"]
        for finding in report.findings
        if finding.runtime_metadata
    }
    assert evidence_sources == {
        "dependency_manifest",
        "installed_environment",
    }


@pytest.mark.anyio
async def test_report_builder_does_not_claim_no_issues_without_complete_coverage():
    assessment_repo = AssessmentRepository()
    assessment = AssessmentRecord(
        source_path="C:\\code\\app",
        authorization_confirmed=False,
    )
    assessment_repo.create(assessment)

    report = await _builder(
        assessment_repo, FindingRepository()
    ).build(assessment.assessment_id)

    assert report.verdict == ReportVerdict.INCONCLUSIVE
    assert report.counts.total_findings == 0
    assert any("per-run" in item.lower() for item in report.limitations)


@pytest.mark.anyio
async def test_report_builder_marks_budget_partial_reconnaissance():
    assessment_repo = AssessmentRepository()
    recon_repo = ReconnaissanceRepository()
    assessment = AssessmentRecord(
        source_path="C:\\code\\app",
        target_url="https://example.test",
        authorization_confirmed=True,
    )
    assessment_repo.create(assessment)
    recon_report = ReconnaissanceReport(
        assessment_id=assessment.assessment_id,
        plan_id=uuid.uuid4(),
        target_origin="https://example.test",
        total_requests_made=200,
        elapsed_seconds=12.5,
        completion_status=ReconnaissanceCompletionStatus.PARTIAL,
        termination_reason=ReconnaissanceTerminationReason.REQUEST_BUDGET_EXHAUSTED,
    )
    recon_repo.create_or_update(recon_report)

    report = await _builder(
        assessment_repo,
        FindingRepository(),
        reconnaissance_repo=recon_repo,
    ).build(assessment.assessment_id)

    phases = {coverage.phase: coverage for coverage in report.coverage}
    assert phases["reconnaissance"].status.value == "partial"
    assert "stopped before completing normally" in phases["reconnaissance"].detail


def test_html_export_escapes_dynamic_finding_content():
    now = datetime.now(timezone.utc)
    report = ConsolidatedAssessmentReport(
        assessment_id=uuid.uuid4(),
        snapshot_started_at=now,
        generated_at=now,
        verdict=ReportVerdict.INCONCLUSIVE,
        verdict_rationale="Incomplete coverage.",
        assessment={
            "assessment_id": uuid.uuid4(),
            "status": "pending",
            "created_at": now,
            "authorization_confirmed": False,
        },
        coverage=[],
        counts=ReportCounts(
            total_findings=1,
            validated=0,
            suspected=1,
            rejected=0,
            inconclusive=0,
            other_status=0,
        ),
        findings=[
            {
                "finding_id": uuid.uuid4(),
                "origin": "source",
                "tool": "semgrep",
                "title": "<script>alert(1)</script>",
                "message": "untrusted",
                "validation_status": "suspected",
                "created_at": now,
            }
        ],
    )

    html = render_report_html(report)

    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_in_memory_report_repository_keeps_versions_and_assessment_isolation():
    repository = AssessmentReportRepository()
    assessment_id = uuid.uuid4()
    now = datetime.now(timezone.utc)

    def report() -> ConsolidatedAssessmentReport:
        return ConsolidatedAssessmentReport(
            assessment_id=assessment_id,
            snapshot_started_at=now,
            generated_at=now,
            verdict=ReportVerdict.INCONCLUSIVE,
            verdict_rationale="Coverage is unknown.",
            assessment={
                "assessment_id": assessment_id,
                "status": "pending",
                "created_at": now,
                "authorization_confirmed": False,
            },
            coverage=[],
            counts=ReportCounts(
                total_findings=0,
                validated=0,
                suspected=0,
                rejected=0,
                inconclusive=0,
                other_status=0,
            ),
        )

    older = report()
    newer = report()
    repository.create(older)
    repository.create(newer)

    assert repository.get_latest(assessment_id).report_id == newer.report_id
    assert repository.get_by_id(assessment_id, older.report_id) == older
    assert repository.get_by_id(uuid.uuid4(), older.report_id) is None
    assert repository.list_by_assessment_id(assessment_id, limit=1) == [newer]


def test_report_api_generates_versions_and_exports_json_and_html(
    use_in_memory_assessment_repository,
):
    assessment = AssessmentRecord(
        source_path="C:\\code\\app",
        authorization_confirmed=False,
    )
    use_in_memory_assessment_repository._repository.create(assessment)

    client = TestClient(app)
    endpoint = f"/api/assessments/{assessment.assessment_id}/reports"
    first = client.post(endpoint)
    second = client.post(endpoint)

    assert first.status_code == 201
    assert second.status_code == 201
    first_report_id = first.json()["report_id"]
    assert first_report_id != second.json()["report_id"]
    assert client.get(f"{endpoint}/latest").json()["report_id"] == second.json()["report_id"]
    assert len(client.get(endpoint).json()) == 2

    json_export = client.get(f"{endpoint}/{first_report_id}/export.json")
    html_export = client.get(f"{endpoint}/{first_report_id}/export.html")

    assert json_export.status_code == 200
    assert json_export.headers["content-type"].startswith("application/json")
    assert json_export.json()["report_id"] == first_report_id
    assert html_export.status_code == 200
    assert html_export.headers["content-type"].startswith("text/html")


def test_report_api_returns_404_for_missing_assessment_or_foreign_report(
    use_in_memory_assessment_repository,
):
    client = TestClient(app)
    unknown_assessment_id = uuid.uuid4()

    missing = client.post(
        f"/api/assessments/{unknown_assessment_id}/reports"
    )
    assert missing.status_code == 404

    assessment = AssessmentRecord(
        source_path="C:\\code\\app",
        authorization_confirmed=False,
    )
    use_in_memory_assessment_repository._repository.create(assessment)
    foreign_report = uuid.uuid4()
    response = client.get(
        f"/api/assessments/{assessment.assessment_id}/reports/{foreign_report}"
    )
    assert response.status_code == 404
