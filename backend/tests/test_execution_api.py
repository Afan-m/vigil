from pathlib import Path
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from unittest.mock import MagicMock

from app.api.assessments import get_pip_audit_scanner, get_semgrep_scanner
from app.api.auth import require_api_key
from app.api.exploitation import get_exploitation_agent
from app.api.plans import get_planner_agent
from app.api.reconnaissance import get_reconnaissance_agent
from app.core.config import settings
from app.main import app
from app.agents.exploitation import ExploitationAgent
from app.agents.planner import PlannerAgent
from app.agents.reconnaissance import ReconnaissanceAgent
from app.models.execution import (
    AssessmentExecutionRecord,
    ExecutionStageResult,
    ExecutionStageStatus,
)
from app.models.finding import FindingRecord
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
)
from app.models.reconnaissance import (
    DiscoveredEndpoint,
    HeaderStatus,
    ReconnaissanceReport,
    SecurityHeaderObservation,
)
from app.models.exploitation import ValidationReport
from app.scanners.pip_audit import (
    DependencyAuditSummary,
    NoDependencyManifestError,
    PipAuditScanner,
)
from app.scanners.semgrep import SemgrepScanner

client = TestClient(app)


def _create_assessment(
    source: Path,
    *,
    target_url: str | None = None,
    authorization_confirmed: bool = False,
) -> str:
    response = client.post(
        "/api/assessments",
        json={
            "source_path": str(source),
            "target_url": target_url,
            "authorization_confirmed": authorization_confirmed,
        },
    )
    assert response.status_code == 201
    return response.json()["assessment_id"]


def _finding(assessment_id: uuid.UUID, *, tool: str, origin: str) -> FindingRecord:
    return FindingRecord(
        assessment_id=assessment_id,
        tool=tool,
        rule_id=f"{tool}.example",
        title=f"{tool} finding",
        message="Observed by scanner.",
        severity="medium",
        file_path="app.py" if origin == "source" else "requirements.txt",
        line_start=1 if origin == "source" else None,
        line_end=2 if origin == "source" else None,
        origin=origin,
        validation_status="suspected",
    )


def _persist_runtime_evidence(assessment_id: uuid.UUID):
    from app.core.repository import plan_repository, reconnaissance_repository

    plan = AssessmentPlanRecord(
        assessment_id=assessment_id,
        target_url="https://app.public-target.com",
        allowed_scheme="https",
        allowed_host="app.public-target.com",
        allowed_port=443,
        allowed_origin="https://app.public-target.com",
        allowed_hosts=["app.public-target.com"],
        allowed_categories=[AssessmentCategory.CONFIGURATION_AUDIT],
        stages=[
            PlanStage(
                stage_number=1,
                name="Offline evidence analysis",
                description="Analyze persisted observations only.",
                allowed_actions=[],
            )
        ],
        authorization_confirmed=True,
        operator_authorization_declaration="Operator confirmed authorization.",
    )
    plan_repository.create_or_update(plan)
    recon_report = ReconnaissanceReport(
        assessment_id=assessment_id,
        plan_id=plan.plan_id,
        target_origin=plan.allowed_origin,
        endpoints_discovered=[
            DiscoveredEndpoint(
                url=plan.target_url,
                method="GET",
                status_code=200,
            )
        ],
        security_headers=[
            SecurityHeaderObservation(
                header_name="Strict-Transport-Security",
                status=HeaderStatus.MISSING,
            )
        ],
    )
    reconnaissance_repository.create_or_update(recon_report)
    return plan, recon_report


class TestAssessmentExecution:
    def test_source_only_workflow_persists_findings_report_and_runtime_limits(
        self, tmp_path: Path
    ):
        assessment_id = uuid.UUID(_create_assessment(tmp_path))
        source_finding = _finding(assessment_id, tool="semgrep", origin="source")
        dependency_finding = _finding(
            assessment_id, tool="pip-audit", origin="dependency"
        )
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = [source_finding]
        pip_audit.scan.return_value = [dependency_finding]
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )
            assert response.status_code == 200
            execution = response.json()
            assert execution["status"] == "partial"
            assert execution["stages"]["source_scan"]["status"] == "completed"
            assert execution["stages"]["dependency_scan"]["status"] == "completed"
            assert execution["stages"]["vulnerability_analysis"]["status"] == (
                "not_assessed"
            )
            assert execution["stages"]["correlation"]["status"] == "not_assessed"
            assert execution["stages"]["source_scan"]["started_at"]
            assert execution["stages"]["source_scan"]["completed_at"]
            assert execution["stages"]["dependency_scan"]["started_at"]
            assert execution["stages"]["dependency_scan"]["completed_at"]
            assert execution["stages"]["reconnaissance"]["status"] == "not_assessed"
            assert execution["stages"]["validation"]["status"] == "not_assessed"
            semgrep.scan.assert_called_once_with(str(tmp_path.resolve()), assessment_id)
            pip_audit.scan.assert_called_once_with(
                str(tmp_path.resolve()), assessment_id
            )

            stored_findings = client.get(
                f"/api/assessments/{assessment_id}/findings"
            ).json()
            assert {item["origin"] for item in stored_findings} == {
                "source",
                "dependency",
            }
            assert all(
                item["assessment_id"] == str(assessment_id)
                for item in stored_findings
            )
            assert client.get(
                f"/api/assessments/{assessment_id}"
            ).json()["status"] == "partial"

            report_list = client.get(
                f"/api/assessments/{assessment_id}/reports"
            )
            assert report_list.status_code == 200
            assert len(report_list.json()) == 1
            report = report_list.json()[0]
            assert report["counts"]["total_findings"] == 2
            coverage = {item["phase"]: item["status"] for item in report["coverage"]}
            assert coverage["source_scan"] == "complete"
            assert coverage["dependency_scan"] == "complete"
            assert coverage["vulnerability_analysis"] == "not_assessed"
            assert coverage["correlation"] == "not_assessed"
            assert report["assessment"]["status"] == "partial"
            assert report["source_records"]["execution"]["status"] == "partial"
            assert report["verdict"] == "inconclusive"
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_dependency_manifest_and_environment_coverage_are_separate(
        self, tmp_path: Path
    ):
        assessment_id = uuid.UUID(_create_assessment(tmp_path))
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = []
        pip_audit.scan.return_value = [
            FindingRecord(
                assessment_id=assessment_id,
                tool="pip-audit",
                origin="dependency",
                title="Environment advisory",
                message="Version match; exploitability not confirmed.",
                package_name="pip",
                installed_version="24.2",
                fixed_version="26.0",
                vulnerability_id="CVE-2026-1703",
                validation_status="suspected",
                runtime_metadata={
                    "ecosystem": "pypi",
                    "evidence_source": "installed_environment",
                    "evidence_source_detail": "venv",
                    "environment_python": "venv/Scripts/python.exe",
                    "applicability_status": "version_match",
                    "exploitability_status": "not_confirmed",
                },
            )
        ]
        pip_audit.get_last_audit_summary.return_value = DependencyAuditSummary(
            manifest_status="completed",
            manifest_detail="Manifest audit completed; 0 findings.",
            environment_status="failed",
            environment_detail=(
                "The project Python environment could not be inspected."
            ),
            manifest_finding_count=0,
            environment_finding_count=0,
            environment_package_count=0,
        )
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )
            assert response.status_code == 200
            execution = response.json()
            assert execution["status"] == "partial"
            assert execution["stages"]["dependency_scan"]["status"] == "partial"
            assert execution["stages"]["dependency_manifest_scan"]["status"] == (
                "completed"
            )
            assert execution["stages"]["dependency_environment_scan"]["status"] == (
                "failed"
            )
            assert (
                "could not be inspected"
                in execution["stages"]["dependency_environment_scan"]["detail"]
            )
            report = client.get(
                f"/api/assessments/{assessment_id}/reports/latest"
            ).json()
            coverage = {
                item["phase"]: item["status"] for item in report["coverage"]
            }
            assert coverage["dependency_manifest_scan"] == "complete"
            assert coverage["dependency_environment_scan"] == "failed"
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_empty_source_only_workflow_records_zero_findings_and_no_manifest(
        self, tmp_path: Path
    ):
        assessment_id = _create_assessment(tmp_path)
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = []
        pip_audit.scan.side_effect = NoDependencyManifestError("no manifest")
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )
            assert response.status_code == 200
            execution = response.json()
            assert execution["status"] == "partial"
            assert execution["stages"]["source_scan"]["detail"] == (
                "Completed; 0 findings persisted."
            )
            assert execution["stages"]["dependency_scan"]["status"] == (
                "not_assessed"
            )
            report = client.get(
                f"/api/assessments/{assessment_id}/reports/latest"
            ).json()
            assert report["counts"]["total_findings"] == 0
            assert report["verdict"] == "inconclusive"
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_scanner_failure_keeps_successful_stage_and_returns_partial(
        self, tmp_path: Path
    ):
        assessment_id = uuid.UUID(_create_assessment(tmp_path))
        dependency_finding = _finding(
            assessment_id, tool="pip-audit", origin="dependency"
        )
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.side_effect = RuntimeError("private scanner detail")
        pip_audit.scan.return_value = [dependency_finding]
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )
            assert response.status_code == 200
            execution = response.json()
            assert execution["status"] == "partial"
            assert execution["stages"]["source_scan"]["status"] == "failed"
            assert execution["stages"]["source_scan"]["detail"] == (
                "Source analysis failed unexpectedly."
            )
            assert execution["stages"]["dependency_scan"]["status"] == "completed"
            findings = client.get(
                f"/api/assessments/{assessment_id}/findings"
            ).json()
            assert len(findings) == 1
            assert findings[0]["origin"] == "dependency"
            assert "private scanner detail" not in response.text
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_second_execution_is_rejected_while_first_is_running(
        self, tmp_path: Path, use_in_memory_execution_repository
    ):
        assessment_id = uuid.UUID(_create_assessment(tmp_path))
        running = AssessmentExecutionRecord(
            assessment_id=assessment_id,
            stages={
                "source_scan": ExecutionStageResult(
                    status=ExecutionStageStatus.RUNNING
                )
            },
        )
        use_in_memory_execution_repository.start(running)
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )
            assert response.status_code == 409
            semgrep.scan.assert_not_called()
            pip_audit.scan.assert_not_called()
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_execution_status_marks_expired_run_interrupted(
        self, tmp_path: Path, use_in_memory_execution_repository
    ):
        assessment_id = uuid.UUID(_create_assessment(tmp_path))
        use_in_memory_execution_repository.start(
            AssessmentExecutionRecord(
                assessment_id=assessment_id,
                lease_expires_at=datetime.now(timezone.utc)
                - timedelta(seconds=1),
                stages={
                    "source_scan": ExecutionStageResult(
                        status=ExecutionStageStatus.COMPLETED
                    )
                },
            )
        )
        response = client.get(
            f"/api/assessments/{assessment_id}/execution"
        )
        assert response.status_code == 200
        assert response.json()["status"] == "interrupted"
        assert client.get(
            f"/api/assessments/{assessment_id}"
        ).json()["status"] == "partial"

    def test_invalid_assessment_id_does_not_run_scanners(self):
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            malformed = client.post(
                "/api/assessments/not-a-uuid/execute"
            )
            assert malformed.status_code == 422
            response = client.post(
                f"/api/assessments/{uuid.uuid4()}/execute"
            )
            assert response.status_code == 404
            semgrep.scan.assert_not_called()
            pip_audit.scan.assert_not_called()
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_execution_state_is_assessment_scoped(
        self, tmp_path: Path
    ):
        first_id = _create_assessment(tmp_path)
        other_dir = tmp_path / "other"
        other_dir.mkdir()
        second_id = _create_assessment(other_dir)
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = []
        pip_audit.scan.side_effect = NoDependencyManifestError("none")
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            completed = client.post(
                f"/api/assessments/{first_id}/execute"
            )
            assert completed.status_code == 200
            assert client.get(
                f"/api/assessments/{second_id}/execution"
            ).status_code == 404
            persisted = client.get(
                f"/api/assessments/{first_id}/execution"
            )
            assert persisted.status_code == 200
            assert persisted.json()["assessment_id"] == first_id
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_non_local_authorized_target_is_planned_but_not_contacted(
        self, tmp_path: Path
    ):
        response = client.post(
            "/api/assessments",
            json={
                "source_path": str(tmp_path),
                "target_url": "https://app.public-target.com",
                "authorization_confirmed": True,
            },
        )
        assert response.status_code == 201
        assessment_id = response.json()["assessment_id"]
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = []
        pip_audit.scan.side_effect = NoDependencyManifestError("none")
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            execution = client.post(
                f"/api/assessments/{assessment_id}/execute"
            ).json()
            assert execution["stages"]["planning"]["status"] == "completed"
            assert execution["stages"]["reconnaissance"]["status"] == (
                "skipped"
            )
            assert execution["stages"]["validation"]["status"] == (
                "skipped"
            )
            assert "no network request was made" in execution["stages"][
                "reconnaissance"
            ]["detail"].lower()
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_planning_failure_is_persisted_and_blocks_runtime_stages(
        self, tmp_path: Path
    ):
        assessment_id = uuid.UUID(
            _create_assessment(
                tmp_path,
                target_url="http://192.168.1.50:8501/",
                authorization_confirmed=True,
            )
        )
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = []
        pip_audit.scan.side_effect = NoDependencyManifestError("none")
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        app.dependency_overrides[get_planner_agent] = lambda: PlannerAgent(
            allow_local_targets=False
        )
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )

            assert response.status_code == 200
            execution = response.json()
            assert execution["stages"]["planning"]["status"] == "failed"
            assert "Private network target IP" in execution["stages"][
                "planning"
            ]["detail"]
            assert execution["stages"]["reconnaissance"]["status"] == "skipped"
            assert execution["stages"]["validation"]["status"] == "skipped"
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)
            app.dependency_overrides.pop(get_planner_agent, None)

    def test_localhost_execution_reuses_bounded_runtime_agents(
        self, tmp_path: Path
    ):
        assessment_id = uuid.UUID(
            _create_assessment(
                tmp_path,
                target_url="http://localhost:8501/",
                authorization_confirmed=True,
            )
        )
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = []
        pip_audit.scan.side_effect = NoDependencyManifestError("none")
        recon_agent = MagicMock(spec=ReconnaissanceAgent)
        exploitation_agent = MagicMock(spec=ExploitationAgent)

        async def run_reconnaissance(plan):
            assert plan.local_target_authorized is True
            return ReconnaissanceReport(
                assessment_id=assessment_id,
                plan_id=plan.plan_id,
                target_origin=plan.allowed_origin,
            )

        async def run_validation(target_assessment_id, *, execution_id=None, **_):
            from app.core.repository import plan_repository

            plan = plan_repository.get_by_assessment_id(
                target_assessment_id
            )
            return ValidationReport(
                assessment_id=target_assessment_id,
                plan_id=plan.plan_id,
                execution_id=execution_id,
                target_origin=plan.allowed_origin,
            )

        recon_agent.execute_reconnaissance.side_effect = run_reconnaissance
        exploitation_agent.validate_assessment.side_effect = run_validation
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        app.dependency_overrides[get_reconnaissance_agent] = (
            lambda: recon_agent
        )
        app.dependency_overrides[get_exploitation_agent] = (
            lambda: exploitation_agent
        )
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )

            assert response.status_code == 200
            execution = response.json()
            assert execution["stages"]["planning"]["status"] == "completed"
            assert execution["stages"]["reconnaissance"]["status"] == "completed"
            assert execution["stages"]["vulnerability_analysis"]["status"] == "completed"
            assert execution["stages"]["validation"]["status"] == "completed"
            recon_agent.execute_reconnaissance.assert_awaited_once()
            exploitation_agent.validate_assessment.assert_awaited_once()
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)
            app.dependency_overrides.pop(get_reconnaissance_agent, None)
            app.dependency_overrides.pop(get_exploitation_agent, None)

    def test_existing_recon_is_analyzed_offline_without_promoting_findings(
        self, tmp_path: Path
    ):
        assessment_id = uuid.UUID(
            _create_assessment(
                tmp_path,
                target_url="https://app.public-target.com",
                authorization_confirmed=True,
            )
        )
        _persist_runtime_evidence(assessment_id)
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = []
        pip_audit.scan.side_effect = NoDependencyManifestError("none")
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )
            assert response.status_code == 200
            execution = response.json()
            assert execution["stages"]["vulnerability_analysis"]["status"] == (
                "completed"
            )
            assert execution["stages"]["reconnaissance"]["status"] == (
                "completed"
            )
            findings = client.get(
                f"/api/assessments/{assessment_id}/findings"
            ).json()
            runtime_findings = [
                finding for finding in findings if finding["origin"] == "runtime"
            ]
            assert runtime_findings
            assert all(
                finding["validation_status"] in {"suspected", "inconclusive"}
                for finding in runtime_findings
            )
            assert semgrep.scan.call_count == 1
            assert pip_audit.scan.call_count == 1
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_correlation_runs_only_with_supported_persisted_evidence(
        self, tmp_path: Path, monkeypatch
    ):
        from types import SimpleNamespace

        from app.correlation.engine import CorrelationEngine

        assessment_id = uuid.UUID(
            _create_assessment(
                tmp_path,
                target_url="https://app.public-target.com",
                authorization_confirmed=True,
            )
        )
        _persist_runtime_evidence(assessment_id)
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = [
            _finding(assessment_id, tool="semgrep", origin="source")
        ]
        pip_audit.scan.side_effect = NoDependencyManifestError("none")
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        calls = []

        async def generate(self, requested_assessment_id):
            assert isinstance(self, CorrelationEngine)
            calls.append(requested_assessment_id)
            return SimpleNamespace(outcomes=[])

        monkeypatch.setattr(CorrelationEngine, "generate", generate)
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )
            assert response.status_code == 200
            execution = response.json()
            assert execution["stages"]["correlation"]["status"] == "completed"
            assert len(calls) == 1
            assert calls[0] == assessment_id
            assert "does not prove" in execution["stages"]["correlation"]["detail"]
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_analysis_failure_is_persisted_as_partial_coverage(
        self, tmp_path: Path
    ):
        from unittest.mock import AsyncMock

        from app.api.vulnerabilities import get_vulnerability_analysis_agent

        assessment_id = uuid.UUID(
            _create_assessment(
                tmp_path,
                target_url="https://app.public-target.com",
                authorization_confirmed=True,
            )
        )
        _persist_runtime_evidence(assessment_id)
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = []
        pip_audit.scan.side_effect = NoDependencyManifestError("none")
        agent = MagicMock()
        agent.analyze_assessment = AsyncMock(
            side_effect=RuntimeError("private analysis detail")
        )
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        app.dependency_overrides[get_vulnerability_analysis_agent] = (
            lambda: agent
        )
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/execute"
            )
            assert response.status_code == 200
            execution = response.json()
            assert execution["status"] == "partial"
            assert execution["stages"]["vulnerability_analysis"]["status"] == (
                "failed"
            )
            assert "private analysis detail" not in response.text
            report = client.get(
                f"/api/assessments/{assessment_id}/reports/latest"
            ).json()
            coverage = {
                item["phase"]: item["status"] for item in report["coverage"]
            }
            assert coverage["vulnerability_analysis"] == "failed"
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)
            app.dependency_overrides.pop(
                get_vulnerability_analysis_agent, None
            )

    def test_repeated_execution_reuses_completed_stages_and_report(
        self, tmp_path: Path, use_in_memory_execution_repository
    ):
        assessment_id = _create_assessment(tmp_path)
        semgrep = MagicMock(spec=SemgrepScanner)
        pip_audit = MagicMock(spec=PipAuditScanner)
        semgrep.scan.return_value = []
        pip_audit.scan.side_effect = NoDependencyManifestError("none")
        app.dependency_overrides[get_semgrep_scanner] = lambda: semgrep
        app.dependency_overrides[get_pip_audit_scanner] = lambda: pip_audit
        try:
            first = client.post(
                f"/api/assessments/{assessment_id}/execute"
            ).json()
            persisted_execution = (
                use_in_memory_execution_repository.get_by_assessment_id(
                    uuid.UUID(assessment_id)
                )
            )
            persisted_execution.stages[
                "report_generation"
            ].result_id = None
            use_in_memory_execution_repository.save(persisted_execution)
            second = client.post(
                f"/api/assessments/{assessment_id}/execute"
            ).json()
            reports = client.get(
                f"/api/assessments/{assessment_id}/reports"
            ).json()
            assert first["stages"]["report_generation"]["result_id"] == (
                second["stages"]["report_generation"]["result_id"]
            )
            assert len(reports) == 1
            semgrep.scan.assert_called_once()
            pip_audit.scan.assert_called_once()
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_api_authentication_protects_execution_endpoint(
        self, monkeypatch
    ):
        previous_override = app.dependency_overrides.pop(require_api_key, None)
        monkeypatch.setattr(settings, "api_key", None)
        try:
            response = TestClient(app).post(
                f"/api/assessments/{uuid.uuid4()}/execute"
            )
            assert response.status_code == 503
            assert response.json()["detail"] == (
                "API authentication is not configured."
            )
        finally:
            if previous_override is not None:
                app.dependency_overrides[require_api_key] = previous_override
