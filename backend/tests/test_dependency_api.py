from pathlib import Path
from unittest.mock import MagicMock
import uuid

from fastapi.testclient import TestClient

from app.api.assessments import get_pip_audit_scanner
from app.main import app
from app.models.finding import FindingRecord
from app.scanners.pip_audit import (
    NoDependencyManifestError,
    PipAuditExecutionError,
    PipAuditNotFoundError,
    PipAuditScanner,
    PipAuditServiceUnavailableError,
    PipAuditTimeoutError,
)

client = TestClient(app)


def _create_sample_assessment(tmp_path: Path, create_requirements: bool = True) -> dict:
    """Helper to register an assessment with an optional requirements.txt manifest."""
    if create_requirements:
        (tmp_path / "requirements.txt").write_text("insecure-pkg==0.1.0\n")
    response = client.post(
        "/api/assessments",
        json={"source_path": str(tmp_path), "authorization_confirmed": False},
    )
    assert response.status_code == 201
    return response.json()


class TestScanDependenciesEndpoint:
    def test_scan_dependencies_nonexistent_assessment(self):
        """Scanning dependencies on an unknown assessment ID returns 404."""
        unknown_id = str(uuid.uuid4())
        response = client.post(f"/api/assessments/{unknown_id}/scan/dependencies")
        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()

    def test_scan_dependencies_no_manifest_returns_400(self, tmp_path: Path):
        """When no dependency manifest is found in the project, endpoint returns 400."""
        assessment = _create_sample_assessment(tmp_path, create_requirements=False)
        assessment_id = assessment["assessment_id"]

        mock_scanner = MagicMock(spec=PipAuditScanner)
        mock_scanner.scan.side_effect = NoDependencyManifestError(
            f"No supported Python dependency manifest found in source directory: '{tmp_path}'."
        )

        app.dependency_overrides[get_pip_audit_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/dependencies")
            assert response.status_code == 400
            assert "No supported Python dependency manifest found" in response.json()["detail"]

            # Assessment status transitioned to failed
            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_scan_dependencies_missing_executable_returns_503(self, tmp_path: Path):
        """When pip-audit is not installed on system, endpoint returns 503."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]

        mock_scanner = MagicMock(spec=PipAuditScanner)
        mock_scanner.scan.side_effect = PipAuditNotFoundError("pip-audit CLI is not installed or not in PATH.")

        app.dependency_overrides[get_pip_audit_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/dependencies")
            assert response.status_code == 503
            assert "pip-audit CLI is not installed" in response.json()["detail"]

            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_scan_dependencies_timeout_returns_504(self, tmp_path: Path):
        """When scan times out, endpoint returns 504 Gateway Timeout."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]

        mock_scanner = MagicMock(spec=PipAuditScanner)
        mock_scanner.scan.side_effect = PipAuditTimeoutError("pip-audit scan timed out after 60 seconds.")

        app.dependency_overrides[get_pip_audit_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/dependencies")
            assert response.status_code == 504
            assert "timed out" in response.json()["detail"]

            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_scan_dependencies_service_unavailable_returns_503(self, tmp_path: Path):
        """When vulnerability advisory database is unreachable, endpoint returns 503."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]

        mock_scanner = MagicMock(spec=PipAuditScanner)
        mock_scanner.scan.side_effect = PipAuditServiceUnavailableError(
            "Vulnerability database access is unavailable: failed to connect to OSV."
        )

        app.dependency_overrides[get_pip_audit_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/dependencies")
            assert response.status_code == 503
            assert "Vulnerability database access is unavailable" in response.json()["detail"]

            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_scan_dependencies_execution_error_returns_500(self, tmp_path: Path):
        """When process fails with unexpected error, endpoint returns 500."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]

        mock_scanner = MagicMock(spec=PipAuditScanner)
        mock_scanner.scan.side_effect = PipAuditExecutionError("pip-audit internal error.")

        app.dependency_overrides[get_pip_audit_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/dependencies")
            assert response.status_code == 500
            assert response.json()["detail"] == "Dependency scanner execution failed."

            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_unexpected_scanner_failure_marks_assessment_failed(self, tmp_path: Path):
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]
        mock_scanner = MagicMock(spec=PipAuditScanner)
        mock_scanner.scan.side_effect = RuntimeError("scanner-credential-marker")

        app.dependency_overrides[get_pip_audit_scanner] = lambda: mock_scanner
        try:
            response = client.post(
                f"/api/assessments/{assessment_id}/scan/dependencies"
            )
            assert response.status_code == 500
            assert response.json()["detail"] == (
                "Dependency scanner failed unexpectedly."
            )
            assert "scanner-credential-marker" not in response.text
            status_response = client.get(f"/api/assessments/{assessment_id}")
            assert status_response.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_scan_dependencies_success_returns_findings(self, tmp_path: Path):
        """Successful scan returns normalized dependency findings and updates status."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = uuid.UUID(assessment["assessment_id"])

        mock_finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=assessment_id,
            tool="pip-audit",
            package_name="urllib3",
            installed_version="1.24.1",
            fixed_version="1.24.2",
            vulnerability_id="CVE-2019-11324",
            rule_id="CVE-2019-11324",
            title="Vulnerable dependency: urllib3==1.24.1 (CVE-2019-11324)",
            message="CRLF injection vulnerability in urllib3.",
            severity="medium",
            description="CRLF injection vulnerability in urllib3.",
            file_path="requirements.txt",
            origin="dependency",
            validation_status="suspected",
        )

        mock_scanner = MagicMock(spec=PipAuditScanner)
        mock_scanner.scan.return_value = [mock_finding]

        app.dependency_overrides[get_pip_audit_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/dependencies")
            assert response.status_code == 200

            findings = response.json()
            assert len(findings) == 1
            f = findings[0]
            assert f["tool"] == "pip-audit"
            assert f["origin"] == "dependency"
            assert f["package_name"] == "urllib3"
            assert f["installed_version"] == "1.24.1"
            assert f["fixed_version"] == "1.24.2"
            assert f["vulnerability_id"] == "CVE-2019-11324"
            assert f["validation_status"] == "suspected"
            assert f["assessment_id"] == str(assessment_id)

            # Assessment status completed
            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "completed"

            # Check findings endpoint includes this dependency finding
            findings_res = client.get(f"/api/assessments/{assessment_id}/findings")
            assert findings_res.status_code == 200
            assert len(findings_res.json()) == 1
        finally:
            app.dependency_overrides.pop(get_pip_audit_scanner, None)

    def test_combined_source_and_dependency_findings(self, tmp_path: Path):
        """Assessment repository correctly stores and returns both source and dependency findings."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = uuid.UUID(assessment["assessment_id"])

        source_finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=assessment_id,
            tool="semgrep",
            rule_id="python.security.insecure-hash",
            title="insecure-hash",
            message="MD5 used",
            severity="high",
            file_path="app.py",
            line_start=5,
            line_end=5,
            origin="source",
            validation_status="suspected",
        )

        dep_finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=assessment_id,
            tool="pip-audit",
            package_name="flask",
            installed_version="0.12",
            fixed_version="1.0",
            vulnerability_id="CVE-2018-1000656",
            rule_id="CVE-2018-1000656",
            title="Vulnerable dependency: flask==0.12 (CVE-2018-1000656)",
            message="DoS in Flask",
            severity="high",
            file_path="requirements.txt",
            origin="dependency",
            validation_status="suspected",
        )

        from app.core.repository import finding_repository
        finding_repo = finding_repository
        finding_repo.add_findings(assessment_id, [source_finding, dep_finding])

        res = client.get(f"/api/assessments/{assessment_id}/findings")
        assert res.status_code == 200
        data = res.json()
        assert len(data) == 2

        tools = {item["tool"] for item in data}
        origins = {item["origin"] for item in data}
        assert tools == {"semgrep", "pip-audit"}
        assert origins == {"source", "dependency"}
