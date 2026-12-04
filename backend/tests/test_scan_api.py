from pathlib import Path
from unittest.mock import MagicMock, patch
import uuid

from fastapi.testclient import TestClient

from app.api.assessments import get_semgrep_scanner
from app.main import app
from app.models.finding import FindingRecord
from app.scanners.semgrep import (
    SemgrepExecutionError,
    SemgrepNotFoundError,
    SemgrepScanner,
    SemgrepTimeoutError,
)

client = TestClient(app)


def _create_sample_assessment(tmp_path: Path) -> dict:
    """Helper to register an assessment for testing."""
    response = client.post(
        "/api/assessments",
        json={"source_path": str(tmp_path), "authorization_confirmed": False},
    )
    assert response.status_code == 201
    return response.json()


class TestScanSourceEndpoint:
    def test_scan_source_nonexistent_assessment(self):
        """Calling scan on an unknown assessment ID returns 404."""
        unknown_id = str(uuid.uuid4())
        response = client.post(f"/api/assessments/{unknown_id}/scan/source")
        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()

    def test_scan_source_missing_executable_returns_503(self, tmp_path: Path):
        """When Semgrep is not installed or missing, endpoint returns 503 Service Unavailable."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]

        mock_scanner = MagicMock(spec=SemgrepScanner)
        mock_scanner.scan.side_effect = SemgrepNotFoundError("Semgrep CLI is not installed or not in PATH.")

        app.dependency_overrides[get_semgrep_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/source")
            assert response.status_code == 503
            assert "Semgrep CLI is not installed" in response.json()["detail"]

            # Verify assessment status transitioned to failed
            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)

    def test_scan_source_timeout_returns_504(self, tmp_path: Path):
        """When scan times out, endpoint returns 504 Gateway Timeout."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]

        mock_scanner = MagicMock(spec=SemgrepScanner)
        mock_scanner.scan.side_effect = SemgrepTimeoutError("Semgrep scan timed out after 60 seconds.")

        app.dependency_overrides[get_semgrep_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/source")
            assert response.status_code == 504
            assert "timed out" in response.json()["detail"]

            # Assessment status is marked as failed
            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)

    def test_scan_source_execution_error_returns_500(self, tmp_path: Path):
        """When scan fails with a process error, endpoint returns 500."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]

        mock_scanner = MagicMock(spec=SemgrepScanner)
        mock_scanner.scan.side_effect = SemgrepExecutionError(
            "Fatal: scanner-credential-marker"
        )

        app.dependency_overrides[get_semgrep_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/source")
            assert response.status_code == 500
            assert response.json()["detail"] == "Source scanner execution failed."
            assert "scanner-credential-marker" not in response.text

            # Assessment status is marked as failed
            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)

    def test_unexpected_scanner_failure_marks_assessment_failed(self, tmp_path: Path):
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]
        mock_scanner = MagicMock(spec=SemgrepScanner)
        mock_scanner.scan.side_effect = RuntimeError("scanner-credential-marker")

        app.dependency_overrides[get_semgrep_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/source")
            assert response.status_code == 500
            assert response.json()["detail"] == "Source scanner failed unexpectedly."
            assert "scanner-credential-marker" not in response.text
            status_response = client.get(f"/api/assessments/{assessment_id}")
            assert status_response.json()["status"] == "failed"
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)

    def test_scan_source_success_returns_findings_and_updates_status(self, tmp_path: Path):
        """Successful scan returns normalized findings and transitions assessment to completed."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = uuid.UUID(assessment["assessment_id"])

        mock_finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=assessment_id,
            tool="semgrep",
            rule_id="python.security.insecure-hash",
            title="insecure-hash",
            message="Use of MD5 is insecure for cryptographic purposes.",
            severity="high",
            file_path="app/auth.py",
            line_start=10,
            line_end=10,
            confidence="high",
            origin="source",
            validation_status="suspected",
        )

        mock_scanner = MagicMock(spec=SemgrepScanner)
        mock_scanner.scan.return_value = [mock_finding]

        app.dependency_overrides[get_semgrep_scanner] = lambda: mock_scanner
        try:
            response = client.post(f"/api/assessments/{assessment_id}/scan/source")
            assert response.status_code == 200

            findings = response.json()
            assert len(findings) == 1
            f = findings[0]
            assert f["rule_id"] == "python.security.insecure-hash"
            assert f["tool"] == "semgrep"
            assert f["severity"] == "high"
            assert f["origin"] == "source"
            assert f["validation_status"] == "suspected"
            assert f["assessment_id"] == str(assessment_id)

            # Check assessment status is now completed
            status_res = client.get(f"/api/assessments/{assessment_id}")
            assert status_res.json()["status"] == "completed"

            # Check findings can be retrieved via GET /findings
            findings_res = client.get(f"/api/assessments/{assessment_id}/findings")
            assert findings_res.status_code == 200
            assert len(findings_res.json()) == 1
        finally:
            app.dependency_overrides.pop(get_semgrep_scanner, None)


class TestGetAssessmentFindingsEndpoint:
    def test_get_findings_nonexistent_assessment(self):
        """Retrieving findings for an unknown assessment returns 404."""
        unknown_id = str(uuid.uuid4())
        response = client.get(f"/api/assessments/{unknown_id}/findings")
        assert response.status_code == 404

    def test_get_findings_empty(self, tmp_path: Path):
        """Retrieving findings for an assessment with no scans returns empty list."""
        assessment = _create_sample_assessment(tmp_path)
        assessment_id = assessment["assessment_id"]

        response = client.get(f"/api/assessments/{assessment_id}/findings")
        assert response.status_code == 200
        assert response.json() == []
