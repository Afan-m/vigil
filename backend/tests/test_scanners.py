import json
from pathlib import Path
import subprocess
from unittest.mock import MagicMock, patch
import uuid

import pytest

from app.scanners.semgrep import (
    ScannerError,
    SemgrepExecutionError,
    SemgrepNotFoundError,
    SemgrepScanner,
    SemgrepTimeoutError,
)

SAMPLE_SEMGREP_OUTPUT = {
    "version": "1.0.0",
    "results": [
        {
            "check_id": "python.lang.security.deserialization.pickle.avoid-pickle",
            "path": "app/utils.py",
            "start": {"line": 15, "col": 5},
            "end": {"line": 15, "col": 25},
            "extra": {
                "message": "Avoid using `pickle` for untrusted data as it can lead to remote code execution.",
                "metadata": {
                    "cwe": ["CWE-502: Deserialization of Untrusted Data"],
                    "confidence": "HIGH",
                    "severity": "ERROR",
                },
                "severity": "ERROR",
            },
        },
        {
            "check_id": "python.flask.security.audit.hardcoded-config.hardcoded-secret-key",
            "path": "app/config.py",
            "start": {"line": 4, "col": 1},
            "end": {"line": 4, "col": 30},
            "extra": {
                "message": "Hardcoded secret key detected.",
                "metadata": {
                    "confidence": "MEDIUM",
                },
                "severity": "WARNING",
            },
        },
    ],
    "errors": [],
}


class TestSemgrepScannerNormalization:
    def test_normalize_output_structure(self):
        """Verifies Semgrep JSON output is normalized into standard FindingRecord objects."""
        scanner = SemgrepScanner()
        assessment_id = uuid.uuid4()

        findings = scanner.normalize_output(SAMPLE_SEMGREP_OUTPUT, assessment_id)

        assert len(findings) == 2

        f1 = findings[0]
        assert f1.assessment_id == assessment_id
        assert isinstance(f1.finding_id, uuid.UUID)
        assert f1.tool == "semgrep"
        assert f1.rule_id == "python.lang.security.deserialization.pickle.avoid-pickle"
        assert f1.title == "avoid-pickle"
        assert "Avoid using `pickle`" in f1.message
        assert f1.severity == "high"
        assert f1.file_path == "app/utils.py"
        assert f1.line_start == 15
        assert f1.line_end == 15
        assert f1.confidence == "high"
        assert f1.origin == "source"
        assert f1.validation_status == "suspected"

        f2 = findings[1]
        assert f2.assessment_id == assessment_id
        assert f2.rule_id == "python.flask.security.audit.hardcoded-config.hardcoded-secret-key"
        assert f2.title == "hardcoded-secret-key"
        assert f2.severity == "medium"
        assert f2.confidence == "medium"
        assert f2.origin == "source"
        assert f2.validation_status == "suspected"

    def test_normalize_empty_results(self):
        """Normalizing output with zero findings returns an empty list."""
        scanner = SemgrepScanner()
        assessment_id = uuid.uuid4()
        findings = scanner.normalize_output({"results": [], "errors": []}, assessment_id)
        assert findings == []


class TestSemgrepScannerExecution:
    def test_missing_executable_raises_not_found(self, tmp_path: Path):
        """When Semgrep binary is not on PATH, SemgrepNotFoundError is raised."""
        scanner = SemgrepScanner(executable="nonexistent_semgrep_cli_bin")
        assessment_id = uuid.uuid4()

        with pytest.raises(SemgrepNotFoundError) as exc_info:
            scanner.scan(str(tmp_path), assessment_id)

        assert "not installed or not found" in str(exc_info.value)

    def test_timeout_raises_timeout_error(self, tmp_path: Path):
        """When Semgrep execution exceeds timeout, SemgrepTimeoutError is raised."""
        scanner = SemgrepScanner(timeout=5)
        assessment_id = uuid.uuid4()

        with patch.object(scanner, "is_available", return_value=True):
            with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["semgrep"], timeout=5)):
                with pytest.raises(SemgrepTimeoutError) as exc_info:
                    scanner.scan(str(tmp_path), assessment_id)

                assert "timed out after 5 seconds" in str(exc_info.value)

    def test_execution_failure_raises_execution_error(self, tmp_path: Path):
        """When Semgrep process fails with a fatal error, SemgrepExecutionError is raised."""
        scanner = SemgrepScanner()
        assessment_id = uuid.uuid4()

        mock_process = MagicMock()
        mock_process.returncode = 2
        mock_process.stdout = ""
        mock_process.stderr = "Fatal: Invalid configuration file: scanner-credential-marker"

        with patch.object(scanner, "is_available", return_value=True):
            with patch("subprocess.run", return_value=mock_process):
                with pytest.raises(SemgrepExecutionError) as exc_info:
                    scanner.scan(str(tmp_path), assessment_id)

                assert "exit code 2" in str(exc_info.value)
                assert "scanner-credential-marker" not in str(exc_info.value)

    def test_invalid_json_raises_execution_error(self, tmp_path: Path):
        """When Semgrep outputs invalid JSON, SemgrepExecutionError is raised."""
        scanner = SemgrepScanner()
        assessment_id = uuid.uuid4()

        mock_process = MagicMock()
        mock_process.returncode = 0
        mock_process.stdout = "NOT JSON DATA"
        mock_process.stderr = ""

        with patch.object(scanner, "is_available", return_value=True):
            with patch("subprocess.run", return_value=mock_process):
                with pytest.raises(SemgrepExecutionError) as exc_info:
                    scanner.scan(str(tmp_path), assessment_id)

                assert "Failed to parse Semgrep JSON output" in str(exc_info.value)
                assert "NOT JSON DATA" not in str(exc_info.value)

    def test_successful_mocked_scan(self, tmp_path: Path):
        """When Semgrep runs successfully, findings are returned as FindingRecord objects."""
        scanner = SemgrepScanner()
        assessment_id = uuid.uuid4()

        mock_process = MagicMock()
        mock_process.returncode = 0
        mock_process.stdout = json.dumps(SAMPLE_SEMGREP_OUTPUT)
        mock_process.stderr = ""

        with patch.object(scanner, "is_available", return_value=True):
            with patch("subprocess.run", return_value=mock_process) as mock_run:
                findings = scanner.scan(str(tmp_path), assessment_id)

                assert len(findings) == 2
                # Verify subprocess.run was called safely with argument array, never shell=True
                mock_run.assert_called_once()
                args, kwargs = mock_run.call_args
                command_called = args[0]
                assert isinstance(command_called, list)
                assert "scan" in command_called
                assert "--json" in command_called
                assert kwargs.get("shell") is not True


class TestSemgrepScannerSafety:
    def test_nonexistent_directory_raises_scanner_error(self):
        """Target directory must exist."""
        scanner = SemgrepScanner()
        with pytest.raises(ScannerError) as exc_info:
            scanner.scan("C:/nonexistent_dir_path_xyz", uuid.uuid4())
        assert "does not exist" in str(exc_info.value)

    def test_file_instead_of_directory_raises_scanner_error(self, tmp_path: Path):
        """Target directory must not be a file."""
        file_path = tmp_path / "app.py"
        file_path.write_text("print('hello')")

        scanner = SemgrepScanner()
        with pytest.raises(ScannerError) as exc_info:
            scanner.scan(str(file_path), uuid.uuid4())
        assert "not a directory" in str(exc_info.value)

    def test_read_only_source_code_remains_unmodified(self, tmp_path: Path):
        """Validates that scanning does not modify, create, or delete source files."""
        src_file = tmp_path / "vulnerable.py"
        original_content = "import pickle\npickle.loads(user_input)\n"
        src_file.write_text(original_content, encoding="utf-8")

        original_mtime = src_file.stat().st_mtime

        scanner = SemgrepScanner()
        mock_process = MagicMock()
        mock_process.returncode = 0
        mock_process.stdout = json.dumps(SAMPLE_SEMGREP_OUTPUT)
        mock_process.stderr = ""

        with patch.object(scanner, "is_available", return_value=True):
            with patch("subprocess.run", return_value=mock_process):
                scanner.scan(str(tmp_path), uuid.uuid4())

        # Verify file content and state are untouched
        assert src_file.read_text(encoding="utf-8") == original_content
        assert src_file.stat().st_mtime == original_mtime
