import json
from pathlib import Path
import subprocess
from unittest.mock import MagicMock, patch
import uuid

import pytest

from app.models.finding import FindingRecord

from app.scanners.pip_audit import (
    NoDependencyManifestError,
    PipAuditExecutionError,
    PipAuditNotFoundError,
    PipAuditScanner,
    PipAuditServiceUnavailableError,
    PipAuditTimeoutError,
    PythonEnvironment,
)
from app.core.repository import finding_semantic_key

SAMPLE_PIP_AUDIT_OUTPUT = {
    "dependencies": [
        {
            "name": "flask",
            "version": "0.12",
            "vulns": [
                {
                    "id": "PYSEC-2019-17",
                    "fix_versions": ["1.0"],
                    "aliases": ["CVE-2018-1000656", "GHSA-p552-9hr4-fc79"],
                    "description": "The Pallets Project Flask before 1.0 is affected by an unexpected JSON encoding Denial of Service vulnerability.",
                }
            ],
        },
        {
            "name": "urllib3",
            "version": "1.24.1",
            "vulns": [
                {
                    "id": "GHSA-5phf-pp7p-vc2r",
                    "fix_versions": ["1.24.2"],
                    "aliases": ["CVE-2019-11324"],
                    "description": "CRLF injection vulnerability in urllib3.",
                }
            ],
        },
        {
            "name": "requests",
            "version": "2.31.0",
            "vulns": [],
        },
    ]
}


class TestPipAuditScannerNormalization:
    def test_normalize_output_structure(self):
        """Verifies pip-audit JSON output is normalized into standard FindingRecord objects."""
        scanner = PipAuditScanner()
        assessment_id = uuid.uuid4()

        findings = scanner.normalize_output(
            SAMPLE_PIP_AUDIT_OUTPUT,
            assessment_id,
            manifest_path="requirements.txt",
        )

        assert len(findings) == 2

        f1 = findings[0]
        assert f1.assessment_id == assessment_id
        assert isinstance(f1.finding_id, uuid.UUID)
        assert f1.tool == "pip-audit"
        assert f1.package_name == "flask"
        assert f1.installed_version == "0.12"
        assert f1.fixed_version == "1.0"
        assert f1.vulnerability_id == "CVE-2018-1000656"
        assert f1.rule_id == "CVE-2018-1000656"
        assert "flask==0.12" in f1.title
        assert "Denial of Service" in f1.message
        assert f1.file_path == "requirements.txt"
        assert f1.origin == "dependency"
        assert f1.validation_status == "suspected"
        assert f1.description is not None
        assert "Denial of Service" in f1.description

        f2 = findings[1]
        assert f2.package_name == "urllib3"
        assert f2.installed_version == "1.24.1"
        assert f2.fixed_version == "1.24.2"
        assert f2.vulnerability_id == "CVE-2019-11324"
        assert f2.tool == "pip-audit"
        assert f2.origin == "dependency"
        assert f2.validation_status == "suspected"

    def test_normalize_empty_vulns(self):
        """Normalizing output with zero vulnerabilities returns an empty list."""
        scanner = PipAuditScanner()
        assessment_id = uuid.uuid4()
        findings = scanner.normalize_output(
            {"dependencies": [{"name": "safe-lib", "version": "1.0.0", "vulns": []}]},
            assessment_id,
        )
        assert findings == []


class TestPipAuditManifestDiscovery:
    def test_find_manifests_requirements_txt(self, tmp_path: Path):
        """Identifies requirements.txt in the source directory."""
        req = tmp_path / "requirements.txt"
        req.write_text("flask==0.12\n")

        scanner = PipAuditScanner()
        manifests = scanner.find_manifests(str(tmp_path))
        assert len(manifests) == 1
        assert manifests[0].name == "requirements.txt"

    def test_find_manifests_pyproject_toml(self, tmp_path: Path):
        """Identifies pyproject.toml in the source directory."""
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text("[project]\nname = 'test'\n")

        scanner = PipAuditScanner()
        manifests = scanner.find_manifests(str(tmp_path))
        assert len(manifests) == 1
        assert manifests[0].name == "pyproject.toml"

    def test_find_manifests_none_found(self, tmp_path: Path):
        """Returns empty list when no supported manifest is present."""
        scanner = PipAuditScanner()
        manifests = scanner.find_manifests(str(tmp_path))
        assert manifests == []


class TestPipAuditScannerExecution:
    def test_missing_manifest_raises_error(self, tmp_path: Path):
        """When no manifest is found, NoDependencyManifestError is raised."""
        scanner = PipAuditScanner()
        assessment_id = uuid.uuid4()

        with pytest.raises(NoDependencyManifestError) as exc_info:
            scanner.scan(str(tmp_path), assessment_id)

        assert "No supported Python dependency manifest found" in str(exc_info.value)

    def test_missing_executable_raises_not_found(self, tmp_path: Path):
        """When pip-audit is not on PATH, PipAuditNotFoundError is raised."""
        (tmp_path / "requirements.txt").write_text("flask==0.12\n")
        scanner = PipAuditScanner(executable="nonexistent_pip_audit_binary")
        assessment_id = uuid.uuid4()

        with pytest.raises(PipAuditNotFoundError) as exc_info:
            scanner.scan(str(tmp_path), assessment_id)

        assert "not installed or not found" in str(exc_info.value)

    def test_timeout_raises_timeout_error(self, tmp_path: Path):
        """When execution times out, PipAuditTimeoutError is raised."""
        (tmp_path / "requirements.txt").write_text("flask==0.12\n")
        scanner = PipAuditScanner(timeout=5)
        assessment_id = uuid.uuid4()

        with patch.object(scanner, "is_available", return_value=True):
            with patch.object(scanner, "get_resolved_executable", return_value="pip-audit"):
                with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["pip-audit"], timeout=5)):
                    with pytest.raises(PipAuditTimeoutError) as exc_info:
                        scanner.scan(str(tmp_path), assessment_id)

                    assert "timed out after 5 seconds" in str(exc_info.value)

    def test_network_service_unavailable_raises_error(self, tmp_path: Path):
        """When vulnerability database network access fails, PipAuditServiceUnavailableError is raised."""
        (tmp_path / "requirements.txt").write_text("flask==0.12\n")
        scanner = PipAuditScanner()
        assessment_id = uuid.uuid4()

        mock_process = MagicMock()
        mock_process.returncode = 1
        mock_process.stdout = ""
        mock_process.stderr = (
            "pip_audit._service: Failed to connect to OSV: ConnectionError "
            "(getaddrinfo failed) https://user:scanner-credential-marker@example.test"
        )

        with patch.object(scanner, "is_available", return_value=True):
            with patch.object(scanner, "get_resolved_executable", return_value="pip-audit"):
                with patch("subprocess.run", return_value=mock_process):
                    with pytest.raises(PipAuditServiceUnavailableError) as exc_info:
                        scanner.scan(str(tmp_path), assessment_id)

                    assert "Vulnerability database access is unavailable" in str(exc_info.value)
                    assert "scanner-credential-marker" not in str(exc_info.value)

    def test_execution_failure_raises_error(self, tmp_path: Path):
        """When pip-audit encounters a general process failure, PipAuditExecutionError is raised."""
        (tmp_path / "requirements.txt").write_text("flask==0.12\n")
        scanner = PipAuditScanner()
        assessment_id = uuid.uuid4()

        mock_process = MagicMock()
        mock_process.returncode = 2
        mock_process.stdout = ""
        mock_process.stderr = "Fatal error: scanner-credential-marker"

        with patch.object(scanner, "is_available", return_value=True):
            with patch.object(scanner, "get_resolved_executable", return_value="pip-audit"):
                with patch("subprocess.run", return_value=mock_process):
                    with pytest.raises(PipAuditExecutionError) as exc_info:
                        scanner.scan(str(tmp_path), assessment_id)

                    assert "failed (code 2)" in str(exc_info.value)
                    assert "scanner-credential-marker" not in str(exc_info.value)

    def test_successful_mocked_scan(self, tmp_path: Path):
        """When pip-audit finds vulnerabilities, findings are returned as FindingRecord objects."""
        (tmp_path / "requirements.txt").write_text("flask==0.12\n")
        scanner = PipAuditScanner()
        assessment_id = uuid.uuid4()

        mock_process = MagicMock()
        mock_process.returncode = 1  # pip-audit returns 1 when vulns exist
        mock_process.stdout = json.dumps(SAMPLE_PIP_AUDIT_OUTPUT)
        mock_process.stderr = ""

        with patch.object(scanner, "is_available", return_value=True):
            with patch.object(scanner, "get_resolved_executable", return_value="pip-audit"):
                with patch("subprocess.run", return_value=mock_process) as mock_run:
                    findings = scanner.scan(str(tmp_path), assessment_id)

                    assert len(findings) == 2
                    assert findings[0].package_name == "flask"
                    assert findings[0].origin == "dependency"
                    assert findings[0].tool == "pip-audit"
                    assert findings[1].package_name == "urllib3"

                    # Verify subprocess call safety: argument array, never shell=True
                    mock_run.assert_called_once()
                    args, kwargs = mock_run.call_args
                    assert isinstance(args[0], list)
                    assert "-r" in args[0]
                    assert "-f" in args[0]
                    assert kwargs.get("shell") is not True


class TestPipAuditScannerSafety:
    def test_read_only_manifest_remains_unmodified(self, tmp_path: Path):
        """Verifies that scanning dependency manifests does not modify, delete, or rewrite them."""
        manifest = tmp_path / "requirements.txt"
        original_content = "flask==0.12\nurllib3==1.24.1\n"
        manifest.write_text(original_content, encoding="utf-8")
        original_mtime = manifest.stat().st_mtime

        scanner = PipAuditScanner()
        mock_process = MagicMock()
        mock_process.returncode = 1
        mock_process.stdout = json.dumps(SAMPLE_PIP_AUDIT_OUTPUT)
        mock_process.stderr = ""

        with patch.object(scanner, "is_available", return_value=True):
            with patch.object(scanner, "get_resolved_executable", return_value="pip-audit"):
                with patch("subprocess.run", return_value=mock_process):
                    scanner.scan(str(tmp_path), uuid.uuid4())

        assert manifest.read_text(encoding="utf-8") == original_content
        assert manifest.stat().st_mtime == original_mtime


class TestProjectPythonEnvironmentDiscovery:
    def test_environment_discovery_never_executes_project_python(
        self, tmp_path: Path
    ):
        environment_dir = tmp_path / ".venv"
        bin_dir = environment_dir / "bin"
        site_packages = environment_dir / "lib" / "python3.12" / "site-packages"
        bin_dir.mkdir(parents=True)
        site_packages.mkdir(parents=True)
        (environment_dir / "pyvenv.cfg").write_text(
            "home = /usr/bin\n", encoding="utf-8"
        )
        project_python = bin_dir / "python"
        project_python.write_text(
            "#!/bin/sh\nexit 99\n",
            encoding="utf-8",
        )
        dist_info = site_packages / "example_package-1.0.dist-info"
        dist_info.mkdir()
        (dist_info / "METADATA").write_text(
            "Name: example-package\nVersion: 1.0\n",
            encoding="utf-8",
        )

        scanner = PipAuditScanner()
        with patch("subprocess.run") as project_process:
            environment = scanner.discover_python_environment(str(tmp_path))

        assert environment is not None
        packages = scanner._identify_environment_packages(environment, tmp_path)
        assert packages == [{"name": "example-package", "version": "1.0"}]
        project_process.assert_not_called()

    def test_discovers_windows_project_environment_without_vigil_python(
        self, tmp_path: Path
    ):
        environment_dir = tmp_path / "venv"
        scripts_dir = environment_dir / "Scripts"
        site_packages = environment_dir / "Lib" / "site-packages"
        scripts_dir.mkdir(parents=True)
        site_packages.mkdir(parents=True)
        (environment_dir / "pyvenv.cfg").write_text(
            "home = C:\\Python312\n", encoding="utf-8"
        )
        (scripts_dir / "python.exe").write_text("", encoding="utf-8")

        scanner = PipAuditScanner()
        process = MagicMock(
            returncode=0,
            stdout=json.dumps([str(site_packages)]),
            stderr="",
        )
        with patch("subprocess.run", return_value=process):
            environment = scanner.discover_python_environment(str(tmp_path))

        assert environment is not None
        assert environment.environment_path == "venv"
        assert environment.python_executable == "venv/Scripts/python.exe"
        assert str(site_packages) in environment.site_packages

    def test_discovers_posix_project_environment(self, tmp_path: Path):
        environment_dir = tmp_path / ".venv"
        bin_dir = environment_dir / "bin"
        site_packages = environment_dir / "lib" / "python3.12" / "site-packages"
        bin_dir.mkdir(parents=True)
        site_packages.mkdir(parents=True)
        (environment_dir / "pyvenv.cfg").write_text(
            "home = /usr/bin\n", encoding="utf-8"
        )
        (bin_dir / "python").write_text("", encoding="utf-8")

        scanner = PipAuditScanner()
        process = MagicMock(
            returncode=0,
            stdout=json.dumps([str(site_packages)]),
            stderr="",
        )
        with patch("subprocess.run", return_value=process):
            environment = scanner.discover_python_environment(str(tmp_path))

        assert environment is not None
        assert environment.environment_path == ".venv"
        assert environment.python_executable in (
            ".venv/bin/python",
            ".venv/bin/python3",
        )
        assert str(site_packages) in environment.site_packages

    def test_environment_audit_success_preserves_separate_summary(
        self, tmp_path: Path
    ):
        (tmp_path / "requirements.txt").write_text("flask==0.12\n")
        environment_dir = tmp_path / "venv"
        site_packages = environment_dir / "Lib" / "site-packages"
        site_packages.mkdir(parents=True)
        environment_dir.joinpath("pyvenv.cfg").write_text(
            "home = C:\\Python312\n", encoding="utf-8"
        )
        python_executable = environment_dir / "Scripts" / "python.exe"
        python_executable.parent.mkdir(parents=True)
        python_executable.write_text("", encoding="utf-8")

        environment_finding = FindingRecord(
            assessment_id=uuid.uuid4(),
            tool="pip-audit",
            rule_id="CVE-2026-0001",
            title="Vulnerable dependency: pip==24.2 (CVE-2026-0001)",
            message="Scanner advisory.",
            severity="medium",
            origin="dependency",
            validation_status="suspected",
            package_name="pip",
            installed_version="24.2",
            fixed_version="26.0",
            vulnerability_id="CVE-2026-0001",
            runtime_metadata={
                "ecosystem": "pypi",
                "evidence_source": "installed_environment",
                "evidence_source_detail": "venv",
            },
        )
        environment_finding.assessment_id = environment_finding.assessment_id
        scanner = PipAuditScanner()
        environment = PythonEnvironment(
            environment_path="venv",
            python_executable="venv/Scripts/python.exe",
            site_packages=(str(site_packages),),
        )
        with patch.object(scanner, "get_resolved_executable", return_value="pip-audit"):
            with patch.object(
                scanner, "discover_python_environment", return_value=environment
            ):
                with patch.object(
                    scanner, "_audit_manifest", return_value=[]
                ):
                    with patch.object(
                        scanner,
                        "_identify_environment_packages",
                        return_value=[{"name": "pip", "version": "24.2"}],
                    ):
                        with patch.object(
                            scanner,
                            "_audit_environment",
                            return_value=[environment_finding],
                        ):
                            findings = scanner.scan(
                                str(tmp_path),
                                environment_finding.assessment_id,
                            )

        summary = scanner.get_last_audit_summary()
        assert len(findings) == 1
        assert findings[0].runtime_metadata["evidence_source"] == (
            "installed_environment"
        )
        assert summary.environment_status == "completed"
        assert summary.environment_package_count == 1
        assert summary.manifest_status == "completed"

    def test_environment_audit_failure_is_unavailable_not_clean(
        self, tmp_path: Path
    ):
        (tmp_path / "requirements.txt").write_text("flask==0.12\n")
        scanner = PipAuditScanner()
        environment = PythonEnvironment(
            environment_path="venv",
            python_executable="venv/Scripts/python.exe",
            site_packages=("C:\\venv\\Lib\\site-packages",),
        )
        with patch.object(scanner, "get_resolved_executable", return_value="pip-audit"):
            with patch.object(
                scanner, "discover_python_environment", return_value=environment
            ):
                with patch.object(scanner, "_audit_manifest", return_value=[]):
                    with patch.object(
                        scanner,
                        "_identify_environment_packages",
                        side_effect=PipAuditExecutionError(
                            "The project Python environment could not be inspected."
                        ),
                    ):
                        findings = scanner.scan(str(tmp_path), uuid.uuid4())

        summary = scanner.get_last_audit_summary()
        assert findings == []
        assert summary.environment_status == "failed"
        assert "could not be inspected" in summary.environment_detail
        assert summary.manifest_status == "completed"


class TestDependencyFindingProvenance:
    def test_manifest_and_environment_findings_have_distinct_dedupe_keys(
        self,
    ):
        assessment_id = uuid.uuid4()
        manifest_finding = FindingRecord(
            assessment_id=assessment_id,
            tool="pip-audit",
            origin="dependency",
            title="Manifest pip advisory",
            message="Manifest result.",
            package_name="pip",
            installed_version="24.2",
            vulnerability_id="CVE-2026-1703",
            rule_id="PYSEC-2026-1796",
            file_path="requirements.txt",
            runtime_metadata={
                "ecosystem": "pypi",
                "evidence_source": "dependency_manifest",
                "evidence_source_detail": "requirements.txt",
            },
        )
        environment_finding = manifest_finding.model_copy(deep=True)
        environment_finding.finding_id = uuid.uuid4()
        environment_finding.title = "Environment pip advisory"
        environment_finding.file_path = None
        environment_finding.runtime_metadata = {
            "ecosystem": "pypi",
            "evidence_source": "installed_environment",
            "evidence_source_detail": "venv",
            "environment_python": "venv/Scripts/python.exe",
        }

        assert finding_semantic_key(manifest_finding) != finding_semantic_key(
            environment_finding
        )

    def test_environment_normalization_uses_environment_not_manifest_path(
        self,
    ):
        scanner = PipAuditScanner()
        findings = scanner.normalize_output(
            SAMPLE_PIP_AUDIT_OUTPUT,
            uuid.uuid4(),
            evidence_source="installed_environment",
            evidence_source_detail="venv",
            environment_python="venv/Scripts/python.exe",
        )

        assert findings
        assert all(finding.file_path == "venv" for finding in findings)
        assert all(
            finding.runtime_metadata["environment_python"]
            == "venv/Scripts/python.exe"
            for finding in findings
        )

    def test_normalization_records_advisory_applicability_without_validation(
        self,
    ):
        scanner = PipAuditScanner()
        assessment_id = uuid.uuid4()
        with patch.object(
            scanner,
            "_lookup_authoritative_advisory",
            return_value={
                "id": "PYSEC-2026-1796",
                "summary": "pip path traversal",
                "details": (
                    "This requires a malicious wheel archive. "
                    "Python 3.12 users can upgrade pip."
                ),
                "affected_ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "26.0"},
                        ],
                    }
                ],
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2026-1703",
                    "https://api.osv.dev/v1/vulns/PYSEC-2026-1796",
                ],
                "conditional_triggers": [
                    "This requires a malicious wheel archive"
                ],
                "environmental_mitigations": [
                    "Python 3.12 users can upgrade pip"
                ],
            },
        ):
            findings = scanner.normalize_output(
                SAMPLE_PIP_AUDIT_OUTPUT,
                assessment_id,
            )

        finding = findings[0]
        metadata = finding.runtime_metadata or {}
        assert metadata["evidence_source"] == "dependency_manifest"
        assert metadata["applicability_status"] == "version_match"
        assert metadata["exploitability_status"] == "not_confirmed"
        assert metadata["affected_version_ranges"][0]["events"] == [
            {"introduced": "0"},
            {"fixed": "26.0"},
        ]
        assert metadata["authoritative_references"]
