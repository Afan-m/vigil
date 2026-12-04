import json
from pathlib import Path
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.request import urlopen
from urllib.error import URLError
import uuid

from app.core.config import settings
from app.models.finding import FindingRecord
from app.scanners.semgrep import ScannerError

SUPPORTED_MANIFEST_NAMES = [
    "requirements.txt",
    "requirements.in",
    "Pipfile.lock",
    "pyproject.toml",
]


@dataclass(frozen=True)
class PythonEnvironment:
    """A project-owned Python virtual environment discovered on local disk."""

    environment_path: str
    python_executable: str
    site_packages: tuple[str, ...]


@dataclass(frozen=True)
class DependencyAuditSummary:
    """Separate coverage for dependency manifests and an installed project environment."""

    manifest_status: str
    manifest_detail: str
    environment_status: str
    environment_detail: str
    manifest_finding_count: int = 0
    environment_finding_count: int = 0
    environment_package_count: int = 0


class PipAuditNotFoundError(ScannerError):
    """Raised when the pip-audit executable is not installed or not in PATH."""

    pass


class PipAuditTimeoutError(ScannerError):
    """Raised when pip-audit execution exceeds the allowed execution timeout."""

    pass


class NoDependencyManifestError(ScannerError):
    """Raised when no supported Python dependency manifest is found in the project."""

    pass


class PipAuditServiceUnavailableError(ScannerError):
    """Raised when the vulnerability advisory database (e.g. PyPI/OSV) is unreachable."""

    pass


class PipAuditExecutionError(ScannerError):
    """Raised when pip-audit encounters a runtime failure or returns invalid output."""

    pass


class PipAuditScanner:
    """Security scanner integration executing pip-audit CLI in read-only mode."""

    def __init__(
        self,
        executable: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> None:
        self.executable = executable or settings.pip_audit_path
        self.timeout = timeout or settings.pip_audit_timeout
        self._last_audit_summary = DependencyAuditSummary(
            manifest_status="not_assessed",
            manifest_detail="Dependency manifest audit has not run.",
            environment_status="not_assessed",
            environment_detail="Installed environment audit has not run.",
        )
        self._advisory_cache: Dict[str, Dict[str, Any]] = {}

    def get_resolved_executable(self) -> Optional[str]:
        """Resolves the executable path checking direct path, venv directory, or system PATH."""
        # 1. Direct path check
        direct = Path(self.executable)
        if direct.is_file():
            return str(direct.resolve())

        # 2. Check next to Python interpreter (e.g. .venv/Scripts/pip-audit)
        venv_bin = Path(sys.executable).parent / self.executable
        if venv_bin.is_file():
            return str(venv_bin.resolve())
        venv_bin_exe = Path(sys.executable).parent / f"{self.executable}.exe"
        if venv_bin_exe.is_file():
            return str(venv_bin_exe.resolve())

        # 3. Check system PATH
        return shutil.which(self.executable)

    def is_available(self) -> bool:
        """Checks whether the pip-audit CLI executable is accessible on the system."""
        return self.get_resolved_executable() is not None

    def get_last_audit_summary(self) -> DependencyAuditSummary:
        """Return separate manifest and environment coverage from the latest scan."""
        return self._last_audit_summary

    def discover_python_environment(
        self, source_path: str
    ) -> Optional[PythonEnvironment]:
        """Discover a project-owned virtual environment without executing it."""
        canonical_dir = Path(source_path).resolve()
        if not canonical_dir.exists() or not canonical_dir.is_dir():
            return None

        candidates: List[Path] = []
        for candidate in (
            canonical_dir,
            canonical_dir / "venv",
            canonical_dir / ".venv",
            canonical_dir / "env",
            canonical_dir / ".env",
        ):
            if (candidate / "pyvenv.cfg").is_file():
                candidates.append(candidate)
        if not candidates:
            for candidate in canonical_dir.iterdir():
                if candidate.is_dir() and (candidate / "pyvenv.cfg").is_file():
                    candidates.append(candidate)

        for environment_dir in candidates:
            python_executable: Optional[Path] = None
            windows_python = environment_dir / "Scripts" / "python.exe"
            posix_python = environment_dir / "bin" / "python"
            posix_python3 = environment_dir / "bin" / "python3"
            if windows_python.is_file():
                python_executable = windows_python
            elif posix_python.is_file():
                python_executable = posix_python
            elif posix_python3.is_file():
                python_executable = posix_python3

            if python_executable is None:
                continue

            site_packages: List[str] = []
            for package_dir in (
                environment_dir / "Lib" / "site-packages",
                environment_dir / "lib",
            ):
                if package_dir.name == "lib" and package_dir.is_dir():
                    site_packages.extend(
                        str(candidate)
                        for candidate in package_dir.glob("python*/site-packages")
                        if candidate.is_dir()
                    )
                elif package_dir.is_dir():
                    site_packages.append(str(package_dir))

            site_packages.extend(
                str(candidate)
                for candidate in (
                    environment_dir / "Lib" / "site-packages",
                    environment_dir / "lib" / "python3.12" / "site-packages",
                    environment_dir / "lib" / "python3.11" / "site-packages",
                    environment_dir / "lib" / "python3.10" / "site-packages",
                    environment_dir / "lib" / "python3.13" / "site-packages",
                    environment_dir / "lib" / "python3.14" / "site-packages",
                )
                if candidate.is_dir()
            )

            if not site_packages:
                continue

            try:
                relative_environment = str(
                    environment_dir.relative_to(canonical_dir)
                )
            except ValueError:
                relative_environment = str(environment_dir)
            relative_environment = relative_environment.replace("\\", "/")
            try:
                relative_python = str(
                    python_executable.relative_to(canonical_dir)
                )
            except ValueError:
                relative_python = str(python_executable)
            relative_python = relative_python.replace("\\", "/")
            return PythonEnvironment(
                environment_path=relative_environment,
                python_executable=relative_python,
                site_packages=tuple(dict.fromkeys(site_packages)),
            )
        return None

    def find_manifests(self, source_path: str) -> List[Path]:
        """Identifies supported Python dependency manifests in the target directory."""
        canonical_dir = Path(source_path).resolve()
        if not canonical_dir.exists() or not canonical_dir.is_dir():
            return []

        manifests: List[Path] = []
        # Check standard manifest filenames in root
        for name in SUPPORTED_MANIFEST_NAMES:
            candidate = canonical_dir / name
            if candidate.is_file():
                manifests.append(candidate)

        # Also search for any *requirements*.txt files in root
        if not manifests:
            for candidate in canonical_dir.glob("*requirements*.txt"):
                if candidate.is_file():
                    manifests.append(candidate)

        return manifests

    def scan(self, source_path: str, assessment_id: uuid.UUID) -> List[FindingRecord]:
        """Audit dependency manifests and, when discoverable, the project-owned environment.

        Args:
            source_path: Path to the local project directory.
            assessment_id: UUID of the assessment this scan belongs to.

        Returns:
            List of normalized FindingRecord items.

        Raises:
            ScannerError: If the source directory is invalid.
            NoDependencyManifestError: If no supported manifest is found.
            PipAuditNotFoundError: If the CLI executable is missing.
            PipAuditTimeoutError: If execution exceeds the timeout limit.
            PipAuditServiceUnavailableError: If the vulnerability database is unreachable.
            PipAuditExecutionError: If pip-audit encounters an unrecoverable error.
        """
        canonical_dir = Path(source_path).resolve()
        if not canonical_dir.exists():
            raise ScannerError(f"Source directory does not exist: '{source_path}'")
        if not canonical_dir.is_dir():
            raise ScannerError(f"Source path is not a directory: '{source_path}'")

        manifests = self.find_manifests(source_path)
        environment = self.discover_python_environment(source_path)
        if not manifests and environment is None:
            self._last_audit_summary = DependencyAuditSummary(
                manifest_status="not_applicable",
                manifest_detail="No supported Python dependency manifest was found.",
                environment_status="not_assessed",
                environment_detail=(
                    "No project-owned Python environment was discovered; "
                    "Vigil did not substitute its own interpreter."
                ),
            )
            raise NoDependencyManifestError(
                f"No supported Python dependency manifest found in source directory: '{source_path}'. "
                "Expected requirements.txt, pyproject.toml, or Pipfile.lock."
            )

        resolved_exe = self.get_resolved_executable()
        if not resolved_exe:
            unavailable_detail = (
                "pip-audit is unavailable; manifest and environment audits "
                "could not run."
            )
            self._last_audit_summary = DependencyAuditSummary(
                manifest_status="failed",
                manifest_detail=unavailable_detail,
                environment_status="failed",
                environment_detail=unavailable_detail,
            )
            raise PipAuditNotFoundError(
                f"pip-audit CLI '{self.executable}' is not installed or not found in system PATH."
            )

        all_findings: List[FindingRecord] = []
        manifest_errors: List[Exception] = []
        manifest_successes = 0
        manifest_findings: List[FindingRecord] = []
        for manifest in manifests:
            try:
                findings = self._audit_manifest(
                    resolved_exe,
                    manifest,
                    canonical_dir,
                    assessment_id,
                )
                manifest_successes += 1
                manifest_findings.extend(findings)
            except (PipAuditServiceUnavailableError, PipAuditExecutionError,
                    PipAuditTimeoutError) as exc:
                manifest_errors.append(exc)

        all_findings.extend(manifest_findings)
        if manifests and manifest_errors and manifest_successes == 0:
            self._last_audit_summary = DependencyAuditSummary(
                manifest_status="failed",
                manifest_detail=str(manifest_errors[0]),
                environment_status="not_assessed",
                environment_detail="Manifest failure prevented separate environment audit.",
            )
            raise manifest_errors[0]
        if not manifests:
            manifest_status = "not_applicable"
            manifest_detail = "No supported Python dependency manifest was found."
        elif manifest_errors:
            manifest_status = "partial" if manifest_successes else "failed"
            manifest_detail = (
                f"{manifest_successes} manifest audit(s) completed; "
                f"{len(manifest_errors)} failed."
            )
        else:
            manifest_status = "completed"
            manifest_detail = (
                f"Completed; {len(manifest_findings)} dependency finding(s) "
                f"persisted from manifests."
            )

        environment_status = "not_assessed"
        environment_detail = (
            "No project-owned Python environment was discovered; "
            "Vigil did not substitute its own interpreter."
        )
        environment_findings: List[FindingRecord] = []
        environment_package_count = 0
        if environment is not None:
            try:
                environment_packages = self._identify_environment_packages(
                    environment,
                    canonical_dir,
                )
                environment_package_count = len(environment_packages)
                environment_findings = self._audit_environment(
                    resolved_exe,
                    environment,
                    canonical_dir,
                    assessment_id,
                )
                all_findings.extend(environment_findings)
                environment_status = "completed"
                environment_detail = (
                    f"Completed; identified {environment_package_count} installed "
                    f"package(s); {len(environment_findings)} advisory finding(s) "
                    f"persisted from {environment.environment_path}."
                )
            except (PipAuditServiceUnavailableError, PipAuditExecutionError,
                    PipAuditTimeoutError, PipAuditNotFoundError) as exc:
                environment_status = "failed"
                environment_detail = str(exc)
            except (OSError, subprocess.TimeoutExpired):
                environment_status = "failed"
                environment_detail = (
                    f"The project Python environment {environment.environment_path} "
                    "could not be inspected."
                )

        self._last_audit_summary = DependencyAuditSummary(
            manifest_status=manifest_status,
            manifest_detail=manifest_detail,
            environment_status=environment_status,
            environment_detail=environment_detail,
            manifest_finding_count=len(manifest_findings),
            environment_finding_count=len(environment_findings),
            environment_package_count=environment_package_count,
        )

        return all_findings

    def _identify_environment_packages(
        self,
        environment: PythonEnvironment,
        source_dir: Path,
    ) -> List[Dict[str, str]]:
        """Read static dist-info/egg-info metadata without starting project Python."""
        packages: Dict[str, str] = {}
        for site_packages_text in environment.site_packages:
            site_packages = Path(site_packages_text)
            if not site_packages.is_absolute():
                site_packages = source_dir / site_packages_text
            if not site_packages.is_dir():
                continue
            for metadata_dir in site_packages.iterdir():
                if not metadata_dir.is_dir():
                    continue
                name = ""
                version = ""
                if metadata_dir.suffix.casefold() == ".dist-info":
                    metadata_file = metadata_dir / "METADATA"
                elif metadata_dir.suffix.casefold() == ".egg-info":
                    metadata_file = metadata_dir / "PKG-INFO"
                else:
                    continue
                if not metadata_file.is_file():
                    continue
                try:
                    for line in metadata_file.read_text(
                        encoding="utf-8", errors="replace"
                    ).splitlines():
                        if line.startswith("Name: "):
                            name = line[6:].strip()
                        elif line.startswith("Version: "):
                            version = line[9:].strip()
                        if name and version:
                            break
                except OSError:
                    continue
                if name and version:
                    packages[name.casefold()] = version
        return [
            {"name": name, "version": version}
            for name, version in sorted(
                (
                    (name, version)
                    for name, version in (
                        (next((n for n in packages if n == key), key), version)
                        for key, version in packages.items()
                    )
                ),
                key=lambda item: item[0],
            )
        ]

    def _audit_environment(
        self,
        resolved_exe: str,
        environment: PythonEnvironment,
        source_dir: Path,
        assessment_id: uuid.UUID,
    ) -> List[FindingRecord]:
        """Run pip-audit against the project environment's site-packages only."""
        command: List[str] = [
            resolved_exe,
            "-f",
            "json",
        ]
        for site_packages in environment.site_packages:
            command.extend(["--path", site_packages])

        try:
            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                cwd=str(source_dir),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise PipAuditTimeoutError(
                f"pip-audit timed out while auditing {environment.environment_path}."
            ) from exc
        except FileNotFoundError as exc:
            raise PipAuditNotFoundError(
                f"pip-audit CLI '{self.executable}' was not found."
            ) from exc

        raw_output = process.stdout.strip()
        stderr_msg = process.stderr.strip()
        network_indicators = [
            "connectionerror",
            "failed to connect",
            "getaddrinfo failed",
            "readtimeouterror",
            "networkerror",
            "unreachable",
            "http error",
        ]
        if any(ind in stderr_msg.lower() for ind in network_indicators):
            raise PipAuditServiceUnavailableError(
                "Vulnerability database access is unavailable."
            )
        if not raw_output:
            if process.returncode != 0:
                raise PipAuditExecutionError(
                    f"pip-audit environment audit failed (code {process.returncode})."
                )
            return []
        try:
            data = json.loads(raw_output)
        except json.JSONDecodeError as exc:
            raise PipAuditExecutionError(
                "Failed to parse installed-environment pip-audit JSON."
            ) from exc
        return self.normalize_output(
            data,
            assessment_id,
            evidence_source="installed_environment",
            evidence_source_detail=environment.environment_path,
            environment_python=environment.python_executable,
        )

    def _audit_manifest(
        self,
        resolved_exe: str,
        manifest_path: Path,
        source_dir: Path,
        assessment_id: uuid.UUID,
    ) -> List[FindingRecord]:
        """Executes pip-audit on a specific manifest file."""
        command: List[str] = [
            resolved_exe,
            "-r",
            str(manifest_path),
            "-f",
            "json",
        ]

        try:
            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                cwd=str(source_dir),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise PipAuditTimeoutError(
                f"pip-audit scan timed out after {self.timeout} seconds on manifest '{manifest_path.name}'."
            ) from exc
        except FileNotFoundError as exc:
            raise PipAuditNotFoundError(
                f"pip-audit CLI '{self.executable}' was not found."
            ) from exc

        raw_output = process.stdout.strip()
        stderr_msg = process.stderr.strip()

        # Check for network / vulnerability service connection failures
        network_indicators = [
            "connectionerror",
            "failed to connect",
            "getaddrinfo failed",
            "readtimeouterror",
            "networkerror",
            "unreachable",
            "http error",
        ]
        if any(ind in stderr_msg.lower() for ind in network_indicators):
            raise PipAuditServiceUnavailableError(
                "Vulnerability database access is unavailable."
            )

        # pip-audit returns code 0 (no vulns) or code 1 (vulns found) with valid JSON in stdout
        if not raw_output:
            if process.returncode != 0:
                raise PipAuditExecutionError(
                    f"pip-audit execution failed (code {process.returncode})."
                )
            return []

        try:
            data = json.loads(raw_output)
        except json.JSONDecodeError as exc:
            raise PipAuditExecutionError(
                "Failed to parse pip-audit JSON output."
            ) from exc

        rel_manifest_path = str(manifest_path.relative_to(source_dir)) if manifest_path.is_relative_to(source_dir) else str(manifest_path)
        return self.normalize_output(data, assessment_id, manifest_path=rel_manifest_path)

    def _lookup_authoritative_advisory(
        self,
        *,
        vuln_id: str,
        aliases: List[str],
        package_name: str,
    ) -> Dict[str, Any]:
        """Enrich a scanner record from OSV without making scanner data validated."""
        candidate_ids = [vuln_id] + [
            alias for alias in aliases if alias.startswith(("GHSA-", "CVE-", "PYSEC-"))
        ]
        for advisory_id in dict.fromkeys(candidate_ids):
            if advisory_id in self._advisory_cache:
                return self._advisory_cache[advisory_id]
            try:
                with urlopen(
                    f"https://api.osv.dev/v1/vulns/{advisory_id}",
                    timeout=3,
                ) as response:
                    payload = json.loads(response.read().decode("utf-8"))
            except (URLError, OSError, TimeoutError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict):
                continue

            affected_ranges: List[Dict[str, Any]] = []
            for affected in payload.get("affected", []):
                if not isinstance(affected, dict):
                    continue
                package = affected.get("package", {})
                if (
                    isinstance(package, dict)
                    and str(package.get("name", "")).strip().casefold()
                    != str(package_name).strip().casefold()
                ):
                    continue
                for advisory_range in affected.get("ranges", []):
                    if not isinstance(advisory_range, dict):
                        continue
                    events = advisory_range.get("events", [])
                    if isinstance(events, list):
                        affected_ranges.append(
                            {
                                "type": str(advisory_range.get("type", "")),
                                "events": [
                                    event for event in events
                                    if isinstance(event, dict)
                                ],
                            }
                        )

            references: List[str] = []
            for reference in payload.get("references", []):
                if isinstance(reference, dict):
                    url = reference.get("url")
                    if isinstance(url, str):
                        references.append(url)

            details = payload.get("details")
            summary = payload.get("summary")
            conditional_triggers: List[str] = []
            environmental_mitigations: List[str] = []
            if isinstance(details, str):
                sentences = [
                    sentence.strip()
                    for sentence in details.replace("\n", " ").split(".")
                    if sentence.strip()
                ]
                for sentence in sentences:
                    lowered = sentence.casefold()
                    if any(
                        marker in lowered
                        for marker in (
                            "requires ",
                            "requires:",
                            "malicious ",
                            "only",
                            "if ",
                            "when ",
                        )
                    ):
                        conditional_triggers.append(sentence)
                    if any(
                        marker in lowered
                        for marker in ("mitigation", "upgrade", "patched")
                    ):
                        environmental_mitigations.append(sentence)

            enriched = {
                "id": payload.get("id"),
                "summary": summary if isinstance(summary, str) else None,
                "details": details if isinstance(details, str) else None,
                "affected_ranges": affected_ranges,
                "references": references,
                "conditional_triggers": conditional_triggers,
                "environmental_mitigations": environmental_mitigations,
            }
            self._advisory_cache[advisory_id] = enriched
            return enriched

        fallback_references = [
            f"https://api.osv.dev/v1/vulns/{vuln_id}",
        ]
        for alias in aliases:
            if alias.startswith("CVE-"):
                fallback_references.append(
                    f"https://nvd.nist.gov/vuln/detail/{alias}"
                )
            elif alias.startswith("GHSA-"):
                fallback_references.append(
                    f"https://github.com/advisories/{alias}"
                )
        return {
            "id": vuln_id,
            "summary": None,
            "details": None,
            "affected_ranges": [],
            "references": fallback_references,
            "conditional_triggers": [],
            "environmental_mitigations": [],
        }

    def normalize_output(
        self,
        data: Any,
        assessment_id: uuid.UUID,
        manifest_path: Optional[str] = None,
        evidence_source: str = "dependency_manifest",
        evidence_source_detail: Optional[str] = None,
        environment_python: Optional[str] = None,
    ) -> List[FindingRecord]:
        """Normalizes pip-audit JSON output into structured FindingRecord instances.

        Args:
            data: Parsed pip-audit JSON (dictionary or list of dependencies).
            assessment_id: ID of the parent assessment.
            manifest_path: Optional relative path of the scanned manifest file.

        Returns:
            List of normalized FindingRecord instances.
        """
        dependencies: List[Dict[str, Any]] = []
        if isinstance(data, dict):
            dependencies = data.get("dependencies", [])
        elif isinstance(data, list):
            dependencies = data

        findings: List[FindingRecord] = []

        for dep in dependencies:
            package_name = dep.get("name", "unknown")
            installed_version = dep.get("version", "unknown")
            vulns = dep.get("vulns", [])
            provenance_path = (
                evidence_source_detail
                if evidence_source == "installed_environment"
                else manifest_path or "requirements.txt"
            )

            for vuln in vulns:
                vuln_id = vuln.get("id") or "UNKNOWN-VULN"
                # Check aliases for a CVE ID if available
                aliases = vuln.get("aliases", [])
                cve_alias = next((a for a in aliases if a.startswith("CVE-")), None)
                display_vuln_id = cve_alias or vuln_id

                fix_versions = vuln.get("fix_versions", [])
                fixed_version = ", ".join(fix_versions) if fix_versions else None

                description = (
                    vuln.get("description", "").strip()
                    or f"Known vulnerability {display_vuln_id} affects {package_name} {installed_version}."
                )

                advisory = self._lookup_authoritative_advisory(
                    vuln_id=vuln_id,
                    aliases=aliases,
                    package_name=package_name,
                )
                affected_ranges = advisory.get("affected_ranges", [])
                advisory_summary = advisory.get("summary")
                advisory_details = advisory.get("details") or description
                advisory_references = advisory.get("references", [])
                osv_id = advisory.get("id")
                conditional_triggers = advisory.get("conditional_triggers", [])
                environmental_mitigations = advisory.get(
                    "environmental_mitigations", []
                )

                # Severity extraction if available
                severity = vuln.get("severity") or vuln.get("database_specific", {}).get("severity")
                if not severity:
                    severity = "high" if "RCE" in description or "Remote Code" in description else "medium"
                else:
                    severity = str(severity).lower()

                title = f"Vulnerable dependency: {package_name}=={installed_version} ({display_vuln_id})"

                finding = FindingRecord(
                    finding_id=uuid.uuid4(),
                    assessment_id=assessment_id,
                    tool="pip-audit",
                    rule_id=display_vuln_id,
                    title=title,
                    message=description,
                    severity=severity,
                    file_path=provenance_path,
                    line_start=None,
                    line_end=None,
                    origin="dependency",
                    validation_status="suspected",
                    package_name=package_name,
                    installed_version=installed_version,
                    fixed_version=fixed_version,
                    vulnerability_id=display_vuln_id,
                    description=description,
                    runtime_metadata={
                        "ecosystem": "pypi",
                        "evidence_source": evidence_source,
                        "evidence_source_detail": (
                            evidence_source_detail
                            or manifest_path
                            or "requirements.txt"
                        ),
                        "environment_python": environment_python,
                        "advisory_id": vuln_id,
                        "advisory_aliases": aliases,
                        "affected_version_ranges": affected_ranges,
                        "fixed_versions": fix_versions,
                        "applicability_status": "version_match",
                        "exploitability_status": "not_confirmed",
                        "authoritative_advisory_id": osv_id,
                        "authoritative_references": advisory_references,
                        "advisory_summary": advisory_summary,
                        "conditional_triggers": conditional_triggers,
                        "environmental_mitigations": environmental_mitigations,
                    },
                )
                findings.append(finding)

        return findings
