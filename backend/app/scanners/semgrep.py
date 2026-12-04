import json
from pathlib import Path
import shutil
import subprocess
from typing import Any, Dict, List, Optional
import uuid

from app.core.config import settings
from app.models.finding import FindingRecord

# Default directories and file patterns to exclude from static analysis
DEFAULT_EXCLUDES = [
    ".venv",
    "venv",
    "env",
    "ENV",
    "__pycache__",
    ".pytest_cache",
    ".git",
    "build",
    "dist",
    "*.egg-info",
    "node_modules",
]

SEVERITY_MAP: Dict[str, str] = {
    "CRITICAL": "critical",
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
}


class ScannerError(Exception):
    """Base exception for scanner operations."""

    pass


class SemgrepNotFoundError(ScannerError):
    """Raised when the Semgrep executable is not installed or not in PATH."""

    pass


class SemgrepTimeoutError(ScannerError):
    """Raised when Semgrep analysis exceeds the allowed execution timeout."""

    pass


class SemgrepExecutionError(ScannerError):
    """Raised when Semgrep encounters a runtime failure or fatal error."""

    pass


class SemgrepScanner:
    """Security scanner integration executing Semgrep CLI in read-only mode."""

    def __init__(
        self,
        executable: Optional[str] = None,
        timeout: Optional[int] = None,
        ruleset: Optional[str] = None,
        excludes: Optional[List[str]] = None,
    ) -> None:
        self.executable = executable or settings.semgrep_path
        self.timeout = timeout or settings.semgrep_timeout
        self.ruleset = ruleset or settings.semgrep_ruleset
        self.excludes = excludes if excludes is not None else list(DEFAULT_EXCLUDES)

    def get_resolved_executable(self) -> Optional[str]:
        """Resolves the executable path checking direct path, venv directory, or system PATH."""
        import sys

        # 1. Direct path check
        direct = Path(self.executable)
        if direct.is_file():
            return str(direct.resolve())

        # 2. Check next to Python interpreter (e.g. .venv/Scripts/semgrep)
        venv_bin = Path(sys.executable).parent / self.executable
        if venv_bin.is_file():
            return str(venv_bin.resolve())
        venv_bin_exe = Path(sys.executable).parent / f"{self.executable}.exe"
        if venv_bin_exe.is_file():
            return str(venv_bin_exe.resolve())

        # 3. Check system PATH
        return shutil.which(self.executable)

    def is_available(self) -> bool:
        """Checks whether the Semgrep CLI executable is accessible on the system."""
        return self.get_resolved_executable() is not None

    def scan(self, source_path: str, assessment_id: uuid.UUID) -> List[FindingRecord]:
        """Performs read-only static security analysis on the canonical source directory.

        Args:
            source_path: Path to the local directory to be analyzed.
            assessment_id: UUID of the assessment this scan belongs to.

        Returns:
            List of normalized FindingRecord items.

        Raises:
            SemgrepNotFoundError: If the CLI executable is missing.
            SemgrepTimeoutError: If execution exceeds the timeout limit.
            SemgrepExecutionError: If Semgrep encounters an unrecoverable error.
        """
        # Validate and canonicalize target directory
        canonical_dir = Path(source_path).resolve()
        if not canonical_dir.exists():
            raise ScannerError(f"Source directory does not exist: '{source_path}'")
        if not canonical_dir.is_dir():
            raise ScannerError(f"Source path is not a directory: '{source_path}'")

        # Verify executable availability
        resolved_exe = self.get_resolved_executable()
        if not resolved_exe:
            raise SemgrepNotFoundError(
                f"Semgrep CLI '{self.executable}' is not installed or not found in system PATH."
            )

        # Build command array (never shell=True)
        command: List[str] = [
            resolved_exe,
            "scan",
            "--json",
            "--config",
            self.ruleset,
            "--quiet",
        ]

        for exc in self.excludes:
            command.extend(["--exclude", exc])

        command.append(str(canonical_dir))

        try:
            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SemgrepTimeoutError(
                f"Semgrep scan timed out after {self.timeout} seconds."
            ) from exc
        except FileNotFoundError as exc:
            raise SemgrepNotFoundError(
                f"Semgrep CLI '{self.executable}' was not found."
            ) from exc

        # Semgrep returns exit code 0 when complete. Exit code 1 or 2 can indicate
        # findings found (if --error is set) or genuine syntax / rule errors.
        # Check if stdout contains valid JSON results.
        raw_output = process.stdout.strip()
        if not raw_output:
            if process.returncode != 0:
                raise SemgrepExecutionError(
                    f"Semgrep execution failed with exit code {process.returncode}."
                )
            return []

        try:
            data = json.loads(raw_output)
        except json.JSONDecodeError as exc:
            raise SemgrepExecutionError(
                "Failed to parse Semgrep JSON output."
            ) from exc

        return self.normalize_output(data, assessment_id)

    def normalize_output(
        self, data: Dict[str, Any], assessment_id: uuid.UUID
    ) -> List[FindingRecord]:
        """Normalizes Semgrep JSON output into structured FindingRecord objects.

        Args:
            data: Parsed Semgrep JSON response dictionary.
            assessment_id: ID of the parent assessment.

        Returns:
            List of normalized FindingRecord instances.
        """
        results = data.get("results", [])
        findings: List[FindingRecord] = []

        for item in results:
            check_id = item.get("check_id", "unknown-rule")
            extra = item.get("extra", {})
            metadata = extra.get("metadata", {})

            # Title extraction: short rule name or check_id
            title = check_id.split(".")[-1] if "." in check_id else check_id

            # Message extraction
            message = extra.get("message", "").strip() or "Security finding identified."

            # Severity normalization
            raw_severity = (extra.get("severity") or metadata.get("severity") or "WARNING").upper()
            normalized_severity = SEVERITY_MAP.get(raw_severity, raw_severity.lower())

            # File path and line numbers
            file_path = str(item.get("path", ""))
            start_pos = item.get("start", {})
            end_pos = item.get("end", {})
            line_start = start_pos.get("line", 1)
            line_end = end_pos.get("line", line_start)

            # Confidence extraction
            confidence = metadata.get("confidence")
            if isinstance(confidence, str):
                confidence = confidence.lower()

            finding = FindingRecord(
                finding_id=uuid.uuid4(),
                assessment_id=assessment_id,
                tool="semgrep",
                rule_id=check_id,
                title=title,
                message=message,
                severity=normalized_severity,
                file_path=file_path,
                line_start=line_start,
                line_end=line_end,
                confidence=confidence,
                origin="source",
                validation_status="suspected",
            )
            findings.append(finding)

        return findings
