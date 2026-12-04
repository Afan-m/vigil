"""HTTP client for communication with the Vigil FastAPI backend."""

from __future__ import annotations

import os
import ipaddress
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

import httpx


class BackendConfigurationError(Exception):
    """Raised when the desktop backend configuration is incomplete."""


class BackendAuthenticationError(Exception):
    """Raised when the backend rejects the configured API key."""


class BackendUnavailableError(Exception):
    """Raised when the backend cannot be reached or a request times out."""


class BackendHTTPError(Exception):
    """Raised when the backend returns an unexpected HTTP response."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class ConnectionState(str, Enum):
    CHECKING = "checking"
    READY = "connected_ready"
    REACHABLE_NOT_READY = "reachable_not_ready"
    UNAVAILABLE = "backend_unavailable"
    AUTH_ERROR = "authentication_configuration_error"
    CONFIG_ERROR = "configuration_error"


@dataclass(frozen=True)
class AssessmentSummary:
    assessment_id: str
    source_path: str
    target_url: Optional[str]
    authorization_confirmed: bool
    status: str
    created_at: str
    local_target_authorized: bool = False


@dataclass(frozen=True)
class ConnectionStatus:
    state: ConnectionState
    detail: str


@dataclass(frozen=True)
class BackendHealthSummary:
    status: str
    application: str
    version: str


@dataclass(frozen=True)
class PlanSummary:
    plan_id: str
    assessment_id: str
    target_url: str
    allowed_origin: str
    allowed_host: str
    allowed_port: int
    excluded_paths: tuple[str, ...]
    allowed_categories: tuple[str, ...]
    status: str
    max_requests_per_second: int
    max_crawl_depth: int
    authorization_confirmed: bool
    local_target_authorized: bool = False


@dataclass(frozen=True)
class FindingSummary:
    finding_id: str
    assessment_id: str
    tool: str
    rule_id: Optional[str]
    title: str
    message: str
    severity: Optional[str]
    file_path: Optional[str]
    line_start: Optional[int]
    line_end: Optional[int]
    confidence: Optional[str]
    origin: str
    validation_status: str
    package_name: Optional[str]
    installed_version: Optional[str]
    fixed_version: Optional[str]
    vulnerability_id: Optional[str]
    description: Optional[str]
    runtime_metadata: Optional[dict[str, Any]]
    created_at: str


@dataclass(frozen=True)
class CorrelationSummary:
    correlation_id: str
    assessment_id: str
    source_finding_id: str
    runtime_finding_id: str
    correlation_type: str
    confidence: str
    rationale: str
    evidence: tuple[dict[str, Any], ...]
    provenance_status: str
    current_plan_id: Optional[str]
    plan_id: Optional[str]
    analysis_report_id: Optional[str]
    reconnaissance_report_id: Optional[str]
    algorithm_id: Optional[str]
    algorithm_version: Optional[str]
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class AssessmentReportSummary:
    report_id: str
    assessment_id: str
    schema_version: str
    generated_at: str
    snapshot_started_at: str
    snapshot_consistency: str
    verdict: str
    verdict_rationale: str
    counts: dict[str, Any]
    coverage: tuple[dict[str, Any], ...]
    limitations: tuple[str, ...]
    findings: tuple[dict[str, Any], ...]
    assessment: dict[str, Any]
    source_records: dict[str, Any]


@dataclass(frozen=True)
class ExecutionStageSummary:
    status: str
    started_at: Optional[str]
    completed_at: Optional[str]
    detail: Optional[str]
    result_id: Optional[str]
    attempts: int
    errors: tuple[str, ...]


@dataclass(frozen=True)
class ExecutionSummary:
    assessment_id: str
    status: str
    run_id: str
    started_at: str
    completed_at: Optional[str]
    recovery_count: int
    recovery_decision: Optional[str]
    stages: dict[str, ExecutionStageSummary]


_EXECUTION_STATUSES = {
    "running",
    "completed",
    "partial",
    "failed",
    "interrupted",
}
_EXECUTION_STAGE_STATUSES = {
    "pending",
    "running",
    "partial",
    "completed",
    "failed",
    "skipped",
    "not_assessed",
}


def backend_base_url() -> str:
    return os.environ.get("VIGIL_BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")


def configured_api_key() -> Optional[str]:
    return os.environ.get("VIGIL_API_KEY") or os.environ.get("VIGIL_DESKTOP_API_KEY")


def validate_backend_url(raw_url: str) -> str:
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise BackendConfigurationError(
            "The backend base URL must be configured."
        )
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise BackendConfigurationError(
            "The backend base URL must use HTTP or HTTPS."
        )
    if not parsed.netloc or parsed.username or parsed.password:
        raise BackendConfigurationError(
            "The backend base URL is malformed or contains credentials."
        )
    if parsed.query or parsed.fragment:
        raise BackendConfigurationError(
            "The backend base URL must not contain a query or fragment."
        )
    if parsed.port is None:
        port = 80 if parsed.scheme.lower() == "http" else 443
    else:
        port = parsed.port
    if port < 1 or port > 65535:
        raise BackendConfigurationError(
            "The backend base URL contains an invalid port."
        )
    hostname = (parsed.hostname or "").lower().strip("[]")
    if not hostname:
        raise BackendConfigurationError(
            "The backend base URL is missing a hostname."
        )
    is_loopback = hostname in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme.lower() == "http" and not is_loopback:
        raise BackendConfigurationError(
            "Plain HTTP is only permitted for loopback backend URLs."
        )
    if parsed.scheme.lower() == "http":
        try:
            ipaddress.ip_address(hostname)
            if not ipaddress.ip_address(hostname).is_loopback:
                raise BackendConfigurationError(
                    "Plain HTTP is only permitted for loopback backend URLs."
                )
        except ValueError:
            if hostname not in ("localhost",):
                raise BackendConfigurationError(
                    "Plain HTTP is only permitted for loopback backend URLs."
                )
    return parsed.geturl().rstrip("/")


class VigilAPIClient:
    """Small authenticated HTTP client with no database or secret storage."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout_seconds: float = 5.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        raw_base_url = base_url or backend_base_url()
        try:
            self.base_url = validate_backend_url(raw_base_url)
        except BackendConfigurationError:
            parsed = urlsplit((raw_base_url or "").strip())
            if (
                parsed.scheme.lower() in ("http", "https")
                and parsed.hostname
                and (parsed.username or parsed.password or parsed.query or parsed.fragment)
            ):
                netloc = parsed.hostname
                if ":" in netloc and not netloc.startswith("["):
                    netloc = f"[{netloc}]"
                if parsed.port is not None:
                    netloc = f"{netloc}:{parsed.port}"
                safe_url = urlunsplit(
                    (parsed.scheme.lower(), netloc, parsed.path or "", "", "")
                )
                self.base_url = validate_backend_url(safe_url)
            else:
                raise
        self.timeout_seconds = timeout_seconds
        self.api_key = api_key if api_key is not None else configured_api_key()
        client_kwargs: dict[str, Any] = {
            "base_url": self.base_url,
            "timeout": httpx.Timeout(timeout_seconds),
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        self._client = httpx.Client(**client_kwargs)

    def close(self) -> None:
        self._client.close()

    def _require_api_key(self) -> str:
        if not self.api_key:
            raise BackendConfigurationError(
                "VIGIL_API_KEY is not configured. Protected API requests require a bearer key."
            )
        if len(self.api_key) < 32:
            raise BackendConfigurationError(
                "VIGIL_API_KEY must contain at least 32 characters."
            )
        return self.api_key

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._require_api_key()}"}

    def _request(
        self,
        method: str,
        path: str,
        *,
        authenticated: bool = False,
        json: Optional[dict[str, Any]] = None,
        params: Optional[dict[str, Any]] = None,
        timeout_seconds: Optional[float] = None,
    ) -> httpx.Response:
        headers = self._auth_headers() if authenticated else None
        request_options: dict[str, Any] = {
            "headers": headers,
            "json": json,
            "params": params,
        }
        if timeout_seconds is not None:
            request_options["timeout"] = timeout_seconds
        try:
            return self._client.request(
                method,
                path,
                **request_options,
            )
        except httpx.TimeoutException as exc:
            raise BackendUnavailableError(
                "The backend request timed out."
            ) from exc
        except httpx.HTTPError as exc:
            raise BackendUnavailableError(
                "The backend could not be reached."
            ) from exc

    def _raise_http(self, response: httpx.Response) -> None:
        if response.status_code in (401, 403):
            raise BackendAuthenticationError(
                "The backend rejected the configured API key."
            )
        try:
            payload = response.json()
            detail = payload.get("detail") if isinstance(payload, dict) else None
        except ValueError:
            detail = None
        raise BackendHTTPError(
            response.status_code,
            str(detail or "The backend returned an unexpected HTTP error."),
        )

    def get_health(self) -> BackendHealthSummary:
        response = self._request("GET", "/health")
        if response.status_code != 200:
            self._raise_http(response)
        payload = response.json()
        if not isinstance(payload, dict):
            raise BackendHTTPError(
                200,
                "The backend returned an invalid health response.",
            )
        return BackendHealthSummary(
            status=str(payload.get("status", "unavailable")),
            application=str(payload.get("application", "Vigil")),
            version=str(payload.get("version", "unknown")),
        )

    def get_readiness(self) -> dict[str, Any]:
        response = self._request("GET", "/ready")
        if response.status_code == 503:
            payload = response.json()
            detail = (
                payload.get("detail")
                if isinstance(payload, dict)
                else None
            )
            raise BackendHTTPError(
                503,
                str(detail or "The backend is reachable but not ready."),
            )
        if response.status_code != 200:
            self._raise_http(response)
        payload = response.json()
        if not isinstance(payload, dict):
            raise BackendHTTPError(
                200,
                "The backend returned an invalid readiness response.",
            )
        return payload

    def check_connection(self) -> ConnectionStatus:
        try:
            self._require_api_key()
        except BackendConfigurationError as exc:
            return ConnectionStatus(ConnectionState.CONFIG_ERROR, str(exc))

        try:
            health = self._request("GET", "/health")
        except BackendConfigurationError as exc:
            return ConnectionStatus(ConnectionState.CONFIG_ERROR, str(exc))
        except BackendUnavailableError as exc:
            return ConnectionStatus(ConnectionState.UNAVAILABLE, str(exc))

        if health.status_code != 200:
            self._raise_http(health)
        if not isinstance(health.json(), dict):
            return ConnectionStatus(
                ConnectionState.UNAVAILABLE,
                "The backend returned an invalid health response.",
            )

        try:
            ready = self._request("GET", "/ready")
        except BackendUnavailableError as exc:
            return ConnectionStatus(ConnectionState.UNAVAILABLE, str(exc))
        if ready.status_code == 503:
            return ConnectionStatus(
                ConnectionState.REACHABLE_NOT_READY,
                "The backend is reachable but not ready.",
            )
        if ready.status_code != 200:
            self._raise_http(ready)
        if not isinstance(ready.json(), dict) or ready.json().get("status") != "ready":
            return ConnectionStatus(
                ConnectionState.REACHABLE_NOT_READY,
                "The backend readiness response was incomplete.",
            )

        try:
            self.list_assessments()
        except BackendAuthenticationError as exc:
            return ConnectionStatus(ConnectionState.AUTH_ERROR, str(exc))
        except BackendConfigurationError as exc:
            return ConnectionStatus(ConnectionState.CONFIG_ERROR, str(exc))
        except BackendUnavailableError as exc:
            return ConnectionStatus(ConnectionState.UNAVAILABLE, str(exc))
        except BackendHTTPError as exc:
            return ConnectionStatus(ConnectionState.REACHABLE_NOT_READY, exc.detail)
        return ConnectionStatus(
            ConnectionState.READY,
            "Connected and ready.",
        )

    def list_assessments(self) -> list[AssessmentSummary]:
        response = self._request("GET", "/api/assessments", authenticated=True)
        if response.status_code != 200:
            self._raise_http(response)
        payload = response.json()
        if not isinstance(payload, list):
            raise BackendHTTPError(
                200,
                "The assessments response was not a list.",
            )

        assessments: list[AssessmentSummary] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            assessments.append(
                AssessmentSummary(
                    assessment_id=str(item.get("assessment_id", "")),
                    source_path=str(item.get("source_path", "")),
                    target_url=(
                        str(item["target_url"])
                        if item.get("target_url") is not None
                        else None
                    ),
                    authorization_confirmed=bool(
                        item.get("authorization_confirmed", False)
                    ),
                    status=str(item.get("status", "unavailable")),
                    created_at=str(item.get("created_at", "")),
                    local_target_authorized=bool(
                        item.get("local_target_authorized", False)
                    ),
                )
            )
        return assessments

    def get_assessment(self, assessment_id: str) -> AssessmentSummary:
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}",
            authenticated=True,
        )
        if response.status_code != 200:
            self._raise_http(response)
        item = response.json()
        if not isinstance(item, dict):
            raise BackendHTTPError(200, "The backend returned an invalid assessment.")
        return AssessmentSummary(
            assessment_id=str(item["assessment_id"]),
            source_path=str(item["source_path"]),
            target_url=(
                str(item["target_url"]) if item.get("target_url") is not None else None
            ),
            authorization_confirmed=bool(item["authorization_confirmed"]),
            status=str(item["status"]),
            created_at=str(item["created_at"]),
            local_target_authorized=bool(
                item.get("local_target_authorized", False)
            ),
        )

    @staticmethod
    def _parse_execution(
        item: Any,
        expected_assessment_id: str,
    ) -> ExecutionSummary:
        if not isinstance(item, dict):
            raise BackendHTTPError(200, "The backend returned an invalid execution.")
        assessment_id = item.get("assessment_id")
        status_value = item.get("status")
        run_id = item.get("run_id")
        started_at = item.get("started_at")
        stages = item.get("stages")
        if not all(
            isinstance(value, str)
            for value in (assessment_id, status_value, run_id, started_at)
        ):
            raise BackendHTTPError(200, "The backend returned an invalid execution.")
        if assessment_id.casefold() != expected_assessment_id.casefold():
            raise BackendHTTPError(
                200,
                "The execution response belongs to another assessment.",
            )
        if status_value not in _EXECUTION_STATUSES:
            raise BackendHTTPError(200, "The backend returned an invalid execution status.")
        if not isinstance(stages, dict):
            raise BackendHTTPError(200, "The backend returned invalid execution stages.")

        parsed_stages: dict[str, ExecutionStageSummary] = {}
        for name, stage in stages.items():
            if not isinstance(name, str) or not isinstance(stage, dict):
                raise BackendHTTPError(200, "The backend returned an invalid execution stage.")
            stage_status = stage.get("status")
            errors = stage.get("errors", [])
            attempts = stage.get("attempts", 0)
            if (
                not isinstance(stage_status, str)
                or stage_status not in _EXECUTION_STAGE_STATUSES
                or not isinstance(errors, list)
                or not all(isinstance(error, str) for error in errors)
                or not isinstance(attempts, int)
                or isinstance(attempts, bool)
                or attempts < 0
            ):
                raise BackendHTTPError(200, "The backend returned an invalid execution stage.")
            parsed_stages[name] = ExecutionStageSummary(
                status=stage_status,
                started_at=(
                    str(stage["started_at"])
                    if stage.get("started_at") is not None
                    else None
                ),
                completed_at=(
                    str(stage["completed_at"])
                    if stage.get("completed_at") is not None
                    else None
                ),
                detail=(
                    str(stage["detail"])
                    if stage.get("detail") is not None
                    else None
                ),
                result_id=(
                    str(stage["result_id"])
                    if stage.get("result_id") is not None
                    else None
                ),
                attempts=attempts,
                errors=tuple(errors),
            )

        recovery_count = item.get("recovery_count", 0)
        if (
            not isinstance(recovery_count, int)
            or isinstance(recovery_count, bool)
            or recovery_count < 0
        ):
            raise BackendHTTPError(200, "The backend returned invalid recovery metadata.")
        return ExecutionSummary(
            assessment_id=assessment_id,
            status=status_value,
            run_id=run_id,
            started_at=started_at,
            completed_at=(
                str(item["completed_at"])
                if item.get("completed_at") is not None
                else None
            ),
            recovery_count=recovery_count,
            recovery_decision=(
                str(item["recovery_decision"])
                if item.get("recovery_decision") is not None
                else None
            ),
            stages=parsed_stages,
        )

    def execute_assessment(self, assessment_id: str) -> ExecutionSummary:
        response = self._request(
            "POST",
            f"/api/assessments/{assessment_id}/execute",
            authenticated=True,
            timeout_seconds=max(self.timeout_seconds, 600.0),
        )
        if response.status_code != 200:
            self._raise_http(response)
        return self._parse_execution(response.json(), assessment_id)

    def get_execution(self, assessment_id: str) -> ExecutionSummary:
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}/execution",
            authenticated=True,
        )
        if response.status_code != 200:
            self._raise_http(response)
        return self._parse_execution(response.json(), assessment_id)

    def list_findings(self, assessment_id: str) -> list[FindingSummary]:
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}/findings",
            authenticated=True,
        )
        if response.status_code != 200:
            self._raise_http(response)
        payload = response.json()
        if not isinstance(payload, list):
            raise BackendHTTPError(200, "The findings response was not a list.")

        findings: list[FindingSummary] = []
        expected_assessment_id = assessment_id.casefold()
        for item in payload:
            if not isinstance(item, dict):
                raise BackendHTTPError(200, "The backend returned an invalid finding.")
            if not all(
                isinstance(item.get(field), str)
                for field in ("finding_id", "assessment_id", "title", "message")
            ):
                raise BackendHTTPError(200, "The backend returned an invalid finding.")
            if item["assessment_id"].casefold() != expected_assessment_id:
                raise BackendHTTPError(
                    200,
                    "The findings response included a record for another assessment.",
                )
            runtime_metadata = item.get("runtime_metadata")
            if runtime_metadata is not None and not isinstance(runtime_metadata, dict):
                raise BackendHTTPError(200, "The backend returned invalid finding metadata.")
            line_start = item.get("line_start")
            line_end = item.get("line_end")
            if (
                line_start is not None
                and (not isinstance(line_start, int) or isinstance(line_start, bool))
            ) or (
                line_end is not None
                and (not isinstance(line_end, int) or isinstance(line_end, bool))
            ):
                raise BackendHTTPError(200, "The backend returned invalid finding locations.")

            findings.append(
                FindingSummary(
                    finding_id=item["finding_id"],
                    assessment_id=item["assessment_id"],
                    tool=str(item.get("tool", "")),
                    rule_id=(str(item["rule_id"]) if item.get("rule_id") is not None else None),
                    title=item["title"],
                    message=item["message"],
                    severity=(
                        str(item["severity"])
                        if item.get("severity") is not None
                        else None
                    ),
                    file_path=(
                        str(item["file_path"])
                        if item.get("file_path") is not None
                        else None
                    ),
                    line_start=line_start,
                    line_end=line_end,
                    confidence=(
                        str(item["confidence"])
                        if item.get("confidence") is not None
                        else None
                    ),
                    origin=str(item.get("origin", "unknown")),
                    validation_status=str(item.get("validation_status", "")),
                    package_name=(
                        str(item["package_name"])
                        if item.get("package_name") is not None
                        else None
                    ),
                    installed_version=(
                        str(item["installed_version"])
                        if item.get("installed_version") is not None
                        else None
                    ),
                    fixed_version=(
                        str(item["fixed_version"])
                        if item.get("fixed_version") is not None
                        else None
                    ),
                    vulnerability_id=(
                        str(item["vulnerability_id"])
                        if item.get("vulnerability_id") is not None
                        else None
                    ),
                    description=(
                        str(item["description"])
                        if item.get("description") is not None
                        else None
                    ),
                    runtime_metadata=runtime_metadata,
                    created_at=str(item.get("created_at", "")),
                )
            )
        return findings

    def list_correlations(self, assessment_id: str) -> list[CorrelationSummary]:
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}/correlations",
            authenticated=True,
        )
        if response.status_code != 200:
            self._raise_http(response)
        payload = response.json()
        if not isinstance(payload, list):
            raise BackendHTTPError(
                200,
                "The correlations response was not a list.",
            )

        correlations: list[CorrelationSummary] = []
        expected_assessment_id = assessment_id.casefold()
        for item in payload:
            if not isinstance(item, dict) or not isinstance(item.get("correlation"), dict):
                raise BackendHTTPError(
                    200,
                    "The backend returned an invalid correlation.",
                )
            view = item
            record = item["correlation"]
            required = (
                "correlation_id",
                "assessment_id",
                "source_finding_id",
                "runtime_finding_id",
                "correlation_type",
                "confidence",
                "rationale",
                "evidence",
                "created_at",
                "updated_at",
            )
            if not all(isinstance(record.get(field), str) for field in required[:7]):
                raise BackendHTTPError(
                    200,
                    "The backend returned an invalid correlation.",
                )
            if record["assessment_id"].casefold() != expected_assessment_id:
                raise BackendHTTPError(
                    200,
                    "The correlations response included a record for another assessment.",
                )
            evidence = record.get("evidence")
            if not isinstance(evidence, list) or not all(
                isinstance(entry, dict) for entry in evidence
            ):
                raise BackendHTTPError(
                    200,
                    "The backend returned invalid correlation evidence.",
                )
            provenance = str(view.get("provenance_status", "unknown")).casefold()
            if provenance not in ("current", "stale", "unknown"):
                provenance = "unknown"

            correlations.append(
                CorrelationSummary(
                    correlation_id=record["correlation_id"],
                    assessment_id=record["assessment_id"],
                    source_finding_id=record["source_finding_id"],
                    runtime_finding_id=record["runtime_finding_id"],
                    correlation_type=record["correlation_type"],
                    confidence=record["confidence"].casefold(),
                    rationale=record["rationale"],
                    evidence=tuple(evidence),
                    provenance_status=provenance,
                    current_plan_id=(
                        str(view["current_plan_id"])
                        if view.get("current_plan_id") is not None
                        else None
                    ),
                    plan_id=(
                        str(record["plan_id"])
                        if record.get("plan_id") is not None
                        else None
                    ),
                    analysis_report_id=(
                        str(record["analysis_report_id"])
                        if record.get("analysis_report_id") is not None
                        else None
                    ),
                    reconnaissance_report_id=(
                        str(record["reconnaissance_report_id"])
                        if record.get("reconnaissance_report_id") is not None
                        else None
                    ),
                    algorithm_id=(
                        str(record["algorithm_id"])
                        if record.get("algorithm_id") is not None
                        else None
                    ),
                    algorithm_version=(
                        str(record["algorithm_version"])
                        if record.get("algorithm_version") is not None
                        else None
                    ),
                    created_at=str(record.get("created_at", "")),
                    updated_at=str(record.get("updated_at", "")),
                )
            )
        return correlations

    @staticmethod
    def _parse_report(
        item: Any,
        expected_assessment_id: str,
    ) -> AssessmentReportSummary:
        if not isinstance(item, dict):
            raise BackendHTTPError(200, "The backend returned an invalid report.")
        report_id = item.get("report_id")
        assessment_id = item.get("assessment_id")
        verdict = item.get("verdict")
        counts = item.get("counts")
        coverage = item.get("coverage")
        findings = item.get("findings")
        limitations = item.get("limitations")
        assessment = item.get("assessment")
        source_records = item.get("source_records")
        if not all(
            isinstance(value, str)
            for value in (report_id, assessment_id, verdict)
        ):
            raise BackendHTTPError(200, "The backend returned an invalid report.")
        if assessment_id.casefold() != expected_assessment_id.casefold():
            raise BackendHTTPError(
                200,
                "The report history included a report for another assessment.",
            )
        if not isinstance(counts, dict):
            raise BackendHTTPError(200, "The backend returned invalid report counts.")
        if not isinstance(coverage, list) or not all(
            isinstance(entry, dict) for entry in coverage
        ):
            raise BackendHTTPError(200, "The backend returned invalid report coverage.")
        if not isinstance(findings, list) or not all(
            isinstance(entry, dict) for entry in findings
        ):
            raise BackendHTTPError(200, "The backend returned invalid report findings.")
        if not isinstance(limitations, list) or not all(
            isinstance(entry, str) for entry in limitations
        ):
            raise BackendHTTPError(200, "The backend returned invalid report limitations.")
        if not isinstance(assessment, dict) or not isinstance(source_records, dict):
            raise BackendHTTPError(200, "The backend returned invalid report metadata.")

        return AssessmentReportSummary(
            report_id=report_id,
            assessment_id=assessment_id,
            schema_version=str(item.get("schema_version", "")),
            generated_at=str(item.get("generated_at", "")),
            snapshot_started_at=str(item.get("snapshot_started_at", "")),
            snapshot_consistency=str(
                item.get("snapshot_consistency", "")
            ),
            verdict=verdict,
            verdict_rationale=str(item.get("verdict_rationale", "")),
            counts=counts,
            coverage=tuple(coverage),
            limitations=tuple(limitations),
            findings=tuple(findings),
            assessment=assessment,
            source_records=source_records,
        )

    def list_reports(
        self,
        assessment_id: str,
        limit: int = 50,
    ) -> list[AssessmentReportSummary]:
        if not 1 <= limit <= 100:
            raise BackendHTTPError(
                400,
                "Report history limit must be between 1 and 100.",
            )
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}/reports",
            authenticated=True,
            params={"limit": limit},
        )
        if response.status_code != 200:
            self._raise_http(response)
        payload = response.json()
        if not isinstance(payload, list):
            raise BackendHTTPError(200, "The report history was not a list.")
        return [
            self._parse_report(item, assessment_id)
            for item in payload
        ]

    def get_latest_report(
        self,
        assessment_id: str,
    ) -> AssessmentReportSummary:
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}/reports/latest",
            authenticated=True,
        )
        if response.status_code != 200:
            self._raise_http(response)
        return self._parse_report(response.json(), assessment_id)

    def get_report(
        self,
        assessment_id: str,
        report_id: str,
    ) -> AssessmentReportSummary:
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}/reports/{report_id}",
            authenticated=True,
        )
        if response.status_code != 200:
            self._raise_http(response)
        return self._parse_report(response.json(), assessment_id)

    def export_report_json(
        self,
        assessment_id: str,
        report_id: str,
    ) -> bytes:
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}/reports/{report_id}/export.json",
            authenticated=True,
        )
        if response.status_code != 200:
            self._raise_http(response)
        return response.content

    def export_report_html(
        self,
        assessment_id: str,
        report_id: str,
    ) -> bytes:
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}/reports/{report_id}/export.html",
            authenticated=True,
        )
        if response.status_code != 200:
            self._raise_http(response)
        return response.content

    def create_assessment(
        self,
        *,
        source_path: str,
        target_url: Optional[str],
        authorization_confirmed: bool,
    ) -> AssessmentSummary:
        payload: dict[str, Any] = {
            "source_path": source_path,
            "authorization_confirmed": authorization_confirmed,
        }
        if target_url:
            payload["target_url"] = target_url

        response = self._request(
            "POST",
            "/api/assessments",
            authenticated=True,
            json=payload,
        )
        if response.status_code != 201:
            self._raise_http(response)
        item = response.json()
        if not isinstance(item, dict):
            raise BackendHTTPError(201, "The backend returned an invalid assessment.")
        return AssessmentSummary(
            assessment_id=str(item["assessment_id"]),
            source_path=str(item["source_path"]),
            target_url=(
                str(item["target_url"]) if item.get("target_url") is not None else None
            ),
            authorization_confirmed=bool(item["authorization_confirmed"]),
            status=str(item["status"]),
            created_at=str(item["created_at"]),
            local_target_authorized=bool(
                item.get("local_target_authorized", False)
            ),
        )

    def generate_plan(
        self,
        assessment_id: str,
        *,
        excluded_paths: Optional[list[str]] = None,
        max_crawl_depth: int = 3,
        max_requests_per_second: int = 5,
    ) -> PlanSummary:
        payload: dict[str, Any] = {
            "excluded_paths": excluded_paths or [],
            "max_crawl_depth": max_crawl_depth,
            "max_requests_per_second": max_requests_per_second,
        }
        response = self._request(
            "POST",
            f"/api/assessments/{assessment_id}/plan",
            authenticated=True,
            json=payload,
        )
        if response.status_code != 201:
            self._raise_http(response)
        item = response.json()
        if not isinstance(item, dict):
            raise BackendHTTPError(201, "The backend returned an invalid plan.")
        return PlanSummary(
            plan_id=str(item["plan_id"]),
            assessment_id=str(item["assessment_id"]),
            target_url=str(item["target_url"]),
            allowed_origin=str(item["allowed_origin"]),
            allowed_host=str(item["allowed_host"]),
            allowed_port=int(item["allowed_port"]),
            excluded_paths=tuple(str(path) for path in item.get("excluded_paths", [])),
            allowed_categories=tuple(
                str(category) for category in item.get("allowed_categories", [])
            ),
            status=str(item["status"]),
            max_requests_per_second=int(item["max_requests_per_second"]),
            max_crawl_depth=int(item["max_crawl_depth"]),
            authorization_confirmed=bool(item["authorization_confirmed"]),
            local_target_authorized=bool(
                item.get("local_target_authorized", False)
            ),
        )

    def get_plan(self, assessment_id: str) -> PlanSummary:
        response = self._request(
            "GET",
            f"/api/assessments/{assessment_id}/plan",
            authenticated=True,
        )
        if response.status_code != 200:
            self._raise_http(response)
        item = response.json()
        if not isinstance(item, dict):
            raise BackendHTTPError(200, "The backend returned an invalid plan.")
        return PlanSummary(
            plan_id=str(item["plan_id"]),
            assessment_id=str(item["assessment_id"]),
            target_url=str(item["target_url"]),
            allowed_origin=str(item["allowed_origin"]),
            allowed_host=str(item["allowed_host"]),
            allowed_port=int(item["allowed_port"]),
            excluded_paths=tuple(str(path) for path in item.get("excluded_paths", [])),
            allowed_categories=tuple(
                str(category) for category in item.get("allowed_categories", [])
            ),
            status=str(item["status"]),
            max_requests_per_second=int(item["max_requests_per_second"]),
            max_crawl_depth=int(item["max_crawl_depth"]),
            authorization_confirmed=bool(item["authorization_confirmed"]),
            local_target_authorized=bool(
                item.get("local_target_authorized", False)
            ),
        )
