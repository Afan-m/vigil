"""Base classes and utility functions for Vigil vulnerability validators."""

from abc import ABC, abstractmethod
import difflib
import re
from typing import List, Optional, Tuple, Union
import urllib.parse
import uuid

from app.agents.scope_guard import ScopeViolationError, ValidationScopeGuard
from app.models.exploitation import ValidationEvidence
from app.models.finding import FindingRecord
from app.models.plan import AssessmentPlanRecord
from app.models.vulnerability import CandidateVulnerabilityRecord, VulnerabilityCategory

# Common dynamic patterns for response normalization
TIMESTAMP_PATTERN = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
HTTP_DATE_PATTERN = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+(?:GMT|UTC|[+-]\d{4})\b"
)
UUID_PATTERN = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
CSRF_TOKEN_PATTERN = re.compile(
    r"(?i)\b(?:name|id)=['\"]?(?:csrf|_token|nonce|auth_token)['\"]?\s+value=['\"][a-zA-Z0-9_\-\.]{16,}['\"]"
)
REQUEST_ID_PATTERN = re.compile(
    r"(?i)\b(?:request[-_]id|trace[-_]id|span[-_]id|correlation[-_]id)\s*[:=]\s*['\"]?[a-zA-Z0-9_\-]{8,}['\"]?"
)


class ValidatorError(Exception):
    """Base exception for all validator errors."""


class IneligibleFindingError(ValidatorError):
    """Raised when a finding is not eligible for validation."""


class MissingParameterError(ValidatorError):
    """Raised when a candidate does not specify a target parameter."""


class InvalidEndpointError(ValidatorError):
    """Raised when an endpoint URL is invalid or unusable."""


def normalize_response_text(text: str) -> str:
    """Normalizes response body text by replacing dynamic tokens and collapsing whitespace.

    Reduces false positives from non-deterministic timestamps, request IDs, and session tokens
    without removing application-level content differences.
    """
    if not text:
        return ""
    normalized = TIMESTAMP_PATTERN.sub("[TIMESTAMP]", text)
    normalized = HTTP_DATE_PATTERN.sub("[HTTP_DATE]", normalized)
    normalized = UUID_PATTERN.sub("[UUID]", normalized)
    normalized = CSRF_TOKEN_PATTERN.sub("[CSRF_TOKEN]", normalized)
    normalized = REQUEST_ID_PATTERN.sub("[REQUEST_ID]", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def calculate_similarity(text1: str, text2: str) -> float:
    """Calculates normalized sequence similarity ratio between two response texts."""
    norm1 = normalize_response_text(text1)
    norm2 = normalize_response_text(text2)
    if norm1 == norm2:
        return 1.0
    if not norm1 or not norm2:
        return 0.0
    return difflib.SequenceMatcher(None, norm1, norm2).ratio()


# Patterns detecting credentials and secrets for redaction in snippets
_SECRET_PATTERNS = [
    re.compile(r"(?i)\bbearer\s+[a-z0-9_\-\.]{10,}"),
    re.compile(r"(?i)\beyj[a-z0-9_\-]{10,}\.[a-z0-9_\-]{10,}\.[a-z0-9_\-]{10,}"),
    re.compile(r"(?i)\b(?:password|passwd|api_key|secret_key|private_key)\s*[:=]\s*['\"]?[^\s'\"&;]{8,}"),
]


def extract_safe_snippet(text: str, max_length: int = 300) -> str:
    """Extracts a bounded excerpt of text safe for storage in a ValidationTransaction."""
    if not text:
        return ""
    clean = re.sub(r"\s+", " ", text).strip()
    for pattern in _SECRET_PATTERNS:
        clean = pattern.sub("[REDACTED]", clean)
    if len(clean) <= max_length:
        return clean
    return clean[:max_length] + "..."


def inject_query_param(url: str, param_name: str, payload: str) -> str:
    """Safely updates or injects a single query parameter into a target URL.

    Preserves other query parameters, scheme, host, port, path, and fragment.
    Only modifies the target parameter, avoiding duplicate parameter injection.
    """
    parsed = urllib.parse.urlsplit(url)
    query_params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    new_params = []
    found = False

    for k, v in query_params:
        if k == param_name:
            if not found:
                new_params.append((k, payload))
                found = True
            # Skip duplicate occurrences of the same parameter to avoid HPP pollution
        else:
            new_params.append((k, v))

    if not found:
        new_params.append((param_name, payload))

    new_query = urllib.parse.urlencode(new_params)
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment)
    )


def resolve_target_and_parameter(
    finding: Union[FindingRecord, CandidateVulnerabilityRecord],
    explicit_param: Optional[str] = None,
    *,
    plan: AssessmentPlanRecord,
    scope_guard: ValidationScopeGuard,
) -> Tuple[str, str, str, bool]:
    """Resolves (endpoint_url, parameter_name, original_value, has_duplicate_params).

    Mandatory Scope Enforcement:
    Scope validation strictly occurs before parameter eligibility checks,
    duplicate-parameter checks, SQL-context analysis, or candidate heuristics.
    Requires both plan and scope_guard.

    Raises:
        InvalidEndpointError: If endpoint URL is missing or empty.
        ScopeViolationError: If plan or scope_guard is None, or if URL violates plan scope.
        ScopeGuardError subclasses: If probe violates plan scope, state, method, or category.
        MissingParameterError: If parameter name cannot be safely identified.
    """
    if plan is None or scope_guard is None:
        raise ScopeViolationError(
            "Scope validation requires both a valid AssessmentPlanRecord and ValidationScopeGuard."
        )
    if isinstance(finding, FindingRecord):
        endpoint_url = finding.file_path or ""
        metadata = finding.runtime_metadata or {}
        param_candidate = explicit_param or metadata.get("parameter_name") or metadata.get("parameter")
        if not param_candidate and "observations" in metadata:
            for obs in metadata["observations"]:
                if isinstance(obs, dict) and obs.get("observation_type") == "parameter":
                    param_candidate = obs.get("evidence_key")
                    break
    elif isinstance(finding, CandidateVulnerabilityRecord):
        endpoint_url = finding.affected_endpoint or ""
        param_candidate = explicit_param
        if not param_candidate:
            for obs in finding.supporting_observations:
                if obs.observation_type == "parameter":
                    param_candidate = obs.evidence_key
                    break
    else:
        raise IneligibleFindingError(f"Unsupported finding type '{type(finding)}'.")

    if not endpoint_url or not endpoint_url.strip():
        raise InvalidEndpointError("Finding does not specify an affected endpoint URL.")

    # Scope validation must strictly occur before parameter eligibility checks,
    # duplicate-parameter checks, SQL-context analysis, or candidate heuristics that could return early.
    scope_guard.validate_probe(
        plan=plan,
        url=endpoint_url.strip(),
        method="GET",
        category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
    )

    parsed = urllib.parse.urlsplit(endpoint_url.strip())
    query_params_list = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    unique_keys = set(k for k, _ in query_params_list)

    if not param_candidate:
        if len(unique_keys) == 1:
            param_candidate = next(iter(unique_keys))
        elif len(unique_keys) > 1:
            raise MissingParameterError(
                f"Endpoint '{endpoint_url}' contains multiple query parameters {list(unique_keys)}. "
                "Target parameter must be explicitly specified."
            )
        else:
            raise MissingParameterError(
                f"Candidate finding on '{endpoint_url}' does not specify a target parameter name."
            )

    # Check for duplicate parameter occurrences (HPP)
    param_occurrences = sum(1 for k, _ in query_params_list if k == param_candidate)
    has_duplicate_params = param_occurrences > 1

    query_dict = dict(query_params_list)
    orig_val = query_dict.get(param_candidate, "")

    return endpoint_url.strip(), param_candidate, orig_val, has_duplicate_params


def verify_finding_eligibility(
    finding: Union[FindingRecord, CandidateVulnerabilityRecord],
    validator_name: str = "Validator",
    expected_category: VulnerabilityCategory = VulnerabilityCategory.INPUT_HANDLING_SURFACE,
) -> None:
    """Verifies that finding is a runtime finding with status 'suspected' and compatible category."""
    if isinstance(finding, FindingRecord):
        if finding.origin != "runtime":
            raise IneligibleFindingError(
                f"{validator_name} only evaluates runtime findings (received origin='{finding.origin}')."
            )
        if finding.validation_status != "suspected":
            raise IneligibleFindingError(
                f"{validator_name} only evaluates findings with validation_status='suspected' "
                f"(received status='{finding.validation_status}')."
            )
        if finding.runtime_metadata and "category" in finding.runtime_metadata:
            cat = finding.runtime_metadata["category"]
            if cat != expected_category.value:
                raise IneligibleFindingError(
                    f"Category '{cat}' is not supported by {validator_name} "
                    f"(expected '{expected_category.value}')."
                )
    elif isinstance(finding, CandidateVulnerabilityRecord):
        if finding.validation_status.value != "suspected":
            raise IneligibleFindingError(
                f"{validator_name} only evaluates candidates with status 'suspected'."
            )
        if finding.category != expected_category:
            raise IneligibleFindingError(
                f"Category '{finding.category.value}' is not supported by {validator_name} "
                f"(expected '{expected_category.value}')."
            )


class BaseValidator(ABC):
    """Abstract base class for all controlled vulnerability validators."""

    def __init__(self, scope_guard: Optional[ValidationScopeGuard] = None) -> None:
        self._scope_guard = scope_guard or ValidationScopeGuard()

    @property
    def scope_guard(self) -> ValidationScopeGuard:
        """Returns the governing ValidationScopeGuard."""
        return self._scope_guard

    @abstractmethod
    async def validate_candidate(
        self,
        plan: AssessmentPlanRecord,
        finding: Union[FindingRecord, CandidateVulnerabilityRecord],
        parameter_name: Optional[str] = None,
        timeout_override: Optional[float] = None,
        max_budget_override: Optional[int] = None,
    ) -> ValidationEvidence:
        """Validates a candidate finding and returns structured ValidationEvidence."""
