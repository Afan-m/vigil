"""Scope Enforcement and Safe Validation Infrastructure for Vigil.

Guarantees that every proposed probe independently passes strict scope validation
immediately before execution:
- Fails closed on any scope violation.
- Enforces governing plan READY status and confirmed authorization.
- Enforces exact scheme, hostname, and port matching against authorized origin.
- Rejects subdomains, alternate hosts, alternate ports, and scheme tampering.
- Enforces excluded paths (exact and subpath matches).
- Enforces allowed assessment categories and maps vulnerability categories.
- Enforces GET-only method execution (rejects POST, PUT, DELETE, PATCH, OPTIONS, etc.).
- Enforces request budget tracking per candidate and per-request timeouts bounded to model limits.
- Delegates network communication to SafeScopedHttpClient, preserving DNS pinning,
  anti-rebinding, 1 MB response caps, and local-lab restrictions.
- Guarantees redirects are never followed automatically or bypass scope checks.
"""

from typing import Dict, List, Optional, Set, Union
import time
import urllib.parse
import uuid

from app.agents.safe_client import (
    SafeClientError,
    SafeResponse,
    SafeScopedHttpClient,
    UnsafeDestinationError,
    canonicalize_request_path,
)
from app.core.config import settings
from app.models.plan import AssessmentCategory, AssessmentPlanRecord, PlanStatus, ProhibitedAction
from app.models.vulnerability import VulnerabilityCategory

# Conservative default and hard limits
DEFAULT_MAX_REQUESTS_PER_CANDIDATE = 6
HARD_MAX_REQUESTS_PER_CANDIDATE = 10
MAX_ASSESSMENT_VALIDATION_REQUESTS = 60
MAX_ASSESSMENT_VALIDATION_RESPONSE_BYTES = 20 * 1024 * 1024
MAX_ASSESSMENT_VALIDATION_SECONDS = 300.0
MAX_ASSESSMENT_VALIDATION_CANDIDATES = 50

DEFAULT_TIMEOUT_SECONDS = 5.0
MIN_TIMEOUT_SECONDS = 1.0
HARD_MAX_TIMEOUT_SECONDS = 10.0

# Mapping from vulnerability categories to the required plan AssessmentCategory
VULNERABILITY_TO_ASSESSMENT_CATEGORY: Dict[VulnerabilityCategory, AssessmentCategory] = {
    VulnerabilityCategory.INPUT_HANDLING_SURFACE: AssessmentCategory.INPUT_VALIDATION,
    VulnerabilityCategory.INSECURE_TRANSPORT: AssessmentCategory.CONFIGURATION_AUDIT,
    VulnerabilityCategory.INSECURE_COOKIE: AssessmentCategory.CONFIGURATION_AUDIT,
    VulnerabilityCategory.CLICKJACKING: AssessmentCategory.CONFIGURATION_AUDIT,
    VulnerabilityCategory.CORS_MISCONFIGURATION: AssessmentCategory.CONFIGURATION_AUDIT,
    VulnerabilityCategory.MISCONFIGURED_SECURITY_CONTROL: AssessmentCategory.CONFIGURATION_AUDIT,
    VulnerabilityCategory.INFORMATION_DISCLOSURE: AssessmentCategory.RECONNAISSANCE,
    VulnerabilityCategory.EXPOSED_ADMIN_SURFACE: AssessmentCategory.RECONNAISSANCE,
}


class ScopeGuardError(Exception):
    """Base exception for all scope guard failures."""


class ScopeViolationError(ScopeGuardError):
    """Raised when target scheme, host, port, or netloc violates plan boundaries."""


class InvalidPlanStateError(ScopeGuardError):
    """Raised when plan is not in READY status or authorization is unconfirmed."""


class ExcludedPathError(ScopeGuardError):
    """Raised when target path matches an excluded path in the plan."""


class DisallowedCategoryError(ScopeGuardError):
    """Raised when the assessment category or vulnerability category is not permitted by the plan."""


class UnsupportedMethodError(ScopeGuardError):
    """Raised when an HTTP method other than GET is attempted."""


class RequestBudgetExceededError(ScopeGuardError):
    """Raised when request budget for a candidate has been exhausted."""


class InvalidBudgetError(ScopeGuardError):
    """Raised when a budget override violates system bounds."""


class InvalidTimeoutError(ScopeGuardError):
    """Raised when a timeout override violates system bounds."""


class AssessmentBudgetExceededError(ScopeGuardError):
    """Raised when an assessment-wide validation budget is exhausted."""


class ValidationScopeGuard:
    """Coordinates and enforces strict operational scope for validation probes.

    Architectural guarantees:
    - Pure fail-closed validation.
    - Zero independent DNS resolution; delegates network resolution to SafeScopedHttpClient.
    - Strict GET-only enforcement.
    - Exact origin pinning (no substring matches, no subdomains).
    """

    def __init__(
        self,
        client: Optional[SafeScopedHttpClient] = None,
    ) -> None:
        self._client = client
        self._request_counts: Dict[uuid.UUID, int] = {}
        self._total_requests: int = 0
        self._budget_started_monotonic = time.monotonic()
        self._total_response_bytes: int = 0
        self._candidates_processed: Set[uuid.UUID] = set()

    def validate_probe(
        self,
        plan: AssessmentPlanRecord,
        url: str,
        *,
        method: str = "GET",
        category: Optional[Union[VulnerabilityCategory, AssessmentCategory, str]] = None,
    ) -> urllib.parse.SplitResult:
        """Validates that a proposed probe conforms strictly to the governing assessment plan.

        Raises:
            InvalidPlanStateError: If plan is not in READY status or authorization is unconfirmed.
            UnsupportedMethodError: If method is not GET.
            ScopeViolationError: If scheme, hostname, or port do not match authorized origin exactly.
            ExcludedPathError: If path matches an excluded path rule.
            DisallowedCategoryError: If requested category is not authorized in plan.

        Returns:
            urllib.parse.SplitResult: Parsed and validated URL parts.
        """
        # 1. Plan State & Authorization Checks
        if plan.status != PlanStatus.READY:
            status_val = plan.status.value if hasattr(plan.status, "value") else str(plan.status)
            raise InvalidPlanStateError(
                f"Governing assessment plan '{plan.plan_id}' is in status '{status_val}'. "
                "Validation probes require a plan in 'ready' status."
            )

        if not plan.authorization_confirmed:
            raise InvalidPlanStateError(
                f"Governing assessment plan '{plan.plan_id}' does not have confirmed operator authorization."
            )

        # 2. Method Enforcement (Strictly GET for initial validation infrastructure)
        clean_method = method.strip().upper()
        if clean_method != "GET":
            raise UnsupportedMethodError(
                f"HTTP method '{method}' is prohibited. "
                "Validation probes are strictly restricted to GET requests."
            )

        # 3. URL Syntax & Host Parsing
        if not url or not url.strip():
            raise ScopeViolationError("Target probe URL cannot be empty.")

        clean_url = url.strip()
        try:
            parsed = urllib.parse.urlsplit(clean_url)
        except Exception as exc:
            raise ScopeViolationError(f"Malformed probe target URL '{clean_url}': {exc}") from exc
        try:
            canonical_probe_path = canonicalize_request_path(parsed.path or "/")
        except UnsafeDestinationError as exc:
            raise ScopeViolationError(str(exc)) from exc

        # 4. Embedded Credentials Guard
        if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
            raise ScopeViolationError(
                "URLs containing embedded credentials (usernames or passwords) are strictly prohibited."
            )

        # 5. Scheme Exact Match
        parsed_scheme = parsed.scheme.lower()
        if parsed_scheme != plan.allowed_scheme.lower():
            raise ScopeViolationError(
                f"Probe scheme '{parsed.scheme}' does not match authorized plan scheme '{plan.allowed_scheme}'. "
                "Scheme tampering or cross-scheme probing is strictly prohibited."
            )

        # 6. Hostname Exact Match (No substrings, no subdomains)
        raw_host = parsed.hostname
        if not raw_host:
            raise ScopeViolationError(f"Probe URL '{clean_url}' is missing a valid hostname.")

        # Normalize IPv6 brackets if present (e.g. [::1] -> ::1)
        clean_host = raw_host.lower().strip("[]").strip()
        allowed_host = plan.allowed_host.lower().strip("[]").strip()

        if clean_host != allowed_host:
            raise ScopeViolationError(
                f"Probe target host '{clean_host}' does not match authorized host '{allowed_host}'. "
                "Subdomains, alternate domains, and external hosts are strictly out of scope."
            )

        # 7. Port Exact Match
        parsed_port = parsed.port
        if parsed_port is None:
            parsed_port = 443 if parsed_scheme == "https" else 80

        if parsed_port != plan.allowed_port:
            raise ScopeViolationError(
                f"Probe target port '{parsed_port}' does not match authorized plan port '{plan.allowed_port}'. "
                "Alternate ports are strictly prohibited."
            )

        # 8. Excluded Path Enforcement
        for excluded in plan.excluded_paths:
            ex_clean = excluded.strip()
            if not ex_clean:
                continue
            try:
                canonical_excluded_path = canonicalize_request_path(ex_clean)
            except UnsafeDestinationError as exc:
                raise ScopeViolationError(
                    f"Invalid excluded path rule '{ex_clean}': {exc}"
                ) from exc
            canonical_excluded_path_lower = canonical_excluded_path.lower()
            # Match exact path or subpath prefix (e.g. /logout or /logout/all)
            canonical_probe_path_lower = canonical_probe_path.lower()
            if (
                canonical_probe_path_lower == canonical_excluded_path_lower
                or canonical_probe_path_lower.startswith(
                    canonical_excluded_path_lower.rstrip("/") + "/"
                )
            ):
                raise ExcludedPathError(
                    f"Probe path '{canonical_probe_path}' matches excluded path rule '{ex_clean}'. "
                    "Testing against excluded paths is prohibited."
                )

        # 9. Allowed Category Enforcement
        if category is not None:
            required_category: Optional[AssessmentCategory] = None

            if isinstance(category, VulnerabilityCategory):
                required_category = VULNERABILITY_TO_ASSESSMENT_CATEGORY.get(category)
                if not required_category:
                    raise DisallowedCategoryError(
                        f"Vulnerability category '{category.value}' cannot be mapped to an assessment category."
                    )
            elif isinstance(category, AssessmentCategory):
                required_category = category
            elif isinstance(category, str):
                # Try parsing as VulnerabilityCategory first, then AssessmentCategory
                try:
                    v_cat = VulnerabilityCategory(category.lower())
                    required_category = VULNERABILITY_TO_ASSESSMENT_CATEGORY.get(v_cat)
                except ValueError:
                    try:
                        required_category = AssessmentCategory(category.lower())
                    except ValueError:
                        raise DisallowedCategoryError(f"Unrecognized assessment category '{category}'.")
            else:
                raise DisallowedCategoryError(f"Unsupported category type '{type(category)}'.")

            if required_category not in plan.allowed_categories:
                raise DisallowedCategoryError(
                    f"Testing category requires '{required_category.value}', which is not among "
                    f"the plan's allowed categories {[c.value for c in plan.allowed_categories]}."
                )

        return parsed

    def check_and_increment_budget(
        self,
        candidate_id: uuid.UUID,
        max_budget_override: Optional[int] = None,
    ) -> int:
        """Enforces and records request count for a candidate.

        Raises:
            InvalidBudgetError: If max_budget_override exceeds hard boundaries.
            RequestBudgetExceededError: If candidate has reached or exceeded its budget cap.

        Returns:
            int: Remaining requests permitted for this candidate.
        """
        if max_budget_override is not None:
            if max_budget_override < 1 or max_budget_override > HARD_MAX_REQUESTS_PER_CANDIDATE:
                raise InvalidBudgetError(
                    f"Request budget override ({max_budget_override}) must be between 1 and {HARD_MAX_REQUESTS_PER_CANDIDATE}."
                )
            effective_budget = max_budget_override
        else:
            effective_budget = DEFAULT_MAX_REQUESTS_PER_CANDIDATE

        current_count = self._request_counts.get(candidate_id, 0)
        if current_count >= effective_budget:
            raise RequestBudgetExceededError(
                f"Candidate '{candidate_id}' has exhausted its request budget of {effective_budget} "
                f"(already executed: {current_count})."
            )

        self._request_counts[candidate_id] = current_count + 1
        self._total_requests += 1

        return effective_budget - (current_count + 1)

    def check_assessment_budget(
        self,
        candidate_id: uuid.UUID,
    ) -> None:
        if time.monotonic() - self._budget_started_monotonic >= (
            MAX_ASSESSMENT_VALIDATION_SECONDS
        ):
            raise AssessmentBudgetExceededError(
                "Assessment validation elapsed-time budget is exhausted."
            )
        if self._total_requests >= MAX_ASSESSMENT_VALIDATION_REQUESTS:
            raise AssessmentBudgetExceededError(
                "Assessment validation request budget is exhausted."
            )
        if len(self._candidates_processed) >= MAX_ASSESSMENT_VALIDATION_CANDIDATES:
            raise AssessmentBudgetExceededError(
                "Assessment validation candidate budget is exhausted."
            )
        if self._total_response_bytes >= MAX_ASSESSMENT_VALIDATION_RESPONSE_BYTES:
            raise AssessmentBudgetExceededError(
                "Assessment validation response-byte budget is exhausted."
            )
        self._candidates_processed.add(candidate_id)

    def resolve_timeout(self, timeout_override: Optional[float] = None) -> float:
        """Validates and resolves the per-request timeout.

        Raises:
            InvalidTimeoutError: If timeout_override is outside allowable boundaries.

        Returns:
            float: Effective timeout in seconds.
        """
        if timeout_override is not None:
            if timeout_override < MIN_TIMEOUT_SECONDS or timeout_override > HARD_MAX_TIMEOUT_SECONDS:
                raise InvalidTimeoutError(
                    f"Timeout override ({timeout_override}s) must be between {MIN_TIMEOUT_SECONDS}s and {HARD_MAX_TIMEOUT_SECONDS}s."
                )
            return timeout_override
        return DEFAULT_TIMEOUT_SECONDS

    def validate_redirect_target(
        self,
        plan: AssessmentPlanRecord,
        redirect_url: str,
        category: Optional[Union[VulnerabilityCategory, AssessmentCategory, str]] = None,
    ) -> urllib.parse.SplitResult:
        """Validates that a redirect location URL conforms strictly to the plan scope.

        Redirects are never followed automatically; this method ensures any potential
        subsequent probe target is explicitly validated against the plan origin.
        """
        if redirect_url.startswith("/"):
            full_url = urllib.parse.urljoin(plan.allowed_origin, redirect_url)
        else:
            full_url = redirect_url
        return self.validate_probe(plan=plan, url=full_url, method="GET", category=category)

    async def execute_safe_probe(
        self,
        plan: AssessmentPlanRecord,
        url: str,
        *,
        method: str = "GET",
        category: Optional[Union[VulnerabilityCategory, AssessmentCategory, str]] = None,
        candidate_id: Optional[uuid.UUID] = None,
        max_budget_override: Optional[int] = None,
        timeout_override: Optional[float] = None,
        headers: Optional[dict] = None,
    ) -> SafeResponse:
        """Executes a safe probe strictly bounded by plan scope and budget invariants.

        Execution Pipeline:
        1. Pre-execution scope validation (fails closed).
        2. Timeout validation and resolution.
        3. Candidate request budget check and increment.
        4. Outbound execution via SafeScopedHttpClient (DNS pinning, anti-rebinding, 1 MB limit).
        5. Returns SafeResponse with follow_redirects=False maintained.

        Raises:
            ScopeGuardError subclasses: If any scope, method, category, or budget rule is violated.
            SafeClientError subclasses: If network, TLS, or destination safety fails.
        """
        # 1. Independent Scope Check (immediately before execution)
        self.validate_probe(plan=plan, url=url, method=method, category=category)

        # 2. Timeout Resolution
        effective_timeout = self.resolve_timeout(timeout_override)

        # 3. Budget Check & Increment
        if candidate_id is not None:
            self.check_assessment_budget(candidate_id)
            self.check_and_increment_budget(candidate_id, max_budget_override=max_budget_override)

        # 4. Initialize Safe Client with pinned local host and timeout
        client = self._client or SafeScopedHttpClient(
            allow_local_targets=(
                plan.local_target_authorized or settings.allow_local_targets
            ),
            planned_local_host=plan.allowed_host,
            loopback_only=plan.local_target_authorized,
            timeout=effective_timeout,
        )

        # 5. Outbound request execution
        response = await client.request(method=method, url=url, headers=headers)
        self._total_response_bytes += len(response.content)
        if self._total_response_bytes > MAX_ASSESSMENT_VALIDATION_RESPONSE_BYTES:
            raise AssessmentBudgetExceededError(
                "Assessment validation response-byte budget is exhausted."
            )
        return response

    def get_candidate_request_count(self, candidate_id: uuid.UUID) -> int:
        """Returns the number of probes executed for a specific candidate."""
        return self._request_counts.get(candidate_id, 0)

    @property
    def total_requests_executed(self) -> int:
        """Returns the total number of probe requests executed across all candidates."""
        return self._total_requests

    def reset(self) -> None:
        """Resets all request counters."""
        self._request_counts.clear()
        self._total_requests = 0
