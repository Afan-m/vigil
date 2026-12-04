"""Unit tests for the Vigil Scope Enforcement and Safe Validation Infrastructure.

Verifies:
- Plan readiness and confirmed operator authorization enforcement.
- Exact origin matching (scheme, hostname, port); rejection of subdomains and alternate ports.
- Excluded path matching (exact match, subpath, and case insensitivity).
- Method restrictions (GET allowed; POST, PUT, DELETE, PATCH, OPTIONS, HEAD rejected).
- Assessment category authorization and vulnerability category mapping.
- Embedded credentials and malformed URL rejection.
- Request budget bounds and candidate limit enforcement.
- Timeout override boundaries.
- Verification that rejected probes NEVER reach the HTTP client.
- Redirect target scope validation.
"""

from unittest.mock import AsyncMock, MagicMock, patch
import urllib.parse
import uuid

import httpx
import pytest

from app.agents.safe_client import SafeResponse, SafeScopedHttpClient
from app.agents.scope_guard import (
    DEFAULT_MAX_REQUESTS_PER_CANDIDATE,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_ASSESSMENT_VALIDATION_CANDIDATES,
    MAX_ASSESSMENT_VALIDATION_REQUESTS,
    MAX_ASSESSMENT_VALIDATION_RESPONSE_BYTES,
    AssessmentBudgetExceededError,
    HARD_MAX_REQUESTS_PER_CANDIDATE,
    HARD_MAX_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS,
    DisallowedCategoryError,
    ExcludedPathError,
    InvalidBudgetError,
    InvalidPlanStateError,
    InvalidTimeoutError,
    RequestBudgetExceededError,
    ScopeViolationError,
    UnsupportedMethodError,
    ValidationScopeGuard,
)
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
    ProhibitedAction,
)
from app.models.vulnerability import VulnerabilityCategory


# ==============================================================================
# Test Fixtures & Factories
# ==============================================================================

@pytest.fixture
def make_plan():
    """Factory fixture to create customized valid AssessmentPlanRecord instances."""
    def _create(
        target_url: str = "https://app.target.com",
        allowed_scheme: str = "https",
        allowed_host: str = "app.target.com",
        allowed_port: int = 443,
        status: PlanStatus = PlanStatus.READY,
        authorization_confirmed: bool = True,
        excluded_paths: list = None,
        allowed_categories: list = None,
    ) -> AssessmentPlanRecord:
        aid = uuid.uuid4()
        origin = f"{allowed_scheme}://{allowed_host}" if (allowed_port == 443 if allowed_scheme == "https" else allowed_port == 80) else f"{allowed_scheme}://{allowed_host}:{allowed_port}"

        return AssessmentPlanRecord(
            plan_id=uuid.uuid4(),
            assessment_id=aid,
            target_url=target_url,
            allowed_scheme=allowed_scheme,
            allowed_host=allowed_host,
            allowed_port=allowed_port,
            allowed_origin=origin,
            allowed_hosts=[allowed_host],
            excluded_paths=excluded_paths if excluded_paths is not None else ["/logout", "/admin/reset"],
            allowed_categories=allowed_categories if allowed_categories is not None else [
                AssessmentCategory.RECONNAISSANCE,
                AssessmentCategory.INPUT_VALIDATION,
                AssessmentCategory.CONFIGURATION_AUDIT,
            ],
            prohibited_actions=[ProhibitedAction.DENIAL_OF_SERVICE],
            stages=[PlanStage(stage_number=1, name="Validation", description="Test", allowed_actions=[])],
            status=status,
            max_requests_per_second=5,
            max_crawl_depth=2,
            authorization_confirmed=authorization_confirmed,
            operator_authorization_declaration="Authorized by operator",
        )
    return _create


@pytest.fixture
def mock_safe_client():
    """Provides a mocked SafeScopedHttpClient that returns a synthetic SafeResponse."""
    client = MagicMock(spec=SafeScopedHttpClient)
    dummy_response = SafeResponse(
        status_code=200,
        headers={},
        content=b"OK",
        elapsed_ms=25.0,
        url="https://app.target.com/test",
    )
    client.request = AsyncMock(return_value=dummy_response)
    return client


# ==============================================================================
# 1. Plan Readiness and Authorization Enforcement
# ==============================================================================

class TestPlanPreconditions:
    """Tests that probes require READY plan status and confirmed authorization."""

    def test_rejected_plan_status_raises_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(status=PlanStatus.REJECTED)
        with pytest.raises(InvalidPlanStateError, match="status 'rejected'"):
            guard.validate_probe(plan, "https://app.target.com/search?q=1")

    def test_unconfirmed_authorization_raises_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(authorization_confirmed=False)
        with pytest.raises(InvalidPlanStateError, match="does not have confirmed operator authorization"):
            guard.validate_probe(plan, "https://app.target.com/search?q=1")


# ==============================================================================
# 2. Origin Matching (Scheme, Host, Port) & Subdomain Rejection
# ==============================================================================

class TestOriginMatching:
    """Tests exact origin matching invariants."""

    def test_exact_origin_probe_succeeds(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan()
        parsed = guard.validate_probe(plan, "https://app.target.com/search?q=1")
        assert parsed.scheme == "https"
        assert parsed.hostname == "app.target.com"

    def test_scheme_tampering_raises_scope_violation(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(allowed_scheme="https")
        with pytest.raises(ScopeViolationError, match="does not match authorized plan scheme"):
            guard.validate_probe(plan, "http://app.target.com/search?q=1")

    def test_subdomain_raises_scope_violation(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(allowed_host="target.com")
        with pytest.raises(ScopeViolationError, match="Subdomains, alternate domains, and external hosts are strictly out of scope"):
            guard.validate_probe(plan, "https://sub.target.com/search?q=1")

    def test_parent_domain_raises_scope_violation(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(allowed_host="sub.target.com")
        with pytest.raises(ScopeViolationError, match="does not match authorized host"):
            guard.validate_probe(plan, "https://target.com/search?q=1")

    def test_substring_host_raises_scope_violation(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(allowed_host="target.com")
        with pytest.raises(ScopeViolationError, match="does not match authorized host"):
            guard.validate_probe(plan, "https://target.com.attacker.com/search?q=1")

        with pytest.raises(ScopeViolationError, match="does not match authorized host"):
            guard.validate_probe(plan, "https://attackertarget.com/search?q=1")

    def test_alternate_port_raises_scope_violation(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(allowed_port=443)
        with pytest.raises(ScopeViolationError, match="does not match authorized plan port"):
            guard.validate_probe(plan, "https://app.target.com:8443/search?q=1")

    def test_explicit_default_port_matches(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(allowed_port=443)
        # Port 443 explicitly in URL should match plan.allowed_port = 443
        parsed = guard.validate_probe(plan, "https://app.target.com:443/search?q=1")
        assert parsed.port == 443

    def test_ipv6_host_exact_match(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(
            target_url="https://[::1]:8443",
            allowed_scheme="https",
            allowed_host="::1",
            allowed_port=8443,
        )
        parsed = guard.validate_probe(plan, "https://[::1]:8443/api/test")
        assert parsed.hostname == "::1"
        assert parsed.port == 8443

    def test_ipv6_host_mismatch_raises_scope_violation(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(
            target_url="https://[::1]:8443",
            allowed_scheme="https",
            allowed_host="::1",
            allowed_port=8443,
        )
        with pytest.raises(ScopeViolationError, match="does not match authorized host"):
            guard.validate_probe(plan, "https://[fc00::1]:8443/api/test")


# ==============================================================================
# 3. Excluded Path Enforcement
# ==============================================================================

class TestExcludedPaths:
    """Tests that sensitive and excluded paths are strictly blocked."""

    def test_exact_excluded_path_raises_excluded_path_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(excluded_paths=["/logout"])
        with pytest.raises(ExcludedPathError, match="matches excluded path rule '/logout'"):
            guard.validate_probe(plan, "https://app.target.com/logout")

    def test_excluded_subpath_raises_excluded_path_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(excluded_paths=["/admin/reset"])
        with pytest.raises(ExcludedPathError, match="matches excluded path rule '/admin/reset'"):
            guard.validate_probe(plan, "https://app.target.com/admin/reset/all?confirm=true")

    def test_case_insensitive_excluded_path_raises_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(excluded_paths=["/logout"])
        with pytest.raises(ExcludedPathError, match="matches excluded path rule '/logout'"):
            guard.validate_probe(plan, "https://app.target.com/LOGOUT")

    @pytest.mark.parametrize(
        "path",
        [
            "/safe/../logout",
            "/safe/./logout",
            "/safe/%2e%2e/logout",
            "/safe/%2E/logout",
            "/safe%2f..%2flogout",
            "/safe%2F.%2Flogout",
            "/safe%5c..%5clogout",
            "/safe%5C.%5Clogout",
            "/safe/%252e%252e/logout",
        ],
    )
    def test_dot_segments_and_encoded_separators_are_rejected(self, path, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(excluded_paths=["/logout"])

        with pytest.raises(ScopeViolationError):
            guard.validate_probe(plan, f"https://app.target.com{path}")

    @pytest.mark.parametrize(
        "path",
        [
            "/logout?item=1",
            "/%6cogout?item=1",
            "/%6Cogout?item=1",
        ],
    )
    def test_encoded_path_and_query_cannot_bypass_excluded_path(self, path, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(excluded_paths=["/logout"])

        with pytest.raises(ExcludedPathError):
            guard.validate_probe(plan, f"https://app.target.com{path}")

    @pytest.mark.parametrize(
        "path",
        [
            "/logout;ignored",
            "/logout;anything=1",
            "/safe;ignored/item",
            "/safe/../logout;ignored",
            "/logout;ignored?item=1",
            "/logout%3Bignored",
            "/logout%3bignored",
            "/safe%3Bignored/item",
            "/safe/../logout%3bignored?item=1",
        ],
    )
    def test_semicolon_path_parameters_are_rejected(self, path, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(excluded_paths=["/logout"])

        with pytest.raises(ScopeViolationError, match="Semicolon path parameters"):
            guard.validate_probe(plan, f"https://app.target.com{path}")

    def test_non_excluded_sibling_path_succeeds(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(excluded_paths=["/logout"])
        # /logout_page is not under /logout/
        parsed = guard.validate_probe(plan, "https://app.target.com/logout_page")
        assert parsed.path == "/logout_page"


# ==============================================================================
# 4. Method Restrictions (GET-Only Enforcement)
# ==============================================================================

class TestMethodRestrictions:
    """Tests that only GET requests are permitted."""

    def test_get_method_succeeds(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan()
        assert guard.validate_probe(plan, "https://app.target.com/items", method="GET")

    @pytest.mark.parametrize("disallowed_method", [
        "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE", "CONNECT"
    ])
    def test_disallowed_methods_raise_unsupported_method_error(self, disallowed_method, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan()
        with pytest.raises(UnsupportedMethodError, match="Validation probes are strictly restricted to GET"):
            guard.validate_probe(plan, "https://app.target.com/items", method=disallowed_method)


# ==============================================================================
# 5. Category Authorization Enforcement
# ==============================================================================

class TestCategoryAuthorization:
    """Tests that vulnerability categories are mapped and validated against plan."""

    def test_authorized_vulnerability_category_succeeds(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(allowed_categories=[AssessmentCategory.INPUT_VALIDATION])
        parsed = guard.validate_probe(
            plan,
            "https://app.target.com/search",
            category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
        )
        assert parsed.path == "/search"

    def test_disallowed_vulnerability_category_raises_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(allowed_categories=[AssessmentCategory.RECONNAISSANCE])
        with pytest.raises(DisallowedCategoryError, match="requires 'input_validation'"):
            guard.validate_probe(
                plan,
                "https://app.target.com/search",
                category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
            )

    def test_direct_assessment_category_check(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(allowed_categories=[AssessmentCategory.RECONNAISSANCE])
        with pytest.raises(DisallowedCategoryError, match="requires 'input_validation'"):
            guard.validate_probe(
                plan,
                "https://app.target.com/search",
                category=AssessmentCategory.INPUT_VALIDATION,
            )


# ==============================================================================
# 6. Malformed URLs and Credentials
# ==============================================================================

class TestMalformedUrlsAndCredentials:
    """Tests rejection of malformed URLs and embedded credentials."""

    def test_empty_url_raises_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan()
        with pytest.raises(ScopeViolationError, match="cannot be empty"):
            guard.validate_probe(plan, "   ")

    def test_url_with_embedded_credentials_raises_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan()
        with pytest.raises(ScopeViolationError, match="embedded credentials"):
            guard.validate_probe(plan, "https://user:pass@app.target.com/api")

    def test_url_without_hostname_raises_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan()
        with pytest.raises(ScopeViolationError, match="missing a valid hostname"):
            guard.validate_probe(plan, "https:///path")


# ==============================================================================
# 7. Request Budget & Timeout Enforcement
# ==============================================================================

class TestBudgetAndTimeout:
    """Tests per-candidate budget tracking and timeout boundaries."""

    def test_budget_increments_and_caps(self):
        guard = ValidationScopeGuard()
        cid = uuid.uuid4()

        # Execute DEFAULT_MAX_REQUESTS_PER_CANDIDATE (6) requests
        for i in range(DEFAULT_MAX_REQUESTS_PER_CANDIDATE):
            remaining = guard.check_and_increment_budget(cid)
            assert remaining == DEFAULT_MAX_REQUESTS_PER_CANDIDATE - (i + 1)

        # 7th request exceeds budget
        with pytest.raises(RequestBudgetExceededError, match="exhausted its request budget of 6"):
            guard.check_and_increment_budget(cid)

    def test_budget_override_within_bounds(self):
        guard = ValidationScopeGuard()
        cid = uuid.uuid4()
        remaining = guard.check_and_increment_budget(cid, max_budget_override=3)
        assert remaining == 2

    def test_budget_override_exceeding_hard_max_raises_error(self):
        guard = ValidationScopeGuard()
        cid = uuid.uuid4()
        with pytest.raises(InvalidBudgetError, match=f"must be between 1 and {HARD_MAX_REQUESTS_PER_CANDIDATE}"):
            guard.check_and_increment_budget(cid, max_budget_override=11)

    def test_budget_override_zero_raises_error(self):
        guard = ValidationScopeGuard()
        cid = uuid.uuid4()
        with pytest.raises(InvalidBudgetError, match="must be between 1 and"):
            guard.check_and_increment_budget(cid, max_budget_override=0)

    def test_timeout_override_resolution(self):
        guard = ValidationScopeGuard()
        assert guard.resolve_timeout() == DEFAULT_TIMEOUT_SECONDS
        assert guard.resolve_timeout(3.5) == 3.5

    def test_timeout_override_boundaries(self):
        guard = ValidationScopeGuard()
        with pytest.raises(InvalidTimeoutError, match="must be between 1.0s and 10.0s"):
            guard.resolve_timeout(10.5)

        with pytest.raises(InvalidTimeoutError, match="must be between 1.0s and 10.0s"):
            guard.resolve_timeout(0.5)


# ==============================================================================
# 8. Execution Pipeline & SafeClient Isolation
# ==============================================================================

class TestExecutionPipelineAndIsolation:
    """Tests that execute_safe_probe orchestrates validation, budget, and safe client."""

    @pytest.mark.anyio
    async def test_valid_probe_executes_via_client(self, make_plan, mock_safe_client):
        guard = ValidationScopeGuard(client=mock_safe_client)
        plan = make_plan()
        cid = uuid.uuid4()

        response = await guard.execute_safe_probe(
            plan=plan,
            url="https://app.target.com/search?q=1",
            candidate_id=cid,
        )

        assert response.status_code == 200
        assert mock_safe_client.request.await_count == 1
        assert guard.get_candidate_request_count(cid) == 1
        assert guard.total_requests_executed == 1

    @pytest.mark.anyio
    async def test_rejected_probe_never_reaches_client(self, make_plan, mock_safe_client):
        guard = ValidationScopeGuard(client=mock_safe_client)
        plan = make_plan()
        cid = uuid.uuid4()

        # 1. Out-of-scope host
        with pytest.raises(ScopeViolationError):
            await guard.execute_safe_probe(
                plan=plan,
                url="https://evil.com/search",
                candidate_id=cid,
            )
        mock_safe_client.request.assert_not_called()
        assert guard.get_candidate_request_count(cid) == 0

        # 2. Excluded path
        with pytest.raises(ExcludedPathError):
            await guard.execute_safe_probe(
                plan=plan,
                url="https://app.target.com/logout",
                candidate_id=cid,
            )
        mock_safe_client.request.assert_not_called()

        # 3. Disallowed method
        with pytest.raises(UnsupportedMethodError):
            await guard.execute_safe_probe(
                plan=plan,
                url="https://app.target.com/search",
                method="POST",
                candidate_id=cid,
            )
        mock_safe_client.request.assert_not_called()

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "path",
        [
            "/safe/../logout?item=1",
            "/safe/./logout?item=1",
            "/safe/%2e%2e/logout?item=1",
            "/safe/%2E/logout?item=1",
            "/safe%2f..%2flogout?item=1",
            "/safe%5c..%5clogout?item=1",
            "/logout?item=1",
            "/%6cogout?item=1",
        ],
    )
    async def test_rejected_normalized_or_excluded_path_never_reaches_client(
        self, path, make_plan, mock_safe_client
    ):
        guard = ValidationScopeGuard(client=mock_safe_client)
        plan = make_plan(excluded_paths=["/logout"])
        candidate_id = uuid.uuid4()

        with pytest.raises((ScopeViolationError, ExcludedPathError)):
            await guard.execute_safe_probe(
                plan=plan,
                url=f"https://app.target.com{path}",
                candidate_id=candidate_id,
            )

        mock_safe_client.request.assert_not_called()
        assert guard.get_candidate_request_count(candidate_id) == 0

    @pytest.mark.anyio
    async def test_guard_authorized_path_matches_mocked_outgoing_httpx_path(self, make_plan):
        plan = make_plan(excluded_paths=["/logout"])
        guard = ValidationScopeGuard()
        url = "https://app.target.com/safe/item?q=1;two"
        authorized_path = guard.validate_probe(plan, url).path
        outgoing_requests = []

        def capture_request(request):
            outgoing_requests.append(request)
            return httpx.Response(200, content=b"ok", request=request)

        mock_transport = httpx.MockTransport(capture_request)
        with patch(
            "app.agents.safe_client.resolve_and_validate_all_ips",
            return_value=["93.184.215.14"],
        ), patch(
            "app.agents.safe_client.SafePinnedTransport",
            return_value=mock_transport,
        ):
            await guard.execute_safe_probe(
                plan=plan,
                url=url,
                candidate_id=uuid.uuid4(),
            )

        assert len(outgoing_requests) == 1
        assert outgoing_requests[0].url.path == authorized_path
        assert outgoing_requests[0].url.raw_path == b"/safe/item?q=1;two"

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "path",
        [
            "/logout;ignored",
            "/logout;anything=1",
            "/safe;ignored/item",
            "/safe/../logout;ignored",
            "/logout;ignored?item=1",
            "/logout%3Bignored",
            "/logout%3bignored",
            "/safe%3Bignored/item",
            "/safe/../logout%3bignored?item=1",
        ],
    )
    async def test_semicolon_path_parameters_never_reach_client(
        self, path, make_plan, mock_safe_client
    ):
        guard = ValidationScopeGuard(client=mock_safe_client)
        plan = make_plan(excluded_paths=["/logout"])
        candidate_id = uuid.uuid4()

        with pytest.raises(ScopeViolationError, match="Semicolon path parameters"):
            await guard.execute_safe_probe(
                plan=plan,
                url=f"https://app.target.com{path}",
                candidate_id=candidate_id,
            )

        mock_safe_client.request.assert_not_called()
        assert guard.get_candidate_request_count(candidate_id) == 0


# ==============================================================================
# 9. Redirect Scope Validation
# ==============================================================================

class TestRedirectScopeValidation:
    """Tests redirect location verification."""

    def test_relative_redirect_within_scope_succeeds(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan()
        parsed = guard.validate_redirect_target(plan, "/login")
        assert parsed.path == "/login"

    def test_external_redirect_raises_scope_violation(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan()
        with pytest.raises(ScopeViolationError, match="Subdomains, alternate domains, and external hosts are strictly out of scope"):
            guard.validate_redirect_target(plan, "https://external-auth.com/oauth")

    def test_redirect_to_excluded_path_raises_error(self, make_plan):
        guard = ValidationScopeGuard()
        plan = make_plan(excluded_paths=["/logout"])
        with pytest.raises(ExcludedPathError, match="matches excluded path rule '/logout'"):
            guard.validate_redirect_target(plan, "/logout")


class TestAssessmentValidationBudget:
    def test_assessment_request_budget_is_shared_across_candidates(self):
        guard = ValidationScopeGuard()

        candidate_ids = [
            uuid.uuid4()
            for _ in range(MAX_ASSESSMENT_VALIDATION_CANDIDATES + 1)
        ]
        for candidate_id in candidate_ids[:-1]:
            guard.check_assessment_budget(candidate_id)

        with pytest.raises(AssessmentBudgetExceededError):
            guard.check_assessment_budget(candidate_ids[-1])

    def test_assessment_response_byte_budget_is_shared(self):
        guard = ValidationScopeGuard()
        guard._total_response_bytes = (
            MAX_ASSESSMENT_VALIDATION_RESPONSE_BYTES
        )
        with pytest.raises(AssessmentBudgetExceededError):
            guard.check_assessment_budget(uuid.uuid4())

    def test_assessment_request_count_boundary(self):
        guard = ValidationScopeGuard()
        for _ in range(MAX_ASSESSMENT_VALIDATION_REQUESTS):
            guard._total_requests += 1
        with pytest.raises(AssessmentBudgetExceededError):
            guard.check_assessment_budget(uuid.uuid4())

    def test_assessment_elapsed_time_boundary(self):
        guard = ValidationScopeGuard()
        guard._budget_started_monotonic = -(
            300.0 * 2
        )
        with pytest.raises(AssessmentBudgetExceededError):
            guard.check_assessment_budget(uuid.uuid4())
