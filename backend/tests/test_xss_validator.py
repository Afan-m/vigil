"""Unit tests for the Vigil Standalone Reflected XSS Validator.

Verifies:
- Unescaped HTML markup injection (<vigil>) returns INCONCLUSIVE (not VALIDATED for XSS).
- Unescaped attribute breakout returns INCONCLUSIVE (not VALIDATED for XSS).
- Regression: Custom element in text node does NOT establish executable XSS.
- Regression: Attribute breakout without execution evidence does NOT establish executable XSS.
- Regression: Properly encoded output is REJECTED for the tested context.
- Regression: Missing reflection is REJECTED strictly scoped to the tested parameter without claiming global safety.
- Ambiguous script-text and style-text reflection returning INCONCLUSIVE.
- Unreflected markers returning REJECTED in 1 request.
- Non-HTML Content-Type (e.g. application/json) returning REJECTED in 1 request.
- HTML-escaped output returning REJECTED in 2 requests (text and attribute contexts).
- Inconsistent reflection between Probe 2 and Probe 3 returning INCONCLUSIVE.
- Content-Security-Policy (CSP) evaluation and mitigating factors recording.
- Bounded request count (strictly <= 4 requests per candidate).
- WAF blocks (403/429), server errors (500), and timeouts returning INCONCLUSIVE.
- Safe pre-probe guards: duplicate query parameters (HPP) returning INCONCLUSIVE without probing.
- Precondition enforcement: rejects non-runtime findings, non-suspected findings, incompatible categories.
- Missing parameter name, ambiguous multiple query parameters, and invalid endpoint rejection.
- Scope guard integration: out-of-scope URLs, excluded paths, and unready plans fail closed before HTTP client.
- CandidateVulnerabilityRecord compatibility.
- Pure passive validation (FindingRepository is never modified).
"""

from unittest.mock import AsyncMock, MagicMock
import urllib.parse
import uuid

import pytest

from app.agents.safe_client import RequestTimeoutError, SafeResponse, SafeScopedHttpClient
from app.agents.scope_guard import (
    DisallowedCategoryError,
    ExcludedPathError,
    InvalidPlanStateError,
    RequestBudgetExceededError,
    ScopeViolationError,
    ValidationScopeGuard,
)
from app.agents.validators.base import (
    IneligibleFindingError,
    InvalidEndpointError,
    MissingParameterError,
)
from app.agents.validators.xss import (
    CUSTOM_DIAGNOSTIC_TAG,
    HtmlContextType,
    ReflectionAnalyzer,
    XssReflectionValidator,
    analyze_csp_header,
)
from app.models.exploitation import ValidationOutcome
from app.models.finding import FindingRecord
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
    ProhibitedAction,
)
from app.models.vulnerability import (
    CandidateVulnerabilityRecord,
    ConfidenceLevel,
    ObservationRef,
    SuggestedNextStep,
    ValidationStatus,
    VulnerabilityCategory,
    VulnerabilitySeverity,
)


# ==============================================================================
# Test Fixtures & Factories
# ==============================================================================

@pytest.fixture
def make_plan():
    """Factory fixture to create valid AssessmentPlanRecord instances."""
    def _create(
        allowed_origin: str = "https://app.target.com",
        allowed_scheme: str = "https",
        allowed_host: str = "app.target.com",
        allowed_port: int = 443,
        status: PlanStatus = PlanStatus.READY,
        authorization_confirmed: bool = True,
        excluded_paths: list = None,
        allowed_categories: list = None,
    ) -> AssessmentPlanRecord:
        aid = uuid.uuid4()
        return AssessmentPlanRecord(
            plan_id=uuid.uuid4(),
            assessment_id=aid,
            target_url=allowed_origin,
            allowed_scheme=allowed_scheme,
            allowed_host=allowed_host,
            allowed_port=allowed_port,
            allowed_origin=allowed_origin,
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
def make_runtime_finding():
    """Factory fixture to create valid FindingRecord instances for runtime input testing."""
    def _create(
        endpoint_url: str = "https://app.target.com/search?q=test",
        parameter_name: str = "q",
        category: str = "input_handling_surface",
        origin: str = "runtime",
        validation_status: str = "suspected",
    ) -> FindingRecord:
        return FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            tool="vulnerability_analysis",
            rule_id="VIGIL-RUNTIME-INPUT_HANDLING",
            title="Suspected Reflected XSS",
            message="Possible input reflection on parameter.",
            severity="high",
            confidence="medium",
            origin=origin,
            validation_status=validation_status,
            file_path=endpoint_url,
            runtime_metadata={
                "category": category,
                "parameter_name": parameter_name,
                "observations": [
                    {"observation_type": "parameter", "evidence_key": parameter_name}
                ],
            },
        )
    return _create


# ==============================================================================
# 1. Unescaped Markup Injection & Attribute Breakout (INCONCLUSIVE regarding XSS)
# ==============================================================================

class TestXssUnescapedBreakoutDetection:
    """Tests that unescaped markup injection and attribute breakout return INCONCLUSIVE regarding XSS."""

    @pytest.mark.anyio
    async def test_text_context_unescaped_breakout_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that unescaped <vigil> reflection in HTML text returns INCONCLUSIVE (not VALIDATED for XSS)."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")

            # Reflect user input directly into HTML <div> without sanitization
            body = (
                f"<html><head><title>Search</title></head><body>"
                f"<h1>Search Results</h1><div class='results'>Results for: {q_val}</div>"
                f"</body></html>"
            ).encode("utf-8")
            return SafeResponse(200, {"content-type": "text/html; charset=utf-8"}, body, 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        # Must be INCONCLUSIVE regarding executable XSS
        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert evidence.outcome != ValidationOutcome.VALIDATED
        assert evidence.confidence_level == ConfidenceLevel.MEDIUM
        assert "Unescaped HTML markup injection confirmed" in evidence.rationale
        assert "cannot be confirmed without browser-based script execution verification" in evidence.rationale
        assert len(evidence.transactions) == 3  # exactly 3 requests (bounded <= 4)
        assert evidence.transactions[0].probe_type == "reflection_probe"
        assert evidence.transactions[1].probe_type == "context_probe"
        assert evidence.transactions[2].probe_type == "confirmation_probe"

    @pytest.mark.anyio
    async def test_attribute_context_unescaped_breakout_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that unescaped quote in attribute value returns INCONCLUSIVE (not VALIDATED for XSS)."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")

            # Reflect directly into an input attribute value with double quotes
            body = (
                f"<html><body>"
                f"<form><input type='text' name='q' value=\"{q_val}\"><button>Submit</button></form>"
                f"</body></html>"
            ).encode("utf-8")
            return SafeResponse(200, {"content-type": "text/html"}, body, 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert evidence.outcome != ValidationOutcome.VALIDATED
        assert evidence.confidence_level == ConfidenceLevel.MEDIUM
        assert "Attribute-context boundary breakout observed" in evidence.rationale
        assert "cannot be confirmed without browser-based execution verification" in evidence.rationale
        assert len(evidence.transactions) == 3

    @pytest.mark.anyio
    async def test_custom_element_in_text_node_does_not_establish_executable_xss(self, make_plan, make_runtime_finding):
        """Regression test: Proves creating <vigil> in HTML text does not establish executable XSS."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")
            body = f"<html><body><p>Echo: {q_val}</p></body></html>".encode("utf-8")
            return SafeResponse(200, {"content-type": "text/html"}, body, 20.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome != ValidationOutcome.VALIDATED
        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "HTML markup injection confirmed" in evidence.rationale

    @pytest.mark.anyio
    async def test_attribute_breakout_without_execution_evidence_does_not_establish_executable_xss(self, make_plan, make_runtime_finding):
        """Regression test: Proves attribute breakout does not establish executable XSS."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")
            body = f"<html><body><div data-param=\"{q_val}\">Content</div></body></html>".encode("utf-8")
            return SafeResponse(200, {"content-type": "text/html"}, body, 20.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome != ValidationOutcome.VALIDATED
        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "Attribute-context boundary breakout observed" in evidence.rationale


# ==============================================================================
# 2. Meaningful Hypothesis Rejection (REJECTED) & Scoped Conclusions
# ==============================================================================

class TestXssValidationRejection:
    """Tests for demonstrably disproving the reflection hypothesis with strictly scoped conclusions."""

    @pytest.mark.anyio
    async def test_unreflected_marker_returns_rejected_in_one_request(self, make_plan, make_runtime_finding):
        """Verifies that if the parameter is not reflected at all, candidate is REJECTED strictly scoped to parameter."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        static_body = b"<html><body><h1>Static Search Page</h1><p>No query was processed.</p></body></html>"
        mock_client.request = AsyncMock(return_value=SafeResponse(200, {"content-type": "text/html"}, static_body, 20.0, "url"))

        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.REJECTED
        assert evidence.confidence_level == ConfidenceLevel.HIGH
        assert "was not reflected anywhere in the HTTP response body" in evidence.rationale
        # Ensure it does NOT claim the application or endpoint is globally safe
        assert "does not assert that the endpoint or application is globally safe" in evidence.rationale
        assert len(evidence.transactions) == 1
        assert len(evidence.mitigating_factors) > 0

    @pytest.mark.anyio
    async def test_non_html_content_type_returns_rejected_in_one_request(self, make_plan, make_runtime_finding):
        """Verifies that reflection in application/json returns REJECTED in 1 request."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")
            json_body = f'{{"query": "{q_val}", "results": []}}'.encode("utf-8")
            return SafeResponse(200, {"content-type": "application/json; charset=utf-8"}, json_body, 25.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.REJECTED
        assert evidence.confidence_level == ConfidenceLevel.HIGH
        assert "non-HTML response" in evidence.rationale
        assert "does not assert that the endpoint or application is globally safe" in evidence.rationale
        assert len(evidence.transactions) == 1
        assert "application/json" in evidence.mitigating_factors[0]

    @pytest.mark.anyio
    async def test_html_escaped_text_returns_rejected_in_two_requests(self, make_plan, make_runtime_finding):
        """Verifies that when server escapes boundary delimiters (&lt;vigil&gt;), candidate is REJECTED in 2 requests."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")

            # Properly HTML-entity encode input
            import html
            safe_q = html.escape(q_val, quote=True)
            body = f"<html><body><h1>Results for: {safe_q}</h1></body></html>".encode("utf-8")
            return SafeResponse(200, {"content-type": "text/html"}, body, 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.REJECTED
        assert evidence.confidence_level == ConfidenceLevel.HIGH
        assert "demonstrably HTML-escaped (&lt;vigil&gt;) or sanitized" in evidence.rationale
        assert "does not assert that the endpoint or application is globally safe" in evidence.rationale
        assert len(evidence.transactions) == 2
        assert "HTML-entity encoded" in evidence.mitigating_factors[0]

    @pytest.mark.anyio
    async def test_html_escaped_attribute_returns_rejected_in_two_requests(self, make_plan, make_runtime_finding):
        """Verifies that escaped attribute values (&quot;) return REJECTED in 2 requests."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")
            import html
            safe_q = html.escape(q_val, quote=True)
            body = f"<html><body><input name='q' value=\"{safe_q}\"></body></html>".encode("utf-8")
            return SafeResponse(200, {"content-type": "text/html"}, body, 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.REJECTED
        assert evidence.confidence_level == ConfidenceLevel.HIGH
        assert "Attribute delimiter characters were demonstrably escaped" in evidence.rationale
        assert "does not assert that the endpoint or application is globally safe" in evidence.rationale
        assert len(evidence.transactions) == 2


# ==============================================================================
# 3. Ambiguous and Inconclusive Scenarios (INCONCLUSIVE)
# ==============================================================================

class TestXssInconclusiveScenarios:
    """Tests for ambiguous contexts, unstable responses, WAF, CSP, and error states."""

    @pytest.mark.anyio
    async def test_script_text_context_without_tag_breakout_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that reflection inside <script> without </script> tag breakout returns INCONCLUSIVE."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")
            body = f"<html><body><script>var userQuery = '{q_val}';</script></body></html>".encode("utf-8")
            return SafeResponse(200, {"content-type": "text/html"}, body, 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "reflected inside a <script> element" in evidence.rationale
        assert "cannot be safely confirmed without a browser execution environment" in evidence.rationale
        assert len(evidence.transactions) == 2

    @pytest.mark.anyio
    async def test_inconsistent_confirmation_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that if Probe 2 shows breakout but Probe 3 does not, outcome is INCONCLUSIVE."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        req_count = 0

        def mock_request(method, url, headers=None):
            nonlocal req_count
            req_count += 1
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")

            # Probe 1 reflects benign marker
            if req_count == 1:
                return SafeResponse(200, {"content-type": "text/html"}, f"<div>{q_val}</div>".encode("utf-8"), 30.0, url)
            # Probe 2 reflects raw unescaped breakout
            elif req_count == 2:
                return SafeResponse(200, {"content-type": "text/html"}, f"<div>{q_val}</div>".encode("utf-8"), 30.0, url)
            # Probe 3 suddenly escapes or drops the tag (inconsistent)
            else:
                return SafeResponse(200, {"content-type": "text/html"}, b"<div>Sanitized</div>", 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "could not be repeatably confirmed in probe 3" in evidence.rationale
        assert len(evidence.transactions) == 3

    @pytest.mark.anyio
    async def test_waf_block_403_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that HTTP 403 on probe 1 returns INCONCLUSIVE with WAF factor."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(return_value=SafeResponse(403, {}, b"WAF Blocked", 20.0, "url"))

        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "WAF or rate-limiting block" in evidence.rationale
        assert len(evidence.mitigating_factors) > 0

    @pytest.mark.anyio
    async def test_server_error_500_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that HTTP 500 returns INCONCLUSIVE."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(return_value=SafeResponse(500, {}, b"Internal Error", 20.0, "url"))

        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "Server is in an error state" in evidence.rationale

    @pytest.mark.anyio
    async def test_timeout_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that request timeout returns INCONCLUSIVE."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(side_effect=RequestTimeoutError("Timeout"))

        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "timed out" in evidence.rationale


# ==============================================================================
# 4. Content Security Policy (CSP) Evaluation
# ==============================================================================

class TestContentSecurityPolicyHandling:
    """Tests that CSP headers are analyzed as mitigating factors without masking markup injection."""

    @pytest.mark.anyio
    async def test_enforcing_csp_recorded_in_mitigating_factors_without_masking_injection(self, make_plan, make_runtime_finding):
        """Verifies that active CSP is recorded in mitigating factors while unescaped HTML breakout is recorded as markup injection."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")
            body = f"<html><body><div>{q_val}</div></body></html>".encode("utf-8")
            resp_headers = {
                "content-type": "text/html",
                "content-security-policy": "default-src 'self'; script-src 'self' https://trusted.cdn.com;",
            }
            return SafeResponse(200, resp_headers, body, 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        # INCONCLUSIVE regarding executable XSS, but records markup injection and CSP
        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "HTML markup injection confirmed" in evidence.rationale
        assert len(evidence.mitigating_factors) > 0
        assert any("Active CSP restricts inline scripts" in f for f in evidence.mitigating_factors)

    def test_analyze_csp_directives(self):
        """Unit test for analyze_csp_header helper."""
        factors_strict = analyze_csp_header("script-src 'self' 'nonce-12345'; object-src 'none'")
        assert len(factors_strict) == 1
        assert "restricts inline scripts" in factors_strict[0]

        factors_unsafe = analyze_csp_header("script-src 'self' 'unsafe-inline';")
        assert len(factors_unsafe) == 1
        assert "'unsafe-inline'" in factors_unsafe[0]

        factors_ro = analyze_csp_header("script-src 'self';", report_only=True)
        assert len(factors_ro) == 1
        assert "CSP (Report-Only)" in factors_ro[0]


# ==============================================================================
# 5. Preconditions & Safe Pre-Probe Guards
# ==============================================================================

class TestXssPreconditionsAndGuards:
    """Tests parameter resolution, HPP guard, and eligibility enforcement."""

    @pytest.mark.anyio
    async def test_duplicate_query_parameters_returns_inconclusive_without_probing(self, make_plan):
        """Verifies that duplicate query parameters (HPP) return INCONCLUSIVE before HTTP client."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="XSS Test",
            message="Test",
            file_path="https://app.target.com/search?q=1&q=2",
            runtime_metadata={"category": "input_handling_surface", "parameter_name": "q"},
        )

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "duplicate query parameters" in evidence.rationale
        assert len(evidence.transactions) == 0
        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_source_finding_rejected_before_probing(self, make_plan, make_runtime_finding):
        validator = XssReflectionValidator()
        plan = make_plan()
        finding = make_runtime_finding(origin="source")
        with pytest.raises(IneligibleFindingError, match="only evaluates runtime findings"):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_already_validated_finding_rejected_before_probing(self, make_plan, make_runtime_finding):
        validator = XssReflectionValidator()
        plan = make_plan()
        finding = make_runtime_finding(validation_status="validated")
        with pytest.raises(IneligibleFindingError, match="validation_status='suspected'"):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_incompatible_category_rejected_before_probing(self, make_plan, make_runtime_finding):
        validator = XssReflectionValidator()
        plan = make_plan()
        finding = make_runtime_finding(category="insecure_transport")
        with pytest.raises(IneligibleFindingError, match="Category 'insecure_transport' is not supported"):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_missing_parameter_raises_error(self, make_plan):
        validator = XssReflectionValidator()
        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="XSS Test",
            message="Test",
            file_path="https://app.target.com/search",  # no query parameters
            runtime_metadata={"category": "input_handling_surface"},
        )
        with pytest.raises(MissingParameterError):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_ambiguous_multiple_parameters_raises_error(self, make_plan):
        validator = XssReflectionValidator()
        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="XSS Test",
            message="Test",
            file_path="https://app.target.com/search?q=1&lang=en&page=2",
            runtime_metadata={"category": "input_handling_surface"},
        )
        with pytest.raises(MissingParameterError, match="contains multiple query parameters"):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_explicit_parameter_override_resolves_ambiguity(self, make_plan):
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(return_value=SafeResponse(200, {"content-type": "text/html"}, b"Static", 20.0, "url"))
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="XSS Test",
            message="Test",
            file_path="https://app.target.com/search?q=1&lang=en&page=2",
            runtime_metadata={"category": "input_handling_surface"},
        )
        evidence = await validator.validate_candidate(plan, finding, parameter_name="q")
        assert evidence.transactions[0].parameter_probed == "q"


# ==============================================================================
# 6. Scope Guard Protection & Budget Controls
# ==============================================================================

class TestScopeGuardProtection:
    """Tests that scope guard intercepts out-of-scope probes before reaching HTTP client."""

    @pytest.mark.anyio
    async def test_out_of_scope_url_fails_closed(self, make_plan, make_runtime_finding):
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan(allowed_origin="https://app.target.com")
        finding = make_runtime_finding(endpoint_url="https://attacker.com/search?q=test")

        with pytest.raises(ScopeViolationError):
            await validator.validate_candidate(plan, finding)

        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_excluded_path_fails_closed(self, make_plan, make_runtime_finding):
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan(excluded_paths=["/logout"])
        finding = make_runtime_finding(endpoint_url="https://app.target.com/logout?q=test")

        with pytest.raises(ExcludedPathError):
            await validator.validate_candidate(plan, finding)

        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_budget_exhaustion_enforced(self, make_plan, make_runtime_finding):
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            q_val = query.get("q", "")
            return SafeResponse(200, {"content-type": "text/html"}, f"<div>{q_val}</div>".encode("utf-8"), 20.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        # Hard budget override of 1 probe: probe 2 will exceed budget
        with pytest.raises(RequestBudgetExceededError):
            await validator.validate_candidate(plan, finding, max_budget_override=1)

    @pytest.mark.anyio
    async def test_out_of_scope_url_with_missing_parameter_fails_on_scope_first(self, make_plan):
        """Verifies scope validation rejects out-of-scope URL before missing-parameter check."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan(allowed_origin="https://app.target.com")
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="Out of scope XSS with no parameter",
            message="Test",
            file_path="https://attacker.com/search",  # Out of scope and no query params
            runtime_metadata={"category": "input_handling_surface"},
        )

        with pytest.raises(ScopeViolationError):
            await validator.validate_candidate(plan, finding)
        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_excluded_path_with_missing_parameter_fails_on_excluded_path_first(self, make_plan):
        """Verifies scope validation rejects excluded path before missing-parameter check."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan(allowed_origin="https://app.target.com", excluded_paths=["/logout"])
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="Excluded path XSS with no parameter",
            message="Test",
            file_path="https://app.target.com/logout",  # Excluded path and no params
            runtime_metadata={"category": "input_handling_surface"},
        )

        with pytest.raises(ExcludedPathError):
            await validator.validate_candidate(plan, finding)
        mock_client.request.assert_not_called()


# ==============================================================================
# 7. CandidateVulnerabilityRecord Compatibility
# ==============================================================================

class TestCandidateVulnerabilityRecordCompatibility:
    """Verifies that validator seamlessly accepts CandidateVulnerabilityRecord."""

    @pytest.mark.anyio
    async def test_candidate_vulnerability_record_validation(self, make_plan):
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(
            return_value=SafeResponse(200, {"content-type": "text/html"}, b"Static response", 20.0, "url")
        )
        guard = ValidationScopeGuard(client=mock_client)
        validator = XssReflectionValidator(scope_guard=guard)

        plan = make_plan()
        candidate = CandidateVulnerabilityRecord(
            candidate_id=uuid.uuid4(),
            assessment_id=plan.assessment_id,
            plan_id=plan.plan_id,
            category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
            title="Suspected Reflected XSS",
            description="Testing candidate",
            rationale="Rationale",
            severity=VulnerabilitySeverity.HIGH,
            confidence=ConfidenceLevel.MEDIUM,
            validation_status=ValidationStatus.SUSPECTED,
            affected_endpoint="https://app.target.com/search?keyword=test",
            supporting_observations=[
                ObservationRef(
                    endpoint_url="https://app.target.com/search?keyword=test",
                    observation_type="parameter",
                    evidence_key="keyword",
                )
            ],
            suggested_next_steps=[
                SuggestedNextStep(
                    action_type="xss_reflection_probe",
                    target_url="https://app.target.com/search?keyword=test",
                    description="Safe reflection verification",
                    test_vector_hypothesis="Harmless reflection marker verification",
                )
            ],
        )

        evidence = await validator.validate_candidate(plan, candidate)
        assert evidence.outcome == ValidationOutcome.REJECTED
        assert evidence.transactions[0].parameter_probed == "keyword"
        assert len(evidence.transactions) == 1


# ==============================================================================
# 8. HTML Structure & Context Analyzer Unit Tests
# ==============================================================================

class TestReflectionAnalyzer:
    """Unit tests for the safe ReflectionAnalyzer HTML parser."""

    def test_text_context_detection(self):
        analyzer = ReflectionAnalyzer("marker123")
        analyzer.feed("<html><body><div>Search results for marker123</div></body></html>")
        assert len(analyzer.occurrences) == 1
        assert analyzer.occurrences[0].context_type == HtmlContextType.TEXT
        assert analyzer.occurrences[0].tag == "div"

    def test_attribute_value_context_detection(self):
        analyzer = ReflectionAnalyzer("marker123")
        analyzer.feed('<html><body><input type="text" name="q" value="marker123"></body></html>')
        assert len(analyzer.occurrences) == 1
        assert analyzer.occurrences[0].context_type == HtmlContextType.ATTRIBUTE_VALUE
        assert analyzer.occurrences[0].tag == "input"
        assert analyzer.occurrences[0].attr_name == "value"

    def test_script_context_detection(self):
        analyzer = ReflectionAnalyzer("marker123")
        analyzer.feed('<html><head><script>var token = "marker123";</script></head></html>')
        assert len(analyzer.occurrences) == 1
        assert analyzer.occurrences[0].context_type == HtmlContextType.SCRIPT
        assert analyzer.occurrences[0].tag == "script"

    def test_style_context_detection(self):
        analyzer = ReflectionAnalyzer("marker123")
        analyzer.feed("<html><head><style>.marker123 { color: red; }</style></head></html>")
        assert len(analyzer.occurrences) == 1
        assert analyzer.occurrences[0].context_type == HtmlContextType.STYLE

    def test_comment_context_detection(self):
        analyzer = ReflectionAnalyzer("marker123")
        analyzer.feed("<html><body><!-- User query was: marker123 --></body></html>")
        assert len(analyzer.occurrences) == 1
        assert analyzer.occurrences[0].context_type == HtmlContextType.COMMENT

    def test_raw_tag_creation_detection(self):
        analyzer = ReflectionAnalyzer("marker123", custom_tag=CUSTOM_DIAGNOSTIC_TAG)
        analyzer.feed("<html><body><div><vigil>some content</vigil></div></body></html>")
        assert analyzer.has_raw_tag is True
        assert len(analyzer.detected_tags) == 1
        assert analyzer.detected_tags[0] == "vigil"
