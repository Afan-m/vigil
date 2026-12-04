"""Unit tests for the Vigil Standalone SQL Injection Validator.

Verifies:
- True/False boolean condition detection returning VALIDATED with repeatable proof.
- Bounded request count (<= 6 requests per candidate).
- Disproved hypothesis returning REJECTED on identical responses on stable baseline.
- Inconclusive outcomes on unstable baseline, HTTP 500 errors, WAF blocks, and timeouts.
- Database error strings alone do NOT result in VALIDATED.
- Length differences alone do NOT result in VALIDATED.
- Precondition enforcement: rejects non-runtime findings, non-suspected findings, incompatible categories.
- Missing parameter name and invalid endpoint rejection.
- Safe pre-probe guards: unknown SQL context, empty parameters, special characters, and duplicate parameters (HPP).
- Scope guard integration: out-of-scope URLs, excluded paths, and unready plans fail closed before HTTP client.
- Dynamic token response normalization.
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
    calculate_similarity,
    normalize_response_text,
)
from app.agents.validators.sqli import SqlInjectionValidator, build_sqli_payloads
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
        endpoint_url: str = "https://app.target.com/products?category=books",
        parameter_name: str = "category",
        category: str = "input_handling_surface",
        origin: str = "runtime",
        validation_status: str = "suspected",
        sql_context: str = "string",
    ) -> FindingRecord:
        return FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            tool="vulnerability_analysis",
            rule_id="VIGIL-RUNTIME-INPUT_HANDLING",
            title="Suspected SQL Injection",
            message="Possible injection on parameter.",
            severity="high",
            confidence="medium",
            origin=origin,
            validation_status=validation_status,
            file_path=endpoint_url,
            runtime_metadata={
                "category": category,
                "parameter_name": parameter_name,
                "sql_context": sql_context,
                "observations": [
                    {"observation_type": "parameter", "evidence_key": parameter_name}
                ],
            },
        )
    return _create


# ==============================================================================
# 1. Successful Differential Validation (VALIDATED)
# ==============================================================================

class TestSqlInjectionValidationSuccess:
    """Tests for successful reproducible SQLi detection via boolean differential."""

    @pytest.mark.anyio
    async def test_reproducible_boolean_differential_returns_validated(self, make_plan, make_runtime_finding):
        """Verifies that stable baseline + identical True conditions + distinct False conditions confirms SQLi."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            cat = query.get("category", "")

            # Baseline and True conditions (1=1 and 2=2) return full result set
            if cat in ("books", "books' AND '1'='1", "books' AND '2'='2"):
                body = b"<html><body><h1>Results for Books</h1><div>Item 1</div><div>Item 2</div><div>Item 3</div><div>Item 4</div><div>Item 5</div></body></html>"
                return SafeResponse(200, {}, body, 40.0, url)
            # False conditions (1=2 and 3=4) return zero results
            elif cat in ("books' AND '1'='2", "books' AND '3'='4"):
                body = b"<html><body><h1>No items found</h1><p>0 results match your query.</p></body></html>"
                return SafeResponse(200, {}, body, 35.0, url)
            else:
                return SafeResponse(200, {}, b"Default page", 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.VALIDATED
        assert evidence.confidence_level == ConfidenceLevel.HIGH
        assert "Reproducible boolean-differential confirmed" in evidence.rationale
        assert len(evidence.transactions) == 6  # exactly 6 requests (bounded <= 6)
        assert evidence.transactions[0].probe_type == "baseline"
        assert evidence.transactions[1].probe_type == "baseline_control"
        assert evidence.transactions[2].probe_type == "true_condition"
        assert evidence.transactions[3].probe_type == "false_condition"
        assert evidence.transactions[4].probe_type == "confirmation_true"
        assert evidence.transactions[5].probe_type == "negative_control"


# ==============================================================================
# 2. Meaningful Hypothesis Rejection (REJECTED)
# ==============================================================================

class TestSqlInjectionValidationRejection:
    """Tests for disproving the hypothesis when boolean probes produce identical output."""

    @pytest.mark.anyio
    async def test_identical_responses_returns_rejected(self, make_plan, make_runtime_finding):
        """Verifies that when True and False conditions return output identical to baseline, finding is REJECTED."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        stable_body = b"<html><body><h1>Products</h1><p>Static response regardless of input.</p></body></html>"
        mock_client.request = AsyncMock(return_value=SafeResponse(200, {}, stable_body, 20.0, "https://app.target.com/products"))

        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.REJECTED
        assert evidence.confidence_level == ConfidenceLevel.HIGH
        assert "Hypothesis disproved" in evidence.rationale
        assert len(evidence.transactions) == 6
        assert len(evidence.mitigating_factors) > 0


# ==============================================================================
# 3. Inconclusive Outcomes (INCONCLUSIVE) & False-Positive Resistance
# ==============================================================================

class TestSqlInjectionInconclusiveScenarios:
    """Tests for ambiguous, unstable, error, and blocked conditions."""

    @pytest.mark.anyio
    async def test_unstable_baseline_returns_inconclusive_early(self, make_plan, make_runtime_finding):
        """Verifies that an unstable baseline aborts after 2 requests with INCONCLUSIVE."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        # Baseline 1 and Baseline 2 return completely different content
        mock_client.request = AsyncMock(side_effect=[
            SafeResponse(200, {}, b"Page A with content alpha", 20.0, "url1"),
            SafeResponse(200, {}, b"Page B completely different content omega", 20.0, "url2"),
        ])

        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "inherently unstable" in evidence.rationale
        assert len(evidence.transactions) == 2  # Terminated early

    @pytest.mark.anyio
    async def test_baseline_http_500_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that baseline error terminates with INCONCLUSIVE after 1 request."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(return_value=SafeResponse(500, {}, b"Internal Error", 20.0, "url"))

        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "initial error state" in evidence.rationale
        assert len(evidence.transactions) == 1

    @pytest.mark.anyio
    async def test_waf_block_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that HTTP 403 or 429 returns INCONCLUSIVE and records WAF factor."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(return_value=SafeResponse(403, {}, b"WAF Blocked", 20.0, "url"))

        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "WAF or rate-limiting block" in evidence.rationale
        assert len(evidence.mitigating_factors) > 0

    @pytest.mark.anyio
    async def test_database_error_string_alone_does_not_validate(self, make_plan, make_runtime_finding):
        """Verifies that database error strings without boolean differential return INCONCLUSIVE."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        # Returns MySQL syntax error for all conditions (identical error pages)
        db_err_body = b"<html><body>Database error: You have an error in your SQL syntax near '1=1'</body></html>"
        mock_client.request = AsyncMock(return_value=SafeResponse(200, {}, db_err_body, 20.0, "url"))

        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "Database error pattern detected" in evidence.rationale
        assert "Error strings alone do not prove" in evidence.rationale

    @pytest.mark.anyio
    async def test_server_error_500_on_injection_probe_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that an HTTP 500 on an injection probe returns INCONCLUSIVE (not VALIDATED)."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(side_effect=[
            SafeResponse(200, {}, b"Baseline 1", 20.0, "url"),
            SafeResponse(200, {}, b"Baseline 1", 20.0, "url"),
            SafeResponse(500, {}, b"Internal Server Error on Injection", 20.0, "url"),
        ])

        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "Server error or syntax disruption alone does not constitute proof" in evidence.rationale

    @pytest.mark.anyio
    async def test_timeout_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that a timeout during probing returns INCONCLUSIVE."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(side_effect=RequestTimeoutError("Timeout"))

        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "timed out" in evidence.rationale

    @pytest.mark.anyio
    async def test_length_difference_alone_cannot_produce_validated(self, make_plan, make_runtime_finding):
        """Verifies that a response-length difference without normalized content change NEVER produces VALIDATED."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            cat = query.get("category", "")

            # Substantial content where length difference is >20% but similarity is ~90% (>= 0.85)
            true_body = (
                "<html><body>"
                + ("<p>Standard catalog description text for items in store.</p>" * 10)
                + "<div>Item 1</div></body></html>"
            ).encode("utf-8")

            # False body adds a 135-byte aside notice: length increases by 21.3%, but similarity is 0.90
            false_body = (
                "<html><body>"
                + ("<p>Standard catalog description text for items in store.</p>" * 10)
                + "<div>Item 1</div><aside>"
                + ("X" * 120)
                + "</aside></body></html>"
            ).encode("utf-8")

            # Baseline and True conditions
            if cat in ("books", "books' AND '1'='1", "books' AND '2'='2"):
                return SafeResponse(200, {}, true_body, 40.0, url)
            elif cat in ("books' AND '1'='2", "books' AND '3'='4"):
                return SafeResponse(200, {}, false_body, 35.0, url)
            else:
                return SafeResponse(200, {}, b"Default page", 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        # Must NOT be VALIDATED because normalized content similarity is >= 0.85
        assert evidence.outcome != ValidationOutcome.VALIDATED
        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE

    @pytest.mark.anyio
    async def test_negative_control_contradiction_mismatch_returns_inconclusive(self, make_plan, make_runtime_finding):
        """Verifies that if False 1 and False 2 produce inconsistent results, outcome is INCONCLUSIVE."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)

        def mock_request(method, url, headers=None):
            parsed = urllib.parse.urlsplit(url)
            query = dict(urllib.parse.parse_qsl(parsed.query))
            cat = query.get("category", "")

            # Baseline and True conditions
            if cat in ("books", "books' AND '1'='1", "books' AND '2'='2"):
                body = b"<html><body><h1>Results for Books</h1><div>Item 1</div><div>Item 2</div></body></html>"
                return SafeResponse(200, {}, body, 40.0, url)
            elif cat == "books' AND '1'='2":
                # False 1 returns 0 results
                body = b"<html><body><h1>No items found</h1><p>0 results match.</p></body></html>"
                return SafeResponse(200, {}, body, 35.0, url)
            elif cat == "books' AND '3'='4":
                # False 2 returns something completely different (contradictions do not agree)
                body = b"<html><body><h1>Different System State</h1><p>Something anomalous occurred.</p></body></html>"
                return SafeResponse(200, {}, body, 35.0, url)
            else:
                return SafeResponse(200, {}, b"Default page", 30.0, url)

        mock_client.request = AsyncMock(side_effect=mock_request)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        evidence = await validator.validate_candidate(plan, finding)

        # Contradictions are inconsistent (sim_false1_false2 < 0.95), so it must be INCONCLUSIVE
        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "ambiguous" in evidence.rationale


# ==============================================================================
# 4. Safe Pre-Probe Guards & SQL Context Resolution
# ==============================================================================

class TestPreProbeSafetyGuards:
    """Tests that validator aborts with INCONCLUSIVE before sending probes when prerequisites are unmet."""

    @pytest.mark.anyio
    async def test_unknown_sql_context_returns_inconclusive_without_probing(self, make_plan):
        """Verifies that if SQL context cannot be established, validator returns INCONCLUSIVE with 0 probes."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="SQLi Test",
            message="Test",
            file_path="https://app.target.com/items?id=unknown123",
            runtime_metadata={"category": "input_handling_surface", "parameter_name": "id"},
        )

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "SQL syntax context" in evidence.rationale
        assert len(evidence.transactions) == 0
        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_empty_parameter_value_returns_inconclusive_without_probing(self, make_plan):
        """Verifies that an empty parameter value returns INCONCLUSIVE with 0 probes."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="SQLi Test",
            message="Test",
            file_path="https://app.target.com/items?id=",
            runtime_metadata={
                "category": "input_handling_surface",
                "parameter_name": "id",
                "sql_context": "numeric",
            },
        )

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "value is empty" in evidence.rationale
        assert len(evidence.transactions) == 0
        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_special_characters_in_parameter_value_returns_inconclusive(self, make_plan):
        """Verifies that pre-existing quotes or comments return INCONCLUSIVE with 0 probes."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="SQLi Test",
            message="Test",
            file_path="https://app.target.com/items?id=admin'--",
            runtime_metadata={
                "category": "input_handling_surface",
                "parameter_name": "id",
                "sql_context": "string",
            },
        )

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "pre-existing quotes, comments, or special characters" in evidence.rationale
        assert len(evidence.transactions) == 0
        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_duplicate_query_parameters_returns_inconclusive(self, make_plan):
        """Verifies that duplicate query parameters (HPP) return INCONCLUSIVE with 0 probes."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="SQLi Test",
            message="Test",
            file_path="https://app.target.com/items?id=1&id=2",
            runtime_metadata={
                "category": "input_handling_surface",
                "parameter_name": "id",
                "sql_context": "numeric",
            },
        )

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "duplicate query parameters" in evidence.rationale
        assert len(evidence.transactions) == 0
        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_numeric_context_mismatch_returns_inconclusive(self, make_plan):
        """Verifies that non-numeric parameter value for numeric context returns INCONCLUSIVE with 0 probes."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="SQLi Test",
            message="Test",
            file_path="https://app.target.com/items?id=books",
            runtime_metadata={
                "category": "input_handling_surface",
                "parameter_name": "id",
                "sql_context": "numeric",
            },
        )

        evidence = await validator.validate_candidate(plan, finding)

        assert evidence.outcome == ValidationOutcome.INCONCLUSIVE
        assert "not numeric" in evidence.rationale
        assert len(evidence.transactions) == 0
        mock_client.request.assert_not_called()


# ==============================================================================
# 5. Precondition & Eligibility Enforcement
# ==============================================================================

class TestValidatorEligibilityAndPreconditions:
    """Tests that validator strictly rejects ineligible findings and malformed inputs."""

    @pytest.mark.anyio
    async def test_source_finding_rejected(self, make_plan, make_runtime_finding):
        validator = SqlInjectionValidator()
        plan = make_plan()
        finding = make_runtime_finding(origin="source")
        with pytest.raises(IneligibleFindingError, match="only evaluates runtime findings"):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_already_validated_finding_rejected(self, make_plan, make_runtime_finding):
        validator = SqlInjectionValidator()
        plan = make_plan()
        finding = make_runtime_finding(validation_status="validated")
        with pytest.raises(IneligibleFindingError, match="validation_status='suspected'"):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_incompatible_category_rejected(self, make_plan, make_runtime_finding):
        validator = SqlInjectionValidator()
        plan = make_plan()
        finding = make_runtime_finding(category="insecure_transport")
        with pytest.raises(IneligibleFindingError, match="Category 'insecure_transport' is not supported"):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_missing_parameter_name_raises_error(self, make_plan):
        validator = SqlInjectionValidator()
        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="SQLi Test",
            message="Test",
            file_path="https://app.target.com/items",  # no query params
            runtime_metadata={"category": "input_handling_surface"},
        )
        with pytest.raises(MissingParameterError, match="does not specify a target parameter name"):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_ambiguous_multiple_parameters_raises_error(self, make_plan):
        validator = SqlInjectionValidator()
        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="SQLi Test",
            message="Test",
            file_path="https://app.target.com/items?cat=1&sort=asc&page=2",  # multiple params
            runtime_metadata={"category": "input_handling_surface"},
        )
        with pytest.raises(MissingParameterError, match="contains multiple query parameters"):
            await validator.validate_candidate(plan, finding)

    @pytest.mark.anyio
    async def test_explicit_parameter_override_resolves_ambiguity(self, make_plan):
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(return_value=SafeResponse(200, {}, b"Content", 20.0, "url"))
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="SQLi Test",
            message="Test",
            file_path="https://app.target.com/items?cat=1&sort=asc&page=2",
            runtime_metadata={"category": "input_handling_surface", "sql_context": "numeric"},
        )
        # Passing parameter_name="cat" explicitly resolves multiple parameters
        evidence = await validator.validate_candidate(plan, finding, parameter_name="cat")
        assert evidence.transactions[0].parameter_probed == "cat"

    @pytest.mark.anyio
    async def test_empty_endpoint_raises_invalid_endpoint_error(self, make_plan):
        validator = SqlInjectionValidator()
        plan = make_plan()
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="SQLi Test",
            message="Test",
            file_path="   ",
            runtime_metadata={"category": "input_handling_surface", "parameter_name": "id"},
        )
        with pytest.raises(InvalidEndpointError, match="does not specify an affected endpoint URL"):
            await validator.validate_candidate(plan, finding)


# ==============================================================================
# 6. Scope Guard Protection & Client Isolation
# ==============================================================================

class TestScopeGuardIsolation:
    """Tests that scope guard intercepts out-of-scope probes before reaching HTTP client."""

    @pytest.mark.anyio
    async def test_out_of_scope_url_fails_closed_before_http_client(self, make_plan, make_runtime_finding):
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan(allowed_origin="https://app.target.com")
        finding = make_runtime_finding(endpoint_url="https://attacker.com/products?category=books")

        with pytest.raises(ScopeViolationError):
            await validator.validate_candidate(plan, finding)

        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_excluded_path_fails_closed_before_http_client(self, make_plan, make_runtime_finding):
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan(excluded_paths=["/logout"])
        finding = make_runtime_finding(endpoint_url="https://app.target.com/logout?category=books")

        with pytest.raises(ExcludedPathError):
            await validator.validate_candidate(plan, finding)

        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_disallowed_category_fails_closed_before_http_client(self, make_plan, make_runtime_finding):
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        # Plan does NOT include INPUT_VALIDATION
        plan = make_plan(allowed_categories=[AssessmentCategory.RECONNAISSANCE])
        finding = make_runtime_finding()

        with pytest.raises(DisallowedCategoryError):
            await validator.validate_candidate(plan, finding)

        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_budget_exhaustion_enforced_by_scope_guard(self, make_plan, make_runtime_finding):
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        mock_client.request = AsyncMock(return_value=SafeResponse(200, {}, b"Page", 20.0, "url"))
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        finding = make_runtime_finding()

        # Hard cap override of 2 probes: probe 3 should fail
        with pytest.raises(RequestBudgetExceededError):
            await validator.validate_candidate(plan, finding, max_budget_override=2)

    @pytest.mark.anyio
    async def test_out_of_scope_url_with_missing_parameter_fails_on_scope_first(self, make_plan):
        """Verifies scope validation rejects out-of-scope URL before missing-parameter check."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan(allowed_origin="https://app.target.com")
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="Out of scope SQLi with no parameter",
            message="Test",
            file_path="https://attacker.com/items",  # Out of scope and no query params
            runtime_metadata={"category": "input_handling_surface"},
        )

        with pytest.raises(ScopeViolationError):
            await validator.validate_candidate(plan, finding)
        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_out_of_scope_url_with_duplicate_parameters_fails_on_scope_first(self, make_plan):
        """Verifies scope validation rejects out-of-scope URL before duplicate-parameter heuristic."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan(allowed_origin="https://app.target.com")
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="Out of scope SQLi with duplicate parameters",
            message="Test",
            file_path="https://attacker.com/items?id=1&id=2",  # Out of scope and HPP
            runtime_metadata={"category": "input_handling_surface", "parameter_name": "id", "sql_context": "numeric"},
        )

        with pytest.raises(ScopeViolationError):
            await validator.validate_candidate(plan, finding)
        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_out_of_scope_url_with_unknown_sql_context_fails_on_scope_first(self, make_plan):
        """Verifies scope validation rejects out-of-scope URL before SQL-context heuristic."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan(allowed_origin="https://app.target.com")
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="Out of scope SQLi with unknown context",
            message="Test",
            file_path="https://attacker.com/items?id=test",  # Out of scope and no sql_context
            runtime_metadata={"category": "input_handling_surface", "parameter_name": "id"},
        )

        with pytest.raises(ScopeViolationError):
            await validator.validate_candidate(plan, finding)
        mock_client.request.assert_not_called()

    @pytest.mark.anyio
    async def test_excluded_path_with_missing_parameter_fails_on_excluded_path_first(self, make_plan):
        """Verifies scope validation rejects excluded path before missing-parameter check."""
        mock_client = MagicMock(spec=SafeScopedHttpClient)
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan(allowed_origin="https://app.target.com", excluded_paths=["/logout"])
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=uuid.uuid4(),
            origin="runtime",
            validation_status="suspected",
            title="Excluded path SQLi with no parameter",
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
        mock_client.request = AsyncMock(return_value=SafeResponse(200, {}, b"Static response", 20.0, "url"))
        guard = ValidationScopeGuard(client=mock_client)
        validator = SqlInjectionValidator(scope_guard=guard)

        plan = make_plan()
        candidate = CandidateVulnerabilityRecord(
            candidate_id=uuid.uuid4(),
            assessment_id=plan.assessment_id,
            plan_id=plan.plan_id,
            category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
            title="Suspected SQL Injection",
            description="Testing candidate",
            rationale="Rationale",
            severity=VulnerabilitySeverity.HIGH,
            confidence=ConfidenceLevel.MEDIUM,
            validation_status=ValidationStatus.SUSPECTED,
            affected_endpoint="https://app.target.com/items?id=123",
            supporting_observations=[
                ObservationRef(
                    endpoint_url="https://app.target.com/items?id=123",
                    observation_type="parameter",
                    evidence_key="id",
                )
            ],
            suggested_next_steps=[
                SuggestedNextStep(
                    action_type="sqli_probe",
                    target_url="https://app.target.com/items?id=123",
                    description="Non-destructive boolean verification",
                    test_vector_hypothesis="Suspected numeric SQL injection in id parameter",
                )
            ],
        )

        evidence = await validator.validate_candidate(plan, candidate)
        assert evidence.outcome == ValidationOutcome.REJECTED
        assert evidence.transactions[0].parameter_probed == "id"
        assert len(evidence.transactions) == 6


# ==============================================================================
# 8. Response Normalization & Negative Controls
# ==============================================================================

class TestNormalizationAndControls:
    """Tests dynamic token replacement in response normalization and payload construction."""

    def test_normalize_strips_timestamps_and_uuids(self):
        raw = "Item page generated on 2026-11-22T14:30:00Z with req_id: abcd-12345678 and token 123e4567-e89b-12d3-a456-426614174000"
        normalized = normalize_response_text(raw)
        assert "[TIMESTAMP]" in normalized
        assert "[UUID]" in normalized
        assert "2026-11-22" not in normalized

    def test_calculate_similarity_with_dynamic_noise(self):
        body1 = "<html><body>Items for user. Time: 2026-11-22T10:00:00Z. Req: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee</body></html>"
        body2 = "<html><body>Items for user. Time: 2026-11-22T10:05:00Z. Req: 11111111-2222-3333-4444-555555555555</body></html>"
        # Without normalization these would have lower similarity; with normalization they are identical
        assert calculate_similarity(body1, body2) == 1.0

    def test_numeric_and_string_payload_builders(self):
        t1_num, f1_num, t2_num, f2_num = build_sqli_payloads("42", "numeric")
        assert t1_num == "42 AND 1=1"
        assert f1_num == "42 AND 1=2"
        assert t2_num == "42 AND 2=2"
        assert f2_num == "42 AND 3=4"

        t1_str, f1_str, t2_str, f2_str = build_sqli_payloads("admin", "string")
        assert t1_str == "admin' AND '1'='1"
        assert f1_str == "admin' AND '1'='2"
        assert t2_str == "admin' AND '2'='2"
        assert f2_str == "admin' AND '3'='4"
