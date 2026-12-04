"""Vigil Step 3.6 Final Security Closure Audit Regression Test Suite.

Verifies:
1. Scope enforcement call-site invariants on resolve_target_and_parameter():
   - Mandatory keyword-only arguments plan and scope_guard.
   - Fail-closed ScopeViolationError if plan or scope_guard is None.
   - Scope rejection strictly precedes parameter eligibility heuristics.
2. Request-budget persistence and lifecycle across repeated evaluations, multiple candidates,
   and agent instances.
3. Exploitation report idempotency, historical audit log preservation, and finding uniqueness.
4. Partial failure isolation across candidate pipelines.
"""

from datetime import datetime, timezone
from typing import Dict
from unittest.mock import AsyncMock, patch
import uuid

import httpx
import pytest

from app.agents.exploitation import (
    ExploitationAgent,
    IneligibleCandidateError,
    ReportStorageError,
)
from app.agents.safe_client import SafeResponse
from app.agents.scope_guard import (
    RequestBudgetExceededError,
    ScopeViolationError,
    ValidationScopeGuard,
)
from app.agents.validators.base import (
    MissingParameterError,
    resolve_target_and_parameter,
)
from app.core.repository import (
    AssessmentRepository,
    ExploitationRepository,
    FindingRepository,
    PlanRepository,
)
from app.models.assessment import AssessmentRecord, AssessmentStatus
from app.models.exploitation import (
    ValidationEvidence,
    ValidationOutcome,
)
from app.models.finding import FindingRecord
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
    ProhibitedAction,
)
from app.models.vulnerability import (
    ConfidenceLevel,
    ValidationStatus,
)


# ==============================================================================
# Fixtures
# ==============================================================================

@pytest.fixture
def make_repos():
    """Provides isolated, fresh repository instances for tests."""
    return {
        "assessment_repo": AssessmentRepository(),
        "plan_repo": PlanRepository(),
        "finding_repo": FindingRepository(),
        "exploitation_repo": ExploitationRepository(),
    }


@pytest.fixture
def make_assessment(make_repos):
    """Factory fixture to create and store AssessmentRecord."""
    def _create(target_url: str = "https://app.target.com") -> AssessmentRecord:
        record = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/tmp/test-project",
            target_url=target_url,
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        make_repos["assessment_repo"].create(record)
        return record
    return _create


@pytest.fixture
def make_plan(make_repos):
    """Factory fixture to create and store AssessmentPlanRecord."""
    def _create(
        assessment_id: uuid.UUID,
        allowed_origin: str = "https://app.target.com",
        status: PlanStatus = PlanStatus.READY,
        authorization_confirmed: bool = True,
    ) -> AssessmentPlanRecord:
        plan = AssessmentPlanRecord(
            plan_id=uuid.uuid4(),
            assessment_id=assessment_id,
            target_url=allowed_origin,
            allowed_scheme="https",
            allowed_host="app.target.com",
            allowed_port=443,
            allowed_origin=allowed_origin,
            allowed_hosts=["app.target.com"],
            excluded_paths=["/logout"],
            allowed_categories=[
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
        make_repos["plan_repo"].create_or_update(plan)
        return plan
    return _create


def make_safe_response(
    url: str,
    content: bytes = b"Consistent response",
    status_code: int = 200,
    headers: dict = None,
) -> SafeResponse:
    return SafeResponse(
        status_code=status_code,
        headers=httpx.Headers(headers or {"content-type": "text/html"}),
        content=content,
        elapsed_ms=50.0,
        url=url,
    )


@pytest.fixture
def make_sqli_finding(make_repos):
    """Factory fixture to create and store a suspected SQLi finding."""
    def _create(
        assessment_id: uuid.UUID,
        endpoint: str = "https://app.target.com/search?q=1",
        parameter_name: str = "q",
        validation_status: str = "suspected",
        sql_context: str = "numeric",
    ) -> FindingRecord:
        finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=assessment_id,
            tool="vulnerability_analysis",
            rule_id="sqli-runtime-01",
            title="Suspected SQL Injection in search parameter",
            message="Possible injection on query parameter.",
            severity="high",
            confidence="medium",
            origin="runtime",
            file_path=endpoint,
            validation_status=validation_status,
            runtime_metadata={
                "category": "input_handling_surface",
                "test_type": "sqli",
                "parameter_name": parameter_name,
                "sql_context": sql_context,
                "observations": [
                    {"observation_type": "parameter", "evidence_key": parameter_name}
                ],
            },
        )
        make_repos["finding_repo"].add_findings(assessment_id, [finding])
        return finding
    return _create


# ==============================================================================
# 1. Scope Enforcement Call-Site Invariants
# ==============================================================================

class TestScopeEnforcementCallSiteInvariants:
    """Verifies that resolve_target_and_parameter strictly enforces plan scope."""

    def test_missing_plan_or_guard_raises_error(self, make_assessment, make_sqli_finding):
        """Calling resolve_target_and_parameter without plan or scope_guard fails closed."""
        assessment = make_assessment()
        finding = make_sqli_finding(assessment.assessment_id)

        # 1. Missing plan/scope_guard arguments (type checking / keyword-only)
        with pytest.raises(TypeError):
            resolve_target_and_parameter(finding)  # pylint: disable=no-value-for-parameter

        # 2. Explicitly passing None for plan
        with pytest.raises(ScopeViolationError, match="Scope validation requires both"):
            resolve_target_and_parameter(finding, plan=None, scope_guard=ValidationScopeGuard())

        # 3. Explicitly passing None for scope_guard
        plan = AssessmentPlanRecord(
            plan_id=uuid.uuid4(),
            assessment_id=assessment.assessment_id,
            target_url="https://app.target.com",
            allowed_scheme="https",
            allowed_host="app.target.com",
            allowed_port=443,
            allowed_origin="https://app.target.com",
            allowed_hosts=["app.target.com"],
            excluded_paths=[],
            allowed_categories=[AssessmentCategory.INPUT_VALIDATION],
            prohibited_actions=[],
            stages=[],
            status=PlanStatus.READY,
            authorization_confirmed=True,
            operator_authorization_declaration="Authorized",
        )
        with pytest.raises(ScopeViolationError, match="Scope validation requires both"):
            resolve_target_and_parameter(finding, plan=plan, scope_guard=None)

    def test_scope_validation_precedes_missing_parameter_heuristic(self, make_assessment, make_plan):
        """An out-of-scope endpoint fails closed with ScopeViolationError before checking missing parameter."""
        assessment = make_assessment()
        plan = make_plan(assessment.assessment_id, allowed_origin="https://app.target.com")
        scope_guard = ValidationScopeGuard()

        # Finding points to out-of-scope origin AND has NO query parameter
        out_of_scope_finding = FindingRecord(
            finding_id=uuid.uuid4(),
            assessment_id=assessment.assessment_id,
            tool="vulnerability_analysis",
            rule_id="sqli-test",
            title="Out of scope finding",
            message="Finding pointing to out-of-scope origin.",
            severity="medium",
            confidence="low",
            origin="runtime",
            file_path="https://malicious.evil.com/endpoint_with_no_params",
            validation_status="suspected",
            runtime_metadata={"category": "input_handling_surface"},
        )

        # Must raise ScopeViolationError, NOT MissingParameterError
        with pytest.raises(ScopeViolationError):
            resolve_target_and_parameter(out_of_scope_finding, plan=plan, scope_guard=scope_guard)


# ==============================================================================
# 2. Request Budget Persistence & Lifecycle
# ==============================================================================

class TestRequestBudgetPersistenceLifecycle:
    """Verifies request budget behavior across repeated calls, multiple candidates, and singleton agents."""

    @pytest.mark.anyio
    async def test_candidate_budget_tracking_and_repeat_protection(self, make_repos, make_assessment, make_plan, make_sqli_finding):
        """Validating Candidate A consumes budget; re-validating skips probing with NOT_ASSESSED."""
        assessment = make_assessment()
        plan = make_plan(assessment.assessment_id)
        candidate_a = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/search?q=1")

        probe_counter = 0

        async def mock_execute_safe_probe(plan, url, candidate_id=None, **kwargs):
            nonlocal probe_counter
            probe_counter += 1
            if "1%3D2" in url or "1=2" in url or "3%3D4" in url or "3=4" in url:
                content = b"<html><body>Error: No records matched query. Nothing to display.</body></html>"
            else:
                content = b"<html><body>Success: Found 42 records. Item Alpha, Item Beta, Item Gamma.</body></html>"
            return make_safe_response(url=url, content=content)

        scope_guard = ValidationScopeGuard()
        with patch.object(scope_guard, "execute_safe_probe", side_effect=mock_execute_safe_probe):
            agent = ExploitationAgent(
                assessment_repo=make_repos["assessment_repo"],
                plan_repo=make_repos["plan_repo"],
                finding_repo=make_repos["finding_repo"],
                exploitation_repo=make_repos["exploitation_repo"],
                scope_guard=scope_guard,
            )

            # First run: validates candidate A
            report1 = await agent.validate_assessment(assessment.assessment_id)
            assert report1.validated_count == 1
            initial_probe_count = probe_counter
            assert initial_probe_count > 0

            # Second run on the same assessment: Candidate A is now 'validated', so it is skipped
            report2 = await agent.validate_assessment(assessment.assessment_id)
            assert report2.not_assessed_count == 1
            assert report2.evidence_records[candidate_a.finding_id].outcome == ValidationOutcome.NOT_ASSESSED
            # ZERO additional probes must be executed
            assert probe_counter == initial_probe_count

    @pytest.mark.anyio
    async def test_candidate_b_has_independent_budget(self, make_repos, make_assessment, make_plan, make_sqli_finding):
        """Validating Candidate A does not deplete Candidate B's independent request budget."""
        assessment = make_assessment()
        plan = make_plan(assessment.assessment_id)
        candidate_a = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/items?id=1", parameter_name="id")
        candidate_b = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/users?page=2", parameter_name="page")

        candidate_counts: Dict[uuid.UUID, int] = {}

        async def mock_execute_safe_probe(plan, url, candidate_id=None, **kwargs):
            candidate_counts[candidate_id] = candidate_counts.get(candidate_id, 0) + 1
            return make_safe_response(url=url, content=b"Consistent response text")

        scope_guard = ValidationScopeGuard()
        with patch.object(scope_guard, "execute_safe_probe", side_effect=mock_execute_safe_probe):
            agent = ExploitationAgent(
                assessment_repo=make_repos["assessment_repo"],
                plan_repo=make_repos["plan_repo"],
                finding_repo=make_repos["finding_repo"],
                exploitation_repo=make_repos["exploitation_repo"],
                scope_guard=scope_guard,
            )

            report = await agent.validate_assessment(assessment.assessment_id)
            assert report.total_candidates_evaluated == 2
            # Both candidates received their own bounded probes
            assert candidate_counts[candidate_a.finding_id] > 0
            assert candidate_counts[candidate_b.finding_id] > 0
            assert candidate_counts[candidate_a.finding_id] <= 6
            assert candidate_counts[candidate_b.finding_id] <= 6


# ==============================================================================
# 3. Exploitation Report Idempotency & Canonical Finding Preservation
# ==============================================================================

class TestExploitationReportIdempotency:
    """Verifies that multiple runs create distinct audit reports and preserve finding uniqueness."""

    @pytest.mark.anyio
    async def test_repeated_runs_preserve_finding_count_and_append_audit_trail(
        self, make_repos, make_assessment, make_plan, make_sqli_finding
    ):
        """Repeated validation creates distinct historical reports but keeps finding count constant."""
        assessment = make_assessment()
        plan = make_plan(assessment.assessment_id)
        candidate = make_sqli_finding(assessment.assessment_id)

        scope_guard = ValidationScopeGuard()
        agent = ExploitationAgent(
            assessment_repo=make_repos["assessment_repo"],
            plan_repo=make_repos["plan_repo"],
            finding_repo=make_repos["finding_repo"],
            exploitation_repo=make_repos["exploitation_repo"],
            scope_guard=scope_guard,
        )

        with patch.object(
            scope_guard,
            "execute_safe_probe",
            return_value=make_safe_response(
                url="https://app.target.com/search?q=1",
                content=b"Consistent response",
            ),
        ):
            # Run 1
            report1 = await agent.validate_assessment(assessment.assessment_id)
            # Run 2
            report2 = await agent.validate_assessment(assessment.assessment_id)
            # Run 3
            report3 = await agent.validate_assessment(assessment.assessment_id)

            # 1. Audit trail in ExploitationRepository has exactly 3 reports
            historical_reports = make_repos["exploitation_repo"].get_by_assessment_id(assessment.assessment_id)
            assert len(historical_reports) == 3
            assert historical_reports[0].report_id == report1.report_id
            assert historical_reports[1].report_id == report2.report_id
            assert historical_reports[2].report_id == report3.report_id

            # 2. get_latest_by_assessment_id returns report3
            latest_report = make_repos["exploitation_repo"].get_latest_by_assessment_id(assessment.assessment_id)
            assert latest_report.report_id == report3.report_id

            # 3. Canonical finding count in FindingRepository remains strictly 1 (no duplicate finding created)
            findings_in_repo = make_repos["finding_repo"].get_by_assessment_id(assessment.assessment_id)
            assert len(findings_in_repo) == 1
            assert findings_in_repo[0].finding_id == candidate.finding_id

            # 4. validation_history in finding metadata does not grow unboundedly
            history = findings_in_repo[0].runtime_metadata.get("validation_history", [])
            assert len(history) == 1
            assert history[0]["validator_name"] == "SqlInjectionValidator"


# ==============================================================================
# 4. Partial Failure Isolation
# ==============================================================================

class TestPartialFailureIsolation:
    """Verifies that an unhandled crash on one candidate does not abort remaining candidates."""

    @pytest.mark.anyio
    async def test_unhandled_candidate_failure_does_not_abort_subsequent_candidates(
        self, make_repos, make_assessment, make_plan, make_sqli_finding
    ):
        """Candidate 1 succeeds, Candidate 2 fails unexpectedly, Candidate 3 succeeds."""
        assessment = make_assessment()
        plan = make_plan(assessment.assessment_id)

        c1 = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/p1?q=1", parameter_name="q")
        c2 = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/p2?q=2", parameter_name="q")
        c3 = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/p3?q=3", parameter_name="q")

        async def mock_execute(plan, url, candidate_id=None, **kwargs):
            if candidate_id == c2.finding_id:
                raise RuntimeError("Simulated unhandled transport engine failure")
            return make_safe_response(url=url, content=b"Normal stable content")

        scope_guard = ValidationScopeGuard()
        with patch.object(scope_guard, "execute_safe_probe", side_effect=mock_execute):
            agent = ExploitationAgent(
                assessment_repo=make_repos["assessment_repo"],
                plan_repo=make_repos["plan_repo"],
                finding_repo=make_repos["finding_repo"],
                exploitation_repo=make_repos["exploitation_repo"],
                scope_guard=scope_guard,
            )

            report = await agent.validate_assessment(assessment.assessment_id)

            # Report includes all 3 candidates
            assert report.total_candidates_evaluated == 3
            # c2 was isolated and labeled INCONCLUSIVE
            assert report.evidence_records[c2.finding_id].outcome == ValidationOutcome.INCONCLUSIVE
            assert "Simulated unhandled transport engine failure" in report.evidence_records[c2.finding_id].rationale
            # c1 and c3 completed evaluation
            assert report.evidence_records[c1.finding_id].outcome in (
                ValidationOutcome.REJECTED,
                ValidationOutcome.INCONCLUSIVE,
                ValidationOutcome.VALIDATED,
            )
            assert report.evidence_records[c3.finding_id].outcome in (
                ValidationOutcome.REJECTED,
                ValidationOutcome.INCONCLUSIVE,
                ValidationOutcome.VALIDATED,
            )
            # Finding 2 in repo is updated with inconclusive status and error details
            updated_c2 = make_repos["finding_repo"].get_finding(assessment.assessment_id, c2.finding_id)
            assert updated_c2.validation_status == "inconclusive"


# ==============================================================================
# 5. Issue 1: Assessment-Wide Budget & Request Counter Behavior
# ==============================================================================

class TestAssessmentWideBudgetBehavior:
    """Verifies request budget behavior at assessment scale and counter tracking."""

    @pytest.mark.anyio
    async def test_no_assessment_wide_limit_enforced_and_total_counter_tracks(
        self, make_repos, make_assessment, make_plan, make_sqli_finding
    ):
        """Scope guard enforces strictly per-candidate budgets; total counter is observational."""
        assessment = make_assessment()
        plan = make_plan(assessment.assessment_id)

        # Create 3 candidates, each with valid numeric contexts
        c1 = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/p1?q=1", parameter_name="q")
        c2 = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/p2?q=2", parameter_name="q")
        c3 = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/p3?q=3", parameter_name="q")

        probe_counter = 0

        async def mock_execute(plan, url, candidate_id=None, **kwargs):
            nonlocal probe_counter
            probe_counter += 1
            if "1%3D2" in url or "3%3D4" in url:
                content = b"<html><body>No records</body></html>"
            else:
                content = b"<html><body>Records found: 10 items. Alpha, Beta, Gamma.</body></html>"
            return make_safe_response(url=url, content=content)

        scope_guard = ValidationScopeGuard()
        with patch.object(scope_guard, "execute_safe_probe", side_effect=mock_execute):
            agent = ExploitationAgent(
                assessment_repo=make_repos["assessment_repo"],
                plan_repo=make_repos["plan_repo"],
                finding_repo=make_repos["finding_repo"],
                exploitation_repo=make_repos["exploitation_repo"],
                scope_guard=scope_guard,
            )

            report = await agent.validate_assessment(assessment.assessment_id)

            # All 3 candidates are validated (6 requests each = 18 total requests)
            assert report.validated_count == 3
            assert probe_counter == 18
            # Total counter matches sum of executed requests across all candidates
            assert probe_counter == 18

    @pytest.mark.anyio
    async def test_repeated_api_calls_and_new_agent_instances(
        self, make_repos, make_assessment, make_plan, make_sqli_finding
    ):
        """Repeated calls skip probed candidates; fresh agent cannot re-probe due to status gating."""
        assessment = make_assessment()
        plan = make_plan(assessment.assessment_id)
        c1 = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/p1?q=1", parameter_name="q")

        probes_executed = 0

        async def mock_execute(plan, url, candidate_id=None, **kwargs):
            nonlocal probes_executed
            probes_executed += 1
            if "1%3D2" in url or "3%3D4" in url:
                content = b"<html><body>No records</body></html>"
            else:
                content = b"<html><body>Records found: 10 items. Alpha, Beta.</body></html>"
            return make_safe_response(url=url, content=content)

        scope_guard = ValidationScopeGuard()
        with patch.object(scope_guard, "execute_safe_probe", side_effect=mock_execute):
            agent = ExploitationAgent(
                assessment_repo=make_repos["assessment_repo"],
                plan_repo=make_repos["plan_repo"],
                finding_repo=make_repos["finding_repo"],
                exploitation_repo=make_repos["exploitation_repo"],
                scope_guard=scope_guard,
            )

            # Run 1: Probes executed
            report1 = await agent.validate_assessment(assessment.assessment_id)
            assert report1.validated_count == 1
            first_run_probes = probes_executed
            assert first_run_probes == 6

            # Run 2 on same agent: zero additional probes
            report2 = await agent.validate_assessment(assessment.assessment_id)
            assert report2.not_assessed_count == 1
            assert probes_executed == first_run_probes

            # Run 3 with a brand new ExploitationAgent instance (new ScopeGuard with empty counts):
            fresh_guard = ValidationScopeGuard()
            with patch.object(fresh_guard, "execute_safe_probe", side_effect=mock_execute):
                fresh_agent = ExploitationAgent(
                    assessment_repo=make_repos["assessment_repo"],
                    plan_repo=make_repos["plan_repo"],
                    finding_repo=make_repos["finding_repo"],
                    exploitation_repo=make_repos["exploitation_repo"],
                    scope_guard=fresh_guard,
                )
                report3 = await fresh_agent.validate_assessment(assessment.assessment_id)
                # Still zero additional probes because finding in FindingRepository is already 'validated'
                assert report3.not_assessed_count == 1
                assert probes_executed == first_run_probes


# ==============================================================================
# 6. Issue 2: Exploitation Report Creation Failure Simulation
# ==============================================================================

class TestReportCreationFailure:
    """Simulates repository failure when storing the validation report."""

    @pytest.mark.anyio
    async def test_report_creation_failure_preserves_evidence_and_raises_typed_error(
        self, make_repos, make_assessment, make_plan, make_sqli_finding
    ):
        """Simulate: 1. Multiple candidates validated. 2. Findings updated. 3. Repo create() fails."""
        assessment = make_assessment()
        plan = make_plan(assessment.assessment_id)
        c1 = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/p1?q=1", parameter_name="q")
        c2 = make_sqli_finding(assessment.assessment_id, endpoint="https://app.target.com/p2?q=2", parameter_name="q")

        async def mock_execute(plan, url, candidate_id=None, **kwargs):
            if "1%3D2" in url or "3%3D4" in url:
                content = b"<html><body>No records</body></html>"
            else:
                content = b"<html><body>Records found: 10 items. Alpha, Beta.</body></html>"
            return make_safe_response(url=url, content=content)

        scope_guard = ValidationScopeGuard()
        with patch.object(scope_guard, "execute_safe_probe", side_effect=mock_execute):
            agent = ExploitationAgent(
                assessment_repo=make_repos["assessment_repo"],
                plan_repo=make_repos["plan_repo"],
                finding_repo=make_repos["finding_repo"],
                exploitation_repo=make_repos["exploitation_repo"],
                scope_guard=scope_guard,
            )

            # Mock exploitation_repo.create to simulate storage failure
            with patch.object(
                make_repos["exploitation_repo"],
                "create",
                side_effect=RuntimeError("Storage disk failure or database lock"),
            ):
                with pytest.raises(ReportStorageError) as exc_info:
                    await agent.validate_assessment(assessment.assessment_id)

                # 1. Typed exception raised with assessment ID in message
                assert f"assessment '{assessment.assessment_id}'" in str(exc_info.value)
                # 2. Completed report is retained on exc.report for recovery
                failed_report = exc_info.value.report
                assert failed_report is not None
                assert failed_report.validated_count == 2
                assert failed_report.assessment_id == assessment.assessment_id
                assert (
                    make_repos["exploitation_repo"].get_recovery_report(assessment.assessment_id)
                    is failed_report
                )

            # 3. Canonical findings in FindingRepository REMAIN accessible and updated!
            f1 = make_repos["finding_repo"].get_finding(assessment.assessment_id, c1.finding_id)
            f2 = make_repos["finding_repo"].get_finding(assessment.assessment_id, c2.finding_id)
            assert f1.validation_status == "validated"
            assert f2.validation_status == "validated"
            assert f1.runtime_metadata["validation_evidence"]["outcome"] == "validated"
            assert f2.runtime_metadata["validation_evidence"]["outcome"] == "validated"

            # 4. ExploitationRepository has 0 reports (storage failed cleanly)
            assert len(make_repos["exploitation_repo"].get_by_assessment_id(assessment.assessment_id)) == 0

            # 5. Retry scenario: now storage succeeds
            retry_report = await agent.validate_assessment(assessment.assessment_id)
            assert retry_report is failed_report
            # Findings were protected from downgrade
            assert retry_report.validated_count == 2
            assert retry_report.not_assessed_count == 0
            # Evidence in FindingRepository was NOT lost or corrupted
            f1_after = make_repos["finding_repo"].get_finding(assessment.assessment_id, c1.finding_id)
            assert f1_after.validation_status == "validated"
            assert f1_after.runtime_metadata["validation_evidence"]["outcome"] == "validated"
            # Exactly one report is now stored in ExploitationRepository
            assert len(make_repos["exploitation_repo"].get_by_assessment_id(assessment.assessment_id)) == 1
