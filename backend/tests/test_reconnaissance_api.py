import uuid
from unittest.mock import AsyncMock
import httpx
import pytest
from fastapi.testclient import TestClient

from app.agents.reconnaissance import ReconnaissanceAgent
from app.agents.safe_client import SafeResponse, SafeScopedHttpClient
from app.api.reconnaissance import get_reconnaissance_agent
from app.core.repository import (
    assessment_repository,
    plan_repository,
    ReconnaissancePersistenceError,
    reconnaissance_repository,
    get_reconnaissance_repository,
)
from app.main import app
from app.models.assessment import AssessmentRecord, AssessmentStatus
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
    ProhibitedAction,
)

client = TestClient(app)


@pytest.fixture
def planned_assessment():
    """Seed an assessment and an authorized plan in repository."""
    assessment_id = uuid.uuid4()
    assessment = AssessmentRecord(
        assessment_id=assessment_id,
        source_path="/fake/source",
        target_url="https://app.example.com",
        authorization_confirmed=True,
        status=AssessmentStatus.PENDING,
    )
    assessment_repository.create(assessment)

    plan = AssessmentPlanRecord(
        plan_id=uuid.uuid4(),
        assessment_id=assessment_id,
        target_url="https://app.example.com",
        allowed_scheme="https",
        allowed_host="app.example.com",
        allowed_port=443,
        allowed_origin="https://app.example.com",
        allowed_hosts=["app.example.com"],
        excluded_paths=["/logout"],
        allowed_categories=[AssessmentCategory.RECONNAISSANCE],
        prohibited_actions=[ProhibitedAction.DENIAL_OF_SERVICE],
        stages=[PlanStage(stage_number=1, name="Recon", description="Recon", allowed_actions=[])],
        status=PlanStatus.READY,
        max_requests_per_second=10,
        max_crawl_depth=2,
        authorization_confirmed=True,
        operator_authorization_declaration="Authorized",
    )
    plan_repository.create_or_update(plan)

    return assessment, plan


@pytest.fixture
def mock_recon_agent():
    """Provides a ReconnaissanceAgent wired to a mock SafeScopedHttpClient."""
    mock_client = AsyncMock(spec=SafeScopedHttpClient)
    mock_client.request.return_value = SafeResponse(
        status_code=200,
        headers=httpx.Headers(
            {
                "content-type": "text/html",
                "server": "uvicorn",
                "content-security-policy": "default-src 'self'",
            }
        ),
        content=b"<html><body><h1>Test Target</h1></body></html>",
        elapsed_ms=15.0,
        url="https://app.example.com/",
    )
    return ReconnaissanceAgent(client=mock_client)


# ===========================================================================
# 1. POST /api/assessments/{id}/reconnaissance (Scan Execution)
# ===========================================================================

class TestReconnaissanceScanEndpoint:
    def test_execute_reconnaissance_success_returns_200(self, planned_assessment, mock_recon_agent):
        """Executing reconnaissance against a valid plan succeeds with 200 OK and a report."""
        assessment, plan = planned_assessment

        app.dependency_overrides[get_reconnaissance_agent] = lambda: mock_recon_agent
        try:
            response = client.post(f"/api/assessments/{assessment.assessment_id}/reconnaissance")
            assert response.status_code == 200
            data = response.json()
            assert data["assessment_id"] == str(assessment.assessment_id)
            assert data["plan_id"] == str(plan.plan_id)
            assert data["target_origin"] == "https://app.example.com"
            assert data["total_requests_made"] >= 1
            assert len(data["endpoints_discovered"]) >= 1
            assert "report_id" in data
        finally:
            app.dependency_overrides.clear()

    def test_execute_reconnaissance_nonexistent_assessment_returns_404(self):
        """Reconnaissance against an unknown assessment returns 404."""
        unknown_id = uuid.uuid4()
        response = client.post(f"/api/assessments/{unknown_id}/reconnaissance")
        assert response.status_code == 404
        assert "was not found" in response.json()["detail"]

    def test_execute_reconnaissance_missing_plan_returns_404(self):
        """Reconnaissance when plan has not been generated returns 404."""
        assessment_id = uuid.uuid4()
        assessment = AssessmentRecord(
            assessment_id=assessment_id,
            source_path="/fake/source",
            target_url="https://app.example.com",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        assessment_repository.create(assessment)

        response = client.post(f"/api/assessments/{assessment_id}/reconnaissance")
        assert response.status_code == 404
        assert "has not been generated" in response.json()["detail"]

    def test_execute_reconnaissance_rejected_plan_returns_400(self, planned_assessment):
        """Reconnaissance against a rejected plan returns 400."""
        assessment, plan = planned_assessment
        plan.status = PlanStatus.REJECTED
        plan_repository.create_or_update(plan)

        response = client.post(f"/api/assessments/{assessment.assessment_id}/reconnaissance")
        assert response.status_code == 400
        assert "requires a plan in 'ready' status" in response.json()["detail"]

    def test_execute_reconnaissance_unconfirmed_auth_returns_400(self, planned_assessment):
        """Reconnaissance against an unauthorized plan returns 400."""
        assessment, plan = planned_assessment
        plan.authorization_confirmed = False
        plan_repository.create_or_update(plan)

        response = client.post(f"/api/assessments/{assessment.assessment_id}/reconnaissance")
        assert response.status_code == 400
        assert "authorization is not confirmed" in response.json()["detail"]

    @pytest.mark.parametrize(
        ("payload", "plan_field", "plan_limit"),
        [
            ({"max_depth": 3}, "max_crawl_depth", 2),
            ({"rate_limit": 11}, "max_requests_per_second", 10),
        ],
    )
    def test_request_override_cannot_exceed_plan_limit_returns_400(
        self, planned_assessment, mock_recon_agent, payload, plan_field, plan_limit
    ):
        assessment, plan = planned_assessment
        setattr(plan, plan_field, plan_limit)
        plan_repository.create_or_update(plan)
        app.dependency_overrides[get_reconnaissance_agent] = (
            lambda: mock_recon_agent
        )
        try:
            response = client.post(
                f"/api/assessments/{assessment.assessment_id}/reconnaissance",
                json=payload,
            )
        finally:
            app.dependency_overrides.clear()

        assert response.status_code == 400
        assert "exceeds the assessment plan limit" in response.json()["detail"]
        mock_recon_agent.client.request.assert_not_awaited()

    @pytest.mark.parametrize(
        "payload",
        [
            {"max_requests": 201},
            {"max_duration_seconds": 301},
        ],
    )
    def test_request_override_cannot_exceed_hard_budget_returns_400(
        self, planned_assessment, mock_recon_agent, payload
    ):
        assessment, _ = planned_assessment
        app.dependency_overrides[get_reconnaissance_agent] = (
            lambda: mock_recon_agent
        )
        try:
            response = client.post(
                f"/api/assessments/{assessment.assessment_id}/reconnaissance",
                json=payload,
            )
        finally:
            app.dependency_overrides.clear()

        assert response.status_code == 400
        assert "hard limit" in response.json()["detail"]
        mock_recon_agent.client.request.assert_not_awaited()

    def test_partial_result_is_persisted_and_returned(
        self, planned_assessment
    ):
        assessment, _ = planned_assessment
        mock_client = AsyncMock(spec=SafeScopedHttpClient)
        mock_client.request.return_value = SafeResponse(
            status_code=200,
            headers=httpx.Headers({"content-type": "text/html"}),
            content=b'<a href="/queued">Queued</a>',
            elapsed_ms=8.0,
            url="https://app.example.com",
        )
        app.dependency_overrides[get_reconnaissance_agent] = lambda: (
            ReconnaissanceAgent(client=mock_client)
        )
        try:
            response = client.post(
                f"/api/assessments/{assessment.assessment_id}/reconnaissance",
                json={"max_requests": 1},
            )
            retrieved = client.get(
                f"/api/assessments/{assessment.assessment_id}/reconnaissance"
            )
        finally:
            app.dependency_overrides.clear()

        assert response.status_code == 200
        assert retrieved.status_code == 200
        data = response.json()
        assert data["completion_status"] == "partial"
        assert data["termination_reason"] == "request_budget_exhausted"
        assert data["total_requests_made"] == 1
        assert data["elapsed_seconds"] >= 0
        assert retrieved.json() == data

    def test_persisted_report_redacts_sensitive_observation_values(
        self, planned_assessment
    ):
        assessment = planned_assessment[0]
        mock_client = AsyncMock(spec=SafeScopedHttpClient)
        mock_client.request.return_value = SafeResponse(
            status_code=200,
            headers=httpx.Headers(
                {
                    "content-type": "text/html",
                    "content-security-policy": (
                        "default-src 'self'; nonce-NonceValue123456"
                    ),
                }
            ),
            content=(
                b'<a href="/details?access_token=query-secret-value">'
                b"Details</a>"
            ),
            elapsed_ms=10.0,
            url="https://app.example.com/",
        )
        agent = ReconnaissanceAgent(client=mock_client)
        app.dependency_overrides[get_reconnaissance_agent] = lambda: agent
        try:
            response = client.post(
                f"/api/assessments/{assessment.assessment_id}/reconnaissance"
            )
            assert response.status_code == 200
            assert "query-secret-value" not in response.text
            assert "NonceValue123456" not in response.text
            assert "%5BREDACTED%5D" in response.text
            stored = reconnaissance_repository.get_by_assessment_id(
                assessment.assessment_id
            )
            assert stored is not None
            assert "query-secret-value" not in stored.model_dump_json()

            retrieved = client.get(
                f"/api/assessments/{assessment.assessment_id}/reconnaissance"
            )
            assert retrieved.status_code == 200
            assert retrieved.json() == response.json()
        finally:
            app.dependency_overrides.clear()

    def test_persistence_failure_returns_sanitized_service_unavailable(
        self, planned_assessment, mock_recon_agent
    ):
        assessment = planned_assessment[0]

        class FailingRepository:
            async def create_or_update(self, _):
                raise ReconnaissancePersistenceError(
                    "mongodb://user:secret@localhost"
                )

        app.dependency_overrides[get_reconnaissance_agent] = (
            lambda: mock_recon_agent
        )
        app.dependency_overrides[get_reconnaissance_repository] = (
            lambda: FailingRepository()
        )
        try:
            response = client.post(
                f"/api/assessments/{assessment.assessment_id}/reconnaissance"
            )
            assert response.status_code == 503
            assert response.json()["detail"] == (
                "Reconnaissance persistence is temporarily unavailable."
            )
            assert "secret" not in response.text
        finally:
            app.dependency_overrides.clear()


# ===========================================================================
# 2. GET /api/assessments/{id}/reconnaissance (Report Retrieval)
# ===========================================================================

class TestGetReconnaissanceReportEndpoint:
    def test_get_report_success_returns_200(self, planned_assessment, mock_recon_agent):
        """Retrieving an existing report returns 200 and the report data."""
        assessment, plan = planned_assessment

        app.dependency_overrides[get_reconnaissance_agent] = lambda: mock_recon_agent
        try:
            # 1. Run reconnaissance
            post_res = client.post(f"/api/assessments/{assessment.assessment_id}/reconnaissance")
            assert post_res.status_code == 200

            # 2. Retrieve report
            get_res = client.get(f"/api/assessments/{assessment.assessment_id}/reconnaissance")
            assert get_res.status_code == 200
            data = get_res.json()
            assert data["assessment_id"] == str(assessment.assessment_id)
            assert data["plan_id"] == str(plan.plan_id)
        finally:
            app.dependency_overrides.clear()

    def test_get_report_not_found_returns_404(self, planned_assessment):
        """Retrieving report before running reconnaissance returns 404."""
        assessment, _ = planned_assessment
        response = client.get(f"/api/assessments/{assessment.assessment_id}/reconnaissance")
        assert response.status_code == 404
        assert "report for assessment" in response.json()["detail"]

    def test_get_report_nonexistent_assessment_returns_404(self):
        """Retrieving report for an unknown assessment returns 404."""
        unknown_id = uuid.uuid4()
        response = client.get(f"/api/assessments/{unknown_id}/reconnaissance")
        assert response.status_code == 404
        assert "was not found" in response.json()["detail"]
