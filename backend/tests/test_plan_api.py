from pathlib import Path
import uuid
import pytest
from fastapi.testclient import TestClient

from app.core.repository import assessment_repository
from app.main import app
from app.models.assessment import AssessmentRecord, AssessmentStatus

client = TestClient(app)


@pytest.fixture
def authorized_assessment():
    """Seed an authorized assessment with target URL in repository."""
    assessment_id = uuid.uuid4()
    assessment = AssessmentRecord(
        assessment_id=assessment_id,
        source_path="/fake/source",
        target_url="https://app.example.com",
        authorization_confirmed=True,
        status=AssessmentStatus.PENDING,
    )
    assessment_repository.create(assessment)
    return assessment


# ===========================================================================
# 1. POST /api/assessments/{id}/plan (Plan Generation)
# ===========================================================================

class TestCreatePlanEndpoint:
    def test_create_plan_success_returns_201(self, authorized_assessment):
        """Generating a plan for an authorized target returns 201 and READY status."""
        response = client.post(f"/api/assessments/{authorized_assessment.assessment_id}/plan")

        assert response.status_code == 201
        data = response.json()
        assert data["assessment_id"] == str(authorized_assessment.assessment_id)
        assert data["status"] == "ready"
        assert data["target_url"] == "https://app.example.com"
        assert data["allowed_origin"] == "https://app.example.com"
        assert data["allowed_host"] == "app.example.com"
        assert data["allowed_port"] == 443
        assert len(data["stages"]) == 4
        assert len(data["prohibited_actions"]) == 8
        assert "plan_id" in data

    def test_create_plan_with_custom_options(self, authorized_assessment):
        """Custom categories and excluded paths are correctly applied."""
        payload = {
            "custom_categories": ["reconnaissance", "configuration_audit"],
            "excluded_paths": ["/internal/api", "/admin/test"],
            "max_crawl_depth": 5,
            "max_requests_per_second": 10,
        }
        response = client.post(
            f"/api/assessments/{authorized_assessment.assessment_id}/plan",
            json=payload,
        )

        assert response.status_code == 201
        data = response.json()
        assert len(data["allowed_categories"]) == 2
        assert "reconnaissance" in data["allowed_categories"]
        assert "configuration_audit" in data["allowed_categories"]
        assert "/internal/api" in data["excluded_paths"]
        assert "/admin/test" in data["excluded_paths"]
        assert data["max_crawl_depth"] == 5
        assert data["max_requests_per_second"] == 10

    def test_create_plan_nonexistent_assessment_returns_404(self):
        """Plan generation for unknown assessment returns 404."""
        unknown_id = uuid.uuid4()
        response = client.post(f"/api/assessments/{unknown_id}/plan")

        assert response.status_code == 404
        assert "was not found" in response.json()["detail"]

    def test_create_plan_no_target_url_returns_400(self):
        """Assessment without target_url is rejected with 400."""
        assessment_id = uuid.uuid4()
        assessment = AssessmentRecord(
            assessment_id=assessment_id,
            source_path="/fake/source",
            target_url=None,
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        assessment_repository.create(assessment)

        response = client.post(f"/api/assessments/{assessment_id}/plan")
        assert response.status_code == 400
        assert "does not have a target URL" in response.json()["detail"]

    def test_create_plan_unauthorized_returns_400(self):
        """Assessment with authorization_confirmed=False is rejected with 400."""
        assessment_id = uuid.uuid4()
        assessment = AssessmentRecord(
            assessment_id=assessment_id,
            source_path="/fake/source",
            target_url="https://app.example.com",
            authorization_confirmed=False,
            status=AssessmentStatus.PENDING,
        )
        assessment_repository.create(assessment)

        response = client.post(f"/api/assessments/{assessment_id}/plan")
        assert response.status_code == 400
        assert "authorization is not confirmed" in response.json()["detail"]

    def test_create_plan_explicitly_authorized_loopback_returns_ready_plan(self):
        """Exact loopback target is allowed when this assessment confirms authorization."""
        assessment_id = uuid.uuid4()
        assessment = AssessmentRecord(
            assessment_id=assessment_id,
            source_path="/fake/source",
            target_url="http://127.0.0.1:8000",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        assessment_repository.create(assessment)

        response = client.post(f"/api/assessments/{assessment_id}/plan")
        assert response.status_code == 201
        assert response.json()["status"] == "ready"
        assert response.json()["local_target_authorized"] is True

    def test_create_plan_private_ip_rejected_returns_400(self):
        """Private network target is rejected with 400."""
        assessment_id = uuid.uuid4()
        assessment = AssessmentRecord(
            assessment_id=assessment_id,
            source_path="/fake/source",
            target_url="http://192.168.1.50:8000",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        assessment_repository.create(assessment)

        response = client.post(f"/api/assessments/{assessment_id}/plan")
        assert response.status_code == 400
        assert "Private network target IP" in response.json()["detail"]

    def test_create_plan_cloud_metadata_rejected_returns_400(self):
        """Cloud metadata service address is rejected with 400."""
        assessment_id = uuid.uuid4()
        assessment = AssessmentRecord(
            assessment_id=assessment_id,
            source_path="/fake/source",
            target_url="http://169.254.169.254",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        assessment_repository.create(assessment)

        response = client.post(f"/api/assessments/{assessment_id}/plan")
        assert response.status_code == 400
        assert "cloud metadata service" in response.json()["detail"]


# ===========================================================================
# 2. GET /api/assessments/{id}/plan (Plan Retrieval)
# ===========================================================================

class TestGetPlanEndpoint:
    def test_get_plan_success_returns_200(self, authorized_assessment):
        """Retrieving an existing plan returns 200 and the plan record."""
        # 1. Create plan
        post_res = client.post(f"/api/assessments/{authorized_assessment.assessment_id}/plan")
        assert post_res.status_code == 201

        # 2. Retrieve plan
        get_res = client.get(f"/api/assessments/{authorized_assessment.assessment_id}/plan")
        assert get_res.status_code == 200
        data = get_res.json()
        assert data["assessment_id"] == str(authorized_assessment.assessment_id)
        assert data["status"] == "ready"
        assert data["allowed_origin"] == "https://app.example.com"

    def test_get_plan_not_found_returns_404(self, authorized_assessment):
        """Retrieving plan before generation returns 404."""
        response = client.get(f"/api/assessments/{authorized_assessment.assessment_id}/plan")
        assert response.status_code == 404
        assert "has not been generated" in response.json()["detail"]

    def test_get_plan_nonexistent_assessment_returns_404(self):
        """Retrieving plan for unknown assessment returns 404."""
        unknown_id = uuid.uuid4()
        response = client.get(f"/api/assessments/{unknown_id}/plan")
        assert response.status_code == 404
        assert "was not found" in response.json()["detail"]
