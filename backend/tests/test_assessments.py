from pathlib import Path
import uuid
import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


class TestCreateAssessment:
    def test_create_assessment_source_only_success(self, tmp_path: Path):
        """Creating an assessment with a valid source directory and no target_url succeeds."""
        payload = {
            "source_path": str(tmp_path),
            "authorization_confirmed": False,
        }
        response = client.post("/api/assessments", json=payload)

        assert response.status_code == 201
        data = response.json()
        assert "assessment_id" in data
        assert uuid.UUID(data["assessment_id"])
        assert data["source_path"] == str(tmp_path.resolve())
        assert data["target_url"] is None
        assert data["authorization_confirmed"] is False
        assert data["local_target_authorized"] is False
        assert data["status"] == "pending"
        assert "created_at" in data

    def test_create_assessment_with_target_url_and_authorization_success(self, tmp_path: Path):
        """Creating an assessment with target_url and explicit authorization succeeds."""
        payload = {
            "source_path": str(tmp_path),
            "target_url": "https://staging.example.com/app",
            "authorization_confirmed": True,
        }
        response = client.post("/api/assessments", json=payload)

        assert response.status_code == 201
        data = response.json()
        assert data["target_url"] == "https://staging.example.com/app"
        assert data["authorization_confirmed"] is True
        assert data["local_target_authorized"] is False
        assert data["status"] == "pending"

    def test_create_assessment_marks_explicit_localhost_authorization(
        self, tmp_path: Path
    ):
        response = client.post(
            "/api/assessments",
            json={
                "source_path": str(tmp_path),
                "target_url": "http://localhost:8501/",
                "authorization_confirmed": True,
            },
        )

        assert response.status_code == 201
        assert response.json()["local_target_authorized"] is True

    def test_create_assessment_missing_authorization_for_active_testing(self, tmp_path: Path):
        """Providing a target_url without authorization_confirmed=True is rejected."""
        payload = {
            "source_path": str(tmp_path),
            "target_url": "https://staging.example.com/app",
            "authorization_confirmed": False,
        }
        response = client.post("/api/assessments", json=payload)

        assert response.status_code == 400
        error_detail = response.json()["detail"]
        assert "authorization" in error_detail.lower()

    def test_create_assessment_nonexistent_source_path(self, tmp_path: Path):
        """Providing a non-existent source directory returns 400."""
        missing_dir = tmp_path / "does_not_exist"
        payload = {
            "source_path": str(missing_dir),
            "authorization_confirmed": False,
        }
        response = client.post("/api/assessments", json=payload)

        assert response.status_code == 400
        error_detail = response.json()["detail"]
        assert "does not exist" in error_detail

    def test_create_assessment_source_path_is_file(self, tmp_path: Path):
        """Providing a file path instead of a directory returns 400."""
        file_path = tmp_path / "sample.py"
        file_path.write_text("print('test')")

        payload = {
            "source_path": str(file_path),
            "authorization_confirmed": False,
        }
        response = client.post("/api/assessments", json=payload)

        assert response.status_code == 400
        error_detail = response.json()["detail"]
        assert "not a directory" in error_detail

    def test_create_assessment_empty_source_path(self):
        """Providing an empty source_path returns 400."""
        payload = {
            "source_path": "   ",
            "authorization_confirmed": False,
        }
        response = client.post("/api/assessments", json=payload)

        assert response.status_code == 400
        assert "must not be empty" in response.json()["detail"]

    @pytest.mark.parametrize(
        "invalid_url",
        [
            "ftp://example.com/resource",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "not-a-valid-url",
            "http://",
        ],
    )
    def test_create_assessment_malformed_url(self, tmp_path: Path, invalid_url: str):
        """Providing malformed or non-http/https URLs returns 400."""
        payload = {
            "source_path": str(tmp_path),
            "target_url": invalid_url,
            "authorization_confirmed": True,
        }
        response = client.post("/api/assessments", json=payload)

        assert response.status_code == 400
        error_detail = response.json()["detail"].lower()
        assert "target_url" in error_detail or "scheme" in error_detail or "missing network" in error_detail


class TestListAssessments:
    def test_list_assessments_empty(self):
        """Listing assessments when none exist returns an empty list."""
        response = client.get("/api/assessments")
        assert response.status_code == 200
        assert response.json() == []

    def test_list_assessments_multiple(self, tmp_path: Path):
        """Listing assessments returns all previously created assessments."""
        dir1 = tmp_path / "proj1"
        dir2 = tmp_path / "proj2"
        dir1.mkdir()
        dir2.mkdir()

        res1 = client.post("/api/assessments", json={"source_path": str(dir1)})
        res2 = client.post("/api/assessments", json={"source_path": str(dir2)})
        assert res1.status_code == 201
        assert res2.status_code == 201

        list_response = client.get("/api/assessments")
        assert list_response.status_code == 200
        data = list_response.json()
        assert len(data) == 2

        ids = [item["assessment_id"] for item in data]
        assert res1.json()["assessment_id"] in ids
        assert res2.json()["assessment_id"] in ids


class TestGetAssessment:
    def test_get_assessment_by_id_success(self, tmp_path: Path):
        """Retrieving an existing assessment by its ID returns the assessment record."""
        create_res = client.post(
            "/api/assessments",
            json={
                "source_path": str(tmp_path),
                "target_url": "https://api.example.com",
                "authorization_confirmed": True,
            },
        )
        assert create_res.status_code == 201
        created = create_res.json()
        assessment_id = created["assessment_id"]

        get_res = client.get(f"/api/assessments/{assessment_id}")
        assert get_res.status_code == 200
        retrieved = get_res.json()

        assert retrieved["assessment_id"] == assessment_id
        assert retrieved["source_path"] == created["source_path"]
        assert retrieved["target_url"] == created["target_url"]
        assert retrieved["authorization_confirmed"] is True
        assert retrieved["status"] == "pending"
        assert retrieved["created_at"] == created["created_at"]

    def test_get_assessment_not_found(self):
        """Requesting a non-existent assessment ID returns 404."""
        random_id = str(uuid.uuid4())
        response = client.get(f"/api/assessments/{random_id}")

        assert response.status_code == 404
        assert "not found" in response.json()["detail"].lower()

    def test_get_assessment_invalid_uuid(self):
        """Requesting an invalid UUID string format returns 422."""
        response = client.get("/api/assessments/not-a-valid-uuid")
        assert response.status_code == 422
