from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


class TestRootEndpoint:
    def test_returns_200(self):
        response = client.get("/")
        assert response.status_code == 200

    def test_contains_welcome_message(self):
        response = client.get("/")
        body = response.json()
        assert "message" in body
        assert "Vigil" in body["message"]

    def test_contains_docs_link(self):
        response = client.get("/")
        body = response.json()
        assert body.get("docs") == "/docs"


class TestHealthEndpoint:
    def test_returns_200(self):
        response = client.get("/health")
        assert response.status_code == 200

    def test_status_is_healthy(self):
        response = client.get("/health")
        assert response.json()["status"] == "healthy"

    def test_application_name(self):
        response = client.get("/health")
        assert response.json()["application"] == "Vigil"

    def test_version(self):
        response = client.get("/health")
        assert response.json()["version"] == "0.1.0"
