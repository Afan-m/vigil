from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
import pytest

from app.api.auth import require_api_key
from app.core.config import Settings, settings
from app.main import app


@pytest.fixture
def enforce_api_auth():
    previous_override = app.dependency_overrides.pop(require_api_key, None)
    try:
        yield
    finally:
        if previous_override is not None:
            app.dependency_overrides[require_api_key] = previous_override


def test_api_fails_closed_when_api_key_is_unconfigured(
    enforce_api_auth, monkeypatch
):
    monkeypatch.setattr(settings, "api_key", None)

    response = TestClient(app).get("/api/assessments")

    assert response.status_code == 503
    assert response.json()["detail"] == "API authentication is not configured."


def test_api_rejects_missing_and_invalid_bearer_keys(enforce_api_auth, monkeypatch):
    monkeypatch.setattr(settings, "api_key", SecretStr("a" * 32))
    client = TestClient(app)

    missing_key = client.get("/api/assessments")
    invalid_key = client.get(
        "/api/assessments",
        headers={"Authorization": "Bearer not-the-configured-key"},
    )

    assert missing_key.status_code == 401
    assert invalid_key.status_code == 401
    assert invalid_key.headers["www-authenticate"] == "Bearer"


def test_api_accepts_configured_bearer_key(enforce_api_auth, monkeypatch):
    key = "a" * 32
    monkeypatch.setattr(settings, "api_key", SecretStr(key))

    response = TestClient(app).get(
        "/api/assessments",
        headers={"Authorization": f"Bearer {key}"},
    )

    assert response.status_code == 200
    assert response.json() == []


def test_public_health_endpoint_does_not_require_api_key(
    enforce_api_auth, monkeypatch
):
    monkeypatch.setattr(settings, "api_key", None)

    response = TestClient(app).get("/health")

    assert response.status_code == 200


def test_api_key_must_be_at_least_32_characters():
    with pytest.raises(ValidationError, match="at least 32 characters"):
        Settings(api_key="too-short")


def test_api_key_loads_from_quoted_dotenv_value(tmp_path, monkeypatch):
    key = "a" * 32
    env_file = tmp_path / ".env"
    env_file.write_text(f' VIGIL_API_KEY = "{key}" \n', encoding="utf-8")
    monkeypatch.delenv("VIGIL_API_KEY", raising=False)

    loaded_settings = Settings(_env_file=env_file)

    assert loaded_settings.api_key is not None
    assert loaded_settings.api_key.get_secret_value() == key


def test_api_key_environment_overrides_dotenv(tmp_path, monkeypatch):
    dotenv_key = "d" * 32
    environment_key = "e" * 32
    env_file = tmp_path / ".env"
    env_file.write_text(f"VIGIL_API_KEY={dotenv_key}\n", encoding="utf-8")
    monkeypatch.setenv("VIGIL_API_KEY", environment_key)

    loaded_settings = Settings(_env_file=env_file)

    assert loaded_settings.api_key is not None
    assert loaded_settings.api_key.get_secret_value() == environment_key
