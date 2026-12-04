from unittest.mock import AsyncMock, MagicMock

from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
from pymongo.errors import ServerSelectionTimeoutError
import pytest
from starlette.requests import Request

from app.core import mongo
from app.core.config import Settings
from app.core.repository import (
    MongoCorrelationRepository,
    MongoExploitationRepository,
    MongoReconnaissanceRepository,
    MongoVulnerabilityAnalysisRepository,
    get_exploitation_repository,
    get_correlation_repository,
    get_plan_repository,
    get_reconnaissance_repository,
    get_vulnerability_analysis_repository,
)
from app.main import app
from app.reporting.repository import MongoAssessmentReportRepository


class FakeMongoClient:
    def __init__(self):
        self.admin = MagicMock()
        self.admin.command = AsyncMock(return_value={"ok": 1})
        self.database = FakeMongoDatabase()
        self.selected_database = None
        self.close = AsyncMock()

    def __getitem__(self, name: str):
        self.selected_database = name
        return self.database


class FakeMongoDatabase:
    def __init__(self):
        self.collections = {}
        self.collection = self._collection("assessments")

    def _collection(self, name):
        if name not in self.collections:
            collection = MagicMock()
            collection.create_index = AsyncMock(return_value=name)
            self.collections[name] = collection
        return self.collections[name]

    def get_collection(self, name, codec_options=None):
        return self._collection(name)


def test_mongo_settings_have_development_defaults_and_bounded_timeouts(monkeypatch):
    for name in (
        "VIGIL_MONGODB_URI",
        "VIGIL_MONGODB_DATABASE",
        "VIGIL_MONGODB_SERVER_SELECTION_TIMEOUT_MS",
        "VIGIL_MONGODB_CONNECT_TIMEOUT_MS",
    ):
        monkeypatch.delenv(name, raising=False)

    settings = Settings(_env_file=None)

    assert settings.mongodb_uri == SecretStr("mongodb://localhost:27017")
    assert settings.mongodb_database == "vigil_db"
    assert settings.mongodb_server_selection_timeout_ms == 5000
    assert settings.mongodb_connect_timeout_ms == 5000

    with pytest.raises(ValidationError):
        Settings(mongodb_server_selection_timeout_ms=30001)
    with pytest.raises(ValidationError):
        Settings(mongodb_connect_timeout_ms=0)


def test_create_mongo_client_uses_standard_uuid_and_configured_timeouts(monkeypatch):
    settings = Settings(
        mongodb_uri="mongodb://localhost:27017",
        mongodb_database="vigil_db",
        mongodb_server_selection_timeout_ms=7000,
        mongodb_connect_timeout_ms=8000,
    )
    client_factory = MagicMock()
    monkeypatch.setattr(mongo, "settings", settings)
    monkeypatch.setattr(mongo, "AsyncMongoClient", client_factory)

    mongo.create_mongo_client()

    client_factory.assert_called_once_with(
        "mongodb://localhost:27017",
        uuidRepresentation="standard",
        serverSelectionTimeoutMS=7000,
        connectTimeoutMS=8000,
    )


def test_lifespan_initializes_database_readiness_and_closes_client(monkeypatch):
    client = FakeMongoClient()
    monkeypatch.setattr(mongo, "create_mongo_client", lambda: client)

    with TestClient(app) as test_client:
        assert app.state.mongo_client is client
        assert app.state.mongo_database is client.database
        assert app.state.assessment_repository is not None
        assert app.state.finding_repository is not None
        assert app.state.plan_repository is not None
        assert isinstance(
            app.state.reconnaissance_repository,
            MongoReconnaissanceRepository,
        )
        assert isinstance(
            app.state.exploitation_repository,
            MongoExploitationRepository,
        )
        assert isinstance(
            app.state.vulnerability_analysis_repository,
            MongoVulnerabilityAnalysisRepository,
        )
        assert isinstance(
            app.state.correlation_repository,
            MongoCorrelationRepository,
        )
        assert isinstance(
            app.state.assessment_report_repository,
            MongoAssessmentReportRepository,
        )
        request = Request(
            {
                "type": "http",
                "app": app,
                "headers": [],
                "query_string": b"",
                "server": ("test", 80),
                "client": ("test", 123),
                "scheme": "http",
                "method": "GET",
                "path": "/",
            }
        )
        assert get_plan_repository(request) is app.state.plan_repository
        assert (
            get_reconnaissance_repository(request)
            is app.state.reconnaissance_repository
        )
        assert (
            get_exploitation_repository(request)
            is app.state.exploitation_repository
        )
        assert (
            get_vulnerability_analysis_repository(request)
            is app.state.vulnerability_analysis_repository
        )
        assert (
            get_correlation_repository(request)
            is app.state.correlation_repository
        )
        assert client.selected_database == "vigil_db"
        client.database.collection.create_index.assert_awaited_once()
        finding_indexes = client.database.collections[
            "findings"
        ].create_index.await_args_list
        assert [call.kwargs["name"] for call in finding_indexes] == [
            "assessment_dedupe_key",
            "assessment_origin",
        ]
        plan_indexes = client.database.collections["plans"].create_index.await_args_list
        assert [call.kwargs["name"] for call in plan_indexes] == [
            "plan_id_unique"
        ]
        exploitation_indexes = client.database.collections[
            "exploitation_reports"
        ].create_index.await_args_list
        assert [call.kwargs["name"] for call in exploitation_indexes] == [
            "assessment_stored_order"
        ]
        vulnerability_indexes = client.database.collections[
            "vulnerability_analysis_reports"
        ].create_index.await_args_list
        assert [call.kwargs["name"] for call in vulnerability_indexes] == [
            "report_id_unique"
        ]
        correlation_indexes = client.database.collections[
            "correlations"
        ].create_index.await_args_list
        assert [call.kwargs["name"] for call in correlation_indexes] == [
            "assessment_source_runtime_unique",
            "assessment_created_at",
        ]
        assert correlation_indexes[0].args[0] == [
            ("assessment_id", 1),
            ("source_finding_id", 1),
            ("runtime_finding_id", 1),
        ]
        assert correlation_indexes[0].kwargs["unique"] is True
        report_indexes = client.database.collections[
            "assessment_reports"
        ].create_index.await_args_list
        assert [call.kwargs["name"] for call in report_indexes] == [
            "assessment_generated_at"
        ]

        response = test_client.get("/ready")

        assert response.status_code == 200
        assert response.json()["status"] == "ready"
        assert client.admin.command.await_count == 2

    client.close.assert_awaited_once()
    assert app.state.mongo_client is None
    assert app.state.mongo_database is None
    assert app.state.assessment_repository is None
    assert app.state.finding_repository is None
    assert app.state.plan_repository is None
    assert app.state.reconnaissance_repository is None
    assert app.state.exploitation_repository is None
    assert app.state.vulnerability_analysis_repository is None
    assert app.state.correlation_repository is None
    assert app.state.assessment_report_repository is None
    assert app.state.vulnerability_analysis_agent is None


def test_lifespan_ping_failure_aborts_startup_and_closes_client(monkeypatch):
    client = FakeMongoClient()
    client.admin.command.side_effect = ServerSelectionTimeoutError("database unavailable")
    monkeypatch.setattr(mongo, "create_mongo_client", lambda: client)

    with pytest.raises(ServerSelectionTimeoutError):
        with TestClient(app):
            pytest.fail("Application lifespan must not start when MongoDB ping fails.")

    client.close.assert_awaited_once()
    assert app.state.mongo_client is None
    assert app.state.mongo_database is None
    assert app.state.assessment_repository is None
    assert app.state.finding_repository is None
    assert app.state.plan_repository is None
    assert app.state.reconnaissance_repository is None
    assert app.state.exploitation_repository is None
    assert app.state.vulnerability_analysis_repository is None
    assert app.state.correlation_repository is None
    assert app.state.assessment_report_repository is None
    assert app.state.vulnerability_analysis_agent is None


def test_readiness_returns_sanitized_503_when_mongodb_becomes_unavailable(monkeypatch):
    client = FakeMongoClient()
    client.admin.command.side_effect = [
        {"ok": 1},
        ServerSelectionTimeoutError("mongodb://user:secret@localhost:27017"),
    ]
    monkeypatch.setattr(mongo, "create_mongo_client", lambda: client)

    with TestClient(app) as test_client:
        response = test_client.get("/ready")

    assert response.status_code == 503
    assert response.json()["detail"] == "Database unavailable"
    assert "secret" not in response.text
    client.close.assert_awaited_once()


def test_readiness_returns_503_before_application_lifespan_starts():
    response = TestClient(app).get("/ready")

    assert response.status_code == 503
    assert response.json()["detail"] == "Database unavailable"
