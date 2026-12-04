from copy import deepcopy
from datetime import datetime, timedelta, timezone
import os
from types import SimpleNamespace
import uuid

from bson.binary import UuidRepresentation
from fastapi import FastAPI
from starlette.requests import Request
from pymongo import AsyncMongoClient
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
import pytest

from app.agents.vulnerability_analysis import VulnerabilityAnalysisAgent
from app.core.repository import (
    AssessmentRepository,
    FindingRepository,
    MongoReconnaissanceRepository,
    PlanRepository,
    ReconnaissancePersistenceError,
    get_reconnaissance_repository,
)
from app.core.reconnaissance_sanitization import sanitize_reconnaissance_report
from app.models.assessment import AssessmentRecord, AssessmentStatus
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
    ProhibitedAction,
)
from app.models.reconnaissance import (
    DiscoveredEndpoint,
    HeaderStatus,
    ReconnaissanceCompletionStatus,
    ReconnaissanceReport,
    ReconnaissanceTerminationReason,
    SecurityHeaderObservation,
    TechnologyObservation,
)


class FakeAsyncCollection:
    def __init__(self):
        self.documents = {}
        self.fail_operation = None

    def _raise_if_configured(self, operation):
        if self.fail_operation == operation:
            raise ServerSelectionTimeoutError("mongodb://user:secret@localhost")

    async def replace_one(self, query, replacement, upsert=False):
        self._raise_if_configured("replace_one")
        key = query["_id"]
        if key not in self.documents and not upsert:
            return SimpleNamespace(matched_count=0, upserted_id=None)
        self.documents[key] = deepcopy(replacement)
        return SimpleNamespace(matched_count=1, upserted_id=None)

    async def find_one(self, query):
        self._raise_if_configured("find_one")
        document = self.documents.get(query["_id"])
        return deepcopy(document) if document is not None else None

    async def delete_many(self, query):
        self._raise_if_configured("delete_many")
        if not query:
            self.documents.clear()


class FakeAsyncDatabase:
    def __init__(self):
        self.collection = FakeAsyncCollection()
        self.collection_name = None
        self.codec_options = None

    def get_collection(self, name, codec_options=None):
        self.collection_name = name
        self.codec_options = codec_options
        return self.collection


def make_report(assessment_id=None, *, report_id=None, started_at=None):
    assessment_id = assessment_id or uuid.uuid4()
    return ReconnaissanceReport(
        report_id=report_id or uuid.uuid4(),
        assessment_id=assessment_id,
        plan_id=uuid.uuid4(),
        target_origin="https://app.example.test",
        total_requests_made=3,
        endpoints_discovered=[
            DiscoveredEndpoint(
                url="https://app.example.test/items?item=42&token=secret-value#fragment",
                method="GET",
                status_code=200,
                content_type="text/html",
                response_time_ms=12.5,
                crawl_depth=1,
                discovered_via="https://user:password@app.example.test/?session=secret",
                response_size_bytes=1024,
            )
        ],
        security_headers=[
            SecurityHeaderObservation(
                header_name="Content-Security-Policy",
                status=HeaderStatus.PRESENT,
                value="default-src 'self'; nonce-NonceValue123456",
                recommendation=None,
            )
        ],
        technologies_detected=[
            TechnologyObservation(
                name="ExampleServer",
                category="server",
                confidence="high",
                evidence="Set-Cookie: sessionid=cookie-secret-value",
            )
        ],
        out_of_scope_redirects_blocked=[
            "https://outside.example.test/next?api_key=redirect-secret"
        ],
        inaccessible_endpoints=[
            "https://app.example.test/private?token=error-secret (HTTP 403)"
        ],
        errors_encountered=[
            "Authorization: Bearer bearer-secret-value"
        ],
        started_at=started_at or datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
    )


@pytest.mark.anyio
async def test_mongo_reconnaissance_round_trip_preserves_nested_data_and_utc():
    database = FakeAsyncDatabase()
    repository = MongoReconnaissanceRepository(database)
    assessment_id = uuid.uuid4()
    original_timestamp = datetime(
        2025,
        4,
        5,
        6,
        7,
        8,
        123456,
        tzinfo=timezone(timedelta(hours=5, minutes=30)),
    )
    report = make_report(assessment_id, started_at=original_timestamp)

    created = await repository.create_or_update(report)
    document = database.collection.documents[assessment_id]
    retrieved = await repository.get_by_assessment_id(assessment_id)

    assert database.collection_name == "reconnaissance"
    assert database.codec_options.uuid_representation == UuidRepresentation.STANDARD
    assert database.codec_options.tz_aware is True
    assert database.codec_options.tzinfo == timezone.utc
    assert document["_id"] == assessment_id
    assert document["report_id"] == report.report_id
    assert document["plan_id"] == report.plan_id
    assert document["started_at"] == original_timestamp.astimezone(
        timezone.utc
    ).replace(microsecond=123000)
    assert document["completed_at"].tzinfo == timezone.utc
    assert created.assessment_id == assessment_id
    assert retrieved is not None
    assert retrieved.report_id == report.report_id
    endpoint = retrieved.endpoints_discovered[0]
    assert endpoint.url.endswith("item=%5BREDACTED%5D&token=%5BREDACTED%5D")
    assert endpoint.method == "GET"
    assert endpoint.status_code == 200
    assert endpoint.content_type == "text/html"
    assert endpoint.response_time_ms == 12.5
    assert endpoint.crawl_depth == 1
    assert endpoint.discovered_via == (
        "https://app.example.test/?session=%5BREDACTED%5D"
    )
    assert endpoint.response_size_bytes == 1024
    assert retrieved.security_headers[0].status is HeaderStatus.PRESENT
    assert retrieved.security_headers[0].value == (
        "default-src 'self'; nonce-[REDACTED]"
    )
    assert retrieved.technologies_detected[0].name == "ExampleServer"
    assert retrieved.out_of_scope_redirects_blocked[0].endswith(
        "api_key=%5BREDACTED%5D"
    )
    assert retrieved.started_at == document["started_at"]


@pytest.mark.anyio
async def test_mongo_round_trip_preserves_partial_budget_metadata():
    database = FakeAsyncDatabase()
    repository = MongoReconnaissanceRepository(database)
    report = make_report()
    report.total_requests_made = 200
    report.elapsed_seconds = 300.0
    report.completion_status = ReconnaissanceCompletionStatus.PARTIAL
    report.termination_reason = (
        ReconnaissanceTerminationReason.REQUEST_BUDGET_EXHAUSTED
    )

    await repository.create_or_update(report)
    retrieved = await repository.get_by_assessment_id(report.assessment_id)

    assert retrieved is not None
    assert retrieved.total_requests_made == 200
    assert retrieved.elapsed_seconds == 300.0
    assert retrieved.completion_status is ReconnaissanceCompletionStatus.PARTIAL
    assert (
        retrieved.termination_reason
        is ReconnaissanceTerminationReason.REQUEST_BUDGET_EXHAUSTED
    )


@pytest.mark.anyio
async def test_mongo_reconnaissance_replaces_by_assessment_and_isolates_assessments():
    database = FakeAsyncDatabase()
    repository = MongoReconnaissanceRepository(database)
    assessment_id = uuid.uuid4()
    other_assessment_id = uuid.uuid4()
    first = make_report(assessment_id)
    replacement = make_report(assessment_id)
    other = make_report(other_assessment_id)
    replacement.total_requests_made = 9

    await repository.create_or_update(first)
    await repository.create_or_update(replacement)
    await repository.create_or_update(other)

    assert len(database.collection.documents) == 2
    stored = await repository.get_by_assessment_id(assessment_id)
    isolated = await repository.get_by_assessment_id(other_assessment_id)
    assert stored is not None
    assert stored.report_id == replacement.report_id
    assert stored.total_requests_made == 9
    assert isolated is not None
    assert isolated.report_id == other.report_id


def test_reconnaissance_sanitizer_removes_sensitive_values_and_bounds_text():
    report = make_report()
    report.errors_encountered.append("x" * 10_000)

    sanitized = sanitize_reconnaissance_report(report)
    serialized = sanitized.model_dump_json()

    for secret in (
        "secret-value",
        "password",
        "secret",
        "NonceValue123456",
        "cookie-secret-value",
        "redirect-secret",
        "error-secret",
        "bearer-secret-value",
        "cookie-header-secret",
    ):
        assert secret not in serialized
    assert "sessionid=[REDACTED]" in serialized
    assert "response_size_bytes" in serialized
    assert len(sanitized.errors_encountered[-1]) == 2048
    assert "#fragment" not in serialized
    assert "user@" not in serialized
    origin_report = report.model_copy(
        update={"target_origin": "https://user:password@app.example.test:8443"}
    )
    assert (
        sanitize_reconnaissance_report(origin_report).target_origin
        == "https://app.example.test:8443"
    )
    relative_url = sanitize_reconnaissance_report(
        report.model_copy(
            update={
                "endpoints_discovered": [
                    DiscoveredEndpoint(url="/reset/raw-reset-token")
                ]
            }
        )
    )
    assert "raw-reset-token" not in relative_url.endpoints_discovered[0].url
    report.errors_encountered.append(
        "Cookie: session=cookie-header-secret; theme=dark"
    )
    assert (
        "cookie-header-secret"
        not in sanitize_reconnaissance_report(report).model_dump_json()
    )


def test_reconnaissance_repository_dependency_requires_application_state():
    request = Request(
        {
            "type": "http",
            "app": FastAPI(),
            "headers": [],
            "query_string": b"",
            "server": ("test", 80),
            "client": ("test", 123),
            "scheme": "http",
            "method": "GET",
            "path": "/",
        }
    )

    with pytest.raises(ReconnaissancePersistenceError):
        get_reconnaissance_repository(request)


@pytest.mark.anyio
async def test_mongo_reconnaissance_propagates_database_failures_without_exposing_details():
    database = FakeAsyncDatabase()
    repository = MongoReconnaissanceRepository(database)
    report = make_report()

    database.collection.fail_operation = "replace_one"
    with pytest.raises(ReconnaissancePersistenceError) as write_error:
        await repository.create_or_update(report)
    assert "secret" not in str(write_error.value)

    database.collection.fail_operation = "find_one"
    with pytest.raises(ReconnaissancePersistenceError) as read_error:
        await repository.get_by_assessment_id(report.assessment_id)
    assert "secret" not in str(read_error.value)


@pytest.mark.anyio
async def test_vulnerability_analysis_can_read_reconnaissance_from_async_repository():
    database = FakeAsyncDatabase()
    repository = MongoReconnaissanceRepository(database)
    assessment_id = uuid.uuid4()
    report = make_report(assessment_id)
    await repository.create_or_update(report)

    assessments = AssessmentRepository()
    assessments.create(
        AssessmentRecord(
            assessment_id=assessment_id,
            source_path="C:\\workspace\\project",
            target_url="https://app.example.test",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
    )
    plans = PlanRepository()
    plans.create_or_update(
        AssessmentPlanRecord(
            plan_id=report.plan_id,
            assessment_id=assessment_id,
            target_url="https://app.example.test",
            allowed_scheme="https",
            allowed_host="app.example.test",
            allowed_port=443,
            allowed_origin="https://app.example.test",
            allowed_hosts=["app.example.test"],
            excluded_paths=["/logout"],
            allowed_categories=[AssessmentCategory.RECONNAISSANCE],
            prohibited_actions=[ProhibitedAction.DENIAL_OF_SERVICE],
            stages=[
                PlanStage(
                    stage_number=1,
                    name="Recon",
                    description="Read-only reconnaissance",
                    allowed_actions=[],
                )
            ],
            status=PlanStatus.READY,
            max_requests_per_second=10,
            max_crawl_depth=2,
            authorization_confirmed=True,
            operator_authorization_declaration="Authorized",
        )
    )
    agent = VulnerabilityAnalysisAgent(
        assessment_repo=assessments,
        plan_repo=plans,
        recon_repo=repository,
        finding_repo=FindingRepository(),
    )

    analysis = await agent.analyze_assessment(assessment_id)

    assert analysis.assessment_id == assessment_id


@pytest.mark.anyio
async def test_mongo_reconnaissance_persists_across_client_recreation_and_feeds_analysis():
    uri = os.environ.get("VIGIL_TEST_MONGODB_URI")
    if not uri:
        pytest.skip("VIGIL_TEST_MONGODB_URI is not configured.")
    if uri != "mongodb://localhost:27017/vigil_test_db":
        pytest.fail(
            "VIGIL_TEST_MONGODB_URI must be exactly "
            "mongodb://localhost:27017/vigil_test_db."
        )

    first_client = AsyncMongoClient(uri, uuidRepresentation="standard")
    try:
        try:
            await first_client.admin.command("ping")
        except (ConnectionFailure, ServerSelectionTimeoutError) as exc:
            pytest.skip(f"Dedicated MongoDB test server is unavailable: {exc}")

        database = first_client["vigil_test_db"]
        first_repository = MongoReconnaissanceRepository(database)
        assessment_id = uuid.uuid4()
        report = make_report(assessment_id)
        await first_repository.create_or_update(report)
        replacement = make_report(assessment_id)
        replacement.total_requests_made = 9
        replacement.elapsed_seconds = 42.5
        replacement.completion_status = ReconnaissanceCompletionStatus.PARTIAL
        replacement.termination_reason = (
            ReconnaissanceTerminationReason.DEADLINE_EXCEEDED
        )
        await first_repository.create_or_update(replacement)
        assert await first_repository.get_by_assessment_id(assessment_id) is not None
        assert await database["reconnaissance"].count_documents(
            {"_id": assessment_id}
        ) == 1
    finally:
        await first_client.close()

    second_client = AsyncMongoClient(uri, uuidRepresentation="standard")
    try:
        database = second_client["vigil_test_db"]
        second_repository = MongoReconnaissanceRepository(database)
        persisted = await second_repository.get_by_assessment_id(assessment_id)
        assert persisted is not None
        assert persisted.report_id == replacement.report_id
        assert persisted.total_requests_made == 9
        assert persisted.elapsed_seconds == 42.5
        assert persisted.completion_status is ReconnaissanceCompletionStatus.PARTIAL
        assert (
            persisted.termination_reason
            is ReconnaissanceTerminationReason.DEADLINE_EXCEEDED
        )
        assert persisted.assessment_id == assessment_id
        assert persisted.plan_id == replacement.plan_id
        assert persisted.started_at == replacement.started_at.replace(
            microsecond=(replacement.started_at.microsecond // 1000) * 1000
        )
        assert persisted.endpoints_discovered[0].response_size_bytes == 1024
        assert persisted.security_headers[0].status is HeaderStatus.PRESENT
        assert persisted.technologies_detected[0].name == "ExampleServer"

        index_cursor = await database["reconnaissance"].list_indexes()
        indexes = await index_cursor.to_list(length=None)
        id_index = next(index for index in indexes if index["name"] == "_id_")
        assert id_index["key"] == {"_id": 1}

        assessments = AssessmentRepository()
        assessments.create(
            AssessmentRecord(
                assessment_id=assessment_id,
                source_path="C:\\workspace\\project",
                target_url="https://app.example.test",
                authorization_confirmed=True,
                status=AssessmentStatus.PENDING,
            )
        )
        plans = PlanRepository()
        plans.create_or_update(
            AssessmentPlanRecord(
                plan_id=replacement.plan_id,
                assessment_id=assessment_id,
                target_url="https://app.example.test",
                allowed_scheme="https",
                allowed_host="app.example.test",
                allowed_port=443,
                allowed_origin="https://app.example.test",
                allowed_hosts=["app.example.test"],
                excluded_paths=["/logout"],
                allowed_categories=[AssessmentCategory.RECONNAISSANCE],
                prohibited_actions=[ProhibitedAction.DENIAL_OF_SERVICE],
                stages=[
                    PlanStage(
                        stage_number=1,
                        name="Recon",
                        description="Read-only reconnaissance",
                        allowed_actions=[],
                    )
                ],
                status=PlanStatus.READY,
                max_requests_per_second=10,
                max_crawl_depth=2,
                authorization_confirmed=True,
                operator_authorization_declaration="Authorized",
            )
        )
        analysis = await VulnerabilityAnalysisAgent(
            assessment_repo=assessments,
            plan_repo=plans,
            recon_repo=second_repository,
            finding_repo=FindingRepository(),
        ).analyze_assessment(assessment_id)
        assert analysis.assessment_id == assessment_id
    finally:
        await second_client.close()
