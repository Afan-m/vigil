from copy import deepcopy
from datetime import datetime, timedelta, timezone
import os
from types import SimpleNamespace
import uuid

from bson.binary import UuidRepresentation
from fastapi.testclient import TestClient
from pymongo import ASCENDING, AsyncMongoClient
from pymongo.errors import ConnectionFailure, DuplicateKeyError, ServerSelectionTimeoutError
import pytest

from app.core.repository import (
    DuplicatePlanError,
    MongoPlanRepository,
    PlanIndexInitializationError,
    PlanPersistenceError,
    assessment_repository,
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


class FakeAsyncCollection:
    def __init__(self):
        self.documents = {}
        self.indexes = {}
        self.fail_operation = None

    def _raise_if_configured(self, operation):
        if self.fail_operation == operation:
            raise ServerSelectionTimeoutError("database unavailable")

    @staticmethod
    def _matches(document, query):
        return all(document.get(key) == value for key, value in query.items())

    async def create_index(self, keys, name=None, unique=False):
        self._raise_if_configured("create_index")
        self.indexes[name] = (keys, unique)
        return name

    async def replace_one(self, query, replacement, upsert=False):
        self._raise_if_configured("replace_one")
        matched_id = next(
            (
                document_id
                for document_id, document in self.documents.items()
                if self._matches(document, query)
            ),
            None,
        )
        if matched_id is None and not upsert:
            return SimpleNamespace(matched_count=0, upserted_id=None)

        replacing_id = replacement["_id"]
        duplicate_plan_id = any(
            document.get("plan_id") == replacement["plan_id"]
            and document_id != matched_id
            for document_id, document in self.documents.items()
        )
        if duplicate_plan_id:
            raise DuplicateKeyError("duplicate plan UUID")
        if matched_id is not None and matched_id != replacing_id:
            raise ValueError("replacement cannot change _id")
        self.documents[replacing_id] = deepcopy(replacement)
        return SimpleNamespace(
            matched_count=1 if matched_id is not None else 0,
            upserted_id=None if matched_id is not None else replacing_id,
        )

    async def find_one(self, query):
        self._raise_if_configured("find_one")
        return next(
            (
                deepcopy(document)
                for document in self.documents.values()
                if self._matches(document, query)
            ),
            None,
        )

    async def delete_many(self, query):
        self._raise_if_configured("delete_many")
        if not query:
            self.documents.clear()


class FakeAsyncDatabase:
    def __init__(self):
        self.collection = FakeAsyncCollection()
        self.collection_names = []
        self.codec_options = None

    def get_collection(self, name, codec_options=None):
        self.collection_names.append(name)
        self.codec_options = codec_options
        return self.collection


def make_plan(
    assessment_id,
    *,
    plan_id=None,
    created_at=None,
    status=PlanStatus.READY,
    excluded_paths=None,
):
    return AssessmentPlanRecord(
        plan_id=plan_id or uuid.uuid4(),
        assessment_id=assessment_id,
        target_url="https://app.example.test",
        allowed_scheme="https",
        allowed_host="app.example.test",
        allowed_port=443,
        allowed_origin="https://app.example.test",
        allowed_hosts=["app.example.test"],
        excluded_paths=excluded_paths or ["/logout", "/admin/reset"],
        allowed_categories=[
            AssessmentCategory.RECONNAISSANCE,
            AssessmentCategory.INPUT_VALIDATION,
        ],
        prohibited_actions=list(ProhibitedAction),
        stages=[
            PlanStage(
                stage_number=1,
                name="Reconnaissance",
                description="Bounded read-only discovery.",
                allowed_actions=["http_head_probing", "options_discovery"],
            ),
            PlanStage(
                stage_number=2,
                name="Validation",
                description="In-scope parameter checks.",
                allowed_actions=["parameter_reflection_probe"],
            ),
        ],
        status=status,
        max_requests_per_second=7,
        max_crawl_depth=4,
        authorization_confirmed=True,
        operator_authorization_declaration="Operator confirmed authorization.",
        validation_notes=["Exact origin pinned.", "Prohibited actions retained."],
        created_at=created_at or datetime.now(timezone.utc),
    )


@pytest.fixture
def authorized_assessment():
    assessment = AssessmentRecord(
        assessment_id=uuid.uuid4(),
        source_path="C:\\workspace\\project",
        target_url="https://app.example.test",
        authorization_confirmed=True,
        status=AssessmentStatus.PENDING,
    )
    assessment_repository.create(assessment)
    return assessment


@pytest.mark.anyio
async def test_mongo_plan_repository_serializes_nested_plan_and_round_trips_uuids_and_utc():
    database = FakeAsyncDatabase()
    repository = MongoPlanRepository(database)
    assessment_id = uuid.uuid4()
    timestamp = datetime(
        2025, 3, 4, 5, 6, 7, 987654, tzinfo=timezone(timedelta(hours=5, minutes=30))
    )
    plan = make_plan(assessment_id, created_at=timestamp)

    created = await repository.create_or_update(plan)
    document = database.collection.documents[assessment_id]

    assert database.collection_names == ["plans"]
    assert database.codec_options.uuid_representation == UuidRepresentation.STANDARD
    assert database.codec_options.tz_aware is True
    assert database.codec_options.tzinfo == timezone.utc
    assert document["_id"] == assessment_id
    assert document["plan_id"] == plan.plan_id
    assert document["created_at"] == timestamp.astimezone(timezone.utc).replace(
        microsecond=987000
    )
    assert document["allowed_categories"] == [
        "reconnaissance",
        "input_validation",
    ]
    assert document["prohibited_actions"] == [
        action.value for action in ProhibitedAction
    ]
    assert document["stages"][0]["allowed_actions"] == [
        "http_head_probing",
        "options_discovery",
    ]

    by_id = await repository.get_by_id(plan.plan_id)
    by_assessment = await repository.get_by_assessment_id(assessment_id)
    assert by_id == by_assessment == created
    assert created.plan_id == plan.plan_id
    assert created.assessment_id == assessment_id
    assert created.created_at == timestamp.astimezone(timezone.utc).replace(
        microsecond=987000
    )
    assert created.created_at.tzinfo == timezone.utc
    assert created.stages == plan.stages
    assert created.prohibited_actions == list(ProhibitedAction)


@pytest.mark.anyio
async def test_mongo_plan_repository_atomically_replaces_plan_uuid_and_keeps_one_current_plan():
    database = FakeAsyncDatabase()
    repository = MongoPlanRepository(database)
    assessment_id = uuid.uuid4()
    first = make_plan(assessment_id)
    second = make_plan(
        assessment_id,
        excluded_paths=["/logout", "/custom/private"],
    )

    await repository.create_or_update(first)
    replaced = await repository.create_or_update(second)

    assert replaced.plan_id == second.plan_id
    assert replaced.plan_id != first.plan_id
    assert len(database.collection.documents) == 1
    assert database.collection.documents[assessment_id]["_id"] == assessment_id
    assert database.collection.documents[assessment_id]["plan_id"] == second.plan_id
    assert await repository.get_by_id(first.plan_id) is None
    assert await repository.get_by_id(second.plan_id) == replaced
    assert await repository.get_by_assessment_id(assessment_id) == replaced


@pytest.mark.anyio
async def test_mongo_plan_repository_failed_replacement_preserves_previous_document():
    database = FakeAsyncDatabase()
    repository = MongoPlanRepository(database)
    assessment_id = uuid.uuid4()
    original = make_plan(assessment_id)
    await repository.create_or_update(original)
    persisted_original = await repository.get_by_assessment_id(assessment_id)
    original_document = deepcopy(database.collection.documents[assessment_id])
    database.collection.fail_operation = "replace_one"

    with pytest.raises(PlanPersistenceError):
        await repository.create_or_update(make_plan(assessment_id))

    assert database.collection.documents == {assessment_id: original_document}
    database.collection.fail_operation = None
    assert await repository.get_by_assessment_id(assessment_id) == persisted_original


@pytest.mark.anyio
async def test_mongo_plan_repository_duplicate_plan_uuid_is_rejected():
    database = FakeAsyncDatabase()
    repository = MongoPlanRepository(database)
    plan_id = uuid.uuid4()
    first = make_plan(uuid.uuid4(), plan_id=plan_id)
    second = make_plan(uuid.uuid4(), plan_id=plan_id)
    await repository.create_or_update(first)

    with pytest.raises(DuplicatePlanError):
        await repository.create_or_update(second)
    assert len(database.collection.documents) == 1


@pytest.mark.anyio
async def test_mongo_plan_repository_updates_status_and_indexes_idempotently():
    database = FakeAsyncDatabase()
    repository = MongoPlanRepository(database)
    plan = make_plan(uuid.uuid4())
    await repository.create_or_update(plan)
    plan.status = PlanStatus.REJECTED

    updated = await repository.update(plan)
    await repository.ensure_indexes()
    await repository.ensure_indexes()

    assert updated.status == PlanStatus.REJECTED
    assert (await repository.get_by_id(plan.plan_id)).status == PlanStatus.REJECTED
    assert database.collection.indexes == {
        "plan_id_unique": ([("plan_id", ASCENDING)], True)
    }


@pytest.mark.anyio
async def test_mongo_plan_repository_wraps_database_and_index_failures():
    database = FakeAsyncDatabase()
    repository = MongoPlanRepository(database)
    database.collection.fail_operation = "replace_one"
    plan = make_plan(uuid.uuid4())

    with pytest.raises(PlanPersistenceError):
        await repository.create_or_update(plan)

    database.collection.fail_operation = "create_index"
    with pytest.raises(PlanIndexInitializationError):
        await repository.ensure_indexes()


@pytest.mark.anyio
async def test_mongo_plan_repository_restart_persistence_local_test_database():
    uri = os.environ.get("VIGIL_TEST_MONGODB_URI")
    if not uri:
        pytest.skip("VIGIL_TEST_MONGODB_URI is not configured.")
    if uri != "mongodb://localhost:27017/vigil_test_db":
        pytest.fail(
            "Plan integration tests require exactly "
            "mongodb://localhost:27017/vigil_test_db; no other database is permitted."
        )

    assessment_id = uuid.uuid4()
    original_timestamp = datetime(
        2025, 4, 5, 6, 7, 8, 456789, tzinfo=timezone(timedelta(hours=-4))
    )
    first_client = AsyncMongoClient(uri, uuidRepresentation="standard")
    try:
        try:
            await first_client.admin.command("ping")
        except ConnectionFailure as exc:
            pytest.skip(f"MongoDB is unavailable at the configured test URI: {exc}")

        repository = MongoPlanRepository(first_client["vigil_test_db"])
        await repository.ensure_indexes()
        first = make_plan(assessment_id, created_at=original_timestamp)
        await repository.create_or_update(first)

        regenerated_input = make_plan(
            assessment_id,
            excluded_paths=["/logout", "/custom/blocked"],
        )
        regenerated = await repository.create_or_update(regenerated_input)
        assert regenerated.plan_id != first.plan_id
        assert await repository.get_by_id(first.plan_id) is None
        assert await repository.get_by_assessment_id(assessment_id) == regenerated
        assert await first_client["vigil_test_db"]["plans"].count_documents(
            {"_id": assessment_id}
        ) == 1

        regenerated.status = PlanStatus.REJECTED
        await repository.update(regenerated)
        indexes_cursor = await first_client["vigil_test_db"]["plans"].list_indexes()
        indexes = {
            index["name"]: index
            for index in await indexes_cursor.to_list(length=None)
        }
        assert indexes["_id_"]["key"] == {"_id": ASCENDING}
        assert indexes["_id_"].get("unique", True) is True
        assert indexes["plan_id_unique"]["unique"] is True
        assert indexes["plan_id_unique"]["key"] == {"plan_id": ASCENDING}
    finally:
        await first_client.close()

    second_client = AsyncMongoClient(uri, uuidRepresentation="standard")
    try:
        second_repository = MongoPlanRepository(second_client["vigil_test_db"])
        await second_repository.ensure_indexes()
        restored = await second_repository.get_by_id(regenerated.plan_id)
        by_assessment = await second_repository.get_by_assessment_id(assessment_id)

        assert restored == by_assessment
        assert restored.plan_id == regenerated.plan_id
        assert restored.assessment_id == assessment_id
        assert restored.status == PlanStatus.REJECTED
        assert restored.created_at == regenerated.created_at.replace(
            microsecond=(regenerated.created_at.microsecond // 1000) * 1000
        )
        assert restored.stages == regenerated.stages
        assert restored.allowed_categories == regenerated.allowed_categories
        assert restored.prohibited_actions == regenerated.prohibited_actions
        assert restored.excluded_paths == ["/logout", "/custom/blocked"]
    finally:
        await second_client.close()


def test_plan_api_returns_new_uuid_on_regeneration_and_only_current_plan_is_stored(
    authorized_assessment,
):
    from app.core.repository import plan_repository

    first = TestClient(app).post(
        f"/api/assessments/{authorized_assessment.assessment_id}/plan"
    )
    second = TestClient(app).post(
        f"/api/assessments/{authorized_assessment.assessment_id}/plan"
    )

    assert first.status_code == second.status_code == 201
    first_id = uuid.UUID(first.json()["plan_id"])
    second_id = uuid.UUID(second.json()["plan_id"])
    assert first_id != second_id
    assert plan_repository.get_by_id(first_id) is None
    assert plan_repository.get_by_id(second_id) is not None
    assert plan_repository.get_by_assessment_id(
        authorized_assessment.assessment_id
    ).plan_id == second_id


def test_plan_api_sanitizes_missing_and_failed_repository_state(authorized_assessment):
    from app.core.repository import get_plan_repository

    previous_override = app.dependency_overrides.pop(get_plan_repository, None)
    previous_repository = getattr(app.state, "plan_repository", None)
    app.state.plan_repository = None
    try:
        missing_state = TestClient(app).get(
            f"/api/assessments/{authorized_assessment.assessment_id}/plan"
        )
        assert missing_state.status_code == 503
        assert missing_state.json()["detail"] == (
            "Plan persistence is temporarily unavailable."
        )
    finally:
        if previous_override is not None:
            app.dependency_overrides[get_plan_repository] = previous_override
        app.state.plan_repository = previous_repository

    class FailedPlanRepository:
        async def get_by_assessment_id(self, _assessment_id):
            raise PlanPersistenceError(
                "mongodb://username:secret@database.example"
            )

    previous_override = app.dependency_overrides.get(get_plan_repository)
    app.dependency_overrides[get_plan_repository] = (
        lambda: FailedPlanRepository()
    )
    try:
        failed = TestClient(app).get(
            f"/api/assessments/{authorized_assessment.assessment_id}/plan"
        )
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_plan_repository, None)
        else:
            app.dependency_overrides[get_plan_repository] = previous_override

    assert failed.status_code == 503
    assert failed.json()["detail"] == (
        "Plan persistence is temporarily unavailable."
    )
    assert "secret" not in failed.text
