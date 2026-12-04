from datetime import datetime, timedelta, timezone
import os
from urllib.parse import urlsplit
import uuid

from bson.binary import UuidRepresentation
from fastapi.testclient import TestClient
from pymongo import ASCENDING, AsyncMongoClient
from pymongo.errors import DuplicateKeyError, ServerSelectionTimeoutError
import pytest

from app.core.repository import (
    AssessmentPersistenceError,
    DuplicateAssessmentError,
    MongoAssessmentRepository,
    get_assessment_repository,
)
from app.main import app
from app.models.assessment import AssessmentRecord, AssessmentStatus


class FakeAsyncCursor:
    def __init__(self, documents):
        self._documents = documents
        self._sort_field = None
        self._sort_direction = ASCENDING

    def sort(self, field, direction):
        self._sort_field = field
        self._sort_direction = direction
        return self

    async def to_list(self, length=None):
        documents = list(self._documents)
        if self._sort_field is not None:
            documents.sort(
                key=lambda document: document[self._sort_field],
                reverse=self._sort_direction < 0,
            )
        return documents[:length] if length is not None else documents


class FakeAsyncCollection:
    def __init__(self):
        self.documents = {}
        self.indexes = {}
        self.fail_operation = None

    def _raise_if_configured(self, operation):
        if self.fail_operation == operation:
            raise ServerSelectionTimeoutError("database unavailable")

    async def create_index(self, keys, name=None):
        self._raise_if_configured("create_index")
        self.indexes[name] = keys
        return name

    async def insert_one(self, document):
        self._raise_if_configured("insert_one")
        if document["_id"] in self.documents:
            raise DuplicateKeyError("duplicate assessment")
        self.documents[document["_id"]] = dict(document)

    async def delete_many(self, query):
        self._raise_if_configured("delete_many")
        if not query:
            self.documents.clear()

    async def find_one(self, query):
        self._raise_if_configured("find_one")
        document = self.documents.get(query["_id"])
        return dict(document) if document is not None else None

    def find(self, query):
        self._raise_if_configured("find")
        self.last_find_query = query
        return FakeAsyncCursor(
            dict(document) for document in self.documents.values()
        )

    async def find_one_and_update(self, query, update, return_document=None):
        self._raise_if_configured("find_one_and_update")
        self.return_document = return_document
        document = self.documents.get(query["_id"])
        if document is None:
            return None
        document.update(update["$set"])
        return dict(document)


class FakeAsyncDatabase:
    def __init__(self):
        self.collection_names = []
        self.collection = FakeAsyncCollection()
        self.codec_options = None

    def get_collection(self, name, codec_options=None):
        self.collection_names.append(name)
        self.codec_options = codec_options
        return self.collection


def make_assessment(
    assessment_id=None,
    created_at=None,
):
    return AssessmentRecord(
        assessment_id=assessment_id or uuid.uuid4(),
        source_path="/workspace/project",
        target_url="https://example.test",
        authorization_confirmed=True,
        status=AssessmentStatus.PENDING,
        created_at=created_at or datetime.now(timezone.utc),
    )


@pytest.mark.anyio
async def test_mongo_assessment_repository_crud_and_utc_uuid_round_trip():
    database = FakeAsyncDatabase()
    repository = MongoAssessmentRepository(database)
    original_timestamp = datetime(
        2025,
        1,
        2,
        3,
        4,
        5,
        123456,
        tzinfo=timezone(timedelta(hours=5, minutes=30)),
    )
    assessment = make_assessment(created_at=original_timestamp)
    expected_timestamp = original_timestamp.astimezone(timezone.utc).replace(
        microsecond=123000
    )

    created = await repository.create(assessment)
    document = database.collection.documents[assessment.assessment_id]

    assert database.collection_names == ["assessments"]
    assert (
        database.codec_options.uuid_representation
        == UuidRepresentation.STANDARD
    )
    assert database.codec_options.tz_aware is True
    assert database.codec_options.tzinfo == timezone.utc
    assert document["_id"] == assessment.assessment_id
    assert "assessment_id" not in document
    assert document["created_at"] == expected_timestamp
    assert isinstance(document["created_at"], datetime)
    assert document["status"] == "pending"
    assert created.created_at == expected_timestamp

    retrieved = await repository.get_by_id(assessment.assessment_id)
    assert retrieved is not None
    assert retrieved.assessment_id == assessment.assessment_id
    assert retrieved.created_at == expected_timestamp
    assert retrieved.created_at.tzinfo == timezone.utc
    assert retrieved.status == AssessmentStatus.PENDING

    listed = await repository.list_all()
    assert listed == [retrieved]

    updated = await repository.update_status(
        assessment.assessment_id, AssessmentStatus.COMPLETED
    )
    assert updated is not None
    assert updated.status == AssessmentStatus.COMPLETED
    assert database.collection.return_document is True
    assert await repository.get_by_id(uuid.uuid4()) is None
    assert await repository.update_status(
        uuid.uuid4(), AssessmentStatus.FAILED
    ) is None


@pytest.mark.anyio
async def test_mongo_assessment_repository_rejects_duplicate_and_isolates_ids():
    database = FakeAsyncDatabase()
    repository = MongoAssessmentRepository(database)
    first = make_assessment()
    second = make_assessment()

    await repository.create(first)
    await repository.create(second)

    retrieved_first = await repository.get_by_id(first.assessment_id)
    retrieved_second = await repository.get_by_id(second.assessment_id)
    assert retrieved_first is not None
    assert retrieved_first.assessment_id == first.assessment_id
    assert retrieved_first.source_path == first.source_path
    assert retrieved_second is not None
    assert retrieved_second.assessment_id == second.assessment_id
    assert retrieved_second.source_path == second.source_path
    with pytest.raises(DuplicateAssessmentError):
        await repository.create(first)
    assert len(database.collection.documents) == 2


@pytest.mark.anyio
async def test_mongo_assessment_repository_clear():
    database = FakeAsyncDatabase()
    repository = MongoAssessmentRepository(database)
    await repository.create(make_assessment())
    await repository.create(make_assessment())

    await repository.clear()

    assert await repository.list_all() == []


@pytest.mark.anyio
async def test_mongo_assessment_repository_wraps_database_failures():
    database = FakeAsyncDatabase()
    database.collection.fail_operation = "insert_one"
    repository = MongoAssessmentRepository(database)

    with pytest.raises(AssessmentPersistenceError):
        await repository.create(make_assessment())


@pytest.mark.anyio
async def test_mongo_assessment_repository_initializes_idempotent_listing_index():
    database = FakeAsyncDatabase()
    repository = MongoAssessmentRepository(database)

    await repository.ensure_indexes()
    await repository.ensure_indexes()

    assert database.collection.indexes == {
        "status_created_at": [
            ("status", ASCENDING),
            ("created_at", ASCENDING),
        ]
    }


def test_assessment_api_sanitizes_persistence_failures(tmp_path):
    class FailedRepository:
        async def create(self, _record):
            raise AssessmentPersistenceError(
                "mongodb://username:secret@database.example"
            )

    app.dependency_overrides[get_assessment_repository] = lambda: FailedRepository()
    try:
        response = TestClient(app).post(
            "/api/assessments",
            json={"source_path": str(tmp_path)},
        )
    finally:
        app.dependency_overrides.pop(get_assessment_repository, None)

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Assessment persistence is temporarily unavailable."
    )
    assert "secret" not in response.text


def test_assessment_api_returns_conflict_for_duplicate_creation(tmp_path):
    class DuplicateRepository:
        async def create(self, _record):
            raise DuplicateAssessmentError("duplicate")

    app.dependency_overrides[get_assessment_repository] = (
        lambda: DuplicateRepository()
    )
    try:
        response = TestClient(app).post(
            "/api/assessments",
            json={"source_path": str(tmp_path)},
        )
    finally:
        app.dependency_overrides.pop(get_assessment_repository, None)

    assert response.status_code == 409
    assert response.json()["detail"] == "Assessment already exists."


def test_assessment_api_does_not_fall_back_to_in_memory_repository():
    test_override = app.dependency_overrides.pop(get_assessment_repository)
    previous_repository = getattr(app.state, "assessment_repository", None)
    app.state.assessment_repository = None
    try:
        response = TestClient(app).get("/api/assessments")
    finally:
        app.state.assessment_repository = previous_repository
        app.dependency_overrides[get_assessment_repository] = test_override

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Assessment persistence is temporarily unavailable."
    )


@pytest.mark.anyio
async def test_mongo_assessment_survives_client_restart():
    uri = os.environ.get("VIGIL_TEST_MONGODB_URI")
    if not uri:
        pytest.skip("VIGIL_TEST_MONGODB_URI is not configured.")

    parsed_uri = urlsplit(uri)
    if parsed_uri.scheme != "mongodb" or parsed_uri.hostname not in {
        "localhost",
        "127.0.0.1",
        "::1",
    }:
        pytest.fail(
            "VIGIL_TEST_MONGODB_URI must point to the local MongoDB server; "
            "refusing to connect to a remote database."
        )
    configured_database = parsed_uri.path.strip("/")
    if configured_database != "vigil_test_db":
        pytest.fail(
            "VIGIL_TEST_MONGODB_URI must select exactly 'vigil_test_db'; "
            "refusing to access any other database."
        )

    database_name = "vigil_test_db"
    first_client = AsyncMongoClient(uri, uuidRepresentation="standard")
    second_client = None
    try:
        first_repository = MongoAssessmentRepository(first_client[database_name])
        await first_repository.ensure_indexes()
        assessment = make_assessment()
        created = await first_repository.create(assessment)
        assert created.assessment_id == assessment.assessment_id

        first_retrieval = await first_repository.get_by_id(assessment.assessment_id)
        assert first_retrieval is not None
        assert first_retrieval.assessment_id == assessment.assessment_id
        expected_created_at = assessment.created_at.astimezone(timezone.utc)
        expected_created_at = expected_created_at.replace(
            microsecond=(expected_created_at.microsecond // 1000) * 1000
        )
        assert first_retrieval.created_at == expected_created_at
        assert first_retrieval.created_at.tzinfo == timezone.utc

        with pytest.raises(DuplicateAssessmentError):
            await first_repository.create(assessment)

        index_cursor = await first_client[database_name][
            "assessments"
        ].list_indexes()
        index_documents = await index_cursor.to_list(length=None)
        assert any(
            index.get("name") == "status_created_at"
            and index.get("key") == {"status": 1, "created_at": 1}
            for index in index_documents
        )

        await first_client.close()

        second_client = AsyncMongoClient(uri, uuidRepresentation="standard")
        second_repository = MongoAssessmentRepository(second_client[database_name])
        await second_repository.ensure_indexes()
        retrieved = await second_repository.get_by_id(assessment.assessment_id)

        assert retrieved is not None
        assert retrieved.assessment_id == assessment.assessment_id
        assert retrieved.created_at == expected_created_at
        assert retrieved.created_at.tzinfo == timezone.utc
    finally:
        if second_client is not None:
            await second_client.close()
        else:
            await first_client.close()
