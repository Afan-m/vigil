from copy import deepcopy
from datetime import datetime, timedelta, timezone
import os
from types import SimpleNamespace
import uuid

from bson.binary import UuidRepresentation
from fastapi.testclient import TestClient
from pymongo import ASCENDING, AsyncMongoClient
from pymongo.errors import DuplicateKeyError, ServerSelectionTimeoutError
import pytest

from app.core.repository import (
    FindingIndexInitializationError,
    FindingIdentityConflictError,
    FindingPersistenceError,
    FindingRepository,
    MongoFindingRepository,
    _merge_metadata,
    finding_semantic_key,
    get_finding_repository,
)
from app.main import app
from app.models.assessment import AssessmentRecord, AssessmentStatus
from app.models.finding import FindingRecord


class FakeAsyncCursor:
    def __init__(self, documents):
        self._documents = list(documents)
        self._sort_field = None
        self._sort_direction = ASCENDING

    def sort(self, field, direction):
        self._sort_field = field
        self._sort_direction = direction
        return self

    async def to_list(self, length=None):
        documents = list(self._documents)
        if self._sort_field:
            documents.sort(
                key=lambda item: item[self._sort_field],
                reverse=self._sort_direction < 0,
            )
        return documents[:length] if length is not None else documents


class FakeAsyncCollection:
    def __init__(self):
        self.documents = {}
        self.indexes = {}
        self.fail_operation = None
        self.raise_duplicate_once = False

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

    async def update_one(self, query, update, upsert=False):
        self._raise_if_configured("update_one")
        existing = next(
            (
                document
                for document in self.documents.values()
                if self._matches(document, query)
            ),
            None,
        )
        if self.raise_duplicate_once:
            self.raise_duplicate_once = False
            raise DuplicateKeyError("simulated concurrent upsert")

        if isinstance(update, list):
            incoming = self._find_literal_metadata(update[0]["$set"]["runtime_metadata"])
            if existing is not None:
                existing["runtime_metadata"] = _merge_metadata(
                    existing.get("runtime_metadata"), incoming
                )
                return SimpleNamespace(matched_count=1, upserted_id=None)
            return SimpleNamespace(matched_count=0, upserted_id=None)

        if existing is not None:
            existing.update(deepcopy(update.get("$set", {})))
            return SimpleNamespace(matched_count=1, upserted_id=None)
        if not upsert:
            return SimpleNamespace(matched_count=0, upserted_id=None)

        inserted = deepcopy(update.get("$setOnInsert", {}))
        inserted.update(deepcopy(update.get("$set", {})))
        if inserted["_id"] in self.documents:
            raise DuplicateKeyError("duplicate finding UUID")
        duplicate_semantic = any(
            item.get("assessment_id") == inserted["assessment_id"]
            and item.get("dedupe_key") == inserted["dedupe_key"]
            for item in self.documents.values()
        )
        if duplicate_semantic:
            raise DuplicateKeyError("duplicate semantic finding")
        self.documents[inserted["_id"]] = inserted
        return SimpleNamespace(matched_count=0, upserted_id=inserted["_id"])

    @staticmethod
    def _find_literal_metadata(expression):
        if isinstance(expression, dict):
            if set(expression) == {"$literal"} and isinstance(
                expression["$literal"], dict
            ):
                return expression["$literal"]
            for value in expression.values():
                found = FakeAsyncCollection._find_literal_metadata(value)
                if found is not None:
                    return found
        elif isinstance(expression, list):
            for value in expression:
                found = FakeAsyncCollection._find_literal_metadata(value)
                if found is not None:
                    return found
        return None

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

    def find(self, query):
        self._raise_if_configured("find")
        return FakeAsyncCursor(
            deepcopy(document)
            for document in self.documents.values()
            if self._matches(document, query)
        )

    async def find_one_and_update(self, query, update, return_document=None):
        self._raise_if_configured("find_one_and_update")
        document = next(
            (
                item
                for item in self.documents.values()
                if self._matches(item, query)
            ),
            None,
        )
        if document is None:
            return None
        document.update(deepcopy(update["$set"]))
        return deepcopy(document)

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


def make_source(assessment_id, *, finding_id=None, path="src/app.py", line=12):
    return FindingRecord(
        finding_id=finding_id or uuid.uuid4(),
        assessment_id=assessment_id,
        tool="semgrep",
        rule_id="python.lang.security.audit.sql-injection",
        title="Unsafe SQL construction",
        message="Untrusted data reaches a query.",
        severity="high",
        file_path=path,
        line_start=line,
        line_end=line + 1,
        origin="source",
    )


def make_dependency(assessment_id, *, finding_id=None, manifest="requirements.txt"):
    return FindingRecord(
        finding_id=finding_id or uuid.uuid4(),
        assessment_id=assessment_id,
        tool="pip-audit",
        rule_id="PYSEC-2024-1",
        title="Vulnerable dependency",
        message="Known vulnerable package version.",
        severity="high",
        file_path=manifest,
        origin="dependency",
        package_name="Example_Package",
        installed_version="1.2.3",
        vulnerability_id="PYSEC-2024-1",
        fixed_version="1.2.4",
    )


def make_runtime(
    assessment_id,
    *,
    finding_id=None,
    query_value="old",
    validation_status="validated",
    observations=None,
):
    metadata = {
        "category": "input_handling_surface",
        "parameter_name": "q",
        "observations": observations
        if observations is not None
        else [{"evidence_key": "query", "value": "original"}],
        "validation_evidence": {
            "outcome": "validated",
            "payloads": [{"marker": "original-evidence"}],
        },
    }
    return FindingRecord(
        finding_id=finding_id or uuid.uuid4(),
        assessment_id=assessment_id,
        tool="vulnerability_analysis",
        rule_id="VIGIL-RUNTIME-SQLI",
        title="Potential SQL injection",
        message="A parameter may reach a database query.",
        severity="high",
        file_path=f"https://example.test/items?q={query_value}",
        origin="runtime",
        validation_status=validation_status,
        runtime_metadata=metadata,
    )


def test_finding_semantic_keys_are_type_specific_and_conservative():
    assessment_id = uuid.uuid4()

    source = make_source(assessment_id)
    source_repeat = make_source(assessment_id, finding_id=uuid.uuid4())
    source_other_location = make_source(assessment_id, line=13)
    assert finding_semantic_key(source) == finding_semantic_key(source_repeat)
    assert finding_semantic_key(source) != finding_semantic_key(source_other_location)

    dependency = make_dependency(assessment_id)
    dependency_repeat = make_dependency(
        assessment_id, finding_id=uuid.uuid4(), manifest="requirements.txt"
    )
    assert finding_semantic_key(dependency) == finding_semantic_key(dependency_repeat)

    runtime = make_runtime(assessment_id, query_value="one")
    runtime_repeat = make_runtime(
        assessment_id, finding_id=uuid.uuid4(), query_value="two"
    )
    assert finding_semantic_key(runtime) == finding_semantic_key(runtime_repeat)

    ambiguous = make_source(assessment_id, path="C:\\work\\absolute.py")
    assert finding_semantic_key(ambiguous) == f"unkeyed:{ambiguous.finding_id}"


@pytest.mark.anyio
async def test_mongo_finding_repository_upsert_preserves_identity_status_and_evidence():
    database = FakeAsyncDatabase()
    repository = MongoFindingRepository(database)
    assessment_id = uuid.uuid4()
    original_timestamp = datetime(
        2025, 1, 2, 3, 4, 5, 123456, tzinfo=timezone(timedelta(hours=5, minutes=30))
    )
    original = make_runtime(assessment_id)
    original.created_at = original_timestamp

    created = (await repository.add_findings(assessment_id, [original]))[0]
    repeat = make_runtime(
        assessment_id,
        finding_id=uuid.uuid4(),
        query_value="new",
        validation_status="suspected",
        observations=[
            {"evidence_key": "query", "value": "original"},
            {"evidence_key": "query", "value": "new"},
        ],
    )
    updated = (await repository.add_findings(assessment_id, [repeat]))[0]

    assert updated.finding_id == original.finding_id
    assert updated.assessment_id == assessment_id
    assert updated.validation_status == "validated"
    assert updated.created_at == original_timestamp.astimezone(timezone.utc).replace(
        microsecond=123000
    )
    assert updated.runtime_metadata["validation_evidence"]["payloads"] == [
        {"marker": "original-evidence"}
    ]
    assert len(updated.runtime_metadata["observations"]) == 2
    assert created.finding_id == original.finding_id
    assert len(await repository.get_by_assessment_id(assessment_id)) == 1


@pytest.mark.anyio
async def test_mongo_finding_repository_crud_and_assessment_isolation():
    database = FakeAsyncDatabase()
    repository = MongoFindingRepository(database)
    first_assessment_id = uuid.uuid4()
    second_assessment_id = uuid.uuid4()
    first = make_source(first_assessment_id)
    second = make_source(second_assessment_id)

    await repository.add_findings(first_assessment_id, [first])
    await repository.add_findings(second_assessment_id, [second])
    retrieved = await repository.get_finding(
        first_assessment_id, first.finding_id
    )
    assert retrieved is not None
    assert retrieved.finding_id == first.finding_id
    assert await repository.get_finding(second_assessment_id, first.finding_id) is None
    assert [
        finding.finding_id
        for finding in await repository.get_by_assessment_id(first_assessment_id)
    ] == [first.finding_id]

    first.message = "Updated message"
    updated = await repository.update_finding(first_assessment_id, first)
    assert updated.message == "Updated message"
    assert updated.finding_id == first.finding_id
    assert updated.assessment_id == first_assessment_id
    with pytest.raises(ValueError):
        await repository.update_finding(second_assessment_id, first)


@pytest.mark.anyio
async def test_mongo_finding_repository_indexes_are_idempotent():
    database = FakeAsyncDatabase()
    repository = MongoFindingRepository(database)

    await repository.ensure_indexes()
    await repository.ensure_indexes()

    assert database.collection_names == ["findings"]
    assert database.codec_options.uuid_representation == UuidRepresentation.STANDARD
    assert database.collection.indexes == {
        "assessment_dedupe_key": (
            [("assessment_id", ASCENDING), ("dedupe_key", ASCENDING)],
            True,
        ),
        "assessment_origin": (
            [("assessment_id", ASCENDING), ("origin", ASCENDING)],
            False,
        ),
    }


@pytest.mark.anyio
async def test_mongo_finding_repository_wraps_database_and_index_failures():
    database = FakeAsyncDatabase()
    repository = MongoFindingRepository(database)
    assessment_id = uuid.uuid4()
    database.collection.fail_operation = "update_one"

    with pytest.raises(FindingPersistenceError):
        await repository.add_findings(assessment_id, [make_source(assessment_id)])

    database.collection.fail_operation = "create_index"
    with pytest.raises(FindingIndexInitializationError):
        await repository.ensure_indexes()


@pytest.mark.anyio
async def test_mongo_finding_repository_retries_duplicate_key_upsert_race():
    database = FakeAsyncDatabase()
    repository = MongoFindingRepository(database)
    assessment_id = uuid.uuid4()
    original = make_source(assessment_id)
    key = finding_semantic_key(original)
    database.collection.documents[original.finding_id] = repository._to_document(
        original, key, datetime.now(timezone.utc)
    )
    database.collection.raise_duplicate_once = True
    repeated = make_source(assessment_id, finding_id=uuid.uuid4())

    stored = (
        await repository.add_findings(assessment_id, [repeated])
    )[0]

    assert stored.finding_id == original.finding_id
    assert len(database.collection.documents) == 1


@pytest.mark.anyio
async def test_mongo_finding_repository_rejects_uuid_collision_across_semantic_findings():
    database = FakeAsyncDatabase()
    repository = MongoFindingRepository(database)
    assessment_id = uuid.uuid4()
    existing = make_source(assessment_id, path="src/first.py")
    database.collection.documents[existing.finding_id] = repository._to_document(
        existing, finding_semantic_key(existing), datetime.now(timezone.utc)
    )
    conflicting = make_source(
        assessment_id,
        finding_id=existing.finding_id,
        path="src/other.py",
    )

    with pytest.raises(FindingIdentityConflictError):
        await repository.add_findings(assessment_id, [conflicting])


@pytest.mark.anyio
async def test_mongo_finding_repository_restart_persistence_local_test_database():
    uri = os.environ.get("VIGIL_TEST_MONGODB_URI")
    if not uri:
        pytest.skip("VIGIL_TEST_MONGODB_URI is not configured.")
    if uri != "mongodb://localhost:27017/vigil_test_db":
        pytest.fail(
            "Finding integration tests require exactly "
            "mongodb://localhost:27017/vigil_test_db; no other database is permitted."
        )

    assessment_id = uuid.uuid4()
    other_assessment_id = uuid.uuid4()
    original_timestamp = datetime(
        2025, 2, 3, 4, 5, 6, 654321, tzinfo=timezone(timedelta(hours=-4))
    )
    first_client = AsyncMongoClient(uri, uuidRepresentation="standard")
    try:
        database = first_client["vigil_test_db"]
        repository = MongoFindingRepository(database)
        await repository.ensure_indexes()

        source = make_source(assessment_id, path=f"src/{uuid.uuid4()}.py")
        dependency = make_dependency(assessment_id, manifest=f"requirements-{uuid.uuid4()}.txt")
        runtime = make_runtime(assessment_id)
        runtime.created_at = original_timestamp
        original_ids = {
            source.finding_id,
            dependency.finding_id,
            runtime.finding_id,
        }
        await repository.add_findings(
            assessment_id, [source, dependency, runtime]
        )
        retrieved_runtime = await repository.get_finding(
            assessment_id, runtime.finding_id
        )
        assert retrieved_runtime is not None
        retrieved_runtime.message = "Updated runtime finding before repeat scan."
        updated_runtime = await repository.update_finding(
            assessment_id, retrieved_runtime
        )
        assert updated_runtime.message == (
            "Updated runtime finding before repeat scan."
        )

        repeated_source = make_source(
            assessment_id,
            finding_id=uuid.uuid4(),
            path=source.file_path,
        )
        repeated_dependency = make_dependency(
            assessment_id,
            finding_id=uuid.uuid4(),
            manifest=dependency.file_path,
        )
        repeated_runtime = make_runtime(
            assessment_id,
            finding_id=uuid.uuid4(),
            query_value="different",
            validation_status="suspected",
            observations=[
                {"evidence_key": "query", "value": "original"},
                {"evidence_key": "query", "value": "additional"},
            ],
        )
        repeated_runtime.message = "Updated runtime finding before repeat scan."
        upserted = await repository.add_findings(
            assessment_id,
            [repeated_source, repeated_dependency, repeated_runtime],
        )
        assert {record.finding_id for record in upserted} == original_ids

        isolated = make_source(
            other_assessment_id,
            path=source.file_path,
            finding_id=uuid.uuid4(),
        )
        await repository.add_findings(other_assessment_id, [isolated])
        assert len(await repository.get_by_assessment_id(assessment_id)) == 3
        assert [
            item.finding_id
            for item in await repository.get_by_assessment_id(other_assessment_id)
        ] == [isolated.finding_id]

        index_cursor = await database["findings"].list_indexes()
        indexes = {
            index["name"]: index
            for index in await index_cursor.to_list(length=None)
        }
        assert indexes["_id_"]["key"] == {"_id": ASCENDING}
        assert indexes["_id_"].get("unique", True) is True
        assert indexes["assessment_dedupe_key"]["unique"] is True
        assert indexes["assessment_dedupe_key"]["key"] == {
            "assessment_id": ASCENDING,
            "dedupe_key": ASCENDING,
        }
        assert indexes["assessment_origin"]["key"] == {
            "assessment_id": ASCENDING,
            "origin": ASCENDING,
        }
    finally:
        await first_client.close()

    second_client = AsyncMongoClient(uri, uuidRepresentation="standard")
    try:
        second_repository = MongoFindingRepository(second_client["vigil_test_db"])
        await second_repository.ensure_indexes()
        restored = await second_repository.get_by_assessment_id(assessment_id)
        restored_by_id = {record.finding_id: record for record in restored}

        assert set(restored_by_id) == original_ids
        restored_source = await second_repository.get_finding(
            assessment_id, source.finding_id
        )
        assert restored_source is not None
        assert restored_source.file_path == source.file_path
        restored_runtime = restored_by_id[runtime.finding_id]
        assert restored_runtime.message == (
            "Updated runtime finding before repeat scan."
        )
        assert restored_runtime.created_at == original_timestamp.astimezone(
            timezone.utc
        ).replace(microsecond=654000)
        assert restored_runtime.created_at.tzinfo == timezone.utc
        assert restored_runtime.validation_status == "validated"
        assert restored_runtime.runtime_metadata["validation_evidence"]["payloads"] == [
            {"marker": "original-evidence"}
        ]
        assert len(restored_runtime.runtime_metadata["observations"]) == 2
    finally:
        await second_client.close()


def test_in_memory_finding_repository_uses_same_deduplication_and_preserves_history():
    repository = FindingRepository()
    assessment_id = uuid.uuid4()
    original = make_runtime(assessment_id)
    repository.add_findings(assessment_id, [original])
    repeated = make_runtime(
        assessment_id,
        finding_id=uuid.uuid4(),
        validation_status="suspected",
        observations=[
            {"evidence_key": "query", "value": "original"},
            {"evidence_key": "query", "value": "new"},
        ],
    )

    result = repository.add_findings(assessment_id, [repeated])

    assert result[0].finding_id == original.finding_id
    assert result[0].validation_status == "validated"
    assert len(result[0].runtime_metadata["observations"]) == 2
    assert len(repository.get_by_assessment_id(assessment_id)) == 1


def test_findings_api_sanitizes_database_persistence_failures():
    class FailedFindingRepository:
        async def get_by_assessment_id(self, _assessment_id):
            raise FindingPersistenceError(
                "mongodb://username:secret@database.example"
            )

    assessment_id = uuid.uuid4()
    from app.core.repository import assessment_repository

    assessment_repository.create(
        AssessmentRecord(
            assessment_id=assessment_id,
            source_path="C:\\workspace\\project",
            authorization_confirmed=False,
            status=AssessmentStatus.PENDING,
        )
    )
    previous_override = app.dependency_overrides.get(get_finding_repository)
    app.dependency_overrides[get_finding_repository] = (
        lambda: FailedFindingRepository()
    )
    try:
        response = TestClient(app).get(
            f"/api/assessments/{assessment_id}/findings"
        )
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_finding_repository, None)
        else:
            app.dependency_overrides[get_finding_repository] = previous_override

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Finding persistence is temporarily unavailable."
    )
    assert "secret" not in response.text
