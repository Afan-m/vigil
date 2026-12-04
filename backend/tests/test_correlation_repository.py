import asyncio
from copy import deepcopy
from datetime import timezone
import uuid

from bson import BSON
from bson.binary import UuidRepresentation
from bson.codec_options import CodecOptions
from pymongo.errors import DuplicateKeyError, OperationFailure, ServerSelectionTimeoutError
import pytest
from pydantic import ValidationError

from app.correlation.models import (
    CorrelationConfidence,
    CorrelationRecord,
    GenerationOutcomeKind,
    RouteMappingEvidence,
    RuntimeEndpointEvidence,
    SourceHandlerEvidence,
    correlation_id_for_pair,
    provenance_status_for,
    ProvenanceStatus,
)
from app.core.repository import (
    CorrelationDocumentTooLargeError,
    CorrelationFindingReferenceError,
    CorrelationIndexInitializationError,
    CorrelationPersistenceError,
    CorrelationRepository,
    MongoCorrelationRepository,
)
from app.models.finding import FindingRecord


class FakeCursor:
    def __init__(self, documents):
        self.documents = list(documents)

    def sort(self, key, direction):
        self.documents.sort(key=lambda document: document[key], reverse=direction < 0)
        return self

    async def to_list(self, length=None):
        return self.documents[:length] if length is not None else self.documents


class FakeCollection:
    def __init__(self):
        self.documents = {}
        self.indexes = []
        self.fail_find = None
        self.fail_index = None

    async def create_index(self, keys, **kwargs):
        if self.fail_index is not None:
            raise self.fail_index
        self.indexes.append((keys, kwargs))
        return kwargs.get("name")

    async def find_one(self, query):
        if self.fail_find is not None:
            raise self.fail_find
        return next(
            (
                deepcopy(document)
                for document in self.documents.values()
                if all(document.get(key) == value for key, value in query.items())
            ),
            None,
        )

    async def insert_one(self, document):
        key = document["_id"]
        if key in self.documents:
            raise DuplicateKeyError("duplicate correlation ID")
        pair = tuple(
            document[field]
            for field in (
                "assessment_id",
                "source_finding_id",
                "runtime_finding_id",
            )
        )
        if any(
            tuple(
                existing[field]
                for field in (
                    "assessment_id",
                    "source_finding_id",
                    "runtime_finding_id",
                )
            )
            == pair
            for existing in self.documents.values()
        ):
            raise DuplicateKeyError("duplicate finding pair")
        self.documents[key] = deepcopy(document)

    async def find_one_and_update(self, query, update, return_document=None):
        del return_document
        document = next(
            (
                stored
                for stored in self.documents.values()
                if all(stored.get(key) == value for key, value in query.items())
            ),
            None,
        )
        if document is None:
            return None
        document.update(deepcopy(update.get("$set", {})))
        for field, amount in update.get("$inc", {}).items():
            document[field] = document.get(field, 0) + amount
        return deepcopy(document)

    def find(self, query):
        if self.fail_find is not None:
            raise self.fail_find
        matches = [
            deepcopy(document)
            for document in self.documents.values()
            if all(document.get(key) == value for key, value in query.items())
        ]
        return FakeCursor(matches)


class FakeDatabase:
    def __init__(self):
        self.collections = {}

    def get_collection(self, name, codec_options=None):
        del codec_options
        return self.collections.setdefault(name, FakeCollection())


class FindingReader:
    def __init__(self, findings):
        self.findings = {
            (finding.assessment_id, finding.finding_id): finding
            for finding in findings
        }

    async def get_finding(self, assessment_id, finding_id):
        return self.findings.get((assessment_id, finding_id))


def make_findings(assessment_id):
    source = FindingRecord(
        assessment_id=assessment_id,
        tool="semgrep",
        rule_id="test.source",
        title="Source",
        message="Source issue",
        file_path="app.py",
        line_start=10,
        line_end=10,
        origin="source",
    )
    runtime = FindingRecord(
        assessment_id=assessment_id,
        tool="vulnerability_analysis",
        rule_id="VIGIL-RUNTIME-TEST",
        title="Runtime",
        message="Runtime issue",
        origin="runtime",
    )
    return source, runtime


def make_record(
    assessment_id=None,
    source_finding_id=None,
    runtime_finding_id=None,
    plan_id=None,
    rationale="Route association based on stored evidence.",
):
    assessment_id = assessment_id or uuid.uuid4()
    source_finding_id = source_finding_id or uuid.uuid4()
    runtime_finding_id = runtime_finding_id or uuid.uuid4()
    plan_id = plan_id or uuid.uuid4()
    recon_report_id = uuid.uuid4()
    return CorrelationRecord(
        correlation_id=correlation_id_for_pair(
            assessment_id, source_finding_id, runtime_finding_id
        ),
        assessment_id=assessment_id,
        source_finding_id=source_finding_id,
        runtime_finding_id=runtime_finding_id,
        correlation_type="route_association",
        confidence=CorrelationConfidence.MEDIUM,
        rationale=rationale,
        evidence=[
            RouteMappingEvidence(
                source_snapshot_digest="a" * 64,
                framework="fastapi",
                parser_version="python-ast-3.12",
                source_path="app.py",
                handler_name="get_item",
                handler_start_line=5,
                handler_end_line=12,
                method="GET",
                route_template="/items/{item_id}",
            ),
            SourceHandlerEvidence(
                finding_id=source_finding_id,
                source_path="app.py",
                finding_line_start=9,
                finding_line_end=10,
                relationship="handler_span",
            ),
            RuntimeEndpointEvidence(
                finding_id=runtime_finding_id,
                reconnaissance_report_id=recon_report_id,
                endpoint_url="https://app.example.test/items/123",
                observed_origin="https://app.example.test",
                method="GET",
                status_code=200,
            ),
        ],
        plan_id=plan_id,
        analysis_report_id=uuid.uuid4(),
        reconnaissance_report_id=recon_report_id,
        algorithm_id="vigil.python-route-association",
        algorithm_version="1",
    )


def make_repository(database=None, findings=None):
    database = database or FakeDatabase()
    return MongoCorrelationRepository(
        database,
        finding_repository=FindingReader(findings or []),
    )


def test_stable_pair_identity_and_type_is_not_identity():
    assessment_id = uuid.uuid4()
    source_id = uuid.uuid4()
    runtime_id = uuid.uuid4()
    record = make_record(assessment_id, source_id, runtime_id)
    repository = CorrelationRepository()

    first, first_outcome = repository.create_or_update(record)
    updated = record.model_copy(update={"correlation_type": "route_reachability"})
    second, second_outcome = repository.create_or_update(updated)

    assert first_outcome is GenerationOutcomeKind.CREATED
    assert second_outcome is GenerationOutcomeKind.UPDATED
    assert first.correlation_id == second.correlation_id
    assert second.correlation_type == "route_reachability"
    assert len(repository.get_by_assessment_id(assessment_id)) == 1


def test_in_memory_repo_preserves_record_across_plan_change():
    first = make_record()
    repository = CorrelationRepository()
    stored, _ = repository.create_or_update(first)
    second = first.model_copy(
        update={
            "plan_id": uuid.uuid4(),
            "rationale": "Evidence from another plan.",
        }
    )

    returned, outcome = repository.create_or_update(second)

    assert outcome is GenerationOutcomeKind.PRESERVED_EXISTING
    assert returned == stored
    assert repository.get_by_id(stored.correlation_id) == stored


@pytest.mark.anyio
async def test_mongo_serialization_indexes_pair_identity_and_assessment_isolation():
    assessment_id = uuid.uuid4()
    source, runtime = make_findings(assessment_id)
    database = FakeDatabase()
    repository = make_repository(database, [source, runtime])
    record = make_record(
        assessment_id, source.finding_id, runtime.finding_id
    )

    await repository.ensure_indexes()
    stored, outcome = await repository.create_or_update(record)
    fetched = await repository.get_by_id(stored.correlation_id)
    other_assessment_records = await repository.get_by_assessment_id(uuid.uuid4())
    indexes = database.collections["correlations"].indexes

    assert outcome is GenerationOutcomeKind.CREATED
    assert fetched == stored
    assert fetched.created_at.tzinfo is not None
    assert fetched.created_at.utcoffset().total_seconds() == 0
    assert [item.kind for item in fetched.evidence] == [
        "route_mapping",
        "source_handler",
        "runtime_endpoint",
    ]
    assert other_assessment_records == []
    assert indexes[0][0] == [
        ("assessment_id", 1),
        ("source_finding_id", 1),
        ("runtime_finding_id", 1),
    ]
    assert indexes[0][1]["unique"] is True
    assert "correlation_type" not in [key for key, _ in indexes[0][0]]


@pytest.mark.anyio
async def test_mongo_same_plan_update_preserves_uuid_and_creation_time():
    assessment_id = uuid.uuid4()
    source, runtime = make_findings(assessment_id)
    repository = make_repository(findings=[source, runtime])
    first = make_record(assessment_id, source.finding_id, runtime.finding_id)
    stored, _ = await repository.create_or_update(first)
    changed = first.model_copy(update={"rationale": "Updated same-plan rationale."})

    updated, outcome = await repository.create_or_update(changed)

    assert outcome is GenerationOutcomeKind.UPDATED
    assert updated.correlation_id == stored.correlation_id
    assert updated.created_at == stored.created_at
    assert updated.updated_at > stored.updated_at
    assert updated.rationale == "Updated same-plan rationale."


@pytest.mark.anyio
async def test_mongo_different_plan_preserves_exact_record_and_evidence():
    assessment_id = uuid.uuid4()
    source, runtime = make_findings(assessment_id)
    database = FakeDatabase()
    repository = make_repository(database, [source, runtime])
    first = make_record(assessment_id, source.finding_id, runtime.finding_id)
    original, _ = await repository.create_or_update(first)
    before = deepcopy(database.collections["correlations"].documents)
    changed = first.model_copy(
        update={
            "plan_id": uuid.uuid4(),
            "rationale": "This plan must not replace original evidence.",
        }
    )

    returned, outcome = await repository.create_or_update(changed)

    assert outcome is GenerationOutcomeKind.PRESERVED_EXISTING
    assert returned == original
    assert database.collections["correlations"].documents == before
    assert provenance_status_for(original.plan_id, changed.plan_id) is (
        ProvenanceStatus.STALE
    )


@pytest.mark.anyio
async def test_mongo_race_on_insert_re_reads_and_applies_plan_rules():
    assessment_id = uuid.uuid4()
    source, runtime = make_findings(assessment_id)
    database = FakeDatabase()
    repository = make_repository(database, [source, runtime])
    original_insert = database.collections["correlations"].insert_one
    raced = False

    async def insert_then_race(document):
        nonlocal raced
        if not raced:
            raced = True
            await original_insert(document)
            raise DuplicateKeyError("concurrent insert")
        await original_insert(document)

    database.collections["correlations"].insert_one = insert_then_race
    record = make_record(assessment_id, source.finding_id, runtime.finding_id)
    returned, outcome = await repository.create_or_update(record)

    assert outcome is GenerationOutcomeKind.UPDATED
    assert returned.correlation_id == record.correlation_id
    assert len(database.collections["correlations"].documents) == 1


@pytest.mark.anyio
async def test_concurrent_different_plan_creation_preserves_first_provenance():
    assessment_id = uuid.uuid4()
    source, runtime = make_findings(assessment_id)
    database = FakeDatabase()
    repository = make_repository(database, [source, runtime])
    first = make_record(assessment_id, source.finding_id, runtime.finding_id)
    second = first.model_copy(
        update={"plan_id": uuid.uuid4(), "rationale": "New plan"}
    )

    outcomes = await asyncio.gather(
        repository.create_or_update(first),
        repository.create_or_update(second),
    )

    assert len(database.collections["correlations"].documents) == 1
    preserved = [
        outcome
        for _, outcome in outcomes
        if outcome is GenerationOutcomeKind.PRESERVED_EXISTING
    ]
    assert len(preserved) <= 1
    persisted = await repository.get_by_id(first.correlation_id)
    assert persisted is not None
    assert persisted.plan_id in (first.plan_id, second.plan_id)
    if outcomes[0][0].plan_id != outcomes[1][0].plan_id:
        assert any(
            outcome is GenerationOutcomeKind.PRESERVED_EXISTING
            for _, outcome in outcomes
        )


@pytest.mark.anyio
async def test_mongo_rejects_missing_or_wrong_origin_finding_references():
    assessment_id = uuid.uuid4()
    source, runtime = make_findings(assessment_id)
    repository = make_repository(findings=[source])
    record = make_record(assessment_id, source.finding_id, runtime.finding_id)

    with pytest.raises(CorrelationFindingReferenceError):
        await repository.create_or_update(record)

    wrong_source = source.model_copy(update={"origin": "dependency"})
    repository = make_repository(findings=[wrong_source, runtime])
    with pytest.raises(CorrelationFindingReferenceError):
        await repository.create_or_update(record)


@pytest.mark.anyio
async def test_mongo_database_and_index_errors_are_sanitized_without_deletion():
    assessment_id = uuid.uuid4()
    source, runtime = make_findings(assessment_id)
    database = FakeDatabase()
    repository = make_repository(database, [source, runtime])
    collection = database.collections["correlations"]
    collection.fail_index = OperationFailure("duplicate pair")

    with pytest.raises(CorrelationIndexInitializationError) as index_error:
        await repository.ensure_indexes()
    assert "duplicate pair" not in str(index_error.value)
    assert not hasattr(collection, "delete_many")

    collection.fail_index = None
    collection.fail_find = ServerSelectionTimeoutError(
        "mongodb://user:secret@localhost"
    )
    with pytest.raises(CorrelationPersistenceError) as database_error:
        await repository.get_by_assessment_id(assessment_id)
    assert "secret" not in str(database_error.value)


def test_correlation_sanitizer_removes_secrets_and_model_bounds_text():
    record = make_record(
        rationale="Authorization: Bearer abcdefghijklmnop Cookie: sessionid=supersecret",
    )
    evidence = record.evidence[-1].model_copy(
        update={
            "endpoint_url": (
                "https://app.example.test/items/1?api_key=secret"
            )
        }
    )
    record = record.model_copy(
        update={"evidence": [*record.evidence[:-1], evidence]}
    )
    safe = MongoCorrelationRepository._to_document(record)

    assert "abcdefghijklmnop" not in safe["rationale"]
    assert "supersecret" not in safe["rationale"]
    assert "api_key=secret" not in safe["evidence"][-1]["endpoint_url"]
    assert len(safe["rationale"]) <= 2048
    invalid_data = record.model_dump(mode="python")
    invalid_data["rationale"] = "x" * 2049
    with pytest.raises(ValidationError):
        CorrelationRecord.model_validate(invalid_data)


def test_bson_round_trip_uses_standard_uuids_and_utc_timestamps():
    record = make_record()
    document = MongoCorrelationRepository._to_document(record)
    codec_options = CodecOptions(
        uuid_representation=UuidRepresentation.STANDARD,
        tz_aware=True,
        tzinfo=timezone.utc,
    )
    decoded = BSON(BSON.encode(document, codec_options=codec_options)).decode(
        codec_options=codec_options
    )
    restored = MongoCorrelationRepository._from_document(decoded)

    assert isinstance(decoded["_id"], uuid.UUID)
    assert restored.correlation_id == record.correlation_id
    assert restored.assessment_id == record.assessment_id
    assert restored.created_at.utcoffset().total_seconds() == 0
    assert restored.evidence == record.evidence


def test_route_snapshot_digest_must_be_a_sha256_hex_digest():
    record_data = make_record().model_dump(mode="python")
    record_data["evidence"][0]["source_snapshot_digest"] = "not-a-digest"

    with pytest.raises(ValidationError):
        CorrelationRecord.model_validate(record_data)


def test_sanitized_correlation_size_is_bounded(monkeypatch):
    monkeypatch.setattr(MongoCorrelationRepository, "MAX_CORRELATION_BYTES", 1)

    with pytest.raises(CorrelationDocumentTooLargeError):
        MongoCorrelationRepository._to_document(make_record())


def test_correlation_provenance_status_unknown_when_plan_is_missing():
    assert provenance_status_for(None, uuid.uuid4()) is ProvenanceStatus.UNKNOWN
    assert provenance_status_for(uuid.uuid4(), None) is ProvenanceStatus.UNKNOWN

