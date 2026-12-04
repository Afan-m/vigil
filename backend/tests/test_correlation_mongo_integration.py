import os
import uuid

from pymongo import AsyncMongoClient
from pymongo.errors import PyMongoError
import pytest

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
    MongoCorrelationRepository,
    MongoFindingRepository,
)
from app.models.finding import FindingRecord


TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"


def make_record(assessment_id, source_finding_id, runtime_finding_id, plan_id):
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
        rationale="A mapped source handler matches the stored runtime endpoint.",
        evidence=[
            RouteMappingEvidence(
                source_snapshot_digest="b" * 64,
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


@pytest.mark.anyio
async def test_mongodb_restart_persistence_and_indexes():
    uri = os.environ.get("VIGIL_TEST_MONGODB_URI")
    if not uri:
        pytest.skip(
            "VIGIL_TEST_MONGODB_URI is not configured; MongoDB restart test skipped."
        )
    assert uri == TEST_MONGODB_URI, (
        "VIGIL_TEST_MONGODB_URI must be exactly "
        "mongodb://localhost:27017/vigil_test_db"
    )

    first_client = AsyncMongoClient(
        TEST_MONGODB_URI,
        uuidRepresentation="standard",
        serverSelectionTimeoutMS=1000,
    )
    try:
        try:
            await first_client.admin.command("ping")
        except PyMongoError as exc:
            pytest.skip(
                f"MongoDB is unavailable at the configured test URI: "
                f"{type(exc).__name__}."
            )

        database = first_client["vigil_test_db"]
        finding_repository = MongoFindingRepository(database)
        await finding_repository.ensure_indexes()
        assessment_id = uuid.uuid4()
        source_finding = FindingRecord(
            assessment_id=assessment_id,
            tool="semgrep",
            rule_id="test.source",
            title="Integration source",
            message="Source route evidence.",
            file_path="app.py",
            line_start=9,
            line_end=10,
            origin="source",
        )
        runtime_finding = FindingRecord(
            assessment_id=assessment_id,
            tool="vulnerability_analysis",
            rule_id="VIGIL-RUNTIME-TEST",
            title="Integration runtime",
            message="Stored endpoint evidence.",
            origin="runtime",
        )
        await finding_repository.add_findings(
            assessment_id, [source_finding, runtime_finding]
        )

        repository = MongoCorrelationRepository(
            database, finding_repository=finding_repository
        )
        await repository.ensure_indexes()
        plan_id = uuid.uuid4()
        original = make_record(
            assessment_id,
            source_finding.finding_id,
            runtime_finding.finding_id,
            plan_id,
        )
        created, create_outcome = await repository.create_or_update(original)
        updated_record = original.model_copy(
            update={"rationale": "Updated using the same plan."}
        )
        updated, update_outcome = await repository.create_or_update(updated_record)
        different_plan_record = original.model_copy(
            update={
                "plan_id": uuid.uuid4(),
                "rationale": "This plan must not replace the original.",
            }
        )
        preserved, preserve_outcome = await repository.create_or_update(
            different_plan_record
        )
        assert create_outcome is GenerationOutcomeKind.CREATED
        assert update_outcome is GenerationOutcomeKind.UPDATED
        assert preserve_outcome is GenerationOutcomeKind.PRESERVED_EXISTING
        assert updated.correlation_id == created.correlation_id
        assert updated.created_at == created.created_at
        assert preserved == updated
        assert (
            provenance_status_for(preserved.plan_id, different_plan_record.plan_id)
            is ProvenanceStatus.STALE
        )
        correlation_id = created.correlation_id
        expected = updated
    finally:
        await first_client.close()

    second_client = AsyncMongoClient(
        TEST_MONGODB_URI,
        uuidRepresentation="standard",
        serverSelectionTimeoutMS=1000,
    )
    try:
        database = second_client["vigil_test_db"]
        second_repository = MongoCorrelationRepository(
            database,
            finding_repository=MongoFindingRepository(database),
        )
        retrieved = await second_repository.get_by_id(correlation_id)
        assert retrieved == expected
        assert retrieved.assessment_id == assessment_id
        assert retrieved.source_finding_id == source_finding.finding_id
        assert retrieved.runtime_finding_id == runtime_finding.finding_id
        assert retrieved.plan_id == plan_id
        assert retrieved.created_at.utcoffset().total_seconds() == 0
        assert retrieved.evidence == expected.evidence
        assert retrieved.confidence is CorrelationConfidence.MEDIUM

        index_cursor = await database["correlations"].list_indexes()
        indexes = await index_cursor.to_list(length=None)
        pair_index = next(
            index
            for index in indexes
            if index["name"] == "assessment_source_runtime_unique"
        )
        assert pair_index["unique"] is True
        assert list(pair_index["key"].items()) == [
            ("assessment_id", 1),
            ("source_finding_id", 1),
            ("runtime_finding_id", 1),
        ]
        assert "assessment_created_at" in {index["name"] for index in indexes}
    finally:
        await second_client.close()
