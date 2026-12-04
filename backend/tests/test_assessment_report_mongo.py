from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock
import uuid

from bson import BSON
from bson.binary import UuidRepresentation
from bson.codec_options import CodecOptions
from pymongo.errors import ServerSelectionTimeoutError
import pytest

from app.reporting.models import (
    AssessmentReportAssessment,
    ConsolidatedAssessmentReport,
    ReportCounts,
    ReportVerdict,
)
from app.reporting.repository import (
    AssessmentReportPersistenceError,
    MongoAssessmentReportRepository,
)


def _report() -> ConsolidatedAssessmentReport:
    now = datetime.now(timezone.utc).replace(microsecond=123000)
    assessment_id = uuid.uuid4()
    return ConsolidatedAssessmentReport(
        assessment_id=assessment_id,
        snapshot_started_at=now,
        generated_at=now,
        verdict=ReportVerdict.INCONCLUSIVE,
        verdict_rationale="Source scan coverage is unknown.",
        assessment=AssessmentReportAssessment(
            assessment_id=assessment_id,
            status="pending",
            created_at=now,
            authorization_confirmed=False,
        ),
        coverage=[],
        counts=ReportCounts(
            total_findings=0,
            validated=0,
            suspected=0,
            rejected=0,
            inconclusive=0,
            other_status=0,
        ),
        source_records={
            "validation_reports": [
                {"report_id": str(uuid.uuid4()), "nested": {"outcome": "validated"}}
            ]
        },
    )


def test_mongo_report_document_roundtrips_uuid_timestamps_and_nested_data():
    database = MagicMock()
    repository = MongoAssessmentReportRepository(database)
    report = _report()

    document = repository._to_document(report)
    decoded = BSON.encode(
        document,
        codec_options=CodecOptions(
            uuid_representation=UuidRepresentation.STANDARD
        ),
    )
    restored_document = BSON(decoded).decode(
        codec_options=CodecOptions(
            uuid_representation=UuidRepresentation.STANDARD,
            tz_aware=True,
            tzinfo=timezone.utc,
        )
    )
    restored = repository._from_document(restored_document)

    assert restored.report_id == report.report_id
    assert restored.assessment_id == report.assessment_id
    assert restored.generated_at == report.generated_at
    assert restored.assessment.assessment_id == report.assessment_id
    assert restored.source_records == report.source_records


@pytest.mark.anyio
async def test_mongo_report_indexes_are_assessment_scoped_and_repeatable():
    collection = MagicMock()
    collection.create_index = AsyncMock(return_value="assessment_generated_at")
    database = MagicMock()
    database.get_collection.return_value = collection
    repository = MongoAssessmentReportRepository(database)

    await repository.ensure_indexes()
    await repository.ensure_indexes()

    assert collection.create_index.await_count == 2
    assert collection.create_index.await_args.kwargs["name"] == (
        "assessment_generated_at"
    )
    assert collection.create_index.await_args.args[0] == [
        ("assessment_id", 1),
        ("generated_at", -1),
        ("_id", -1),
    ]


@pytest.mark.anyio
async def test_mongo_report_persistence_failure_is_sanitized():
    collection = MagicMock()
    collection.insert_one = AsyncMock(
        side_effect=ServerSelectionTimeoutError(
            "mongodb://user:secret@localhost:27017"
        )
    )
    database = MagicMock()
    database.get_collection.return_value = collection
    repository = MongoAssessmentReportRepository(database)

    with pytest.raises(AssessmentReportPersistenceError) as raised:
        await repository.create(_report())

    assert str(raised.value) == "Failed to persist assessment report."
    assert "secret" not in str(raised.value)
