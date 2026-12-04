import os
from datetime import datetime, timedelta, timezone
import uuid

from pymongo import AsyncMongoClient
from pymongo.errors import PyMongoError
import pytest

from app.core.execution_repository import (
    ExecutionAlreadyRunningError,
    MongoExecutionRepository,
)
from app.models.execution import (
    AssessmentExecutionRecord,
    ExecutionStageResult,
    ExecutionStageStatus,
    ExecutionStatus,
)

TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"


@pytest.mark.anyio
async def test_execution_record_survives_mongo_client_restart():
    uri = os.environ.get("VIGIL_TEST_MONGODB_URI")
    if not uri:
        pytest.skip(
            "VIGIL_TEST_MONGODB_URI is not configured; execution restart test skipped."
        )
    if uri != TEST_MONGODB_URI:
        pytest.fail(
            "VIGIL_TEST_MONGODB_URI must be exactly "
            "mongodb://localhost:27017/vigil_test_db; refusing to access another database."
        )

    assessment_id = uuid.uuid4()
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
        first_repository = MongoExecutionRepository(
            first_client["vigil_test_db"]
        )
        record = AssessmentExecutionRecord(
            assessment_id=assessment_id,
            status=ExecutionStatus.RUNNING,
            stages={
                "source_scan": ExecutionStageResult(
                    status=ExecutionStageStatus.COMPLETED,
                    started_at=datetime.now(timezone.utc),
                    completed_at=datetime.now(timezone.utc),
                    detail="Completed; 0 findings persisted.",
                )
            },
        )
        await first_repository.start(record)
        with pytest.raises(ExecutionAlreadyRunningError):
            await first_repository.start(record.model_copy(deep=True))
        record.status = ExecutionStatus.COMPLETED
        await first_repository.save(record)
    finally:
        await first_client.close()

    second_client = AsyncMongoClient(
        TEST_MONGODB_URI,
        uuidRepresentation="standard",
        serverSelectionTimeoutMS=1000,
    )
    try:
        second_repository = MongoExecutionRepository(
            second_client["vigil_test_db"]
        )
        restored = await second_repository.get_by_assessment_id(assessment_id)
        assert restored is not None
        assert restored.assessment_id == assessment_id
        assert restored.status is ExecutionStatus.COMPLETED
        assert restored.started_at.utcoffset() == timedelta(0)
        assert (
            restored.stages["source_scan"].status
            is ExecutionStageStatus.COMPLETED
        )
        assert (
            restored.stages["source_scan"].completed_at is not None
            and restored.stages["source_scan"].completed_at.utcoffset()
            == timedelta(0)
        )
        assert restored.stages["source_scan"].detail == (
            "Completed; 0 findings persisted."
        )
    finally:
        await second_client.close()


@pytest.mark.anyio
async def test_interrupted_execution_resumes_with_completed_stages_preserved():
    uri = os.environ.get("VIGIL_TEST_MONGODB_URI")
    if not uri:
        pytest.skip(
            "VIGIL_TEST_MONGODB_URI is not configured; execution recovery test skipped."
        )
    if uri != TEST_MONGODB_URI:
        pytest.fail(
            "VIGIL_TEST_MONGODB_URI must be exactly "
            "mongodb://localhost:27017/vigil_test_db; refusing to access another database."
        )

    client = AsyncMongoClient(
        TEST_MONGODB_URI,
        uuidRepresentation="standard",
        serverSelectionTimeoutMS=1000,
    )
    try:
        try:
            await client.admin.command("ping")
        except PyMongoError as exc:
            pytest.skip(
                f"MongoDB is unavailable at the configured test URI: "
                f"{type(exc).__name__}."
            )
        repository = MongoExecutionRepository(client["vigil_test_db"])
        assessment_id = uuid.uuid4()
        source_result_id = uuid.uuid4()
        running = AssessmentExecutionRecord(
            assessment_id=assessment_id,
            status=ExecutionStatus.RUNNING,
            lease_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
            stages={
                "source_scan": ExecutionStageResult(
                    status=ExecutionStageStatus.COMPLETED,
                    result_id=source_result_id,
                ),
                "dependency_scan": ExecutionStageResult(
                    status=ExecutionStageStatus.RUNNING
                ),
                "validation": ExecutionStageResult(
                    status=ExecutionStageStatus.RUNNING
                ),
            },
        )
        await repository.start(running)
        interrupted = await repository.mark_interrupted_if_expired(assessment_id)
        assert interrupted.status is ExecutionStatus.INTERRUPTED

        resumed = await repository.start(
            AssessmentExecutionRecord(assessment_id=assessment_id)
        )
        assert resumed.status is ExecutionStatus.RUNNING
        assert resumed.recovery_count == 1
        assert (
            resumed.stages["source_scan"].status
            is ExecutionStageStatus.COMPLETED
        )
        assert resumed.stages["source_scan"].result_id == source_result_id
        assert (
            resumed.stages["dependency_scan"].status
            is ExecutionStageStatus.PENDING
        )
        assert (
            resumed.stages["validation"].status
            is ExecutionStageStatus.NOT_ASSESSED
        )
    finally:
        await client.close()
