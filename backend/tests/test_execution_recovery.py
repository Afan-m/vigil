import asyncio
from datetime import datetime, timedelta, timezone
import uuid

import pytest

from app.core.execution_repository import (
    ExecutionOwnershipLostError,
    ExecutionRepository,
)
from app.api.execution import _run_with_lease_heartbeat
from app.models.execution import (
    AssessmentExecutionRecord,
    ExecutionStageResult,
    ExecutionStageStatus,
    ExecutionStatus,
)


def test_expired_execution_resumes_safe_stages_and_preserves_completed_results():
    repository = ExecutionRepository()
    assessment_id = uuid.uuid4()
    source_result_id = uuid.uuid4()
    old_run = AssessmentExecutionRecord(
        assessment_id=assessment_id,
        status=ExecutionStatus.RUNNING,
        lease_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        stages={
            "source_scan": ExecutionStageResult(
                status=ExecutionStageStatus.COMPLETED,
                result_id=source_result_id,
                detail="Completed; 1 finding persisted.",
            ),
            "dependency_scan": ExecutionStageResult(
                status=ExecutionStageStatus.RUNNING,
                attempts=1,
            ),
            "validation": ExecutionStageResult(
                status=ExecutionStageStatus.RUNNING,
                attempts=1,
            ),
        },
    )
    repository.start(old_run)

    interrupted = repository.mark_interrupted_if_expired(assessment_id)
    assert interrupted.status is ExecutionStatus.INTERRUPTED
    assert interrupted.interrupted_at is not None

    resumed = repository.start(
        AssessmentExecutionRecord(
            assessment_id=assessment_id,
            stages={
                "source_scan": ExecutionStageResult(),
                "dependency_scan": ExecutionStageResult(),
                "validation": ExecutionStageResult(),
            },
        )
    )
    assert resumed.status is ExecutionStatus.RUNNING
    assert resumed.recovery_count == 1
    assert resumed.stages["source_scan"].status is ExecutionStageStatus.COMPLETED
    assert resumed.stages["source_scan"].result_id == source_result_id
    assert resumed.stages["dependency_scan"].status is ExecutionStageStatus.PENDING
    assert resumed.stages["validation"].status is ExecutionStageStatus.NOT_ASSESSED
    assert "not automatically retried" in resumed.stages["validation"].detail

    with pytest.raises(ExecutionOwnershipLostError):
        repository.save(old_run)


def test_report_recovery_reuses_stable_id_after_interrupted_report_stage():
    repository = ExecutionRepository()
    assessment_id = uuid.uuid4()
    report_id = uuid.uuid4()
    old_run = AssessmentExecutionRecord(
        assessment_id=assessment_id,
        status=ExecutionStatus.RUNNING,
        lease_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        stages={
            "source_scan": ExecutionStageResult(
                status=ExecutionStageStatus.COMPLETED
            ),
            "report_generation": ExecutionStageResult(
                status=ExecutionStageStatus.RUNNING,
                result_id=report_id,
                attempts=1,
            ),
        },
    )
    repository.start(old_run)
    resumed = repository.start(
        AssessmentExecutionRecord(assessment_id=assessment_id)
    )
    report_stage = resumed.stages["report_generation"]
    assert report_stage.status is ExecutionStageStatus.PENDING
    assert report_stage.result_id == report_id


def test_long_running_execution_renewal_preserves_owner_and_generation():
    repository = ExecutionRepository()
    assessment_id = uuid.uuid4()
    claimed = repository.start(
        AssessmentExecutionRecord(
            assessment_id=assessment_id,
            status=ExecutionStatus.RUNNING,
            lease_expires_at=datetime.now(timezone.utc)
            + timedelta(seconds=20),
        )
    )

    renewed = repository.renew_lease(claimed)

    previous_expiry = datetime.now(timezone.utc) + timedelta(seconds=20)
    assert renewed.run_id == claimed.run_id
    assert renewed.owner_token == claimed.owner_token
    assert renewed.fencing_generation == claimed.fencing_generation
    assert renewed.lease_expires_at >= previous_expiry


def test_expired_execution_takeover_rejects_old_worker_save():
    repository = ExecutionRepository()
    assessment_id = uuid.uuid4()
    old_worker = repository.start(
        AssessmentExecutionRecord(
            assessment_id=assessment_id,
            status=ExecutionStatus.RUNNING,
            lease_expires_at=datetime.now(timezone.utc)
            - timedelta(seconds=1),
        )
    )
    old_worker.status = ExecutionStatus.RUNNING
    new_worker = repository.start(
        AssessmentExecutionRecord(assessment_id=assessment_id)
    )

    assert new_worker.run_id != old_worker.run_id
    assert new_worker.owner_token != old_worker.owner_token
    assert new_worker.fencing_generation > old_worker.fencing_generation
    with pytest.raises(ExecutionOwnershipLostError):
        repository.save(old_worker)


def test_worker_failure_during_renewal_loses_ownership():
    repository = ExecutionRepository()
    assessment_id = uuid.uuid4()
    worker = repository.start(
        AssessmentExecutionRecord(
            assessment_id=assessment_id,
            status=ExecutionStatus.RUNNING,
            lease_expires_at=datetime.now(timezone.utc)
            - timedelta(seconds=1),
        )
    )
    replacement = repository.start(
        AssessmentExecutionRecord(assessment_id=assessment_id)
    )

    with pytest.raises(ExecutionOwnershipLostError):
        repository.renew_lease(worker)
    assert replacement.owner_token != worker.owner_token


@pytest.mark.anyio
async def test_runtime_work_is_cancelled_when_lease_renewal_fails(monkeypatch):
    class FailingLeaseRepository:
        async def renew_lease(self, _):
            raise RuntimeError("lease lost")

    monkeypatch.setattr(
        "app.api.execution.execution_lease_renew_seconds",
        lambda: 0.01,
    )
    cancelled = asyncio.Event()

    async def long_running_operation():
        try:
            await asyncio.sleep(1)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    with pytest.raises(ExecutionOwnershipLostError):
        await _run_with_lease_heartbeat(
            FailingLeaseRepository(),
            AssessmentExecutionRecord(assessment_id=uuid.uuid4()),
            long_running_operation(),
        )

    assert cancelled.is_set()
