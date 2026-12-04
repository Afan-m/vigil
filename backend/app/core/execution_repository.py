"""Persistence for assessment-level workflow execution state."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Optional
import uuid

from fastapi import Request
from pymongo.asynchronous.database import AsyncDatabase
from pymongo import ReturnDocument
from bson.binary import UuidRepresentation
from bson.codec_options import CodecOptions
from pymongo.errors import DuplicateKeyError, PyMongoError

from app.models.execution import (
    AssessmentExecutionRecord,
    ExecutionStageStatus,
    ExecutionStatus,
)
from app.core.config import settings


class ExecutionPersistenceError(RuntimeError):
    """Raised when workflow execution state cannot be persisted."""


class ExecutionAlreadyRunningError(ExecutionPersistenceError):
    """Raised when another workflow execution already owns the assessment."""


class ExecutionOwnershipLostError(ExecutionPersistenceError):
    """Raised when a stale worker tries to update a reclaimed execution."""


def execution_lease_seconds() -> int:
    return 30


def execution_lease_renew_seconds() -> int:
    return max(5, execution_lease_seconds() - 5)


def execution_lease_expired(
    record: AssessmentExecutionRecord, now: Optional[datetime] = None
) -> bool:
    current_time = now or datetime.now(timezone.utc)
    expires_at = record.lease_expires_at
    if expires_at is None:
        expires_at = record.started_at + timedelta(
            seconds=execution_lease_seconds()
        )
    return expires_at <= current_time


def _interrupted_record(
    record: AssessmentExecutionRecord, now: datetime
) -> AssessmentExecutionRecord:
    interrupted = record.model_copy(deep=True)
    interrupted.status = ExecutionStatus.INTERRUPTED
    interrupted.completed_at = now
    interrupted.interrupted_at = now
    interrupted.recovery_decision = (
        "Execution lease expired. Completed stages are preserved; unfinished "
        "safe local stages may be resumed."
    )
    return interrupted


def _prepare_resume(
    incoming: AssessmentExecutionRecord,
    previous: AssessmentExecutionRecord,
    now: datetime,
) -> AssessmentExecutionRecord:
    record = incoming.model_copy(deep=True)
    record.stages = deepcopy(previous.stages)
    record.recovery_count = previous.recovery_count
    was_interrupted = previous.status in {
        ExecutionStatus.RUNNING,
        ExecutionStatus.INTERRUPTED,
    }
    if was_interrupted:
        record.recovery_count += 1
        record.interrupted_at = previous.interrupted_at or now
        record.recovery_decision = (
            "Resumed after interruption. Completed stages were preserved; only "
            "unfinished safe local stages are eligible for retry."
        )
    else:
        record.recovery_decision = (
            "Retry requested. Completed stages were preserved; only unfinished "
            "safe local stages are eligible for retry."
        )

    retryable_stages = {
        "source_scan",
        "dependency_scan",
        "planning",
        "reconnaissance",
        "vulnerability_analysis",
        "correlation",
        "report_generation",
    }
    report_refresh_required = False
    for name, stage in record.stages.items():
        if stage.status == ExecutionStageStatus.RUNNING:
            if name in retryable_stages:
                stage.status = ExecutionStageStatus.PENDING
                stage.detail = (
                    "Interrupted before report completion; the stable report ID "
                    "will be reused."
                    if name == "report_generation"
                    else "Interrupted before stage completion; safe retry scheduled."
                )
                report_refresh_required = report_refresh_required or (
                    name != "report_generation"
                )
            else:
                stage.status = ExecutionStageStatus.NOT_ASSESSED
                stage.detail = (
                    "Interrupted target-facing work is not automatically retried."
                )
            stage.errors.append(stage.detail)
        elif (
            stage.status == ExecutionStageStatus.PENDING
            and name not in retryable_stages
        ):
            stage.status = ExecutionStageStatus.NOT_ASSESSED
            stage.detail = (
                "Target-facing work is not automatically executed or retried."
            )
            stage.errors.append(stage.detail)
        elif (
            stage.status == ExecutionStageStatus.FAILED
            and name in retryable_stages
        ):
            if stage.detail:
                stage.errors.append(stage.detail)
            stage.status = ExecutionStageStatus.PENDING
            report_refresh_required = report_refresh_required or (
                name != "report_generation"
            )
        elif stage.status == ExecutionStageStatus.PENDING and stage.detail:
            stage.errors.append(stage.detail)

    report_stage = record.stages.get("report_generation")
    if report_refresh_required and report_stage is not None:
        report_stage.status = ExecutionStageStatus.PENDING
        report_stage.result_id = None
        report_stage.detail = None
    elif (
        report_stage is not None
        and report_stage.status == ExecutionStageStatus.FAILED
    ):
        if report_stage.detail:
            report_stage.errors.append(report_stage.detail)
        report_stage.status = ExecutionStageStatus.PENDING
    record.status = ExecutionStatus.RUNNING
    record.started_at = now
    record.completed_at = None
    record.run_id = uuid.uuid4()
    record.owner_token = uuid.uuid4()
    record.fencing_generation = previous.fencing_generation + 1
    return record


class MongoExecutionRepository:
    """MongoDB storage for the latest execution record per assessment."""

    def __init__(self, database: AsyncDatabase) -> None:
        self._collection = database.get_collection(
            "assessment_executions",
            codec_options=CodecOptions(
                uuid_representation=UuidRepresentation.STANDARD,
                tz_aware=True,
                tzinfo=timezone.utc,
            ),
        )

    @staticmethod
    def _to_document(record: AssessmentExecutionRecord) -> dict:
        document = record.model_dump(mode="python")
        document["_id"] = document.pop("assessment_id")
        document["status"] = record.status.value
        document["stages"] = {
            name: {
                **stage.model_dump(mode="python"),
                "status": stage.status.value,
            }
            for name, stage in record.stages.items()
        }
        return document

    @staticmethod
    def _from_document(document: dict) -> AssessmentExecutionRecord:
        model_data = dict(document)
        model_data["assessment_id"] = model_data.pop("_id")
        return AssessmentExecutionRecord.model_validate(model_data)

    async def start(
        self, record: AssessmentExecutionRecord
    ) -> AssessmentExecutionRecord:
        """Claim a new run or safely resume an expired/terminal execution."""
        for _attempt in range(4):
            try:
                existing_document = await self._collection.find_one(
                    {"_id": record.assessment_id}
                )
            except PyMongoError as exc:
                raise ExecutionPersistenceError(
                    "Failed to read assessment execution state."
                ) from exc
            if existing_document is None:
                document = self._to_document(record)
                try:
                    await self._collection.insert_one(document)
                    return record
                except DuplicateKeyError:
                    continue
                except PyMongoError as exc:
                    raise ExecutionPersistenceError(
                        "Failed to create assessment execution state."
                    ) from exc

            existing = self._from_document(existing_document)
            now = datetime.now(timezone.utc)
            if existing.status == ExecutionStatus.RUNNING:
                if not execution_lease_expired(existing, now):
                    raise ExecutionAlreadyRunningError(
                        "Assessment execution is already running."
                    )
                existing = await self.mark_interrupted_if_expired(
                    record.assessment_id, now=now
                )
                if existing.status == ExecutionStatus.RUNNING:
                    continue

            resumed = _prepare_resume(record, existing, now)
            document = self._to_document(resumed)
            condition = {
                "_id": record.assessment_id,
                "status": existing.status.value,
            }
            if "run_id" in existing_document:
                condition["run_id"] = existing.run_id
            else:
                condition["run_id"] = {"$exists": False}
            try:
                claimed = await self._collection.find_one_and_update(
                    condition,
                    {
                        "$set": {
                            key: value
                            for key, value in document.items()
                            if key != "_id"
                        }
                    },
                    upsert=False,
                    return_document=ReturnDocument.AFTER,
                )
            except PyMongoError as exc:
                raise ExecutionPersistenceError(
                    "Failed to claim assessment execution."
                ) from exc
            if claimed is not None:
                return self._from_document(claimed)
        raise ExecutionAlreadyRunningError(
            "Assessment execution changed concurrently; retry the request."
        )

    async def save(self, record: AssessmentExecutionRecord) -> None:
        document = self._to_document(record)
        try:
            result = await self._collection.replace_one(
                {
                    "_id": record.assessment_id,
                    "run_id": record.run_id,
                    "owner_token": record.owner_token,
                    "fencing_generation": record.fencing_generation,
                },
                document,
                upsert=False,
            )
        except PyMongoError as exc:
            raise ExecutionPersistenceError(
                "Failed to persist assessment execution state."
            ) from exc
        if result.matched_count != 1:
            raise ExecutionOwnershipLostError(
                "Assessment execution was reclaimed by another worker."
            )

    async def renew_lease(
        self, record: AssessmentExecutionRecord
    ) -> AssessmentExecutionRecord:
        """Renew ownership while fencing stale workers out atomically."""
        expires_at = datetime.now(timezone.utc) + timedelta(
            seconds=execution_lease_seconds()
        )
        try:
            renewed = await self._collection.find_one_and_update(
                {
                    "_id": record.assessment_id,
                    "run_id": record.run_id,
                    "owner_token": record.owner_token,
                    "fencing_generation": record.fencing_generation,
                    "status": ExecutionStatus.RUNNING.value,
                },
                {"$set": {"lease_expires_at": expires_at}},
                return_document=ReturnDocument.AFTER,
            )
        except PyMongoError as exc:
            raise ExecutionPersistenceError(
                "Failed to renew assessment execution lease."
            ) from exc
        if renewed is None:
            raise ExecutionOwnershipLostError(
                "Assessment execution lease or ownership was lost."
            )
        current = self._from_document(renewed)
        record.lease_expires_at = current.lease_expires_at
        return current

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[AssessmentExecutionRecord]:
        try:
            document = await self._collection.find_one({"_id": assessment_id})
        except PyMongoError as exc:
            raise ExecutionPersistenceError(
                "Failed to retrieve assessment execution state."
            ) from exc
        return self._from_document(document) if document is not None else None

    async def mark_interrupted_if_expired(
        self, assessment_id: uuid.UUID, *, now: Optional[datetime] = None
    ) -> AssessmentExecutionRecord:
        current_time = now or datetime.now(timezone.utc)
        try:
            document = await self._collection.find_one(
                {"_id": assessment_id}
            )
            if document is None:
                raise ExecutionPersistenceError(
                    "Assessment execution state was not found."
                )
            record = self._from_document(document)
            if (
                record.status != ExecutionStatus.RUNNING
                or not execution_lease_expired(record, current_time)
            ):
                return record

            cutoff = current_time - timedelta(
                seconds=execution_lease_seconds()
            )
            condition = {
                "_id": assessment_id,
                "status": ExecutionStatus.RUNNING.value,
                "$or": [
                    {"lease_expires_at": {"$lte": current_time}},
                    {
                        "lease_expires_at": {"$exists": False},
                        "started_at": {"$lte": cutoff},
                    },
                    {
                        "lease_expires_at": None,
                        "started_at": {"$lte": cutoff},
                    },
                ],
            }
            marked = await self._collection.find_one_and_update(
                condition,
                {
                    "$set": {
                        "status": ExecutionStatus.INTERRUPTED.value,
                        "completed_at": current_time,
                        "interrupted_at": current_time,
                        "recovery_decision": (
                            "Execution lease expired. Completed stages are "
                            "preserved; unfinished safe local stages may be resumed."
                        ),
                    }
                },
                return_document=ReturnDocument.AFTER,
            )
            if marked is not None:
                return self._from_document(marked)
            current = await self._collection.find_one(
                {"_id": assessment_id}
            )
        except PyMongoError as exc:
            raise ExecutionPersistenceError(
                "Failed to detect interrupted assessment execution."
            ) from exc
        if current is None:
            raise ExecutionPersistenceError(
                "Assessment execution state was not found."
            )
        return self._from_document(current)


class ExecutionRepository:
    """In-memory test repository; execution records do not survive restarts."""

    def __init__(self) -> None:
        self._storage: dict[uuid.UUID, AssessmentExecutionRecord] = {}
        self._lock = Lock()

    def start(
        self, record: AssessmentExecutionRecord
    ) -> AssessmentExecutionRecord:
        with self._lock:
            existing = self._storage.get(record.assessment_id)
            now = datetime.now(timezone.utc)
            if existing is None:
                claimed = deepcopy(record)
            else:
                if existing.status == ExecutionStatus.RUNNING:
                    if not execution_lease_expired(existing, now):
                        raise ExecutionAlreadyRunningError(
                            "Assessment execution is already running."
                        )
                    existing = _interrupted_record(existing, now)
                    self._storage[record.assessment_id] = deepcopy(existing)
                claimed = _prepare_resume(record, existing, now)
            self._storage[record.assessment_id] = deepcopy(claimed)
            return deepcopy(claimed)

    def save(self, record: AssessmentExecutionRecord) -> None:
        with self._lock:
            existing = self._storage.get(record.assessment_id)
            if existing is None or existing.run_id != record.run_id:
                raise ExecutionOwnershipLostError(
                    "Assessment execution was reclaimed by another worker."
                )
            if (
                existing.owner_token != record.owner_token
                or existing.fencing_generation != record.fencing_generation
            ):
                raise ExecutionOwnershipLostError(
                    "Assessment execution ownership generation changed."
                )
            self._storage[record.assessment_id] = deepcopy(record)

    def renew_lease(
        self, record: AssessmentExecutionRecord
    ) -> AssessmentExecutionRecord:
        with self._lock:
            existing = self._storage.get(record.assessment_id)
            if (
                existing is None
                or existing.status != ExecutionStatus.RUNNING
                or existing.run_id != record.run_id
                or existing.owner_token != record.owner_token
                or existing.fencing_generation != record.fencing_generation
            ):
                raise ExecutionOwnershipLostError(
                    "Assessment execution lease or ownership was lost."
                )
            renewed = deepcopy(existing)
            renewed.lease_expires_at = datetime.now(timezone.utc) + timedelta(
                seconds=execution_lease_seconds()
            )
            self._storage[record.assessment_id] = renewed
            record.lease_expires_at = renewed.lease_expires_at
            return deepcopy(renewed)

    def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[AssessmentExecutionRecord]:
        with self._lock:
            record = self._storage.get(assessment_id)
            return deepcopy(record) if record is not None else None

    def mark_interrupted_if_expired(
        self, assessment_id: uuid.UUID, *, now: Optional[datetime] = None
    ) -> AssessmentExecutionRecord:
        current_time = now or datetime.now(timezone.utc)
        with self._lock:
            record = self._storage.get(assessment_id)
            if record is None:
                raise ExecutionPersistenceError(
                    "Assessment execution state was not found."
                )
            if (
                record.status == ExecutionStatus.RUNNING
                and execution_lease_expired(record, current_time)
            ):
                record = _interrupted_record(record, current_time)
                self._storage[assessment_id] = deepcopy(record)
            return deepcopy(record)


def get_execution_repository(request: Request) -> MongoExecutionRepository:
    """FastAPI dependency for the application-scoped Mongo execution repository."""
    repository = getattr(request.app.state, "execution_repository", None)
    if not isinstance(repository, MongoExecutionRepository):
        raise ExecutionPersistenceError(
            "The application execution repository is unavailable."
        )
    return repository
