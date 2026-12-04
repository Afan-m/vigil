"""Application-scoped persistence for versioned consolidated assessment reports."""

from datetime import datetime, timezone
from typing import List, Optional
import uuid

from bson import BSON
from bson.binary import UuidRepresentation
from bson.codec_options import CodecOptions
from bson.errors import InvalidDocument
from fastapi import Request
from pymongo import DESCENDING
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError, PyMongoError

from app.reporting.models import ConsolidatedAssessmentReport


class AssessmentReportPersistenceError(RuntimeError):
    """Raised when consolidated report persistence fails."""


class AssessmentReportIdentityConflictError(AssessmentReportPersistenceError):
    """Raised when a report UUID is already bound to different report content."""


class MongoAssessmentReportRepository:
    """Append-only MongoDB storage for consolidated report versions."""

    MAX_REPORT_BYTES = 12 * 1024 * 1024

    def __init__(self, database: AsyncDatabase) -> None:
        self._collection = database.get_collection(
            "assessment_reports",
            codec_options=CodecOptions(
                uuid_representation=UuidRepresentation.STANDARD,
                tz_aware=True,
                tzinfo=timezone.utc,
            ),
        )

    @classmethod
    def _normalize_bson_values(cls, value):
        if isinstance(value, datetime):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError("Assessment report timestamps must be timezone-aware.")
            normalized = value.astimezone(timezone.utc)
            return normalized.replace(
                microsecond=(normalized.microsecond // 1000) * 1000
            )
        if isinstance(value, dict):
            return {
                key: cls._normalize_bson_values(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [cls._normalize_bson_values(item) for item in value]
        return value

    async def ensure_indexes(self) -> None:
        try:
            await self._collection.create_index(
                [
                    ("assessment_id", 1),
                    ("generated_at", DESCENDING),
                    ("_id", DESCENDING),
                ],
                name="assessment_generated_at",
            )
        except PyMongoError as exc:
            raise AssessmentReportPersistenceError(
                "Assessment report indexes could not be initialized."
            ) from exc

    @classmethod
    def _to_document(
        cls, report: ConsolidatedAssessmentReport
    ) -> dict:
        document = report.model_dump(mode="python")
        document["_id"] = document.pop("report_id")
        document = cls._normalize_bson_values(document)
        try:
            encoded = BSON.encode(
                document,
                codec_options=CodecOptions(
                    uuid_representation=UuidRepresentation.STANDARD
                ),
            )
        except (InvalidDocument, OverflowError, TypeError) as exc:
            raise AssessmentReportPersistenceError(
                "Assessment report contains unsupported persistence data."
            ) from exc
        if len(encoded) > cls.MAX_REPORT_BYTES:
            raise AssessmentReportPersistenceError(
                "Assessment report exceeds the supported storage size."
            )
        return document

    @staticmethod
    def _from_document(document: dict) -> ConsolidatedAssessmentReport:
        model_data = dict(document)
        model_data["report_id"] = model_data.pop("_id")
        return ConsolidatedAssessmentReport.model_validate(model_data)

    async def create(
        self, report: ConsolidatedAssessmentReport
    ) -> ConsolidatedAssessmentReport:
        """Insert a new immutable version; never replace an existing report."""
        document = self._to_document(report)
        try:
            await self._collection.insert_one(document)
        except DuplicateKeyError as exc:
            try:
                existing = await self._collection.find_one({"_id": report.report_id})
            except PyMongoError as read_exc:
                raise AssessmentReportPersistenceError(
                    "Failed to verify assessment report identity."
                ) from read_exc
            if existing is not None and existing.get("assessment_id") == report.assessment_id:
                try:
                    same_report = BSON.encode(
                        existing,
                        codec_options=CodecOptions(
                            uuid_representation=UuidRepresentation.STANDARD
                        ),
                    ) == BSON.encode(
                        document,
                        codec_options=CodecOptions(
                            uuid_representation=UuidRepresentation.STANDARD
                        ),
                    )
                except (InvalidDocument, OverflowError, TypeError):
                    same_report = False
                if same_report:
                    return self._from_document(existing)
            raise AssessmentReportIdentityConflictError(
                "Assessment report UUID is already assigned to different report content."
            ) from exc
        except PyMongoError as exc:
            raise AssessmentReportPersistenceError(
                "Failed to persist assessment report."
            ) from exc
        return self._from_document(document)

    async def get_by_id(
        self, assessment_id: uuid.UUID, report_id: uuid.UUID
    ) -> Optional[ConsolidatedAssessmentReport]:
        try:
            document = await self._collection.find_one(
                {"_id": report_id, "assessment_id": assessment_id}
            )
        except PyMongoError as exc:
            raise AssessmentReportPersistenceError(
                "Failed to retrieve assessment report."
            ) from exc
        return self._from_document(document) if document is not None else None

    async def get_latest(
        self, assessment_id: uuid.UUID
    ) -> Optional[ConsolidatedAssessmentReport]:
        try:
            document = await self._collection.find_one(
                {"assessment_id": assessment_id},
                sort=[("generated_at", DESCENDING), ("_id", DESCENDING)],
            )
        except PyMongoError as exc:
            raise AssessmentReportPersistenceError(
                "Failed to retrieve latest assessment report."
            ) from exc
        return self._from_document(document) if document is not None else None

    async def list_by_assessment_id(
        self, assessment_id: uuid.UUID, limit: int = 50
    ) -> List[ConsolidatedAssessmentReport]:
        if not 1 <= limit <= 100:
            raise ValueError("Assessment report limit must be between 1 and 100.")
        try:
            cursor = self._collection.find(
                {"assessment_id": assessment_id}
            ).sort(
                [("generated_at", DESCENDING), ("_id", DESCENDING)]
            ).limit(limit)
            documents = await cursor.to_list(length=limit)
        except PyMongoError as exc:
            raise AssessmentReportPersistenceError(
                "Failed to list assessment reports."
            ) from exc
        return [self._from_document(document) for document in documents]


class AssessmentReportRepository:
    """In-memory test fake; report versions do not survive process restarts."""

    def __init__(self) -> None:
        self._storage: dict[
            uuid.UUID, List[ConsolidatedAssessmentReport]
        ] = {}

    def create(
        self, report: ConsolidatedAssessmentReport
    ) -> ConsolidatedAssessmentReport:
        reports = self._storage.setdefault(report.assessment_id, [])
        existing = next(
            (item for item in reports if item.report_id == report.report_id),
            None,
        )
        if existing is not None:
            if existing != report:
                raise AssessmentReportIdentityConflictError(
                    "Assessment report UUID is already assigned to different report content."
                )
            return existing
        reports.append(report)
        return report

    def get_by_id(
        self, assessment_id: uuid.UUID, report_id: uuid.UUID
    ) -> Optional[ConsolidatedAssessmentReport]:
        return next(
            (
                report
                for report in self._storage.get(assessment_id, [])
                if report.report_id == report_id
            ),
            None,
        )

    def get_latest(
        self, assessment_id: uuid.UUID
    ) -> Optional[ConsolidatedAssessmentReport]:
        reports = self._storage.get(assessment_id, [])
        return reports[-1] if reports else None

    def list_by_assessment_id(
        self, assessment_id: uuid.UUID, limit: int = 50
    ) -> List[ConsolidatedAssessmentReport]:
        if not 1 <= limit <= 100:
            raise ValueError("Assessment report limit must be between 1 and 100.")
        return list(reversed(self._storage.get(assessment_id, [])[-limit:]))


def get_assessment_report_repository(
    request: Request,
) -> MongoAssessmentReportRepository:
    repository = getattr(request.app.state, "assessment_report_repository", None)
    if not isinstance(repository, MongoAssessmentReportRepository):
        raise AssessmentReportPersistenceError(
            "The application assessment report repository is unavailable."
        )
    return repository

