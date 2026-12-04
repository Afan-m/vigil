from collections.abc import Awaitable
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import json
from pathlib import PurePosixPath
import re
import time
from typing import Any, Dict, List, Optional, TypeVar, Union
from urllib.parse import parse_qsl, urlsplit
import uuid

from bson import BSON
from bson.binary import UuidRepresentation
from bson.codec_options import CodecOptions
from bson.errors import InvalidDocument
from fastapi import Request
from pymongo import ASCENDING, DESCENDING, ReturnDocument
from pymongo.asynchronous.database import AsyncDatabase
from pymongo.errors import DuplicateKeyError, PyMongoError
from pydantic import TypeAdapter

from app.models.assessment import AssessmentRecord, AssessmentStatus
from app.models.exploitation import (
    ValidationEvidence,
    ValidationOutcome,
    ValidationReport,
    ValidationTransaction,
)
from app.models.finding import FindingRecord
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
    ProhibitedAction,
)
from app.models.reconnaissance import (
    DiscoveredEndpoint,
    HeaderStatus,
    ReconnaissanceReport,
    SecurityHeaderObservation,
    TechnologyObservation,
)
from app.models.vulnerability import (
    CandidateVulnerabilityRecord,
    ConfidenceLevel,
    ObservationRef,
    SuggestedNextStep,
    ValidationStatus,
    VulnerabilityAnalysisReport,
    VulnerabilityCategory,
    VulnerabilitySeverity,
)
from app.correlation.models import (
    CorrelationConfidence,
    CorrelationEvidence,
    CorrelationRecord,
    GenerationOutcomeKind,
)
from app.correlation.sanitization import sanitize_correlation_record
from app.core.exploitation_sanitization import sanitize_validation_report
from app.core.reconnaissance_sanitization import sanitize_reconnaissance_report
from app.core.vulnerability_sanitization import (
    sanitize_vulnerability_analysis_report,
)


class AssessmentPersistenceError(RuntimeError):
    """Raised when assessment persistence is unavailable or fails."""


class DuplicateAssessmentError(AssessmentPersistenceError):
    """Raised when an assessment UUID already exists."""


class FindingPersistenceError(RuntimeError):
    """Raised when finding persistence fails."""


class FindingIndexInitializationError(FindingPersistenceError):
    """Raised when finding indexes cannot be safely initialized."""


class FindingIdentityConflictError(FindingPersistenceError):
    """Raised when a finding UUID conflicts with another semantic finding."""


class FindingConcurrentUpdateError(FindingPersistenceError):
    """Raised when a finding changed after it was read by a validator."""


class PlanPersistenceError(RuntimeError):
    """Raised when plan persistence is unavailable or fails."""


class DuplicatePlanError(PlanPersistenceError):
    """Raised when a plan UUID is already assigned to another assessment."""


class PlanIndexInitializationError(PlanPersistenceError):
    """Raised when the plan UUID index cannot be safely initialized."""


class ReconnaissancePersistenceError(RuntimeError):
    """Raised when reconnaissance persistence is unavailable or fails."""


class ExploitationPersistenceError(RuntimeError):
    """Raised when validation report persistence is unavailable or fails."""


class VulnerabilityAnalysisPersistenceError(RuntimeError):
    """Raised when vulnerability analysis report persistence fails."""


class DuplicateVulnerabilityAnalysisReportError(
    VulnerabilityAnalysisPersistenceError
):
    """Raised when a vulnerability report UUID belongs to another assessment."""


class VulnerabilityAnalysisIndexInitializationError(
    VulnerabilityAnalysisPersistenceError
):
    """Raised when vulnerability report indexes cannot be initialized."""


class VulnerabilityAnalysisReportTooLargeError(
    VulnerabilityAnalysisPersistenceError
):
    """Raised when a sanitized vulnerability report exceeds the storage limit."""


class CorrelationPersistenceError(RuntimeError):
    """Raised when correlation persistence is unavailable or fails."""


class CorrelationIndexInitializationError(CorrelationPersistenceError):
    """Raised when the pair-identity index cannot be initialized safely."""


class CorrelationIdentityConflictError(CorrelationPersistenceError):
    """Raised when a correlation UUID conflicts with another pair."""


class CorrelationFindingReferenceError(CorrelationPersistenceError):
    """Raised when a correlation references missing or mismatched findings."""


class CorrelationConcurrentUpdateError(CorrelationPersistenceError):
    """Raised when concurrent correlation updates cannot be resolved safely."""


class CorrelationDocumentTooLargeError(CorrelationPersistenceError):
    """Raised when a sanitized correlation exceeds the storage size bound."""


class DuplicateValidationReportError(ExploitationPersistenceError):
    """Raised when a validation report UUID is assigned to another assessment."""


class ExploitationIndexInitializationError(ExploitationPersistenceError):
    """Raised when the exploitation report indexes cannot be initialized."""


class ValidationReportTooLargeError(ExploitationPersistenceError):
    """Raised when a sanitized validation report exceeds the storage size bound."""


T = TypeVar("T")


async def await_if_async(value: Union[T, Awaitable[T]]) -> T:
    """Await repository results while retaining compatibility with sync test fakes."""
    if inspect.isawaitable(value):
        return await value
    return value


def _relative_finding_path(raw_path: Optional[str]) -> Optional[str]:
    if not raw_path or not raw_path.strip():
        return None

    normalized = raw_path.strip().replace("\\", "/")
    if (
        normalized.startswith("/")
        or normalized.startswith("//")
        or re.match(r"^[A-Za-z]:", normalized)
    ):
        return None

    path = PurePosixPath(normalized)
    if not path.parts or ".." in path.parts or path.as_posix() == ".":
        return None
    return path.as_posix()


def _canonical_runtime_endpoint(raw_url: Optional[str]) -> Optional[Dict[str, Any]]:
    if not raw_url:
        return None
    try:
        parsed = urlsplit(raw_url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not hostname:
        return None

    try:
        canonical_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    canonical_path = parsed.path or "/"
    query_parameters = sorted(
        {name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)}
    )
    return {
        "scheme": parsed.scheme.lower(),
        "host": canonical_host,
        "port": port if port is not None and port != default_port else None,
        "path": canonical_path,
        "query_parameters": query_parameters,
    }


def finding_semantic_key(finding: FindingRecord) -> str:
    """Return a stable type-specific key, or a per-ID key when identity is ambiguous."""
    origin = finding.origin.strip().casefold()
    tool = finding.tool.strip().casefold()
    semantic: Optional[Dict[str, Any]] = None

    if origin == "source":
        rule_id = (finding.rule_id or "").strip()
        relative_path = _relative_finding_path(finding.file_path)
        metadata = finding.runtime_metadata or {}
        fingerprint = metadata.get("scanner_fingerprint")
        has_location = isinstance(finding.line_start, int) and finding.line_start > 0
        if rule_id and relative_path and (fingerprint or has_location):
            semantic = {
                "version": 1,
                "kind": "source",
                "tool": tool,
                "rule_id": rule_id,
                "file_path": relative_path,
                "fingerprint": str(fingerprint) if fingerprint else None,
                "line_start": finding.line_start if not fingerprint else None,
                "line_end": finding.line_end if not fingerprint else None,
            }

    elif origin == "dependency":
        metadata = finding.runtime_metadata or {}
        ecosystem = metadata.get("ecosystem")
        if tool == "pip-audit":
            ecosystem = "pypi"
        package_name = (finding.package_name or "").strip()
        package_key = re.sub(r"[-_.]+", "-", package_name).casefold()
        installed_version = (finding.installed_version or "").strip().casefold()
        advisory_id = (finding.vulnerability_id or finding.rule_id or "").strip().upper()
        manifest_path = _relative_finding_path(finding.file_path)
        evidence_source = str(
            metadata.get("evidence_source") or "dependency_manifest"
        ).strip().casefold()
        evidence_detail = str(
            metadata.get("evidence_source_detail") or manifest_path or ""
        ).strip()
        if evidence_source == "installed_environment":
            provenance = (
                f"environment:{evidence_detail or 'unknown'}"
            )
        else:
            provenance = (
                f"manifest:{evidence_detail or manifest_path or 'unknown'}"
            )
        if ecosystem and package_key and installed_version and advisory_id:
            semantic = {
                "version": 1,
                "kind": "dependency",
                "tool": tool,
                "ecosystem": str(ecosystem).strip().casefold(),
                "package": package_key,
                "installed_version": installed_version,
                "advisory_id": advisory_id,
                "provenance": provenance,
            }

    elif origin == "runtime":
        metadata = finding.runtime_metadata or {}
        rule_id = (finding.rule_id or "").strip()
        category = str(metadata.get("category") or "").strip().casefold()
        endpoint = _canonical_runtime_endpoint(finding.file_path)
        if rule_id and category and endpoint:
            parameter = (
                metadata.get("parameter_name")
                or metadata.get("parameter")
                or metadata.get("input_parameter")
            )
            component = (
                metadata.get("affected_component")
                or metadata.get("component")
            )
            semantic = {
                "version": 1,
                "kind": "runtime",
                "tool": tool,
                "rule_id": rule_id,
                "category": category,
                "endpoint": endpoint,
                "parameter": str(parameter) if parameter else None,
                "component": component,
            }

    if semantic is None:
        return f"unkeyed:{finding.finding_id}"

    encoded = json.dumps(
        semantic, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    kind = semantic["kind"]
    return f"{kind}:{hashlib.sha256(encoded).hexdigest()}"


def _merge_metadata(existing: Any, incoming: Any) -> Any:
    if incoming is None:
        return copy.deepcopy(existing)
    if existing is None:
        return copy.deepcopy(incoming)
    if isinstance(existing, dict) and isinstance(incoming, dict):
        merged = copy.deepcopy(existing)
        for key, value in incoming.items():
            merged[key] = _merge_metadata(merged.get(key), value)
        return merged
    if isinstance(existing, list) and isinstance(incoming, list):
        merged = copy.deepcopy(existing)
        for value in incoming:
            if value not in merged:
                merged.append(copy.deepcopy(value))
        return merged
    return copy.deepcopy(incoming)


def _merge_finding(
    existing: FindingRecord, incoming: FindingRecord
) -> FindingRecord:
    merged = incoming.model_copy(deep=True)
    merged.finding_id = existing.finding_id
    merged.assessment_id = existing.assessment_id
    merged.validation_status = existing.validation_status
    merged.created_at = existing.created_at
    merged.runtime_metadata = _merge_metadata(
        existing.runtime_metadata, incoming.runtime_metadata
    )
    return merged


class AssessmentRepository:
    """In-memory repository for storing and retrieving assessment records."""

    def __init__(self) -> None:
        self._storage: Dict[uuid.UUID, AssessmentRecord] = {}

    def create(self, record: AssessmentRecord) -> AssessmentRecord:
        """Stores a new assessment record, rejecting duplicate identifiers."""
        if record.assessment_id in self._storage:
            raise DuplicateAssessmentError(
                f"Assessment '{record.assessment_id}' already exists."
            )
        self._storage[record.assessment_id] = record
        return record

    def get_by_id(self, assessment_id: uuid.UUID) -> Optional[AssessmentRecord]:
        """Retrieves an assessment record by its unique identifier."""
        return self._storage.get(assessment_id)

    def list_all(self) -> List[AssessmentRecord]:
        """Returns all registered assessment records ordered by creation date."""
        return sorted(self._storage.values(), key=lambda r: r.created_at)

    def update_status(
        self, assessment_id: uuid.UUID, status: AssessmentStatus
    ) -> Optional[AssessmentRecord]:
        """Updates the lifecycle status of an assessment."""
        record = self._storage.get(assessment_id)
        if record:
            record.status = status
        return record

    def clear(self) -> None:
        """Clears all records. Useful for test isolation."""
        self._storage.clear()


class MongoAssessmentRepository:
    """Async MongoDB repository for assessment records."""

    def __init__(self, database: AsyncDatabase) -> None:
        self._collection = database.get_collection(
            "assessments",
            codec_options=CodecOptions(
                uuid_representation=UuidRepresentation.STANDARD,
                tz_aware=True,
                tzinfo=timezone.utc,
            ),
        )

    async def ensure_indexes(self) -> None:
        """Create the assessment listing index; repeated calls are safe."""
        try:
            await self._collection.create_index(
                [("status", ASCENDING), ("created_at", ASCENDING)],
                name="status_created_at",
            )
        except PyMongoError as exc:
            raise AssessmentPersistenceError(
                "Failed to initialize assessment indexes."
            ) from exc

    @staticmethod
    def _to_document(record: AssessmentRecord) -> dict:
        document = record.model_dump(mode="python")
        document["_id"] = document.pop("assessment_id")
        document["status"] = record.status.value

        created_at = record.created_at
        if created_at.tzinfo is None or created_at.utcoffset() is None:
            raise ValueError("Assessment created_at must be timezone-aware.")
        created_at_utc = created_at.astimezone(timezone.utc)
        document["created_at"] = created_at_utc.replace(
            microsecond=(created_at_utc.microsecond // 1000) * 1000
        )
        return document

    @staticmethod
    def _from_document(document: dict) -> AssessmentRecord:
        model_data = dict(document)
        model_data["assessment_id"] = model_data.pop("_id")
        return AssessmentRecord.model_validate(model_data)

    async def create(self, record: AssessmentRecord) -> AssessmentRecord:
        """Insert an assessment without replacing an existing UUID."""
        document = self._to_document(record)
        try:
            await self._collection.insert_one(document)
        except DuplicateKeyError as exc:
            raise DuplicateAssessmentError(
                f"Assessment '{record.assessment_id}' already exists."
            ) from exc
        except PyMongoError as exc:
            raise AssessmentPersistenceError(
                "Failed to persist assessment."
            ) from exc
        return self._from_document(document)

    async def get_by_id(self, assessment_id: uuid.UUID) -> Optional[AssessmentRecord]:
        """Retrieve an assessment by UUID, returning None when it is absent."""
        try:
            document = await self._collection.find_one({"_id": assessment_id})
        except PyMongoError as exc:
            raise AssessmentPersistenceError(
                "Failed to retrieve assessment."
            ) from exc
        return self._from_document(document) if document is not None else None

    async def list_all(self) -> List[AssessmentRecord]:
        """Return assessments in the existing oldest-first order."""
        try:
            cursor = self._collection.find({}).sort("created_at", ASCENDING)
            documents = await cursor.to_list(length=None)
        except PyMongoError as exc:
            raise AssessmentPersistenceError(
                "Failed to list assessments."
            ) from exc
        return [self._from_document(document) for document in documents]

    async def update_status(
        self, assessment_id: uuid.UUID, status: AssessmentStatus
    ) -> Optional[AssessmentRecord]:
        """Update status, returning None if the assessment does not exist."""
        try:
            document = await self._collection.find_one_and_update(
                {"_id": assessment_id},
                {"$set": {"status": status.value}},
                return_document=ReturnDocument.AFTER,
            )
        except PyMongoError as exc:
            raise AssessmentPersistenceError(
                "Failed to update assessment status."
            ) from exc
        return self._from_document(document) if document is not None else None

    async def clear(self) -> None:
        """Remove all assessments, matching the in-memory test repository operation."""
        try:
            await self._collection.delete_many({})
        except PyMongoError as exc:
            raise AssessmentPersistenceError(
                "Failed to clear assessments."
            ) from exc


class FindingRepository:
    """In-memory repository for storing and retrieving finding records."""

    def __init__(self) -> None:
        self._storage: Dict[uuid.UUID, List[FindingRecord]] = {}

    def add_findings(
        self, assessment_id: uuid.UUID, findings: List[FindingRecord]
    ) -> List[FindingRecord]:
        """Insert or update findings by semantic identity within an assessment."""
        stored = self._storage.setdefault(assessment_id, [])
        returned: List[FindingRecord] = []
        result_positions: Dict[str, int] = {}

        for finding in findings:
            if finding.assessment_id != assessment_id:
                raise ValueError("Finding assessment_id does not match the repository key.")

            key = finding_semantic_key(finding)
            existing_index = next(
                (
                    index
                    for index, existing in enumerate(stored)
                    if finding_semantic_key(existing) == key
                ),
                None,
            )
            if existing_index is None:
                for other_assessment_id, other_findings in self._storage.items():
                    if other_assessment_id != assessment_id and any(
                        existing.finding_id == finding.finding_id
                        for existing in other_findings
                    ):
                        raise FindingIdentityConflictError(
                            f"Finding '{finding.finding_id}' already belongs to another assessment."
                        )
                stored.append(copy.deepcopy(finding))
                canonical = copy.deepcopy(finding)
            else:
                canonical = _merge_finding(stored[existing_index], finding)
                stored[existing_index] = canonical

            if key in result_positions:
                returned[result_positions[key]] = canonical
            else:
                result_positions[key] = len(returned)
                returned.append(canonical)

        return returned

    def get_by_assessment_id(self, assessment_id: uuid.UUID) -> List[FindingRecord]:
        """Retrieves all findings recorded for a specific assessment."""
        return copy.deepcopy(list(self._storage.get(assessment_id, [])))

    def get_finding(
        self, assessment_id: uuid.UUID, finding_id: uuid.UUID
    ) -> Optional[FindingRecord]:
        """Retrieves a specific finding by assessment ID and finding ID."""
        for finding in self._storage.get(assessment_id, []):
            if finding.finding_id == finding_id:
                return copy.deepcopy(finding)
        return None

    def update_finding(
        self,
        assessment_id: uuid.UUID,
        finding: FindingRecord,
        *,
        expected_validation_status: Optional[str] = None,
    ) -> FindingRecord:
        """Updates an existing finding record in place.

        Raises:
            KeyError: If the assessment_id or finding_id does not exist.
        """
        findings = self._storage.get(assessment_id)
        if findings is None:
            raise KeyError(f"Assessment '{assessment_id}' has no recorded findings.")
        if finding.assessment_id != assessment_id:
            raise ValueError("Finding assessment_id does not match the repository key.")
        for idx, existing in enumerate(findings):
            if existing.finding_id == finding.finding_id:
                if (
                    expected_validation_status is not None
                    and existing.validation_status
                    != expected_validation_status
                ):
                    raise FindingConcurrentUpdateError(
                        "Finding validation status changed after it was read."
                    )
                findings[idx] = copy.deepcopy(finding)
                return copy.deepcopy(finding)
        raise KeyError(
            f"Finding '{finding.finding_id}' not found in assessment '{assessment_id}'."
        )

    def clear(self) -> None:
        """Clears all records. Useful for test isolation."""
        self._storage.clear()


class MongoFindingRepository:
    """Async MongoDB repository for assessment-scoped findings."""

    def __init__(self, database: AsyncDatabase) -> None:
        self._collection = database.get_collection(
            "findings",
            codec_options=CodecOptions(
                uuid_representation=UuidRepresentation.STANDARD,
                tz_aware=True,
                tzinfo=timezone.utc,
            ),
        )

    async def ensure_indexes(self) -> None:
        """Create finding indexes without removing conflicting existing records."""
        try:
            await self._collection.create_index(
                [("assessment_id", ASCENDING), ("dedupe_key", ASCENDING)],
                name="assessment_dedupe_key",
                unique=True,
            )
            await self._collection.create_index(
                [("assessment_id", ASCENDING), ("origin", ASCENDING)],
                name="assessment_origin",
            )
        except PyMongoError as exc:
            raise FindingIndexInitializationError(
                "Finding indexes could not be initialized safely. Resolve existing "
                "index conflicts without deleting finding documents."
            ) from exc

    @staticmethod
    def _to_document(
        finding: FindingRecord,
        dedupe_key: str,
        seen_at: datetime,
    ) -> Dict[str, Any]:
        document = finding.model_dump(mode="python")
        document["_id"] = document.pop("finding_id")
        document["dedupe_key"] = dedupe_key
        for field in ("created_at", "first_seen_at", "last_seen_at"):
            timestamp = finding.created_at if field == "created_at" else seen_at
            if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                raise ValueError(f"Finding {field} must be timezone-aware.")
            timestamp_utc = timestamp.astimezone(timezone.utc)
            document[field] = timestamp_utc.replace(
                microsecond=(timestamp_utc.microsecond // 1000) * 1000
            )
        return document

    @staticmethod
    def _from_document(document: Dict[str, Any]) -> FindingRecord:
        model_data = dict(document)
        model_data["finding_id"] = model_data.pop("_id")
        model_data.pop("dedupe_key", None)
        model_data.pop("first_seen_at", None)
        model_data.pop("last_seen_at", None)
        return FindingRecord.model_validate(model_data)

    @staticmethod
    def _metadata_merge_pipeline(
        incoming_metadata: Optional[Dict[str, Any]],
    ) -> Optional[List[Dict[str, Any]]]:
        if not incoming_metadata:
            return None

        merged_metadata: Any = {
            "$mergeObjects": [
                {"$ifNull": ["$runtime_metadata", {}]},
                {"$literal": incoming_metadata},
            ]
        }
        for key, value in incoming_metadata.items():
            if not isinstance(value, list) or not re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_]*", key
            ):
                continue
            stored_value: Any = f"$runtime_metadata.{key}"
            existing_values = {
                "$cond": [
                    {"$isArray": stored_value},
                    stored_value,
                    [],
                ]
            }
            union = {
                "$reduce": {
                    "input": {
                        "$concatArrays": [
                            existing_values,
                            {"$literal": value},
                        ]
                    },
                    "initialValue": [],
                    "in": {
                        "$cond": [
                            {"$in": ["$$this", "$$value"]},
                            "$$value",
                            {"$concatArrays": ["$$value", ["$$this"]]},
                        ]
                    },
                }
            }
            merged_metadata = {
                "$mergeObjects": [merged_metadata, {key: union}]
            }
        return [{"$set": {"runtime_metadata": merged_metadata}}]

    async def _upsert_one(
        self, assessment_id: uuid.UUID, finding: FindingRecord
    ) -> FindingRecord:
        if finding.assessment_id != assessment_id:
            raise ValueError("Finding assessment_id does not match the repository key.")

        dedupe_key = finding_semantic_key(finding)
        now = datetime.now(timezone.utc)
        document = self._to_document(finding, dedupe_key, now)
        identity = {"assessment_id": assessment_id, "dedupe_key": dedupe_key}
        protected_fields = {
            "_id",
            "assessment_id",
            "dedupe_key",
            "created_at",
            "first_seen_at",
            "last_seen_at",
            "validation_status",
            "runtime_metadata",
        }
        set_fields = {
            key: value
            for key, value in document.items()
            if key not in protected_fields and value is not None
        }
        set_fields["last_seen_at"] = document["last_seen_at"]
        update = {
            "$set": set_fields,
            "$setOnInsert": {
                "_id": document["_id"],
                "assessment_id": assessment_id,
                "dedupe_key": dedupe_key,
                "created_at": document["created_at"],
                "first_seen_at": document["first_seen_at"],
                "validation_status": finding.validation_status,
                "runtime_metadata": finding.runtime_metadata,
            },
        }

        try:
            try:
                await self._collection.update_one(identity, update, upsert=True)
            except DuplicateKeyError:
                retry = await self._collection.update_one(
                    identity, update, upsert=False
                )
                if retry.matched_count == 0:
                    conflicting_id = await self._collection.find_one(
                        {"_id": finding.finding_id}
                    )
                    if conflicting_id is not None:
                        raise FindingIdentityConflictError(
                            f"Finding UUID '{finding.finding_id}' is already assigned "
                            "to a different semantic finding."
                        )
                    raise FindingPersistenceError(
                        "A concurrent finding upsert could not be resolved."
                    )

            metadata_pipeline = self._metadata_merge_pipeline(
                finding.runtime_metadata
            )
            if metadata_pipeline is not None:
                await self._collection.update_one(
                    identity, metadata_pipeline, upsert=False
                )
            stored = await self._collection.find_one(identity)
        except FindingPersistenceError:
            raise
        except PyMongoError as exc:
            raise FindingPersistenceError("Failed to persist finding.") from exc

        if stored is None:
            raise FindingPersistenceError(
                "Finding was not available after the persistence operation."
            )
        return self._from_document(stored)

    async def add_findings(
        self, assessment_id: uuid.UUID, findings: List[FindingRecord]
    ) -> List[FindingRecord]:
        """Atomically upsert findings by semantic identity within an assessment."""
        returned: List[FindingRecord] = []
        result_positions: Dict[str, int] = {}
        for finding in findings:
            key = finding_semantic_key(finding)
            canonical = await self._upsert_one(assessment_id, finding)
            if key in result_positions:
                returned[result_positions[key]] = canonical
            else:
                result_positions[key] = len(returned)
                returned.append(canonical)
        return returned

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> List[FindingRecord]:
        """Retrieve findings belonging only to the requested assessment."""
        try:
            cursor = self._collection.find(
                {"assessment_id": assessment_id}
            ).sort("created_at", ASCENDING)
            documents = await cursor.to_list(length=None)
        except PyMongoError as exc:
            raise FindingPersistenceError(
                "Failed to retrieve assessment findings."
            ) from exc
        return [self._from_document(document) for document in documents]

    async def get_finding(
        self, assessment_id: uuid.UUID, finding_id: uuid.UUID
    ) -> Optional[FindingRecord]:
        """Retrieve a finding only when both its UUID and assessment match."""
        try:
            document = await self._collection.find_one(
                {"assessment_id": assessment_id, "_id": finding_id}
            )
        except PyMongoError as exc:
            raise FindingPersistenceError("Failed to retrieve finding.") from exc
        return self._from_document(document) if document is not None else None

    async def update_finding(
        self,
        assessment_id: uuid.UUID,
        finding: FindingRecord,
        *,
        expected_validation_status: Optional[str] = None,
    ) -> FindingRecord:
        """Replace an existing finding while enforcing assessment isolation."""
        if finding.assessment_id != assessment_id:
            raise ValueError("Finding assessment_id does not match the repository key.")

        document = self._to_document(
            finding, finding_semantic_key(finding), datetime.now(timezone.utc)
        )
        document.pop("_id")
        document.pop("first_seen_at")
        document["last_seen_at"] = datetime.now(timezone.utc)
        identity = {"assessment_id": assessment_id, "_id": finding.finding_id}
        if expected_validation_status is not None:
            identity["validation_status"] = expected_validation_status
        try:
            updated = await self._collection.find_one_and_update(
                identity,
                {"$set": document},
                return_document=ReturnDocument.AFTER,
            )
        except DuplicateKeyError as exc:
            raise FindingIdentityConflictError(
                "Updated finding conflicts with an existing semantic finding."
            ) from exc
        except PyMongoError as exc:
            raise FindingPersistenceError("Failed to update finding.") from exc
        if updated is None:
            if expected_validation_status is not None:
                raise FindingConcurrentUpdateError(
                    "Finding validation status changed after it was read."
                )
            raise KeyError(
                f"Finding '{finding.finding_id}' not found in assessment '{assessment_id}'."
            )
        return self._from_document(updated)

    async def clear(self) -> None:
        """Clear findings for controlled test database cleanup."""
        try:
            await self._collection.delete_many({})
        except PyMongoError as exc:
            raise FindingPersistenceError("Failed to clear findings.") from exc


class PlanRepository:
    """In-memory repository for storing and retrieving runtime assessment plans."""

    def __init__(self) -> None:
        self._storage: Dict[uuid.UUID, AssessmentPlanRecord] = {}

    def create_or_update(self, plan: AssessmentPlanRecord) -> AssessmentPlanRecord:
        """Stores or updates an assessment plan."""
        existing_plan = self.get_by_id(plan.plan_id)
        if (
            existing_plan is not None
            and existing_plan.assessment_id != plan.assessment_id
        ):
            raise DuplicatePlanError(
                f"Plan UUID '{plan.plan_id}' is already assigned to another assessment."
            )
        self._storage[plan.assessment_id] = plan
        return plan

    def get_by_id(self, plan_id: uuid.UUID) -> Optional[AssessmentPlanRecord]:
        """Retrieves the current plan with the specified plan UUID."""
        return next(
            (plan for plan in self._storage.values() if plan.plan_id == plan_id),
            None,
        )

    def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[AssessmentPlanRecord]:
        """Retrieves the assessment plan for the given assessment ID."""
        return self._storage.get(assessment_id)

    def update(self, plan: AssessmentPlanRecord) -> AssessmentPlanRecord:
        """Updates the current plan without changing its UUID."""
        existing = self._storage.get(plan.assessment_id)
        if existing is None or existing.plan_id != plan.plan_id:
            raise KeyError(
                f"Plan '{plan.plan_id}' not found for assessment '{plan.assessment_id}'."
            )
        duplicate = self.get_by_id(plan.plan_id)
        if duplicate is not None and duplicate.assessment_id != plan.assessment_id:
            raise DuplicatePlanError(
                f"Plan UUID '{plan.plan_id}' is already assigned to another assessment."
            )
        self._storage[plan.assessment_id] = plan
        return plan

    def clear(self) -> None:
        """Clears all records. Useful for test isolation."""
        self._storage.clear()


class MongoPlanRepository:
    """Async MongoDB repository storing one replaceable plan per assessment."""

    def __init__(self, database: AsyncDatabase) -> None:
        self._collection = database.get_collection(
            "plans",
            codec_options=CodecOptions(
                uuid_representation=UuidRepresentation.STANDARD,
                tz_aware=True,
                tzinfo=timezone.utc,
            ),
        )

    async def ensure_indexes(self) -> None:
        """Create a unique index for plan UUID lookups; _id indexes assessment UUID."""
        try:
            await self._collection.create_index(
                [("plan_id", ASCENDING)],
                name="plan_id_unique",
                unique=True,
            )
        except PyMongoError as exc:
            raise PlanIndexInitializationError(
                "The plan UUID index could not be initialized safely. "
                "Resolve existing duplicate plan IDs without deleting plan documents."
            ) from exc

    @staticmethod
    def _to_document(plan: AssessmentPlanRecord) -> Dict[str, Any]:
        document = plan.model_dump(mode="python")
        document["_id"] = document.pop("assessment_id")
        document["status"] = plan.status.value
        document["allowed_categories"] = [
            category.value for category in plan.allowed_categories
        ]
        document["prohibited_actions"] = [
            action.value for action in plan.prohibited_actions
        ]
        document["stages"] = [
            stage.model_dump(mode="python") for stage in plan.stages
        ]

        created_at = plan.created_at
        if created_at.tzinfo is None or created_at.utcoffset() is None:
            raise ValueError("Plan created_at must be timezone-aware.")
        created_at_utc = created_at.astimezone(timezone.utc)
        document["created_at"] = created_at_utc.replace(
            microsecond=(created_at_utc.microsecond // 1000) * 1000
        )
        return document

    @staticmethod
    def _from_document(document: Dict[str, Any]) -> AssessmentPlanRecord:
        model_data = dict(document)
        model_data["assessment_id"] = model_data.pop("_id")
        model_data["status"] = PlanStatus(model_data["status"])
        model_data["allowed_categories"] = [
            AssessmentCategory(category)
            for category in model_data["allowed_categories"]
        ]
        model_data["prohibited_actions"] = [
            ProhibitedAction(action)
            for action in model_data["prohibited_actions"]
        ]
        model_data["stages"] = [
            PlanStage.model_validate(stage) for stage in model_data["stages"]
        ]
        return AssessmentPlanRecord.model_validate(model_data)

    async def _raise_duplicate_plan_error(
        self, plan: AssessmentPlanRecord
    ) -> None:
        try:
            existing = await self._collection.find_one(
                {"plan_id": plan.plan_id}
            )
        except PyMongoError as exc:
            raise PlanPersistenceError(
                "Failed to verify plan identity after a duplicate-key error."
            ) from exc
        if existing is not None and existing.get("_id") != plan.assessment_id:
            raise DuplicatePlanError(
                f"Plan UUID '{plan.plan_id}' is already assigned to another assessment."
            )
        raise PlanPersistenceError(
            "Plan replacement failed because of a plan identity conflict."
        )

    async def create_or_update(
        self, plan: AssessmentPlanRecord
    ) -> AssessmentPlanRecord:
        """Atomically replace the current assessment plan with the new plan UUID."""
        document = self._to_document(plan)
        try:
            await self._collection.replace_one(
                {"_id": plan.assessment_id},
                document,
                upsert=True,
            )
        except DuplicateKeyError:
            await self._raise_duplicate_plan_error(plan)
        except PyMongoError as exc:
            raise PlanPersistenceError("Failed to persist assessment plan.") from exc
        return self._from_document(document)

    async def get_by_id(
        self, plan_id: uuid.UUID
    ) -> Optional[AssessmentPlanRecord]:
        """Retrieve the current plan by its application-level plan UUID."""
        try:
            document = await self._collection.find_one({"plan_id": plan_id})
        except PyMongoError as exc:
            raise PlanPersistenceError("Failed to retrieve assessment plan.") from exc
        return self._from_document(document) if document is not None else None

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[AssessmentPlanRecord]:
        """Retrieve the single current plan by its assessment UUID."""
        try:
            document = await self._collection.find_one({"_id": assessment_id})
        except PyMongoError as exc:
            raise PlanPersistenceError("Failed to retrieve assessment plan.") from exc
        return self._from_document(document) if document is not None else None

    async def update(
        self, plan: AssessmentPlanRecord
    ) -> AssessmentPlanRecord:
        """Replace an existing current plan without changing either UUID."""
        document = self._to_document(plan)
        try:
            result = await self._collection.replace_one(
                {"_id": plan.assessment_id, "plan_id": plan.plan_id},
                document,
                upsert=False,
            )
        except DuplicateKeyError as exc:
            raise DuplicatePlanError(
                f"Plan UUID '{plan.plan_id}' is already assigned to another assessment."
            ) from exc
        except PyMongoError as exc:
            raise PlanPersistenceError("Failed to update assessment plan.") from exc
        if result.matched_count == 0:
            raise KeyError(
                f"Plan '{plan.plan_id}' not found for assessment '{plan.assessment_id}'."
            )
        return self._from_document(document)

    async def clear(self) -> None:
        """Clear plans for controlled test database cleanup."""
        try:
            await self._collection.delete_many({})
        except PyMongoError as exc:
            raise PlanPersistenceError("Failed to clear assessment plans.") from exc


class ReconnaissanceRepository:
    """In-memory repository for storing and retrieving reconnaissance reports."""

    def __init__(self) -> None:
        self._storage: Dict[uuid.UUID, ReconnaissanceReport] = {}

    def create_or_update(self, report: ReconnaissanceReport) -> ReconnaissanceReport:
        """Store or replace the sanitized current report for an assessment."""
        safe_report = sanitize_reconnaissance_report(report)
        self._storage[safe_report.assessment_id] = safe_report
        return safe_report

    def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[ReconnaissanceReport]:
        """Retrieves the reconnaissance report for the given assessment ID."""
        return self._storage.get(assessment_id)

    def clear(self) -> None:
        """Clears all records. Useful for test isolation."""
        self._storage.clear()


class MongoReconnaissanceRepository:
    """Async MongoDB repository storing one current sanitized snapshot per assessment."""

    def __init__(self, database: AsyncDatabase) -> None:
        self._collection = database.get_collection(
            "reconnaissance",
            codec_options=CodecOptions(
                uuid_representation=UuidRepresentation.STANDARD,
                tz_aware=True,
                tzinfo=timezone.utc,
            ),
        )

    async def ensure_indexes(self) -> None:
        """MongoDB's built-in unique _id index covers assessment identity."""

    @staticmethod
    def _to_document(report: ReconnaissanceReport) -> Dict[str, Any]:
        safe_report = sanitize_reconnaissance_report(report)
        document = safe_report.model_dump(mode="python")
        document["_id"] = document.pop("assessment_id")
        document["security_headers"] = [
            {
                **observation.model_dump(mode="python"),
                "status": observation.status.value,
            }
            for observation in safe_report.security_headers
        ]
        document["endpoints_discovered"] = [
            endpoint.model_dump(mode="python")
            for endpoint in safe_report.endpoints_discovered
        ]
        document["technologies_detected"] = [
            observation.model_dump(mode="python")
            for observation in safe_report.technologies_detected
        ]

        for field in ("started_at", "completed_at"):
            timestamp = getattr(safe_report, field)
            if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                raise ValueError(f"Reconnaissance {field} must be timezone-aware.")
            timestamp_utc = timestamp.astimezone(timezone.utc)
            document[field] = timestamp_utc.replace(
                microsecond=(timestamp_utc.microsecond // 1000) * 1000
            )
        return document

    @staticmethod
    def _from_document(document: Dict[str, Any]) -> ReconnaissanceReport:
        model_data = dict(document)
        model_data["assessment_id"] = model_data.pop("_id")
        model_data["endpoints_discovered"] = [
            DiscoveredEndpoint.model_validate(endpoint)
            for endpoint in model_data["endpoints_discovered"]
        ]
        model_data["security_headers"] = [
            SecurityHeaderObservation(
                **{
                    **observation,
                    "status": HeaderStatus(observation["status"]),
                }
            )
            for observation in model_data["security_headers"]
        ]
        model_data["technologies_detected"] = [
            TechnologyObservation.model_validate(observation)
            for observation in model_data["technologies_detected"]
        ]
        return sanitize_reconnaissance_report(
            ReconnaissanceReport.model_validate(model_data)
        )

    async def create_or_update(
        self, report: ReconnaissanceReport
    ) -> ReconnaissanceReport:
        """Atomically replace the current report document for the assessment."""
        document = self._to_document(report)
        try:
            await self._collection.replace_one(
                {"_id": report.assessment_id},
                document,
                upsert=True,
            )
        except PyMongoError as exc:
            raise ReconnaissancePersistenceError(
                "Failed to persist reconnaissance report."
            ) from exc
        return self._from_document(document)

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[ReconnaissanceReport]:
        """Retrieve the current report by assessment UUID."""
        try:
            document = await self._collection.find_one({"_id": assessment_id})
        except PyMongoError as exc:
            raise ReconnaissancePersistenceError(
                "Failed to retrieve reconnaissance report."
            ) from exc
        return self._from_document(document) if document is not None else None


class VulnerabilityAnalysisRepository:
    """In-memory test fake storing the current report for each assessment."""

    def __init__(self) -> None:
        self._storage: Dict[uuid.UUID, VulnerabilityAnalysisReport] = {}

    def create_or_update(
        self, report: VulnerabilityAnalysisReport
    ) -> VulnerabilityAnalysisReport:
        safe_report = sanitize_vulnerability_analysis_report(report)
        self._storage[safe_report.assessment_id] = safe_report
        return safe_report

    def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[VulnerabilityAnalysisReport]:
        return self._storage.get(assessment_id)

    def clear(self) -> None:
        self._storage.clear()


class MongoVulnerabilityAnalysisRepository:
    """Async MongoDB repository storing one replaceable report per assessment."""

    MAX_REPORT_BYTES = 12 * 1024 * 1024

    def __init__(self, database: AsyncDatabase) -> None:
        self._collection = database.get_collection(
            "vulnerability_analysis_reports",
            codec_options=CodecOptions(
                uuid_representation=UuidRepresentation.STANDARD,
                tz_aware=True,
                tzinfo=timezone.utc,
            ),
        )

    @staticmethod
    def _utc_timestamp(value: datetime, field: str) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"Vulnerability analysis {field} must be timezone-aware.")
        value_utc = value.astimezone(timezone.utc)
        return value_utc.replace(
            microsecond=(value_utc.microsecond // 1000) * 1000
        )

    @classmethod
    def _to_document(
        cls, report: VulnerabilityAnalysisReport
    ) -> Dict[str, Any]:
        safe_report = sanitize_vulnerability_analysis_report(report)
        document = safe_report.model_dump(mode="python")
        document["_id"] = document.pop("assessment_id")
        document["candidates"] = []

        for candidate in safe_report.candidates:
            if candidate.assessment_id != safe_report.assessment_id:
                raise ValueError(
                    "Candidate assessment_id does not match the report assessment."
                )
            candidate_data = candidate.model_dump(mode="python")
            candidate_data["category"] = candidate.category.value
            candidate_data["severity"] = candidate.severity.value
            candidate_data["confidence"] = candidate.confidence.value
            candidate_data["validation_status"] = (
                candidate.validation_status.value
            )
            candidate_data["created_at"] = cls._utc_timestamp(
                candidate.created_at, "candidate.created_at"
            )
            candidate_data["supporting_observations"] = [
                observation.model_dump(mode="python")
                for observation in candidate.supporting_observations
            ]
            candidate_data["suggested_next_steps"] = [
                step.model_dump(mode="python")
                for step in candidate.suggested_next_steps
            ]
            document["candidates"].append(candidate_data)

        document["analyzed_at"] = cls._utc_timestamp(
            safe_report.analyzed_at, "analyzed_at"
        )
        try:
            encoded = BSON.encode(
                document,
                codec_options=CodecOptions(
                    uuid_representation=UuidRepresentation.STANDARD
                ),
            )
        except (InvalidDocument, OverflowError, TypeError) as exc:
            raise VulnerabilityAnalysisPersistenceError(
                "Vulnerability analysis report contains unsupported persistence data."
            ) from exc
        if len(encoded) > cls.MAX_REPORT_BYTES:
            raise VulnerabilityAnalysisReportTooLargeError(
                "Sanitized vulnerability analysis report exceeds the supported storage size."
            )
        return document

    @staticmethod
    def _from_document(
        document: Dict[str, Any],
    ) -> VulnerabilityAnalysisReport:
        model_data = dict(document)
        model_data["assessment_id"] = model_data.pop("_id")
        candidates = []
        for record in model_data["candidates"]:
            candidate_data = dict(record)
            candidate_data["category"] = VulnerabilityCategory(
                candidate_data["category"]
            )
            candidate_data["severity"] = VulnerabilitySeverity(
                candidate_data["severity"]
            )
            candidate_data["confidence"] = ConfidenceLevel(
                candidate_data["confidence"]
            )
            candidate_data["validation_status"] = ValidationStatus(
                candidate_data["validation_status"]
            )
            candidate_data["supporting_observations"] = [
                ObservationRef.model_validate(observation)
                for observation in candidate_data["supporting_observations"]
            ]
            candidate_data["suggested_next_steps"] = [
                SuggestedNextStep.model_validate(step)
                for step in candidate_data["suggested_next_steps"]
            ]
            candidates.append(
                CandidateVulnerabilityRecord.model_validate(candidate_data)
            )
        model_data["candidates"] = candidates
        return sanitize_vulnerability_analysis_report(
            VulnerabilityAnalysisReport.model_validate(model_data)
        )

    async def ensure_indexes(self) -> None:
        """Create a unique report identity index; assessment UUID is the built-in _id."""
        try:
            await self._collection.create_index(
                [("report_id", ASCENDING)],
                name="report_id_unique",
                unique=True,
            )
        except PyMongoError as exc:
            raise VulnerabilityAnalysisIndexInitializationError(
                "Vulnerability analysis report indexes could not be initialized safely."
            ) from exc

    async def _raise_duplicate_report_error(
        self, report: VulnerabilityAnalysisReport
    ) -> None:
        try:
            existing = await self._collection.find_one(
                {"report_id": report.report_id}
            )
        except PyMongoError as exc:
            raise VulnerabilityAnalysisPersistenceError(
                "Failed to verify vulnerability report identity."
            ) from exc
        if existing is not None and existing.get("_id") != report.assessment_id:
            raise DuplicateVulnerabilityAnalysisReportError(
                f"Vulnerability report UUID '{report.report_id}' already exists."
            )
        raise VulnerabilityAnalysisPersistenceError(
            "Vulnerability report replacement failed because of an identity conflict."
        )

    async def create_or_update(
        self, report: VulnerabilityAnalysisReport
    ) -> VulnerabilityAnalysisReport:
        """Atomically replace the current report for its assessment."""
        document = self._to_document(report)
        try:
            await self._collection.replace_one(
                {"_id": report.assessment_id},
                document,
                upsert=True,
            )
        except DuplicateKeyError:
            await self._raise_duplicate_report_error(report)
        except PyMongoError as exc:
            raise VulnerabilityAnalysisPersistenceError(
                "Failed to persist vulnerability analysis report."
            ) from exc
        return self._from_document(document)

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[VulnerabilityAnalysisReport]:
        """Retrieve the current vulnerability analysis report for an assessment."""
        try:
            document = await self._collection.find_one({"_id": assessment_id})
        except PyMongoError as exc:
            raise VulnerabilityAnalysisPersistenceError(
                "Failed to retrieve vulnerability analysis report."
            ) from exc
        return self._from_document(document) if document is not None else None


class ExploitationRepository:
    """In-memory, process-local storage for exploitation reports and recovery records."""

    def __init__(self) -> None:
        self._storage: Dict[uuid.UUID, List[ValidationReport]] = {}
        self._recovery_storage: Dict[uuid.UUID, ValidationReport] = {}

    def create(self, report: ValidationReport) -> ValidationReport:
        """Stores a validation report once per report ID within its assessment."""
        if report.assessment_id not in self._storage:
            self._storage[report.assessment_id] = []
        reports = self._storage[report.assessment_id]
        for existing in reports:
            if existing.report_id == report.report_id:
                return existing
        reports.append(report)
        return report

    def store_recovery_report(self, report: ValidationReport) -> None:
        """Stores a failed-to-persist report in memory for operator recovery."""
        if report.assessment_id in self._recovery_storage:
            raise RecoveryReportAlreadyExistsError(
                f"A recovery report is already pending for assessment '{report.assessment_id}'."
            )
        self._recovery_storage[report.assessment_id] = report

    def get_recovery_report(self, assessment_id: uuid.UUID) -> Optional[ValidationReport]:
        """Retrieves an unpersisted recovery report for the assessment, if present."""
        return self._recovery_storage.get(assessment_id)

    def recover_report(self, assessment_id: uuid.UUID) -> Optional[ValidationReport]:
        """Recovers and persists an unpersisted recovery report into main storage."""
        report = self._recovery_storage.get(assessment_id)
        if report is not None:
            self.create(report)
            self._recovery_storage.pop(assessment_id, None)
        return report

    def clear_recovery_report(self, assessment_id: uuid.UUID) -> None:
        """Clears any pending recovery report for an assessment."""
        self._recovery_storage.pop(assessment_id, None)

    def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> List[ValidationReport]:
        """Retrieves all validation reports for the given assessment ID."""
        return list(self._storage.get(assessment_id, []))

    def get_latest_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[ValidationReport]:
        """Retrieves the most recent validation report for the given assessment ID."""
        reports = self._storage.get(assessment_id, [])
        if not reports:
            return None
        return reports[-1]

    def clear(self) -> None:
        """Clears all records. Useful for test isolation."""
        self._storage.clear()
        self._recovery_storage.clear()


class MongoExploitationRepository:
    """Async MongoDB repository retaining every validation attempt by report UUID."""

    MAX_REPORT_BYTES = 12 * 1024 * 1024

    def __init__(self, database: AsyncDatabase) -> None:
        self._codec_options = CodecOptions(
            uuid_representation=UuidRepresentation.STANDARD,
            tz_aware=True,
            tzinfo=timezone.utc,
        )
        self._collection = database.get_collection(
            "exploitation_reports",
            codec_options=self._codec_options,
        )
        self._recovery_storage: Dict[uuid.UUID, ValidationReport] = {}
        self._last_stored_order = 0

    def _next_stored_order(self) -> int:
        self._last_stored_order = max(
            time.time_ns(), self._last_stored_order + 1
        )
        return self._last_stored_order

    async def ensure_indexes(self) -> None:
        """Create assessment-scoped ordering index; report UUID uses MongoDB's _id index."""
        try:
            await self._collection.create_index(
                [("assessment_id", ASCENDING), ("stored_order", ASCENDING)],
                name="assessment_stored_order",
            )
        except PyMongoError as exc:
            raise ExploitationIndexInitializationError(
                "Validation report indexes could not be initialized safely."
            ) from exc

    @staticmethod
    def _utc_timestamp(value: datetime, field: str) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"Validation report {field} must be timezone-aware.")
        value_utc = value.astimezone(timezone.utc)
        return value_utc.replace(
            microsecond=(value_utc.microsecond // 1000) * 1000
        )

    def _to_document(self, report: ValidationReport) -> Dict[str, Any]:
        safe_report = sanitize_validation_report(report)
        document = safe_report.model_dump(mode="python")
        document["_id"] = document.pop("report_id")
        document["evidence_records"] = []

        for finding_id, evidence in safe_report.evidence_records.items():
            evidence_data = evidence.model_dump(mode="python")
            evidence_data["outcome"] = evidence.outcome.value
            evidence_data["confidence_level"] = evidence.confidence_level.value
            evidence_data["started_at"] = self._utc_timestamp(
                evidence.started_at, "evidence.started_at"
            )
            evidence_data["completed_at"] = self._utc_timestamp(
                evidence.completed_at, "evidence.completed_at"
            )
            evidence_data["transactions"] = []
            for transaction in evidence.transactions:
                transaction_data = transaction.model_dump(mode="python")
                transaction_data["timestamp"] = self._utc_timestamp(
                    transaction.timestamp, "transaction.timestamp"
                )
                evidence_data["transactions"].append(transaction_data)
            document["evidence_records"].append(
                {"finding_id": finding_id, "evidence": evidence_data}
            )

        document["started_at"] = self._utc_timestamp(
            safe_report.started_at, "started_at"
        )
        document["completed_at"] = self._utc_timestamp(
            safe_report.completed_at, "completed_at"
        )
        document["stored_at"] = self._utc_timestamp(
            datetime.now(timezone.utc), "stored_at"
        )
        document["stored_order"] = self._next_stored_order()
        try:
            encoded = BSON.encode(
                document,
                codec_options=CodecOptions(
                    uuid_representation=UuidRepresentation.STANDARD
                ),
            )
        except (InvalidDocument, OverflowError, TypeError) as exc:
            raise ExploitationPersistenceError(
                "Validation report contains unsupported persistence data."
            ) from exc
        if len(encoded) > self.MAX_REPORT_BYTES:
            raise ValidationReportTooLargeError(
                "Sanitized validation report exceeds the supported storage size."
            )
        return document

    @staticmethod
    def _from_document(document: Dict[str, Any]) -> ValidationReport:
        model_data = dict(document)
        model_data["report_id"] = model_data.pop("_id")
        model_data.pop("stored_at", None)
        model_data.pop("stored_order", None)
        evidence_records = {}
        for record in model_data.get("evidence_records", []):
            finding_id = record["finding_id"]
            if finding_id in evidence_records:
                raise ExploitationPersistenceError(
                    "Stored validation report contains duplicate finding evidence."
                )
            evidence_data = dict(record["evidence"])
            evidence_data["outcome"] = ValidationOutcome(
                evidence_data["outcome"]
            )
            evidence_data["confidence_level"] = ConfidenceLevel(
                evidence_data["confidence_level"]
            )
            evidence_data["transactions"] = [
                ValidationTransaction.model_validate(transaction)
                for transaction in evidence_data["transactions"]
            ]
            evidence_records[finding_id] = ValidationEvidence.model_validate(
                evidence_data
            )
        model_data["evidence_records"] = evidence_records
        return sanitize_validation_report(
            ValidationReport.model_validate(model_data)
        )

    async def create(self, report: ValidationReport) -> ValidationReport:
        """Insert one report; retrying the same UUID for the same assessment is idempotent."""
        document = self._to_document(report)
        try:
            await self._collection.insert_one(document)
        except DuplicateKeyError as exc:
            try:
                existing = await self._collection.find_one(
                    {"_id": report.report_id}
                )
            except PyMongoError as read_exc:
                raise ExploitationPersistenceError(
                    "Failed to verify validation report identity."
                ) from read_exc
            if existing is not None:
                if existing.get("assessment_id") == report.assessment_id:
                    return self._from_document(existing)
                raise DuplicateValidationReportError(
                    f"Validation report UUID '{report.report_id}' already exists."
                ) from exc
            raise ExploitationPersistenceError(
                "Validation report identity conflicted during insertion."
            ) from exc
        except PyMongoError as exc:
            raise ExploitationPersistenceError(
                "Failed to persist validation report."
            ) from exc
        return self._from_document(document)

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> List[ValidationReport]:
        """Retrieve all validation attempts belonging to an assessment."""
        try:
            cursor = self._collection.find(
                {"assessment_id": assessment_id}
            ).sort("stored_order", ASCENDING)
            documents = await cursor.to_list(length=None)
        except PyMongoError as exc:
            raise ExploitationPersistenceError(
                "Failed to retrieve assessment validation reports."
            ) from exc
        return [self._from_document(document) for document in documents]

    async def get_latest_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> Optional[ValidationReport]:
        """Retrieve the most recently stored validation attempt."""
        reports = await self.get_by_assessment_id(assessment_id)
        return reports[-1] if reports else None

    async def store_recovery_report(self, report: ValidationReport) -> None:
        """Retain a failed report in process memory until MongoDB persistence succeeds."""
        if report.assessment_id in self._recovery_storage:
            raise RecoveryReportAlreadyExistsError(
                f"A recovery report is already pending for assessment '{report.assessment_id}'."
            )
        self._recovery_storage[report.assessment_id] = sanitize_validation_report(
            report
        )

    async def get_recovery_report(
        self, assessment_id: uuid.UUID
    ) -> Optional[ValidationReport]:
        """Retrieve the process-local report pending persistence."""
        return self._recovery_storage.get(assessment_id)

    async def clear_recovery_report(self, assessment_id: uuid.UUID) -> None:
        """Clear a pending report only after the persisted create operation succeeds."""
        self._recovery_storage.pop(assessment_id, None)

    async def recover_report(
        self, assessment_id: uuid.UUID
    ) -> Optional[ValidationReport]:
        """Persist a pending report before removing its recovery entry."""
        pending = await self.get_recovery_report(assessment_id)
        if pending is None:
            return None
        stored = await self.create(pending)
        await self.clear_recovery_report(assessment_id)
        return stored


class RecoveryReportAlreadyExistsError(ValueError):
    """Raised when an assessment already has a pending recovery report."""


class CorrelationRepository:
    """In-memory test fake storing one current record per finding pair."""

    def __init__(self) -> None:
        self._storage: Dict[
            tuple[uuid.UUID, uuid.UUID, uuid.UUID], CorrelationRecord
        ] = {}

    def create_or_update(
        self, correlation: CorrelationRecord
    ) -> tuple[CorrelationRecord, GenerationOutcomeKind]:
        safe = sanitize_correlation_record(correlation)
        key = (
            safe.assessment_id,
            safe.source_finding_id,
            safe.runtime_finding_id,
        )
        existing = self._storage.get(key)
        if existing is None:
            self._storage[key] = safe
            return safe, GenerationOutcomeKind.CREATED
        if (
            existing.plan_id is None
            or safe.plan_id is None
            or existing.plan_id != safe.plan_id
        ):
            return existing, GenerationOutcomeKind.PRESERVED_EXISTING

        updated_at = datetime.now(timezone.utc)
        if updated_at <= existing.updated_at:
            updated_at = existing.updated_at + timedelta(milliseconds=1)
        updated = safe.model_copy(
            update={
                "correlation_id": existing.correlation_id,
                "created_at": existing.created_at,
                "updated_at": updated_at,
            }
        )
        self._storage[key] = updated
        return updated, GenerationOutcomeKind.UPDATED

    def get_by_id(self, correlation_id: uuid.UUID) -> Optional[CorrelationRecord]:
        return next(
            (
                record
                for record in self._storage.values()
                if record.correlation_id == correlation_id
            ),
            None,
        )

    def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> List[CorrelationRecord]:
        return sorted(
            (
                record
                for record in self._storage.values()
                if record.assessment_id == assessment_id
            ),
            key=lambda record: (record.created_at, record.correlation_id),
        )

    def clear(self) -> None:
        self._storage.clear()


class MongoCorrelationRepository:
    """Async MongoDB storage with one provenance-preserving record per finding pair."""

    MAX_CORRELATION_BYTES = 12 * 1024 * 1024
    MAX_UPDATE_ATTEMPTS = 5

    def __init__(
        self,
        database: AsyncDatabase,
        finding_repository: Optional[MongoFindingRepository] = None,
    ) -> None:
        self._collection = database.get_collection(
            "correlations",
            codec_options=CodecOptions(
                uuid_representation=UuidRepresentation.STANDARD,
                tz_aware=True,
                tzinfo=timezone.utc,
            ),
        )
        self._finding_repository = (
            finding_repository or MongoFindingRepository(database)
        )

    @staticmethod
    def _utc_timestamp(value: datetime, field: str) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"Correlation {field} must be timezone-aware.")
        value_utc = value.astimezone(timezone.utc)
        return value_utc.replace(
            microsecond=(value_utc.microsecond // 1000) * 1000
        )

    @classmethod
    def _to_document(cls, correlation: CorrelationRecord) -> Dict[str, Any]:
        safe = sanitize_correlation_record(correlation)
        document = safe.model_dump(mode="python")
        document["_id"] = document.pop("correlation_id")
        document["confidence"] = safe.confidence.value
        document["evidence"] = [
            evidence.model_dump(mode="python") for evidence in safe.evidence
        ]
        document["created_at"] = cls._utc_timestamp(
            safe.created_at, "created_at"
        )
        document["updated_at"] = cls._utc_timestamp(
            safe.updated_at, "updated_at"
        )
        try:
            encoded = BSON.encode(
                document,
                codec_options=CodecOptions(
                    uuid_representation=UuidRepresentation.STANDARD
                ),
            )
        except (InvalidDocument, OverflowError, TypeError) as exc:
            raise CorrelationPersistenceError(
                "Correlation contains unsupported persistence data."
            ) from exc
        if len(encoded) > cls.MAX_CORRELATION_BYTES:
            raise CorrelationDocumentTooLargeError(
                "Sanitized correlation exceeds the supported storage size."
            )
        return document

    @staticmethod
    def _from_document(document: Dict[str, Any]) -> CorrelationRecord:
        model_data = dict(document)
        model_data["correlation_id"] = model_data.pop("_id")
        model_data.pop("_revision", None)
        model_data["confidence"] = CorrelationConfidence(
            model_data["confidence"]
        )
        evidence_adapter = TypeAdapter(CorrelationEvidence)
        model_data["evidence"] = [
            evidence_adapter.validate_python(item)
            for item in model_data["evidence"]
        ]
        return sanitize_correlation_record(
            CorrelationRecord.model_validate(model_data)
        )

    async def ensure_indexes(self) -> None:
        """Create exact pair-identity and assessment-ordering indexes safely."""
        try:
            await self._collection.create_index(
                [
                    ("assessment_id", ASCENDING),
                    ("source_finding_id", ASCENDING),
                    ("runtime_finding_id", ASCENDING),
                ],
                name="assessment_source_runtime_unique",
                unique=True,
            )
            await self._collection.create_index(
                [("assessment_id", ASCENDING), ("created_at", DESCENDING)],
                name="assessment_created_at",
            )
        except PyMongoError as exc:
            raise CorrelationIndexInitializationError(
                "Correlation indexes could not be initialized safely. Resolve "
                "existing pair-identity conflicts without deleting or modifying "
                "correlation documents."
            ) from exc

    @staticmethod
    def _pair_query(correlation: CorrelationRecord) -> Dict[str, Any]:
        return {
            "assessment_id": correlation.assessment_id,
            "source_finding_id": correlation.source_finding_id,
            "runtime_finding_id": correlation.runtime_finding_id,
        }

    async def _read_pair(
        self, correlation: CorrelationRecord
    ) -> Optional[Dict[str, Any]]:
        try:
            return await self._collection.find_one(
                self._pair_query(correlation)
            )
        except PyMongoError as exc:
            raise CorrelationPersistenceError(
                "Failed to verify correlation pair identity."
            ) from exc

    async def create_or_update(
        self, correlation: CorrelationRecord
    ) -> tuple[CorrelationRecord, GenerationOutcomeKind]:
        """Insert or update a pair atomically without rewriting plan provenance."""
        safe = sanitize_correlation_record(correlation)
        try:
            source_finding = await self._finding_repository.get_finding(
                safe.assessment_id, safe.source_finding_id
            )
            runtime_finding = await self._finding_repository.get_finding(
                safe.assessment_id, safe.runtime_finding_id
            )
        except FindingPersistenceError as exc:
            raise CorrelationPersistenceError(
                "Failed to verify correlation finding references."
            ) from exc
        if (
            source_finding is None
            or runtime_finding is None
            or source_finding.assessment_id != safe.assessment_id
            or runtime_finding.assessment_id != safe.assessment_id
            or source_finding.origin != "source"
            or runtime_finding.origin != "runtime"
        ):
            raise CorrelationFindingReferenceError(
                "Correlation requires existing source and runtime findings in the same assessment."
            )
        pair_query = self._pair_query(safe)
        document = self._to_document(safe)

        for _ in range(self.MAX_UPDATE_ATTEMPTS):
            existing_document = await self._read_pair(safe)
            if existing_document is not None:
                existing = self._from_document(existing_document)
                if (
                    existing.plan_id is None
                    or safe.plan_id is None
                    or existing.plan_id != safe.plan_id
                ):
                    return existing, GenerationOutcomeKind.PRESERVED_EXISTING

                revision = int(existing_document.get("_revision", 0))
                updated_at = datetime.now(timezone.utc)
                if updated_at <= existing.updated_at:
                    updated_at = existing.updated_at + timedelta(milliseconds=1)
                replacement = dict(document)
                replacement["_id"] = existing.correlation_id
                replacement["created_at"] = self._utc_timestamp(
                    existing.created_at, "created_at"
                )
                replacement["updated_at"] = self._utc_timestamp(
                    updated_at, "updated_at"
                )
                replacement["_revision"] = revision + 1
                fields_to_set = {
                    key: value
                    for key, value in replacement.items()
                    if key not in ("_id", "created_at", "_revision", "plan_id")
                }
                fields_to_set["updated_at"] = replacement["updated_at"]
                try:
                    updated_document = await self._collection.find_one_and_update(
                        {
                            **pair_query,
                            "_id": existing.correlation_id,
                            "plan_id": existing.plan_id,
                            "_revision": revision,
                        },
                        {
                            "$set": fields_to_set,
                            "$inc": {"_revision": 1},
                        },
                        return_document=ReturnDocument.AFTER,
                    )
                except PyMongoError as exc:
                    raise CorrelationPersistenceError(
                        "Failed to update correlation."
                    ) from exc
                if updated_document is not None:
                    return (
                        self._from_document(updated_document),
                        GenerationOutcomeKind.UPDATED,
                    )
                continue

            document["_revision"] = 0
            try:
                await self._collection.insert_one(document)
                return (
                    self._from_document(document),
                    GenerationOutcomeKind.CREATED,
                )
            except DuplicateKeyError:
                pair_after_race = await self._read_pair(safe)
                if pair_after_race is not None:
                    continue
                try:
                    id_collision = await self._collection.find_one(
                        {"_id": safe.correlation_id}
                    )
                except PyMongoError as exc:
                    raise CorrelationPersistenceError(
                        "Failed to verify correlation UUID after a duplicate-key error."
                    ) from exc
                if id_collision is not None:
                    raise CorrelationIdentityConflictError(
                        "Correlation UUID is already assigned to a different finding pair."
                    )
            except PyMongoError as exc:
                raise CorrelationPersistenceError(
                    "Failed to persist correlation."
                ) from exc

        raise CorrelationConcurrentUpdateError(
            "Concurrent correlation updates could not be resolved safely."
        )

    async def get_by_id(
        self, correlation_id: uuid.UUID
    ) -> Optional[CorrelationRecord]:
        try:
            document = await self._collection.find_one({"_id": correlation_id})
        except PyMongoError as exc:
            raise CorrelationPersistenceError(
                "Failed to retrieve correlation."
            ) from exc
        return self._from_document(document) if document is not None else None

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> List[CorrelationRecord]:
        try:
            cursor = self._collection.find(
                {"assessment_id": assessment_id}
            ).sort("created_at", DESCENDING)
            documents = await cursor.to_list(length=None)
        except PyMongoError as exc:
            raise CorrelationPersistenceError(
                "Failed to retrieve assessment correlations."
            ) from exc
        return [self._from_document(document) for document in documents]


# Default singleton instances
assessment_repository = AssessmentRepository()
finding_repository = FindingRepository()
plan_repository = PlanRepository()
reconnaissance_repository = ReconnaissanceRepository()
exploitation_repository = ExploitationRepository()


def get_assessment_repository(request: Request) -> MongoAssessmentRepository:
    """FastAPI dependency for the application-scoped Mongo assessment repository."""
    repository = getattr(request.app.state, "assessment_repository", None)
    if not isinstance(repository, MongoAssessmentRepository):
        raise AssessmentPersistenceError(
            "The application assessment repository is unavailable."
        )
    return repository


def get_finding_repository(request: Request) -> MongoFindingRepository:
    """FastAPI dependency for the application-scoped Mongo finding repository."""
    repository = getattr(request.app.state, "finding_repository", None)
    if not isinstance(repository, MongoFindingRepository):
        raise FindingPersistenceError(
            "The application finding repository is unavailable."
        )
    return repository


def get_plan_repository(request: Request) -> MongoPlanRepository:
    """FastAPI dependency for the application-scoped Mongo plan repository."""
    repository = getattr(request.app.state, "plan_repository", None)
    if not isinstance(repository, MongoPlanRepository):
        raise PlanPersistenceError(
            "The application plan repository is unavailable."
        )
    return repository


def get_reconnaissance_repository(
    request: Request,
) -> MongoReconnaissanceRepository:
    """FastAPI dependency for the application-scoped Mongo reconnaissance repository."""
    repository = getattr(request.app.state, "reconnaissance_repository", None)
    if not isinstance(repository, MongoReconnaissanceRepository):
        raise ReconnaissancePersistenceError(
            "The application reconnaissance repository is unavailable."
        )
    return repository


def get_exploitation_repository(
    request: Request,
) -> MongoExploitationRepository:
    """FastAPI dependency for the application-scoped Mongo exploitation repository."""
    repository = getattr(request.app.state, "exploitation_repository", None)
    if not isinstance(repository, MongoExploitationRepository):
        raise ExploitationPersistenceError(
            "The application exploitation repository is unavailable."
        )
    return repository


def get_vulnerability_analysis_repository(
    request: Request,
) -> MongoVulnerabilityAnalysisRepository:
    """FastAPI dependency for the application-scoped vulnerability report repository."""
    repository = getattr(
        request.app.state, "vulnerability_analysis_repository", None
    )
    if not isinstance(repository, MongoVulnerabilityAnalysisRepository):
        raise VulnerabilityAnalysisPersistenceError(
            "The application vulnerability analysis repository is unavailable."
        )
    return repository


def get_correlation_repository(request: Request) -> MongoCorrelationRepository:
    """FastAPI dependency for the application-scoped correlation repository."""
    repository = getattr(request.app.state, "correlation_repository", None)
    if not isinstance(repository, MongoCorrelationRepository):
        raise CorrelationPersistenceError(
            "The application correlation repository is unavailable."
        )
    return repository
