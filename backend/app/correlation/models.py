"""Typed models for evidence-based source-to-runtime correlations."""

from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Literal, Optional, Union
import uuid

from pydantic import BaseModel, ConfigDict, Field, model_validator


CORRELATION_NAMESPACE = uuid.UUID("61e99bb3-6dd1-4ad0-9d76-5c347f9c542b")


class CorrelationConfidence(str, Enum):
    MEDIUM = "medium"
    HIGH = "high"


class ProvenanceStatus(str, Enum):
    CURRENT = "current"
    STALE = "stale"
    UNKNOWN = "unknown"


class GenerationOutcomeKind(str, Enum):
    CREATED = "created"
    UPDATED = "updated"
    PRESERVED_EXISTING = "preserved_existing"


class RouteMappingEvidence(BaseModel):
    kind: Literal["route_mapping"] = "route_mapping"
    source_snapshot_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    framework: Literal["fastapi", "flask"]
    parser_version: str = Field(min_length=1, max_length=64)
    source_path: str = Field(min_length=1, max_length=512)
    handler_name: str = Field(min_length=1, max_length=256)
    handler_start_line: int = Field(ge=1)
    handler_end_line: int = Field(ge=1)
    method: str = Field(min_length=1, max_length=16)
    route_template: str = Field(min_length=1, max_length=2048)

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def validate_route_span(self) -> "RouteMappingEvidence":
        if self.handler_end_line < self.handler_start_line:
            raise ValueError("handler_end_line cannot precede handler_start_line.")
        if not self.route_template.startswith("/") or "?" in self.route_template:
            raise ValueError("route_template must be a path without a query string.")
        if self.method != self.method.upper():
            raise ValueError("method must be uppercase.")
        return self


class SourceHandlerEvidence(BaseModel):
    kind: Literal["source_handler"] = "source_handler"
    finding_id: uuid.UUID
    source_path: str = Field(min_length=1, max_length=512)
    finding_line_start: int = Field(ge=1)
    finding_line_end: int = Field(ge=1)
    relationship: Literal["handler_span", "call_path"]
    call_path: list[str] = Field(default_factory=list, max_length=32)

    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="after")
    def validate_source_span(self) -> "SourceHandlerEvidence":
        if self.finding_line_end < self.finding_line_start:
            raise ValueError("finding_line_end cannot precede finding_line_start.")
        if self.relationship == "handler_span" and self.call_path:
            raise ValueError("handler_span evidence cannot contain a call_path.")
        if self.relationship == "call_path" and not self.call_path:
            raise ValueError("call_path evidence must contain a proven call path.")
        return self


class RuntimeEndpointEvidence(BaseModel):
    kind: Literal["runtime_endpoint"] = "runtime_endpoint"
    finding_id: uuid.UUID
    reconnaissance_report_id: uuid.UUID
    endpoint_url: str = Field(min_length=1, max_length=2048)
    observed_origin: str = Field(min_length=1, max_length=512)
    method: str = Field(min_length=1, max_length=16)
    status_code: Optional[int] = Field(default=None, ge=100, le=599)

    model_config = ConfigDict(extra="forbid")


class DataflowEvidence(BaseModel):
    kind: Literal["dataflow"] = "dataflow"
    source_path: str = Field(min_length=1, max_length=512)
    source_line: int = Field(ge=1)
    sink_line: int = Field(ge=1)
    trace_id: str = Field(min_length=1, max_length=256)

    model_config = ConfigDict(extra="forbid")


class ValidationEvidenceReference(BaseModel):
    kind: Literal["validation"] = "validation"
    validation_report_id: uuid.UUID
    finding_id: uuid.UUID
    outcome: Literal["validated"] = "validated"
    method: str = Field(min_length=1, max_length=16)
    endpoint_url: str = Field(min_length=1, max_length=2048)
    response_status: Optional[int] = Field(default=None, ge=100, le=599)

    model_config = ConfigDict(extra="forbid")


CorrelationEvidence = Annotated[
    Union[
        RouteMappingEvidence,
        SourceHandlerEvidence,
        RuntimeEndpointEvidence,
        DataflowEvidence,
        ValidationEvidenceReference,
    ],
    Field(discriminator="kind"),
]


class CorrelationRecord(BaseModel):
    correlation_id: uuid.UUID
    assessment_id: uuid.UUID
    source_finding_id: uuid.UUID
    runtime_finding_id: uuid.UUID
    correlation_type: str = Field(min_length=1, max_length=128)
    confidence: CorrelationConfidence
    rationale: str = Field(min_length=1, max_length=2048)
    evidence: list[CorrelationEvidence] = Field(min_length=1, max_length=100)
    plan_id: Optional[uuid.UUID] = None
    analysis_report_id: Optional[uuid.UUID] = None
    reconnaissance_report_id: Optional[uuid.UUID] = None
    algorithm_id: Optional[str] = Field(default=None, max_length=128)
    algorithm_version: Optional[str] = Field(default=None, max_length=64)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    @model_validator(mode="after")
    def validate_identity_and_evidence(self) -> "CorrelationRecord":
        if self.source_finding_id == self.runtime_finding_id:
            raise ValueError("Source and runtime finding IDs must be different.")
        if self.correlation_id != correlation_id_for_pair(
            self.assessment_id,
            self.source_finding_id,
            self.runtime_finding_id,
        ):
            raise ValueError("correlation_id does not match the stable pair identity.")
        if any(
            timestamp.tzinfo is None or timestamp.utcoffset() is None
            for timestamp in (self.created_at, self.updated_at)
        ):
            raise ValueError("Correlation timestamps must be timezone-aware.")
        if self.updated_at < self.created_at:
            raise ValueError("updated_at cannot precede created_at.")
        if any(
            evidence.finding_id != self.source_finding_id
            for evidence in self.evidence
            if isinstance(evidence, SourceHandlerEvidence)
        ):
            raise ValueError(
                "Source handler evidence must reference the source finding."
            )
        if any(
            evidence.finding_id != self.runtime_finding_id
            for evidence in self.evidence
            if isinstance(
                evidence, (RuntimeEndpointEvidence, ValidationEvidenceReference)
            )
        ):
            raise ValueError(
                "Runtime evidence must reference the runtime finding."
            )
        if (
            self.confidence == CorrelationConfidence.HIGH
            and not any(
                evidence.kind in ("dataflow", "validation")
                for evidence in self.evidence
            )
        ):
            raise ValueError(
                "High confidence requires dataflow or validation evidence."
            )
        return self


class CorrelationView(BaseModel):
    correlation: CorrelationRecord
    provenance_status: ProvenanceStatus
    current_plan_id: Optional[uuid.UUID] = None

    model_config = ConfigDict(from_attributes=True)


class CorrelationGenerationOutcome(BaseModel):
    outcome: GenerationOutcomeKind
    correlation: CorrelationView

    model_config = ConfigDict(from_attributes=True)


class CorrelationGenerationResult(BaseModel):
    assessment_id: uuid.UUID
    current_plan_id: uuid.UUID
    outcomes: list[CorrelationGenerationOutcome] = Field(default_factory=list)
    mapping_warnings: list[str] = Field(default_factory=list, max_length=100)

    model_config = ConfigDict(from_attributes=True)


def correlation_id_for_pair(
    assessment_id: uuid.UUID,
    source_finding_id: uuid.UUID,
    runtime_finding_id: uuid.UUID,
) -> uuid.UUID:
    identity = ":".join(
        (
            str(assessment_id),
            str(source_finding_id),
            str(runtime_finding_id),
        )
    )
    return uuid.uuid5(CORRELATION_NAMESPACE, identity)


def provenance_status_for(
    stored_plan_id: Optional[uuid.UUID],
    current_plan_id: Optional[uuid.UUID],
) -> ProvenanceStatus:
    if stored_plan_id is None or current_plan_id is None:
        return ProvenanceStatus.UNKNOWN
    if stored_plan_id == current_plan_id:
        return ProvenanceStatus.CURRENT
    return ProvenanceStatus.STALE
