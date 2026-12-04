"""Versioned consolidated assessment report models."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field

from app.models.assessment import AssessmentStatus


class ReportVerdict(str, Enum):
    NO_ISSUES_FOUND = "no_issues_found"
    AT_RISK = "at_risk"
    INCONCLUSIVE = "inconclusive"


class CoverageStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNKNOWN = "unknown"
    FAILED = "failed"
    SKIPPED = "skipped"
    NOT_ASSESSED = "not_assessed"


class AssessmentReportAssessment(BaseModel):
    assessment_id: uuid.UUID
    status: AssessmentStatus
    created_at: datetime
    target_url: Optional[str] = None
    authorization_confirmed: bool
    local_target_authorized: bool = False

    model_config = ConfigDict(from_attributes=True)


class ReportCoverage(BaseModel):
    phase: str
    status: CoverageStatus
    detail: str
    record_id: Optional[uuid.UUID] = None
    completed_at: Optional[datetime] = None


class ReportFinding(BaseModel):
    finding_id: uuid.UUID
    origin: str
    tool: str
    title: str
    message: str
    severity: Optional[str] = None
    confidence: Optional[str] = None
    validation_status: str
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    package_name: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    vulnerability_id: Optional[str] = None
    description: Optional[str] = None
    runtime_metadata: Optional[Dict[str, Any]] = None
    created_at: datetime


class ReportCounts(BaseModel):
    total_findings: int = Field(ge=0)
    validated: int = Field(ge=0)
    suspected: int = Field(ge=0)
    rejected: int = Field(ge=0)
    inconclusive: int = Field(ge=0)
    other_status: int = Field(ge=0)
    by_severity: Dict[str, int] = Field(default_factory=dict)


class ConsolidatedAssessmentReport(BaseModel):
    report_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    schema_version: Literal["1.0"] = "1.0"
    assessment_id: uuid.UUID
    generated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    snapshot_started_at: datetime
    snapshot_consistency: Literal["best_effort_non_transactional"] = (
        "best_effort_non_transactional"
    )
    verdict: ReportVerdict
    verdict_rationale: str
    assessment: AssessmentReportAssessment
    coverage: List[ReportCoverage]
    counts: ReportCounts
    findings: List[ReportFinding] = Field(default_factory=list)
    source_records: Dict[str, Any] = Field(default_factory=dict)
    limitations: List[str] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)

