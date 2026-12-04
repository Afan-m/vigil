from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field


class FindingSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingRecord(BaseModel):
    finding_id: uuid.UUID = Field(
        default_factory=uuid.uuid4,
        description="Unique identifier for the finding.",
    )
    assessment_id: uuid.UUID = Field(
        ...,
        description="ID of the assessment this finding belongs to.",
    )
    tool: str = Field(
        default="semgrep",
        description="Security analysis tool that surfaced the finding (e.g. semgrep, pip-audit).",
    )
    rule_id: Optional[str] = Field(
        default=None,
        description="Identifier of the rule or advisory that triggered.",
    )
    title: str = Field(
        ...,
        description="Short title or summary of the finding.",
    )
    message: str = Field(
        ...,
        description="Detailed description or message from the scanner.",
    )
    severity: Optional[str] = Field(
        default="unknown",
        description="Assessed severity level (e.g. low, medium, high, critical).",
    )
    file_path: Optional[str] = Field(
        default=None,
        description="Path of the file or dependency manifest containing the finding.",
    )
    line_start: Optional[int] = Field(
        default=None,
        description="Starting line number of the code segment, if applicable.",
    )
    line_end: Optional[int] = Field(
        default=None,
        description="Ending line number of the code segment, if applicable.",
    )
    confidence: Optional[str] = Field(
        default=None,
        description="Scanner confidence score or level, if available.",
    )
    origin: str = Field(
        default="source",
        description="Origin of the finding (e.g. source, dependency, active).",
    )
    validation_status: str = Field(
        default="suspected",
        description="Validation status (e.g. suspected, confirmed, false_positive).",
    )

    # Dependency vulnerability fields (e.g. from pip-audit)
    package_name: Optional[str] = Field(
        default=None,
        description="Name of the vulnerable third-party package.",
    )
    installed_version: Optional[str] = Field(
        default=None,
        description="Declared or installed version of the vulnerable package.",
    )
    fixed_version: Optional[str] = Field(
        default=None,
        description="Fixed version(s) of the package, if remediated.",
    )
    vulnerability_id: Optional[str] = Field(
        default=None,
        description="CVE, GHSA, or advisory identifier.",
    )
    description: Optional[str] = Field(
        default=None,
        description="Full advisory description of the vulnerability.",
    )

    runtime_metadata: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Structured runtime observation evidence, next steps, and affected endpoint details.",
    )

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of when the finding was recorded.",
    )

    model_config = ConfigDict(from_attributes=True)
