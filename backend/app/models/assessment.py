from datetime import datetime, timezone
from enum import Enum
import ipaddress
import urllib.parse
import uuid
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AssessmentStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


def is_loopback_host(host: Optional[str]) -> bool:
    if not host:
        return False
    normalized = host.lower().strip().strip("[]")
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def is_loopback_url(target_url: Optional[str]) -> bool:
    if not target_url:
        return False
    try:
        return is_loopback_host(urllib.parse.urlsplit(target_url).hostname)
    except ValueError:
        return False


class AssessmentCreate(BaseModel):
    source_path: str = Field(
        ...,
        description="Absolute or relative path to the local source code directory.",
        examples=["/path/to/project"],
    )
    target_url: Optional[str] = Field(
        default=None,
        description="Optional target URL for active/dynamic testing.",
        examples=["https://app.example.com"],
    )
    authorization_confirmed: bool = Field(
        default=False,
        description="Explicit confirmation of authorization for active security testing against target_url.",
    )

    model_config = ConfigDict(extra="forbid")


class AssessmentRecord(BaseModel):
    assessment_id: uuid.UUID = Field(
        default_factory=uuid.uuid4,
        description="Unique identifier for the assessment.",
    )
    source_path: str = Field(
        ...,
        description="Resolved path to the source directory.",
    )
    target_url: Optional[str] = Field(
        default=None,
        description="Target URL for active security testing, if provided.",
    )
    authorization_confirmed: bool = Field(
        ...,
        description="Whether authorization for active testing was confirmed.",
    )
    local_target_authorized: bool = Field(
        default=False,
        description=(
            "Whether explicit authorization applies to this exact localhost target."
        ),
    )
    status: AssessmentStatus = Field(
        default=AssessmentStatus.PENDING,
        description="Current lifecycle status of the assessment.",
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of when the assessment was created.",
    )

    model_config = ConfigDict(from_attributes=True)

    @model_validator(mode="after")
    def bind_local_authorization_to_target(self) -> "AssessmentRecord":
        self.local_target_authorized = bool(
            self.authorization_confirmed
            and is_loopback_url(self.target_url)
        )
        return self
