"""Persisted assessment workflow execution state."""

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field


class ExecutionStatus(str, Enum):
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    INTERRUPTED = "interrupted"


class ExecutionStageStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PARTIAL = "partial"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    NOT_ASSESSED = "not_assessed"


class ExecutionStageResult(BaseModel):
    status: ExecutionStageStatus = ExecutionStageStatus.PENDING
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    detail: Optional[str] = None
    result_id: Optional[uuid.UUID] = None
    attempts: int = 0
    errors: list[str] = Field(default_factory=list)


class AssessmentExecutionRecord(BaseModel):
    assessment_id: uuid.UUID
    status: ExecutionStatus = ExecutionStatus.RUNNING
    run_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    owner_token: uuid.UUID = Field(default_factory=uuid.uuid4)
    fencing_generation: int = Field(default=1, ge=1)
    started_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    completed_at: Optional[datetime] = None
    interrupted_at: Optional[datetime] = None
    lease_expires_at: Optional[datetime] = None
    recovery_count: int = 0
    recovery_decision: Optional[str] = None
    stages: Dict[str, ExecutionStageResult] = Field(default_factory=dict)

    model_config = ConfigDict(from_attributes=True)
