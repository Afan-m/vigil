"""Pydantic schemas and models for the Vigil Reconnaissance Engine.

Defines neutral observations, discovered endpoints, and reports produced
by the Reconnaissance Agent.

Architectural guarantees:
- All models represent observational evidence, not confirmed vulnerabilities.
- Observations never modify FindingRecord objects or their validation_status.
- Full traceability to assessment_id and plan_id.
"""

from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field


class HeaderStatus(str, Enum):
    """Status of an audited HTTP security header."""
    PRESENT = "present"
    MISSING = "missing"
    MISCONFIGURED = "misconfigured"


class ReconnaissanceCompletionStatus(str, Enum):
    COMPLETED = "completed"
    PARTIAL = "partial"


class ReconnaissanceTerminationReason(str, Enum):
    REQUEST_BUDGET_EXHAUSTED = "request_budget_exhausted"
    DEADLINE_EXCEEDED = "deadline_exceeded"


class SecurityHeaderObservation(BaseModel):
    """Observation of an HTTP response security header."""
    header_name: str = Field(..., description="Canonical name of the security header.")
    status: HeaderStatus = Field(..., description="Whether the header is present, missing, or misconfigured.")
    value: Optional[str] = Field(default=None, description="Header value if present.")
    recommendation: Optional[str] = Field(default=None, description="Standard security best-practice guidance.")


class TechnologyObservation(BaseModel):
    """Passive observation of a detected web technology, server, or framework."""
    name: str = Field(..., description="Name of the detected technology (e.g. Apache, Nginx, Django).")
    category: str = Field(..., description="Category (e.g. server, framework, cookie, header).")
    confidence: str = Field(default="medium", description="Confidence level: high, medium, low.")
    evidence: str = Field(..., description="Exact header or response marker that triggered detection.")


class DiscoveredEndpoint(BaseModel):
    """A unique URL endpoint discovered and audited within the authorized scope."""
    url: str = Field(..., description="Canonical URL of the discovered endpoint.")
    method: str = Field(default="GET", description="HTTP method used (GET or HEAD).")
    status_code: Optional[int] = Field(default=None, description="HTTP status code received.")
    content_type: Optional[str] = Field(default=None, description="MIME content type from response header.")
    response_time_ms: Optional[float] = Field(default=None, description="Response latency in milliseconds.")
    crawl_depth: int = Field(default=0, description="Link depth from the seed URL where this was discovered.")
    discovered_via: Optional[str] = Field(default=None, description="Parent URL from which this link was discovered.")
    response_size_bytes: int = Field(default=0, description="Total response size received in bytes.")


class ReconnaissanceRequest(BaseModel):
    """Optional parameters when triggering a reconnaissance scan."""
    max_depth: Optional[int] = Field(
        default=None,
        ge=1,
        le=10,
        description="Override for maximum crawl depth (must not exceed plan limits).",
    )
    rate_limit: Optional[int] = Field(
        default=None,
        ge=1,
        le=20,
        description="Override for request rate limit (must not exceed plan limits).",
    )
    max_requests: Optional[int] = Field(
        default=None,
        ge=1,
        description="Optional request budget; cannot exceed Vigil's hard maximum.",
    )
    max_duration_seconds: Optional[int] = Field(
        default=None,
        ge=1,
        description="Optional deadline; cannot exceed Vigil's hard maximum.",
    )


class ReconnaissanceReport(BaseModel):
    """Structured reconnaissance report, which may represent partial coverage."""
    report_id: uuid.UUID = Field(
        default_factory=uuid.uuid4,
        description="Unique identifier for the reconnaissance report.",
    )
    assessment_id: uuid.UUID = Field(
        ...,
        description="ID of the assessment this reconnaissance belongs to.",
    )
    plan_id: uuid.UUID = Field(
        ...,
        description="ID of the AssessmentPlanRecord that governed this run.",
    )
    target_origin: str = Field(
        ...,
        description="Canonical target origin (scheme://host:port).",
    )
    total_requests_made: int = Field(
        default=0,
        description="Total number of HTTP requests issued.",
    )
    elapsed_seconds: float = Field(
        default=0.0,
        ge=0.0,
        description="Elapsed monotonic time for the reconnaissance run.",
    )
    completion_status: ReconnaissanceCompletionStatus = Field(
        default=ReconnaissanceCompletionStatus.COMPLETED,
        description="Whether reconnaissance completed or stopped with partial coverage.",
    )
    termination_reason: Optional[ReconnaissanceTerminationReason] = Field(
        default=None,
        description="Resource limit that caused partial completion, if any.",
    )
    endpoints_discovered: List[DiscoveredEndpoint] = Field(
        default_factory=list,
        description="All within-scope endpoints discovered and fetched.",
    )
    security_headers: List[SecurityHeaderObservation] = Field(
        default_factory=list,
        description="Aggregated security header observations.",
    )
    technologies_detected: List[TechnologyObservation] = Field(
        default_factory=list,
        description="Aggregated passive technology observations.",
    )
    out_of_scope_redirects_blocked: List[str] = Field(
        default_factory=list,
        description="External or out-of-scope redirect URLs blocked by scope enforcement.",
    )
    inaccessible_endpoints: List[str] = Field(
        default_factory=list,
        description="Endpoints that returned 4xx/5xx or timed out (recorded as observations, not findings).",
    )
    errors_encountered: List[str] = Field(
        default_factory=list,
        description="Non-fatal operational errors encountered during reconnaissance.",
    )
    started_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC start timestamp.",
    )
    completed_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC completion timestamp.",
    )

    model_config = ConfigDict(from_attributes=True)
