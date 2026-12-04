"""Pydantic schemas for the Vigil LLM advisory module.

LLMAdvisoryRequest  — input from the operator (finding ID + optional snippet).
LLMAdvisoryResponse — structured advisory returned to the operator.

Design constraints:
- LLMAdvisoryResponse intentionally has NO validation_status field.
  An advisory is advisory only; it must never imply vulnerability confirmation.
- The 'limitations' field is required and always populated, making the
  non-authoritative nature of the response explicit to every caller.
"""

from datetime import datetime, timezone
from typing import List, Optional
import uuid

from pydantic import BaseModel, Field, field_validator

from app.core.config import settings


class LLMAdvisoryRequest(BaseModel):
    """Request body for POST /api/assessments/{id}/findings/{fid}/advisory.

    The operator must explicitly provide this request, acknowledging that
    finding metadata and any supplied snippet will be transmitted to an
    external LLM provider. Vigil never automatically submits source content.
    """

    snippet: Optional[str] = Field(
        default=None,
        description=(
            "Optional source code snippet explicitly selected by the operator. "
            "By submitting this request the operator acknowledges that this "
            "content, together with relevant finding metadata, will be "
            "transmitted to the configured external LLM provider (e.g. "
            "OpenRouter). Never submit content you are not authorised to share."
        ),
    )

    consent_to_transmit: bool = Field(
        ...,
        description=(
            "Must be explicitly set to true. Confirms that the operator "
            "consents to transmitting finding metadata and any supplied snippet "
            "to the external LLM provider for analysis. Requests without this "
            "flag set to true are rejected."
        ),
    )

    @field_validator("snippet")
    @classmethod
    def snippet_length_check(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and len(value) > settings.llm_max_snippet_chars:
            raise ValueError(
                f"Source snippet exceeds maximum permitted length of {settings.llm_max_snippet_chars} characters (received {len(value)})."
            )
        return value

    @field_validator("consent_to_transmit")
    @classmethod
    def consent_must_be_true(cls, value: bool) -> bool:
        if not value:
            raise ValueError(
                "consent_to_transmit must be explicitly set to true. "
                "By setting this flag you acknowledge that finding metadata "
                "and any supplied snippet will be transmitted to the external "
                "LLM provider."
            )
        return value


class LLMAdvisoryResponse(BaseModel):
    """Structured advisory response from the LLM provider.

    This response is advisory only. It must never be interpreted as
    authoritative vulnerability confirmation. FindingRecord.validation_status
    is never modified as a result of this response.
    """

    finding_id: uuid.UUID = Field(
        description="UUID of the finding this advisory was generated for."
    )
    explanation: str = Field(
        description="Plain-language explanation of the security issue."
    )
    security_implications: str = Field(
        description="Description of potential security consequences if the issue is not addressed."
    )
    root_cause: str = Field(
        description="Likely code-level or design root cause of the issue."
    )
    remediation_steps: List[str] = Field(
        description="Ordered, actionable steps an operator can take to remediate the issue."
    )
    uncertainty: str = Field(
        description=(
            "Explicit statement of what the model cannot determine from the "
            "provided snippet and metadata alone."
        )
    )
    limitations: str = Field(
        description=(
            "Mandatory disclaimer that this is LLM-generated advisory guidance "
            "only, not an authoritative security assessment. Vigil does not "
            "confirm vulnerabilities through LLM analysis."
        )
    )
    model_used: str = Field(
        description="OpenRouter model identifier used to generate this advisory."
    )
    tokens_used: Optional[int] = Field(
        default=None,
        description="Total token usage reported by the upstream API, if available.",
    )
    generated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when this advisory was generated.",
    )
