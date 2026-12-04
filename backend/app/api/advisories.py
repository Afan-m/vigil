from typing import Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import settings
from app.core.repository import (
    MongoAssessmentRepository,
    MongoFindingRepository,
    get_assessment_repository,
    get_finding_repository,
)
from app.llm.exceptions import (
    LLMAuthenticationError,
    LLMError,
    LLMNotConfiguredError,
    LLMRateLimitError,
    LLMResponseParseError,
    LLMTimeoutError,
    LLMUpstreamError,
)
from app.llm.provider import LLMProvider, require_llm_provider
from app.llm.schemas import LLMAdvisoryRequest, LLMAdvisoryResponse

router = APIRouter(prefix="/assessments", tags=["advisories"])


@router.post(
    "/{assessment_id}/findings/{finding_id}/advisory",
    response_model=LLMAdvisoryResponse,
    status_code=status.HTTP_200_OK,
    summary="Generate AI-assisted advisory guidance for a security finding",
)
async def generate_finding_advisory(
    assessment_id: uuid.UUID,
    finding_id: uuid.UUID,
    payload: LLMAdvisoryRequest,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    finding_repo: MongoFindingRepository = Depends(get_finding_repository),
    provider: LLMProvider = Depends(require_llm_provider),
) -> LLMAdvisoryResponse:
    """Generate advisory analysis for a specific finding using the configured LLM.

    Safety & Privacy Guarantees:
    - Explicit Operator Consent: The operator must set consent_to_transmit=true,
      acknowledging that finding metadata and any supplied snippet will be
      transmitted to the configured external LLM provider (OpenRouter).
    - Optional Snippet: Only the explicitly provided snippet is transmitted.
      Vigil never automatically reads or uploads source files.
    - Snippet Size Limit: Snippet must not exceed the configured character limit
      (default 4,000 chars); larger snippets are rejected with HTTP 422.
    - Redaction: Credentials, private keys, connection strings, and tokens
      are redacted from both metadata and snippet before external transmission.
    - Prompt Injection Resistance: Snippets and metadata are treated as untrusted
      data wrapped in explicit delimiters with instructions to ignore embedded directives.
    - Advisory Only: This endpoint never alters the finding record or its
      validation_status (it remains 'suspected' or whatever was set by scanners).
    - No File System Access: This module performs zero file read or write operations.
    """
    # 1. Verify assessment exists
    assessment = await assessment_repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )

    # 2. Verify finding exists under this assessment
    finding = await finding_repo.get_finding(assessment_id, finding_id)
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding with ID '{finding_id}' was not found for assessment '{assessment_id}'.",
        )

    # 3. Check snippet length against runtime settings
    if payload.snippet and len(payload.snippet) > settings.llm_max_snippet_chars:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=(
                f"Source snippet exceeds maximum permitted length of "
                f"{settings.llm_max_snippet_chars} characters (received {len(payload.snippet)})."
            ),
        )

    # 4. Request advisory from provider with safe error translation
    try:
        advisory = await provider.get_advisory(
            payload,
            finding_id=finding_id,
            finding_record=finding,
        )
        return advisory
    except LLMNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except LLMAuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc
    except LLMRateLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc
    except LLMTimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(exc),
        ) from exc
    except (LLMUpstreamError, LLMResponseParseError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc
    except LLMError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during LLM advisory analysis.",
        ) from exc
