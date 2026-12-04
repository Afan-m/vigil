"""Abstract LLM provider interface for the Vigil advisory module.

The rest of the application depends only on this interface.
Concrete providers (OpenRouter, etc.) implement LLMProvider and are
resolved through the get_llm_provider() dependency factory.

Design constraints:
- The API layer never imports a concrete provider class directly.
- Providers are always resolved through get_llm_provider().
- If no API key is configured, get_llm_provider() returns None and
  the advisory endpoint returns HTTP 503.
"""

from abc import ABC, abstractmethod
from typing import Optional

from fastapi import HTTPException, status

from app.core.config import settings
from app.llm.schemas import LLMAdvisoryRequest, LLMAdvisoryResponse


class LLMProvider(ABC):
    """Abstract base class for all LLM advisory providers."""

    @abstractmethod
    async def get_advisory(self, request: LLMAdvisoryRequest, *, finding_id, finding_record) -> LLMAdvisoryResponse:
        """Generate an advisory for the given finding.

        Parameters
        ----------
        request:
            The operator-submitted advisory request (snippet, consent flag).
        finding_id:
            UUID of the finding being analysed.
        finding_record:
            The FindingRecord instance containing scanner-produced metadata.

        Returns
        -------
        LLMAdvisoryResponse
            Structured advisory. Never modifies finding_record.
        """

    @abstractmethod
    async def health_check(self) -> bool:
        """Return True if the provider endpoint is reachable and authenticated."""


def get_llm_provider() -> Optional[LLMProvider]:
    """FastAPI dependency factory.

    Returns the configured LLM provider if an API key is present,
    or None if the LLM module is not configured.
    """
    from app.llm.openrouter import OpenRouterProvider  # local import avoids circular deps

    if not settings.openrouter_api_key:
        return None
    return OpenRouterProvider()


def require_llm_provider() -> LLMProvider:
    """FastAPI dependency that raises HTTP 503 when no provider is configured.

    Use Depends(require_llm_provider) on endpoints that need an active provider.
    """
    provider = get_llm_provider()
    if provider is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "LLM provider is not configured. "
                "Set the VIGIL_OPENROUTER_API_KEY environment variable to enable advisory analysis."
            ),
        )
    return provider

