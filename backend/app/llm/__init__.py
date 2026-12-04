"""LLM Code Understanding module for Vigil.

Provides AI-assisted advisory analysis on security findings surfaced by
automated scanners (such as Semgrep and pip-audit).

Architectural guarantees:
- Advisory only: never modifies finding records, never changes validation_status.
- Read-only: never reads, creates, modifies, or deletes source files.
- Scanner-independent: never triggers or executes scanners.
- Privacy-preserving: secrets and paths are sanitized before transmission.
- Provider-abstracted: OpenAI-compatible OpenRouter provider implemented first;
  additional providers plug in via the LLMProvider base class.
"""

from app.llm.exceptions import (
    LLMAuthenticationError,
    LLMError,
    LLMNotConfiguredError,
    LLMRateLimitError,
    LLMResponseParseError,
    LLMTimeoutError,
    LLMUpstreamError,
)
from app.llm.provider import LLMProvider, get_llm_provider, require_llm_provider
from app.llm.redaction import redact, sanitize_field
from app.llm.schemas import LLMAdvisoryRequest, LLMAdvisoryResponse

__all__ = [
    "LLMAuthenticationError",
    "LLMError",
    "LLMNotConfiguredError",
    "LLMProvider",
    "LLMRateLimitError",
    "LLMResponseParseError",
    "LLMTimeoutError",
    "LLMUpstreamError",
    "LLMAdvisoryRequest",
    "LLMAdvisoryResponse",
    "get_llm_provider",
    "require_llm_provider",
    "redact",
    "sanitize_field",
]
