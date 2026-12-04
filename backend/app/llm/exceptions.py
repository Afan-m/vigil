"""LLM-specific exception hierarchy for the Vigil advisory module.

Each exception maps to a specific HTTP status code, allowing the API layer
to surface meaningful errors without leaking upstream response bodies or
sensitive credential information.
"""


class LLMError(Exception):
    """Base class for all LLM advisory errors."""


class LLMNotConfiguredError(LLMError):
    """Raised when no LLM provider API key has been configured.

    Maps to HTTP 503 — the advisory service is not available.
    """


class LLMAuthenticationError(LLMError):
    """Raised when the upstream provider rejects the API key (HTTP 401).

    Maps to HTTP 502 — the upstream service refused authentication.
    The original API key is never included in this exception message.
    """


class LLMRateLimitError(LLMError):
    """Raised when the upstream provider returns HTTP 429.

    Maps to HTTP 429 — the caller should back off and retry.
    """


class LLMTimeoutError(LLMError):
    """Raised when the upstream request exceeds the configured timeout.

    Maps to HTTP 504.
    """


class LLMUpstreamError(LLMError):
    """Raised when the upstream provider returns an unexpected 5xx error.

    Maps to HTTP 502. The detail message is a sanitized summary —
    the raw upstream response body is never forwarded.
    """


class LLMResponseParseError(LLMError):
    """Raised when the upstream response cannot be validated against
    the expected LLMAdvisoryResponse schema.

    Maps to HTTP 502. The raw response body is never forwarded.
    """
