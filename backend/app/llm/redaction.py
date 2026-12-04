"""Secret redaction utilities for the Vigil LLM advisory module.

Applies best-effort pattern-based redaction to source snippets and finding
metadata before any content is transmitted to an external LLM provider.

Design constraints:
- Pure function: no I/O, no side effects, fully deterministic.
- Best-effort only: does not guarantee detection of all secrets.
- Operators are responsible for reviewing snippets before submission.
- Hex-string redaction is opt-in and disabled by default.
"""

import re
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# ---------------------------------------------------------------------------
# Compiled patterns — always applied
# ---------------------------------------------------------------------------

# OpenAI-style tokens: sk-... / pk-... / sk-proj-...  (≥20 non-space chars)
_OPENAI_TOKEN = re.compile(r"\b(sk|pk)[-_][A-Za-z0-9_\-]{16,}\b")

# AWS access key IDs: AKIA followed by exactly 16 uppercase alphanumeric chars
_AWS_ACCESS_KEY = re.compile(r"\bAKIA[A-Z0-9]{16}\b")

# PEM private/certificate key blocks
_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z ]+-----[\s\S]+?-----END [A-Z ]+-----",
    re.MULTILINE,
)

# Inline password assignments: password = "..." or password="something"
# Covers single-quoted, double-quoted, and bare (no quotes) values
_PASSWORD_ASSIGN = re.compile(
    r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\"]{4,}['\"]?",
)

# Inline token / secret / api_key assignments
_TOKEN_ASSIGN = re.compile(
    r"(?i)(token|secret|api_key|apikey|access_key|auth_key)\s*[:=]\s*"
    r"['\"]?[^\s'\"]{4,}['\"]?",
)
_SESSION_ASSIGN = re.compile(
    r"(?i)\b(session(?:_?id)?|jsessionid|phpsessid|csrf(?:_?token)?|nonce)"
    r"(\s*[:=]\s*)['\"]?[^\s'\"&,;]+"
)
_COOKIE_HEADER = re.compile(
    r"(?i)\b(set-cookie|cookie)\s*[:=]\s*([^\r\n]*)"
)
_AUTH_HEADER = re.compile(
    r"(?i)\b(authorization|proxy-authorization|x-api-key|x-auth-token)\s*[:=]\s*"
    r"(?:bearer\s+|basic\s+)?[^\s,;\"'}]+"
)

# Connection strings with embedded credentials
_CONNECTION_STRING = re.compile(
    r"(?i)(postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)"
    r"://[^:@\s]+:[^@\s]+@",
)

# GitHub personal access tokens: ghp_... / gho_... / ghs_... (≥36 chars)
_GITHUB_TOKEN = re.compile(r"\bgh[posrtu]_[A-Za-z0-9]{36,}\b")

# Google API keys: AIza followed by 30-40 alphanumeric/hyphen/underscore chars
_GOOGLE_API_KEY = re.compile(r"\bAIza[A-Za-z0-9_\-]{30,40}\b")

# ---------------------------------------------------------------------------
# Optional pattern — hex strings (≥32 hex chars), off by default
# ---------------------------------------------------------------------------
_HEX_STRING = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_SENSITIVE_QUERY_NAMES = {
    "accesskey",
    "accesstoken",
    "apikey",
    "auth",
    "authcode",
    "authkey",
    "authtoken",
    "authorization",
    "code",
    "credential",
    "csrftoken",
    "jwt",
    "nonce",
    "password",
    "passwd",
    "privatekey",
    "pwd",
    "refreshkey",
    "refreshtoken",
    "secret",
    "secretkey",
    "session",
    "sessionid",
    "signature",
    "sig",
    "ticket",
    "token",
    "xsrftoken",
    "cookie",
    "state",
    "key",
}

_REDACTED = "[REDACTED]"

# Ordered list of always-on patterns with descriptive labels
_ALWAYS_ON_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pem_block", _PEM_BLOCK),
    ("openai_token", _OPENAI_TOKEN),
    ("github_token", _GITHUB_TOKEN),
    ("google_api_key", _GOOGLE_API_KEY),
    ("aws_access_key", _AWS_ACCESS_KEY),
    ("connection_string", _CONNECTION_STRING),
    ("password_assign", _PASSWORD_ASSIGN),
    ("token_assign", _TOKEN_ASSIGN),
]


def redact(text: Optional[str], *, redact_hex: bool = False) -> str:
    """Apply secret redaction to *text* and return the sanitized result.

    Parameters
    ----------
    text:
        The string to redact. If ``None`` or empty, an empty string is returned.
    redact_hex:
        When ``True``, additionally redact standalone hex strings of 32 or more
        characters. Disabled by default because legitimate code (SHA digests in
        tests, identifiers) would be removed. Enable only via explicit
        configuration.

    Returns
    -------
    str
        The redacted string. The original string is never modified in place.
    """
    if not text:
        return ""

    safe_urls = []

    def redact_url(match: re.Match[str]) -> str:
        raw_url = match.group(0)
        suffix = ""
        while raw_url and raw_url[-1] in ".,;:)]}":
            suffix = raw_url[-1] + suffix
            raw_url = raw_url[:-1]
        try:
            parsed = urlsplit(raw_url)
            netloc = parsed.netloc.rsplit("@", 1)[-1]
            query_pairs = parse_qsl(
                parsed.query, keep_blank_values=True, max_num_fields=100
            )
        except ValueError:
            safe_url = re.sub(
                r"(?i)(https?://)[^/\s?#]*@",
                r"\1",
                raw_url,
            )
            safe_url = re.sub(r"\?[^#\s]*", f"?{_REDACTED}", safe_url)
            safe_urls.append(safe_url.split("#", 1)[0] + suffix)
        else:
            def is_sensitive_query_name(name: str) -> bool:
                normalized = re.sub(r"[-_.]", "", name).casefold()
                return normalized in _SENSITIVE_QUERY_NAMES or any(
                    marker in normalized
                    for marker in (
                        "token",
                        "secret",
                        "password",
                        "passwd",
                        "credential",
                        "signature",
                        "session",
                        "csrf",
                        "xsrf",
                        "authorization",
                    )
                )

            safe_query = urlencode(
                [
                    (name, _REDACTED if is_sensitive_query_name(name) else value)
                    for name, value in query_pairs
                ]
            )
            safe_urls.append(
                urlunsplit(
                    (parsed.scheme.lower(), netloc, parsed.path, safe_query, "")
                )
                + suffix
            )
        return f"__VIGIL_SAFE_URL_{len(safe_urls) - 1}__"

    result = _URL.sub(redact_url, text)

    # Apply all always-on patterns outside the already-sanitized URLs.
    for _label, pattern in _ALWAYS_ON_PATTERNS:
        result = pattern.sub(_REDACTED, result)

    result = _SESSION_ASSIGN.sub(
        lambda match: f"{match.group(1)}{match.group(2)}{_REDACTED}",
        result,
    )

    def redact_cookie_header(match: re.Match[str]) -> str:
        header_name, contents = match.groups()
        first_cookie = contents.split(";", 1)[0].strip()
        name, separator, _ = first_cookie.partition("=")
        if not separator:
            return f"{header_name}: {first_cookie}"
        return f"{header_name}: {name}={_REDACTED}"

    result = _COOKIE_HEADER.sub(redact_cookie_header, result)
    result = _AUTH_HEADER.sub(
        lambda match: f"{match.group(1)}: {_REDACTED}", result
    )

    # Optional: hex-string redaction
    if redact_hex:
        result = _HEX_STRING.sub(_REDACTED, result)

    for index, safe_url in enumerate(safe_urls):
        result = result.replace(f"__VIGIL_SAFE_URL_{index}__", safe_url)
    return result


def sanitize_field(value: Optional[str], *, redact_hex: bool = False) -> str:
    """Sanitize a single metadata field for LLM transmission.

    Strips leading/trailing whitespace, truncates to 2,000 characters to
    prevent metadata bloat in prompts, then applies secret redaction.
    """
    if not value:
        return ""
    cleaned = value.strip()[:2000]
    return redact(cleaned, redact_hex=redact_hex)
