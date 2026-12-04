"""Sensitive-data sanitization for persisted reconnaissance observations."""

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.llm.redaction import redact
from app.models.reconnaissance import (
    ReconnaissanceReport,
)

_REDACTED = "[REDACTED]"
_MAX_TEXT_LENGTH = 2048
_MAX_URL_LENGTH = 4096

_COOKIE_HEADER = re.compile(r"(?i)\b(set-cookie|cookie)\s*:\s*([^\r\n]*)")
_AUTH_HEADER = re.compile(
    r"(?i)\b(authorization|proxy-authorization|x-api-key|x-auth-token)\s*:\s*[^\r\n]*"
)
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|token|access[_-]?token|refresh[_-]?token|"
    r"api[_-]?key|secret(?:[_-]?key)?|client[_-]?secret|auth[_-]?key|"
    r"session(?:[_-]?id)?|csrf(?:[_-]?token)?|nonce)\b"
    r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s&,;]+)"
)
_BEARER_CREDENTIAL = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/\-=]+")
_JWT = re.compile(
    r"(?i)\beyj[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\b"
)
_CSP_NONCE = re.compile(r"(?i)\bnonce-[A-Za-z0-9+/_=-]{8,}")
_URL_IN_TEXT = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_SENSITIVE_PATH_SEGMENT = re.compile(
    r"(?i)(/(?:token|access[_-]?token|reset|invite|session|auth|verification|code)/)"
    r"([^/]+)"
)


def _redact_cookie_header(match: re.Match[str]) -> str:
    header_name, contents = match.groups()
    first_cookie = contents.split(";", 1)[0].strip()
    name, separator, _ = first_cookie.partition("=")
    if not separator:
        return f"{header_name}: {first_cookie}"
    return f"{header_name}: {name}={_REDACTED}"


def _sanitize_scalar(value: str, *, max_length: int = _MAX_TEXT_LENGTH) -> str:
    result = redact(value, redact_hex=True)
    result = _COOKIE_HEADER.sub(_redact_cookie_header, result)
    result = _AUTH_HEADER.sub(lambda match: f"{match.group(1)}: {_REDACTED}", result)
    result = _BEARER_CREDENTIAL.sub(lambda match: f"{match.group(1)} {_REDACTED}", result)
    result = _JWT.sub(_REDACTED, result)
    result = _SENSITIVE_ASSIGNMENT.sub(
        lambda match: f"{match.group(1)}{match.group(2)}{_REDACTED}",
        result,
    )
    result = _CSP_NONCE.sub(f"nonce-{_REDACTED}", result)
    return result[:max_length]


def _sanitize_query(query: str) -> str:
    try:
        query_pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=100)
    except ValueError:
        return _REDACTED if query else ""
    return urlencode(
        [
            (_sanitize_scalar(name, max_length=128), _REDACTED)
            for name, _ in query_pairs
        ]
    )


def _sanitize_malformed_url(value: str) -> str:
    safe = re.sub(
        r"(?i)([a-z][a-z0-9+.-]*://)[^/\s?#]*@",
        r"\1",
        value,
    )
    safe = re.sub(r"\?[^#\s]*", f"?{_REDACTED}", safe)
    safe = safe.split("#", 1)[0]
    return _sanitize_scalar(safe, max_length=_MAX_URL_LENGTH)


def _sanitize_origin(value: str) -> str:
    scheme, separator, remainder = value.strip().partition("://")
    if not separator:
        return _sanitize_scalar(value, max_length=512)
    authority = re.split(r"[/?#]", remainder, maxsplit=1)[0]
    authority = authority.rsplit("@", 1)[-1]
    return f"{scheme.lower()}://{authority}"[:512]


def _sanitize_url(value: str) -> str:
    try:
        parsed = urlsplit(value.strip())
        hostname = parsed.hostname
    except ValueError:
        return _sanitize_malformed_url(value)
    try:
        port = parsed.port
    except ValueError:
        port = None

    if hostname is not None:
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        netloc = hostname
        if port is not None:
            netloc = f"{netloc}:{port}"
    else:
        netloc = ""

    path = _SENSITIVE_PATH_SEGMENT.sub(
        lambda match: f"{match.group(1)}{_REDACTED}",
        _sanitize_scalar(parsed.path, max_length=_MAX_URL_LENGTH),
    )
    safe_query = _sanitize_query(parsed.query)
    return urlunsplit(
        (parsed.scheme.lower(), netloc, path, safe_query, "")
    )[:_MAX_URL_LENGTH]


def _sanitize_text(value: str, *, max_length: int = _MAX_TEXT_LENGTH) -> str:
    safe_urls = []

    def replace_url(match: re.Match[str]) -> str:
        raw_url = match.group(0)
        suffix = ""
        while raw_url and raw_url[-1] in ".,;:)]}":
            suffix = raw_url[-1] + suffix
            raw_url = raw_url[:-1]
        marker = f"__VIGIL_URL_{len(safe_urls)}__"
        safe_urls.append((_sanitize_url(raw_url) + suffix, marker))
        return marker

    sanitized = _URL_IN_TEXT.sub(replace_url, value)
    sanitized = _sanitize_scalar(sanitized, max_length=max_length)
    for safe_url, marker in safe_urls:
        sanitized = sanitized.replace(marker, safe_url)
    return sanitized[:max_length]


def sanitize_reconnaissance_report(
    report: ReconnaissanceReport,
) -> ReconnaissanceReport:
    """Return a sanitized copy suitable for persistence and API return."""
    sanitized = report.model_copy(deep=True)
    sanitized.target_origin = _sanitize_origin(sanitized.target_origin)
    sanitized.endpoints_discovered = [
        endpoint.model_copy(
            update={
                "url": _sanitize_url(endpoint.url),
                "content_type": (
                    _sanitize_text(endpoint.content_type, max_length=512)
                    if endpoint.content_type is not None
                    else None
                ),
                "discovered_via": (
                    _sanitize_url(endpoint.discovered_via)
                    if endpoint.discovered_via is not None
                    else None
                ),
            }
        )
        for endpoint in sanitized.endpoints_discovered
    ]
    sanitized.security_headers = [
        observation.model_copy(
            update={
                "header_name": _sanitize_text(
                    observation.header_name, max_length=128
                ),
                "value": (
                    _sanitize_text(observation.value)
                    if observation.value is not None
                    else None
                ),
                "recommendation": (
                    _sanitize_text(observation.recommendation)
                    if observation.recommendation is not None
                    else None
                ),
            }
        )
        for observation in sanitized.security_headers
    ]
    sanitized.technologies_detected = [
        observation.model_copy(
            update={
                "name": _sanitize_text(observation.name),
                "category": _sanitize_text(observation.category, max_length=128),
                "confidence": _sanitize_text(observation.confidence, max_length=64),
                "evidence": _sanitize_text(observation.evidence),
            }
        )
        for observation in sanitized.technologies_detected
    ]
    sanitized.out_of_scope_redirects_blocked = [
        _sanitize_text(url) for url in sanitized.out_of_scope_redirects_blocked
    ]
    sanitized.inaccessible_endpoints = [
        _sanitize_text(endpoint)
        for endpoint in sanitized.inaccessible_endpoints
    ]
    sanitized.errors_encountered = [
        _sanitize_text(error) for error in sanitized.errors_encountered
    ]
    return sanitized
