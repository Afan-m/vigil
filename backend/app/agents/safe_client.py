"""Safe Scoped HTTP Client for the Vigil Reconnaissance Agent.

Provides bounded, SSRF-resistant, DNS-pinned HTTP interactions strictly
confined to an authorized target.

Safety & Invariant Guarantees:
- DNS Resolution & IP Pinning:
  - Resolves all A and AAAA records before connection.
  - Validates every resolved IP address.
  - Rejects loopback, private, link-local, multicast, reserved, and cloud metadata.
  - Unwraps and validates IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1).
  - Pins the TCP socket connection directly to a validated IP using PinnedNetworkBackend.
  - Preserves original hostname for HTTP Host, TLS SNI, and certificate validation.
  - Preserves standard TLS certificate verification (verify=True).
  - Prevents DNS rebinding by never issuing a second uncontrolled DNS lookup at connect time.
- Local-Lab Exception:
  - When allow_local_targets=True, only the exact target host recorded in the plan
    is permitted. Arbitrary local/private destinations remain blocked.
  - Cloud metadata and link-local destinations are unconditionally blocked.
- Method Enforcement:
  - Strictly limited to GET and HEAD. Any other method (POST, PUT, DELETE, etc.)
    is rejected before any network request or connection is made.
- Response Size & Decompression Limits:
  - Enforces 1 MB maximum response size while streaming.
  - Enforces limits on decompressed content.
- Manual Redirect Control:
  - All requests use follow_redirects=False.
"""

import ipaddress
import re
import socket
import time
from functools import partial
from typing import Callable, List, Optional, Set, Tuple
import urllib.parse

import anyio
import httpcore
from httpcore._backends.anyio import AnyIOBackend
import httpx

from app.core.config import settings

# Maximum permitted response body size (1 MB)
MAX_RESPONSE_SIZE_BYTES = 1_048_576

# Cloud metadata IP addresses (unconditionally blocked)
_CLOUD_METADATA_IPS: Set[str] = {
    "169.254.169.254",
    "169.254.169.253",
    "100.100.100.200",
    "192.0.0.170",
    "192.0.0.171",
}


class SafeClientError(Exception):
    """Base exception for safe HTTP client errors."""


class UnsafeDestinationError(SafeClientError):
    """Raised when destination IP/host violates SSRF or network boundaries."""


class UnsupportedMethodError(SafeClientError):
    """Raised when an HTTP method other than GET or HEAD is requested."""


class ResponseTooLargeError(SafeClientError):
    """Raised when response body exceeds maximum permitted size (1 MB)."""


class RequestTimeoutError(SafeClientError):
    """Raised when request exceeds configured timeout."""


_PATH_RESERVED_CHARACTERS = frozenset(":/?#[]@!$&'()*+,;=%\\")


def canonicalize_request_path(path: str) -> str:
    """Returns the effective path or rejects ambiguous path normalization."""
    path = path or "/"
    if not path.startswith("/"):
        raise UnsafeDestinationError("Request path must be absolute.")
    if ";" in path or re.search(r"%3[bB]", path):
        raise UnsafeDestinationError("Semicolon path parameters are prohibited.")
    if "\\" in path:
        raise UnsafeDestinationError("Backslashes are prohibited in request paths.")
    if re.search(r"%(?![0-9a-fA-F]{2})", path):
        raise UnsafeDestinationError("Malformed percent-encoding in request path.")

    for escaped in re.finditer(r"%([0-9a-fA-F]{2})", path):
        value = int(escaped.group(1), 16)
        if value < 128 and chr(value) in _PATH_RESERVED_CHARACTERS:
            raise UnsafeDestinationError(
                "Percent-encoded path delimiters are prohibited."
            )

    try:
        canonical_path = urllib.parse.unquote(path, errors="strict")
    except UnicodeDecodeError as exc:
        raise UnsafeDestinationError(
            "Request path contains invalid UTF-8 percent-encoding."
        ) from exc

    if ";" in canonical_path:
        raise UnsafeDestinationError("Semicolon path parameters are prohibited.")
    if "\\" in canonical_path or "//" in canonical_path:
        raise UnsafeDestinationError(
            "Backslashes and repeated separators are prohibited in request paths."
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in canonical_path):
        raise UnsafeDestinationError("Control characters are prohibited in request paths.")
    if any(segment in (".", "..") for segment in canonical_path.split("/")):
        raise UnsafeDestinationError("Dot segments are prohibited in request paths.")

    return canonical_path


def validate_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_local: bool = False,
    planned_local_host: Optional[str] = None,
    loopback_only: bool = False,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate that *ip_obj* is safe for outbound connection.

    Checks:
    - IPv4-mapped IPv6 addresses (::ffff:x.x.x.x) are unwrapped and checked as IPv4.
    - Cloud metadata IPs are unconditionally rejected.
    - Link-local IPs are unconditionally rejected.
    - Multicast and non-loopback reserved IPs are unconditionally rejected.
    - Loopback and private IPs are rejected unless local access is enabled and
      the IP corresponds to the explicitly planned target.
    - Localhost-only plans reject every non-loopback DNS answer.
    """
    # 1. Handle IPv4-mapped IPv6 addresses
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped

    ip_str = str(ip_obj)

    # 2. Unconditionally block cloud metadata IP addresses
    if ip_str in _CLOUD_METADATA_IPS:
        raise UnsafeDestinationError(
            f"Destination IP '{ip_str}' is a cloud metadata service address and is strictly prohibited."
        )

    # 3. Unconditionally block link-local addresses
    if ip_obj.is_link_local:
        raise UnsafeDestinationError(
            f"Destination IP '{ip_str}' is a link-local address and is strictly prohibited."
        )

    if loopback_only and not ip_obj.is_loopback:
        raise UnsafeDestinationError(
            "Localhost assessment resolution returned a non-loopback address."
        )

    # 4. Loopback & Private address checks
    is_loopback = ip_obj.is_loopback
    is_private = ip_obj.is_private

    if is_loopback or is_private:
        if not allow_local:
            raise UnsafeDestinationError(
                f"Destination IP '{ip_str}' is a {'loopback' if is_loopback else 'private'} address. "
                "Local/private target access is disabled by default."
            )

        # In local-lab mode: only permit if this IP matches the planned local target
        if planned_local_host:
            # Check if planned_local_host is literally this IP or matches localhost
            clean_planned = planned_local_host.strip().lower()
            if clean_planned in ("localhost", "127.0.0.1", "::1") and is_loopback:
                pass  # Permitted planned loopback
            elif clean_planned == ip_str:
                pass  # Exact match for planned private IP
            else:
                # If planned_local_host is a hostname, resolve it to verify this IP belongs to it
                try:
                    resolved = [
                        item[4][0] for item in socket.getaddrinfo(clean_planned, 0, proto=socket.IPPROTO_TCP)
                    ]
                    if ip_str not in resolved:
                        raise UnsafeDestinationError(
                            f"Destination IP '{ip_str}' does not match the authorized planned target '{planned_local_host}'. "
                            "Local-lab mode only permits the explicitly authorized target."
                        )
                except Exception as exc:
                    raise UnsafeDestinationError(
                        f"Could not verify private IP '{ip_str}' against planned target '{planned_local_host}': {exc}"
                    ) from exc
        else:
            raise UnsafeDestinationError(
                f"Destination IP '{ip_str}' is private/loopback, but no planned local target was provided."
            )

    # 5. Unconditionally block multicast and reserved (non-loopback reserved)
    if ip_obj.is_multicast or (ip_obj.is_reserved and not ip_obj.is_loopback):
        raise UnsafeDestinationError(
            f"Destination IP '{ip_str}' is multicast/reserved and is strictly prohibited."
        )

    return ip_obj


def resolve_and_validate_all_ips(
    host: str,
    port: int,
    *,
    allow_local: bool = False,
    planned_local_host: Optional[str] = None,
    loopback_only: bool = False,
) -> List[str]:
    """Resolve all A and AAAA records for *host* and validate EVERY resolved IP.

    Returns:
        List of validated IP address strings.

    Raises:
        UnsafeDestinationError if ANY resolved address is prohibited.
    """
    clean_host = host.strip()

    # If host is already a literal IP address
    try:
        ip = ipaddress.ip_address(clean_host)
        validated = validate_ip_address(
            ip,
            allow_local=allow_local,
            planned_local_host=planned_local_host,
            loopback_only=loopback_only,
        )
        return [str(validated)]
    except ValueError:
        pass

    # Resolve all A and AAAA records via socket.getaddrinfo
    try:
        addrinfo = socket.getaddrinfo(clean_host, port, proto=socket.IPPROTO_TCP)
    except Exception as exc:
        raise UnsafeDestinationError(f"Failed to resolve target host '{clean_host}': {exc}") from exc

    if not addrinfo:
        raise UnsafeDestinationError(f"Target host '{clean_host}' resolved to zero IP addresses.")

    validated_ips: List[str] = []
    seen: Set[str] = set()

    for family, socktype, proto, canonname, sockaddr in addrinfo:
        ip_str = sockaddr[0]
        if ip_str in seen:
            continue
        seen.add(ip_str)

        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise UnsafeDestinationError(f"Resolved address '{ip_str}' is not a valid IP: {exc}") from exc

        # Validate EVERY address. If any address is unsafe, abort!
        validated = validate_ip_address(
            ip,
            allow_local=allow_local,
            planned_local_host=planned_local_host,
            loopback_only=loopback_only,
        )
        validated_ips.append(str(validated))

    return validated_ips


class PinnedNetworkBackend(AnyIOBackend):
    """Custom network backend for httpcore that pins connections to a pre-validated IP.

    When connect_tcp(host, port) is called by httpcore:
    - Diverts TCP socket creation directly to self.pinned_ip.
    - No secondary DNS lookup occurs.
    - Leaves host intact for TLS SNI (server_hostname) and HTTP Host header.
    """

    def __init__(self, pinned_ip: str) -> None:
        self.pinned_ip = pinned_ip

    async def connect_tcp(
        self,
        host: str,
        port: int,
        **kwargs,
    ):
        # Override remote host with the pre-validated pinned IP
        return await super().connect_tcp(self.pinned_ip, port, **kwargs)


class SafePinnedTransport(httpx.AsyncHTTPTransport):
    """HTTPX transport that binds connections to a validated IP while preserving SNI and Host."""

    def __init__(self, pinned_ip: str, **kwargs) -> None:
        super().__init__(**kwargs)
        self.pinned_backend = PinnedNetworkBackend(pinned_ip)
        self._pool._network_backend = self.pinned_backend


class SafeResponse:
    """Bounded, safe response representation."""

    def __init__(
        self,
        status_code: int,
        headers: httpx.Headers,
        content: bytes,
        elapsed_ms: float,
        url: str,
    ) -> None:
        self.status_code = status_code
        self.headers = headers
        self.content = content
        self.elapsed_ms = elapsed_ms
        self.url = url

    @property
    def text(self) -> str:
        try:
            return self.content.decode("utf-8", errors="replace")
        except Exception:
            return ""


class SafeScopedHttpClient:
    """Safe, scoped HTTP client enforcing network safety, IP pinning, and method limits."""

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_response_size_bytes: int = MAX_RESPONSE_SIZE_BYTES,
        allow_local_targets: Optional[bool] = None,
        planned_local_host: Optional[str] = None,
        loopback_only: bool = False,
        verify_ssl: bool = True,
    ) -> None:
        self.timeout = timeout
        self.max_response_size_bytes = max_response_size_bytes
        self.allow_local_targets = (
            allow_local_targets
            if allow_local_targets is not None
            else getattr(settings, "allow_local_targets", False)
        )
        self.planned_local_host = planned_local_host
        self.loopback_only = loopback_only
        self.verify_ssl = verify_ssl

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict] = None,
        timeout: Optional[float] = None,
        on_dispatch: Optional[Callable[[], None]] = None,
    ) -> SafeResponse:
        """Execute a safe, scoped HTTP request.

        Safety Enforcements:
        - Rejects any method other than GET and HEAD.
        - Resolves and validates all A/AAAA records before connection.
        - Connects directly to pinned IP (anti-DNS rebinding).
        - Enforces max response size (1 MB) while streaming decompressed data.
        - follow_redirects is strictly False.
        """
        # 1. Method restriction (strictly GET and HEAD)
        upper_method = method.upper().strip()
        if upper_method not in ("GET", "HEAD"):
            raise UnsupportedMethodError(
                f"HTTP method '{method}' is strictly prohibited. "
                "Reconnaissance operations are confined to GET and HEAD requests."
            )
        request_timeout = self.timeout if timeout is None else min(self.timeout, timeout)
        if request_timeout <= 0:
            raise RequestTimeoutError("No reconnaissance request time remains.")
        request_deadline = time.monotonic() + request_timeout

        # 2. Parse URL and resolve target
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise UnsafeDestinationError(f"Unsupported scheme '{scheme}'. Only HTTP and HTTPS are permitted.")

        host = parsed.hostname
        if not host:
            raise UnsafeDestinationError(f"URL '{url}' is missing a valid hostname.")

        port = parsed.port
        if port is None:
            port = 443 if scheme == "https" else 80

        canonical_path = canonicalize_request_path(parsed.path or "/")
        try:
            outgoing_path = canonicalize_request_path(httpx.URL(url).path or "/")
        except httpx.InvalidURL as exc:
            raise UnsafeDestinationError(f"Invalid request URL: {exc}") from exc
        if outgoing_path != canonical_path:
            raise UnsafeDestinationError(
                "HTTP client path normalization does not match the authorized request path."
            )

        # DNS resolution is blocking; keep it off the event loop so a caller's
        # deadline can cancel the request coroutine while resolution is pending.
        validated_ips = await anyio.to_thread.run_sync(
            partial(
                resolve_and_validate_all_ips,
                host,
                port,
                allow_local=self.allow_local_targets,
                planned_local_host=self.planned_local_host,
                loopback_only=self.loopback_only,
            ),
            abandon_on_cancel=True,
        )
        pinned_ip = validated_ips[0]  # Pin to the first validated IP
        request_timeout = request_deadline - time.monotonic()
        if request_timeout <= 0:
            raise RequestTimeoutError("No reconnaissance request time remains.")

        # 4. Construct transport with pinned backend
        transport = SafePinnedTransport(
            pinned_ip=pinned_ip,
            verify=self.verify_ssl,
        )

        request_headers = {
            "User-Agent": "Vigil-Security-Scanner/0.1.0 (Authorized Security Assessment)",
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
        }
        if headers:
            request_headers.update(headers)

        start_time = time.perf_counter()

        try:
            async with httpx.AsyncClient(
                transport=transport,
                timeout=request_timeout,
                verify=self.verify_ssl,
                follow_redirects=False,  # strictly manual redirects
            ) as client:
                if on_dispatch is not None:
                    on_dispatch()
                async with client.stream(upper_method, url, headers=request_headers) as response:
                    content_chunks = []
                    total_bytes = 0

                    if upper_method != "HEAD":
                        # Stream and check decompressed chunks against 1 MB limit
                        async for chunk in response.aiter_bytes():
                            total_bytes += len(chunk)
                            if total_bytes > self.max_response_size_bytes:
                                raise ResponseTooLargeError(
                                    f"Response body exceeded maximum limit of {self.max_response_size_bytes} bytes."
                                )
                            content_chunks.append(chunk)

                    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
                    return SafeResponse(
                        status_code=response.status_code,
                        headers=response.headers,
                        content=b"".join(content_chunks),
                        elapsed_ms=elapsed_ms,
                        url=str(response.url),
                    )

        except (httpx.ConnectTimeout, httpx.ReadTimeout, httpx.WriteTimeout, TimeoutError) as exc:
            raise RequestTimeoutError(
                f"Request to '{url}' timed out after {request_timeout}s: {exc}"
            ) from exc
        except (ResponseTooLargeError, UnsupportedMethodError, UnsafeDestinationError):
            raise
        except Exception as exc:
            raise SafeClientError(f"HTTP request to '{url}' failed: {exc}") from exc
