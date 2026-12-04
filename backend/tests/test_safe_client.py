import asyncio
import anyio
import ipaddress
import socket
from unittest.mock import AsyncMock, MagicMock, patch
from httpcore._backends.anyio import AnyIOBackend
import httpx
import pytest

from app.agents.safe_client import (
    MAX_RESPONSE_SIZE_BYTES,
    PinnedNetworkBackend,
    RequestTimeoutError,
    ResponseTooLargeError,
    SafePinnedTransport,
    SafeScopedHttpClient,
    UnsafeDestinationError,
    UnsupportedMethodError,
    resolve_and_validate_all_ips,
    validate_ip_address,
)


# ===========================================================================
# 1. IP Address Validation & IPv4-Mapped IPv6
# ===========================================================================

class TestValidateIpAddress:
    def test_public_ipv4_and_ipv6_allowed(self):
        """Standard public IPs pass validation."""
        pub_v4 = ipaddress.ip_address("93.184.215.14")
        pub_v6 = ipaddress.ip_address("2606:2800:220:1:248:1893:25c8:1946")

        assert validate_ip_address(pub_v4, allow_local=False) == pub_v4
        assert validate_ip_address(pub_v6, allow_local=False) == pub_v6

    @pytest.mark.parametrize(
        "metadata_ip",
        [
            "169.254.169.254",
            "169.254.169.253",
            "100.100.100.200",
            "192.0.0.170",
            "192.0.0.171",
        ],
    )
    def test_cloud_metadata_unconditionally_rejected(self, metadata_ip: str):
        """Cloud metadata addresses are blocked unconditionally, even with allow_local=True."""
        ip = ipaddress.ip_address(metadata_ip)
        for allow_local in (False, True):
            with pytest.raises(UnsafeDestinationError, match="cloud metadata"):
                validate_ip_address(ip, allow_local=allow_local, planned_local_host="169.254.169.254")

    @pytest.mark.parametrize("link_local_ip", ["169.254.1.1", "169.254.200.5", "fe80::1"])
    def test_link_local_unconditionally_rejected(self, link_local_ip: str):
        """Link-local addresses are blocked unconditionally."""
        ip = ipaddress.ip_address(link_local_ip)
        for allow_local in (False, True):
            with pytest.raises(UnsafeDestinationError, match="link-local"):
                validate_ip_address(ip, allow_local=allow_local, planned_local_host=link_local_ip)

    @pytest.mark.parametrize("multicast_ip", ["224.0.0.1", "239.255.255.250", "ff02::1"])
    def test_multicast_rejected(self, multicast_ip: str):
        """Multicast addresses are rejected."""
        ip = ipaddress.ip_address(multicast_ip)
        with pytest.raises(UnsafeDestinationError, match="multicast"):
            validate_ip_address(ip, allow_local=False)

    @pytest.mark.parametrize("loopback_ip", ["127.0.0.1", "127.0.0.5", "::1"])
    def test_loopback_rejected_by_default(self, loopback_ip: str):
        """Loopback addresses are rejected when allow_local=False."""
        ip = ipaddress.ip_address(loopback_ip)
        with pytest.raises(UnsafeDestinationError, match="loopback"):
            validate_ip_address(ip, allow_local=False)

    @pytest.mark.parametrize("loopback_ip", ["127.0.0.1", "127.0.0.5", "::1"])
    def test_explicit_localhost_plan_allows_only_loopback(self, loopback_ip: str):
        ip = ipaddress.ip_address(loopback_ip)
        assert validate_ip_address(
            ip,
            allow_local=True,
            planned_local_host="localhost",
            loopback_only=True,
        ) == ip

    def test_localhost_plan_rejects_non_loopback_resolution(self):
        with pytest.raises(UnsafeDestinationError, match="non-loopback"):
            validate_ip_address(
                ipaddress.ip_address("192.168.1.10"),
                allow_local=True,
                planned_local_host="localhost",
                loopback_only=True,
            )

    @pytest.mark.parametrize("private_ip", ["10.0.0.1", "172.16.5.1", "192.168.1.1"])
    def test_private_ip_rejected_by_default(self, private_ip: str):
        """Private network addresses are rejected when allow_local=False."""
        ip = ipaddress.ip_address(private_ip)
        with pytest.raises(UnsafeDestinationError, match="private"):
            validate_ip_address(ip, allow_local=False)

    def test_ipv4_mapped_ipv6_loopback_rejected(self):
        """IPv4-mapped IPv6 loopback (::ffff:127.0.0.1) is unwrapped and rejected."""
        ip = ipaddress.ip_address("::ffff:127.0.0.1")
        with pytest.raises(UnsafeDestinationError, match="loopback"):
            validate_ip_address(ip, allow_local=False)

    def test_ipv4_mapped_ipv6_metadata_rejected(self):
        """IPv4-mapped IPv6 metadata (::ffff:169.254.169.254) is unwrapped and rejected."""
        ip = ipaddress.ip_address("::ffff:169.254.169.254")
        with pytest.raises(UnsafeDestinationError, match="cloud metadata"):
            validate_ip_address(ip, allow_local=True)

    def test_local_lab_authorizes_only_exact_planned_target(self):
        """When allow_local=True, only the planned local target is allowed; other private IPs remain blocked."""
        planned_ip = ipaddress.ip_address("192.168.1.50")
        unplanned_ip = ipaddress.ip_address("10.0.0.1")

        # Planned IP succeeds
        assert validate_ip_address(
            planned_ip, allow_local=True, planned_local_host="192.168.1.50"
        ) == planned_ip

        # Different private IP on the network is rejected
        with pytest.raises(UnsafeDestinationError, match="does not match the authorized planned target"):
            validate_ip_address(
                unplanned_ip, allow_local=True, planned_local_host="192.168.1.50"
            )


# ===========================================================================
# 2. DNS Multi-Record Validation & Rebinding Protections
# ===========================================================================

class TestResolveAndValidateAllIps:
    def test_all_resolved_ips_must_be_safe(self):
        """If a host resolves to both a public IP and a private IP, it must be rejected."""
        mock_addrinfo = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.215.14", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.1", 443)),  # Private IP in DNS!
        ]
        with patch("socket.getaddrinfo", return_value=mock_addrinfo):
            with pytest.raises(UnsafeDestinationError, match="private"):
                resolve_and_validate_all_ips("dual-homed.example.com", 443, allow_local=False)

    def test_valid_public_dns_resolution(self):
        """Clean public DNS resolution returns list of validated IPs."""
        mock_addrinfo = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.215.14", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.215.15", 443)),
        ]
        with patch("socket.getaddrinfo", return_value=mock_addrinfo):
            ips = resolve_and_validate_all_ips("example.com", 443, allow_local=False)
            assert ips == ["93.184.215.14", "93.184.215.15"]

    def test_localhost_resolution_accepts_loopback_addresses_only(self):
        mock_addrinfo = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 8000)),
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("::1", 8000, 0, 0)),
        ]
        with patch("socket.getaddrinfo", return_value=mock_addrinfo):
            ips = resolve_and_validate_all_ips(
                "localhost",
                8000,
                allow_local=True,
                planned_local_host="localhost",
                loopback_only=True,
            )
        assert ips == ["127.0.0.1", "::1"]

    def test_localhost_resolution_rejects_mixed_loopback_and_private_answers(self):
        mock_addrinfo = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 8000)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.168.1.10", 8000)),
        ]
        with patch("socket.getaddrinfo", return_value=mock_addrinfo):
            with pytest.raises(UnsafeDestinationError, match="non-loopback"):
                resolve_and_validate_all_ips(
                    "localhost",
                    8000,
                    allow_local=True,
                    planned_local_host="localhost",
                    loopback_only=True,
                )


# ===========================================================================
# 3. Connection Pinning Verification
# ===========================================================================

class TestConnectionPinning:
    @pytest.mark.anyio
    async def test_pinned_network_backend_diverts_to_pinned_ip(self):
        """PinnedNetworkBackend diverts TCP connection directly to pinned_ip."""
        backend = PinnedNetworkBackend(pinned_ip="93.184.215.14")

        # Mock super().connect_tcp
        with patch.object(AnyIOBackend, "connect_tcp", new_callable=AsyncMock) as mock_connect:
            mock_connect.return_value = MagicMock()
            await backend.connect_tcp("app.example.com", 443)

            # Verification: super().connect_tcp was called with the pinned IP, NOT the hostname!
            mock_connect.assert_called_once_with("93.184.215.14", 443)

    def test_safe_pinned_transport_initializes_backend(self):
        """SafePinnedTransport sets PinnedNetworkBackend on its internal pool."""
        transport = SafePinnedTransport(pinned_ip="93.184.215.14")
        assert isinstance(transport.pinned_backend, PinnedNetworkBackend)
        assert transport.pinned_backend.pinned_ip == "93.184.215.14"
        assert transport._pool._network_backend == transport.pinned_backend


# ===========================================================================
# 4. Method Enforcement & Safe Client Limits
# ===========================================================================

class TestSafeScopedHttpClientEnforcements:
    @pytest.mark.anyio
    @pytest.mark.parametrize("forbidden_method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "CONNECT", "TRACE"])
    async def test_unsafe_http_methods_rejected_before_network(self, forbidden_method: str):
        """State-changing or forbidden methods are rejected before any network request."""
        client = SafeScopedHttpClient()
        with pytest.raises(UnsupportedMethodError, match="strictly prohibited"):
            await client.request(forbidden_method, "https://example.com/api")

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "path",
        [
            "/safe/../logout",
            "/safe/./logout",
            "/safe/%2e%2e/logout",
            "/safe/%2E/logout",
            "/safe%2f..%2flogout",
            "/safe%5c..%5clogout",
            "/safe/%252e%252e/logout",
        ],
    )
    async def test_ambiguous_path_is_rejected_before_dns_or_http(self, path):
        client = SafeScopedHttpClient()
        with patch(
            "app.agents.safe_client.resolve_and_validate_all_ips"
        ) as resolve_ips:
            with pytest.raises(UnsafeDestinationError):
                await client.request("GET", f"https://example.com{path}")

        resolve_ips.assert_not_called()

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "path",
        [
            "/logout;ignored",
            "/logout;anything=1",
            "/safe;ignored/item",
            "/safe/../logout;ignored",
            "/logout;ignored?item=1",
            "/logout%3Bignored",
            "/logout%3bignored",
            "/safe%3Bignored/item",
            "/safe/../logout%3bignored?item=1",
        ],
    )
    async def test_semicolon_path_parameters_are_rejected_before_dns_or_http(self, path):
        client = SafeScopedHttpClient()
        with patch(
            "app.agents.safe_client.resolve_and_validate_all_ips"
        ) as resolve_ips:
            with pytest.raises(UnsafeDestinationError, match="Semicolon path parameters"):
                await client.request("GET", f"https://example.com{path}")

        resolve_ips.assert_not_called()

    @pytest.mark.anyio
    async def test_semicolon_in_query_value_is_allowed(self):
        client = SafeScopedHttpClient()
        requests = []

        def capture_request(request):
            requests.append(request)
            return httpx.Response(200, content=b"ok", request=request)

        with patch(
            "app.agents.safe_client.resolve_and_validate_all_ips",
            return_value=["93.184.215.14"],
        ), patch(
            "app.agents.safe_client.SafePinnedTransport",
            return_value=httpx.MockTransport(capture_request),
        ):
            await client.request("GET", "https://example.com/search?item=one;two")

        assert len(requests) == 1
        assert requests[0].url.path == "/search"
        assert requests[0].url.query == b"item=one;two"

    @pytest.mark.anyio
    @pytest.mark.parametrize("method", ["GET", "HEAD"])
    async def test_request_timeout_and_dispatch_count_apply_to_get_and_head(
        self, method
    ):
        client = SafeScopedHttpClient(timeout=10.0)
        dispatched = []

        def capture_request(request):
            return httpx.Response(200, content=b"ok", request=request)

        with patch(
            "app.agents.safe_client.resolve_and_validate_all_ips",
            return_value=["93.184.215.14"],
        ), patch(
            "app.agents.safe_client.SafePinnedTransport",
            return_value=httpx.MockTransport(capture_request),
        ), patch(
            "app.agents.safe_client.httpx.AsyncClient",
            wraps=httpx.AsyncClient,
        ) as async_client:
            response = await client.request(
                method,
                "https://example.com/",
                timeout=0.25,
                on_dispatch=lambda: dispatched.append(True),
            )

        assert response.status_code == 200
        assert dispatched == [True]
        configured_timeout = async_client.call_args.kwargs["timeout"]
        assert 0 < configured_timeout <= 0.25

    @pytest.mark.anyio
    async def test_cancellation_closes_in_flight_response_stream(self):
        started = anyio.Event()
        never_finish = anyio.Event()

        class HangingStream(httpx.AsyncByteStream):
            def __init__(self):
                self.closed = False

            async def __aiter__(self):
                started.set()
                await never_finish.wait()
                yield b""

            async def aclose(self):
                self.closed = True

        stream = HangingStream()

        def capture_request(request):
            return httpx.Response(200, stream=stream, request=request)

        client = SafeScopedHttpClient()
        with patch(
            "app.agents.safe_client.resolve_and_validate_all_ips",
            return_value=["93.184.215.14"],
        ), patch(
            "app.agents.safe_client.SafePinnedTransport",
            return_value=httpx.MockTransport(capture_request),
        ):
            request_task = asyncio.create_task(
                client.request("GET", "https://example.com/")
            )
            await started.wait()
            request_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await request_task

        assert stream.closed is True

    @pytest.mark.anyio
    async def test_streaming_response_size_limit_enforced(self):
        """Responses exceeding 1 MB trigger ResponseTooLargeError."""
        client = SafeScopedHttpClient(max_response_size_bytes=1000)

        # Mock resolve_and_validate_all_ips
        with patch("app.agents.safe_client.resolve_and_validate_all_ips", return_value=["93.184.215.14"]), \
             patch("httpx.AsyncClient.stream") as mock_stream:
            
            # Create a mock response stream that yields 2 chunks of 600 bytes (total 1200 > 1000)
            mock_resp = MagicMock()
            mock_resp.status_code = 200
            mock_resp.headers = {}
            mock_resp.url = "https://example.com/bigfile"

            async def mock_aiter_bytes():
                yield b"A" * 600
                yield b"B" * 600

            mock_resp.aiter_bytes = mock_aiter_bytes

            mock_ctx = AsyncMock()
            mock_ctx.__aenter__.return_value = mock_resp
            mock_stream.return_value = mock_ctx

            with pytest.raises(ResponseTooLargeError, match="exceeded maximum limit"):
                await client.request("GET", "https://example.com/bigfile")
