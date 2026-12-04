import asyncio
import anyio
import time
from unittest.mock import AsyncMock, MagicMock, patch
import urllib.parse
import uuid

import httpx
import pytest

from app.agents.reconnaissance import (
    InvalidReconnaissanceRequestError,
    InvalidPlanStateError,
    ReconnaissanceAgent,
    ReconnaissanceError,
)
from app.agents.safe_client import SafeResponse, SafeScopedHttpClient
from app.agents.safe_client import RequestTimeoutError
from app.core.repository import finding_repository
from app.core.resource_limits import (
    MAX_RECONNAISSANCE_DURATION_SECONDS,
    MAX_RECONNAISSANCE_REQUESTS,
)
from app.models.plan import (
    AssessmentCategory,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
    ProhibitedAction,
)
from app.models.reconnaissance import (
    HeaderStatus,
    ReconnaissanceCompletionStatus,
    ReconnaissanceReport,
    ReconnaissanceRequest,
    ReconnaissanceTerminationReason,
)


@pytest.fixture
def base_plan():
    """Provides a valid AssessmentPlanRecord in READY status."""
    return AssessmentPlanRecord(
        plan_id=uuid.uuid4(),
        assessment_id=uuid.uuid4(),
        target_url="https://app.example.com",
        allowed_scheme="https",
        allowed_host="app.example.com",
        allowed_port=443,
        allowed_origin="https://app.example.com",
        allowed_hosts=["app.example.com"],
        excluded_paths=["/logout", "/signout", "/delete"],
        allowed_categories=[
            AssessmentCategory.RECONNAISSANCE,
            AssessmentCategory.CONFIGURATION_AUDIT,
        ],
        prohibited_actions=[ProhibitedAction.DENIAL_OF_SERVICE],
        stages=[
            PlanStage(
                stage_number=1,
                name="Reconnaissance",
                description="Discovery",
                allowed_actions=["http_head_probing"],
            )
        ],
        status=PlanStatus.READY,
        max_requests_per_second=10,
        max_crawl_depth=2,
        authorization_confirmed=True,
        operator_authorization_declaration="Authorized by operator",
    )


# ===========================================================================
# 1. Precondition Checks
# ===========================================================================

class TestReconnaissancePreconditions:
    @pytest.mark.anyio
    async def test_rejected_plan_status_raises_error(self, base_plan):
        """Plan with status REJECTED is refused."""
        base_plan.status = PlanStatus.REJECTED
        agent = ReconnaissanceAgent()
        with pytest.raises(InvalidPlanStateError, match="status 'rejected'"):
            await agent.execute_reconnaissance(base_plan)

    @pytest.mark.anyio
    async def test_unconfirmed_authorization_raises_error(self, base_plan):
        """Plan without confirmed authorization is refused."""
        base_plan.authorization_confirmed = False
        agent = ReconnaissanceAgent()
        with pytest.raises(InvalidPlanStateError, match="not have confirmed operator authorization"):
            await agent.execute_reconnaissance(base_plan)

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "request_overrides",
        [
            ReconnaissanceRequest(max_depth=3),
            ReconnaissanceRequest(rate_limit=11),
        ],
    )
    async def test_request_overrides_cannot_exceed_plan_limits(
        self, base_plan, request_overrides
    ):
        mock_client = AsyncMock(spec=SafeScopedHttpClient)
        agent = ReconnaissanceAgent(client=mock_client)

        with pytest.raises(InvalidReconnaissanceRequestError):
            await agent.execute_reconnaissance(base_plan, request_overrides)

        mock_client.request.assert_not_awaited()

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "request_overrides",
        [
            ReconnaissanceRequest(max_requests=MAX_RECONNAISSANCE_REQUESTS + 1),
            ReconnaissanceRequest(
                max_duration_seconds=MAX_RECONNAISSANCE_DURATION_SECONDS + 1
            ),
        ],
    )
    async def test_request_overrides_cannot_exceed_hard_resource_limits(
        self, base_plan, request_overrides
    ):
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        with pytest.raises(InvalidReconnaissanceRequestError):
            await ReconnaissanceAgent(client=mock_client).execute_reconnaissance(
                base_plan, request_overrides
            )

        mock_client.request.assert_not_awaited()


# ===========================================================================
# 2. Surface Discovery & Passive Extraction
# ===========================================================================

class TestReconnaissanceSurfaceDiscovery:
    @pytest.mark.anyio
    async def test_single_page_passive_extraction_success(self, base_plan):
        """Audits headers, detects technologies, and records discovered endpoint."""
        mock_client = AsyncMock(spec=SafeScopedHttpClient)
        mock_response = SafeResponse(
            status_code=200,
            headers=httpx.Headers(
                {
                    "content-type": "text/html; charset=utf-8",
                    "server": "nginx/1.22.1",
                    "x-powered-by": "PHP/8.1",
                    "set-cookie": "PHPSESSID=abcdef123456; path=/",
                    "strict-transport-security": "max-age=31536000; includeSubDomains",
                    "content-security-policy": "default-src 'self'",
                    "x-content-type-options": "nosniff",
                }
            ),
            content=b"<html><head><title>Test App</title></head><body>Welcome</body></html>",
            elapsed_ms=45.2,
            url="https://app.example.com/",
        )
        mock_client.request.return_value = mock_response

        agent = ReconnaissanceAgent(client=mock_client)
        report: ReconnaissanceReport = await agent.execute_reconnaissance(base_plan)

        assert report.total_requests_made == 1
        assert len(report.endpoints_discovered) == 1
        endpoint = report.endpoints_discovered[0]
        assert endpoint.url == "https://app.example.com"
        assert endpoint.status_code == 200
        assert endpoint.crawl_depth == 0

        # Technologies detected
        tech_names = {t.name for t in report.technologies_detected}
        assert "nginx/1.22.1" in tech_names
        assert "PHP/8.1" in tech_names
        assert "PHP" in tech_names

        # Security headers detected as PRESENT
        header_statuses = {h.header_name: h.status for h in report.security_headers}
        assert header_statuses["Strict-Transport-Security"] == HeaderStatus.PRESENT
        assert header_statuses["Content-Security-Policy"] == HeaderStatus.PRESENT
        assert header_statuses["X-Content-Type-Options"] == HeaderStatus.PRESENT
        assert header_statuses["X-Frame-Options"] == HeaderStatus.MISSING

    @pytest.mark.anyio
    async def test_html_link_discovery_crawls_same_origin_only(self, base_plan):
        """Parses same-origin links and filters external links out of crawl queue."""
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        def mock_request(method, url):
            if url == "https://app.example.com":
                content = (
                    b'<html><body>'
                    b'<a href="/about">About Us</a>'
                    b'<a href="/contact">Contact</a>'
                    b'<a href="https://external-partner.com/docs">External</a>'
                    b'</body></html>'
                )
            elif url == "https://app.example.com/about":
                content = b'<html><body>About Us Page</body></html>'
            elif url == "https://app.example.com/contact":
                content = b'<html><body>Contact Page</body></html>'
            else:
                content = b'<html><body>Unknown</body></html>'

            return SafeResponse(
                status_code=200,
                headers=httpx.Headers({"content-type": "text/html"}),
                content=content,
                elapsed_ms=10.0,
                url=url,
            )

        mock_client.request.side_effect = mock_request

        agent = ReconnaissanceAgent(client=mock_client)
        report = await agent.execute_reconnaissance(base_plan)

        discovered_urls = {e.url for e in report.endpoints_discovered}
        assert "https://app.example.com" in discovered_urls
        assert "https://app.example.com/about" in discovered_urls
        assert "https://app.example.com/contact" in discovered_urls
        # External URL must NOT be in discovered endpoints
        assert "https://external-partner.com/docs" not in discovered_urls
        assert report.total_requests_made == 3


# ===========================================================================
# 3. Scope, Redirects & Boundary Enforcement
# ===========================================================================

class TestReconnaissanceScopeAndLimits:
    @pytest.mark.anyio
    async def test_request_budget_stops_branching_crawl_at_exact_limit(
        self, base_plan, monkeypatch
    ):
        monkeypatch.setattr(
            "app.agents.reconnaissance.MAX_RECONNAISSANCE_REQUESTS", 3
        )
        base_plan.max_requests_per_second = 20
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        def response_for(_method, url, **_kwargs):
            links = {
                "https://app.example.com": (
                    '<a href="/a">A</a><a href="/b">B</a><a href="/c">C</a>'
                ),
                "https://app.example.com/a": (
                    '<a href="/d">D</a><a href="/e">E</a>'
                ),
            }.get(url, "")
            return SafeResponse(
                status_code=200,
                headers=httpx.Headers({"content-type": "text/html"}),
                content=f"<html>{links}</html>".encode(),
                elapsed_ms=1.0,
                url=url,
            )

        mock_client.request.side_effect = response_for
        report = await ReconnaissanceAgent(client=mock_client).execute_reconnaissance(
            base_plan, ReconnaissanceRequest(max_requests=3)
        )

        assert report.total_requests_made == 3
        assert mock_client.request.await_count == 3
        assert report.completion_status is ReconnaissanceCompletionStatus.PARTIAL
        assert (
            report.termination_reason
            is ReconnaissanceTerminationReason.REQUEST_BUDGET_EXHAUSTED
        )

    @pytest.mark.anyio
    async def test_redirect_requests_count_toward_budget(self, base_plan, monkeypatch):
        monkeypatch.setattr(
            "app.agents.reconnaissance.MAX_RECONNAISSANCE_REQUESTS", 2
        )
        base_plan.max_requests_per_second = 20
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        def redirect_response(method, url, **_kwargs):
            assert method == "GET"
            target = "/second" if url == "https://app.example.com" else "/third"
            return SafeResponse(
                status_code=302,
                headers=httpx.Headers({"location": target}),
                content=b"",
                elapsed_ms=1.0,
                url=url,
            )

        mock_client.request.side_effect = redirect_response
        report = await ReconnaissanceAgent(client=mock_client).execute_reconnaissance(
            base_plan, ReconnaissanceRequest(max_requests=2)
        )

        assert report.total_requests_made == 2
        assert mock_client.request.await_count == 2
        assert report.completion_status is ReconnaissanceCompletionStatus.PARTIAL
        assert (
            report.termination_reason
            is ReconnaissanceTerminationReason.REQUEST_BUDGET_EXHAUSTED
        )

    @pytest.mark.anyio
    async def test_failed_dispatched_request_counts_toward_budget(
        self, base_plan, monkeypatch
    ):
        monkeypatch.setattr(
            "app.agents.reconnaissance.MAX_RECONNAISSANCE_REQUESTS", 1
        )
        base_plan.max_requests_per_second = 20
        mock_client = AsyncMock(spec=SafeScopedHttpClient)
        mock_client.request.side_effect = RequestTimeoutError("request timed out")
        report = await ReconnaissanceAgent(client=mock_client).execute_reconnaissance(
            base_plan, ReconnaissanceRequest(max_requests=1)
        )

        assert report.total_requests_made == 1
        assert mock_client.request.await_count == 1
        assert report.completion_status is ReconnaissanceCompletionStatus.COMPLETED
        assert report.inaccessible_endpoints

    @pytest.mark.anyio
    async def test_independent_assessments_receive_independent_request_budgets(
        self, base_plan, monkeypatch
    ):
        monkeypatch.setattr(
            "app.agents.reconnaissance.MAX_RECONNAISSANCE_REQUESTS", 1
        )
        base_plan.max_requests_per_second = 20
        client = AsyncMock(spec=SafeScopedHttpClient)
        client.request.return_value = SafeResponse(
            status_code=200,
            headers=httpx.Headers({"content-type": "text/html"}),
            content=b'<a href="/next">Next</a>',
            elapsed_ms=1.0,
            url=base_plan.target_url,
        )
        agent = ReconnaissanceAgent(client=client)

        first = await agent.execute_reconnaissance(
            base_plan, ReconnaissanceRequest(max_requests=1)
        )
        base_plan.assessment_id = uuid.uuid4()
        second = await agent.execute_reconnaissance(
            base_plan, ReconnaissanceRequest(max_requests=1)
        )

        assert first.total_requests_made == second.total_requests_made == 1
        assert client.request.await_count == 2

    @pytest.mark.anyio
    async def test_deadline_cancels_slow_request_and_preserves_partial_observations(
        self, base_plan, monkeypatch
    ):
        monkeypatch.setattr(
            "app.agents.reconnaissance.MAX_RECONNAISSANCE_DURATION_SECONDS", 1
        )
        base_plan.max_requests_per_second = 20
        started = asyncio.Event()
        cancelled = asyncio.Event()
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        async def never_finishes(_method, _url, **_kwargs):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

        mock_client.request.side_effect = never_finishes
        report = await ReconnaissanceAgent(client=mock_client).execute_reconnaissance(
            base_plan, ReconnaissanceRequest(max_duration_seconds=1)
        )

        assert started.is_set()
        assert cancelled.is_set()
        assert mock_client.request.await_count == 1
        assert report.total_requests_made == 1
        assert report.completion_status is ReconnaissanceCompletionStatus.PARTIAL
        assert (
            report.termination_reason
            is ReconnaissanceTerminationReason.DEADLINE_EXCEEDED
        )
        assert report.inaccessible_endpoints

    @pytest.mark.anyio
    async def test_fake_monotonic_clock_deadline_stops_queued_urls(
        self, base_plan, monkeypatch
    ):
        monkeypatch.setattr(
            "app.agents.reconnaissance.MAX_RECONNAISSANCE_DURATION_SECONDS", 5
        )
        base_plan.max_requests_per_second = 20
        clock = [10.0]
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        async def request(_method, url, **_kwargs):
            clock[0] = 15.0
            return SafeResponse(
                status_code=200,
                headers=httpx.Headers({"content-type": "text/html"}),
                content=b'<a href="/queued">Queued</a>',
                elapsed_ms=1.0,
                url=url,
            )

        mock_client.request.side_effect = request
        report = await ReconnaissanceAgent(
            client=mock_client, monotonic_clock=lambda: clock[0]
        ).execute_reconnaissance(
            base_plan, ReconnaissanceRequest(max_duration_seconds=5)
        )

        assert report.total_requests_made == 1
        assert mock_client.request.await_count == 1
        assert report.elapsed_seconds == 5
        assert report.completion_status is ReconnaissanceCompletionStatus.PARTIAL
        assert (
            report.termination_reason
            is ReconnaissanceTerminationReason.DEADLINE_EXCEEDED
        )
    @pytest.mark.anyio
    async def test_crawl_depth_limit_enforced(self, base_plan):
        """Crawl stops extracting links once maximum depth is reached."""
        base_plan.max_crawl_depth = 1  # Depth 0 (seed) -> Depth 1 (about) -> Stop!
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        def mock_request(method, url):
            if url == "https://app.example.com":
                # Depth 0: links to /depth1
                content = b'<html><body><a href="/depth1">Level 1</a></body></html>'
            elif url == "https://app.example.com/depth1":
                # Depth 1: links to /depth2 (which must NOT be crawled because max_depth=1)
                content = b'<html><body><a href="/depth2">Level 2</a></body></html>'
            elif url == "https://app.example.com/depth2":
                content = b'<html><body>Level 2 Page</body></html>'
            else:
                content = b'<html><body>Unknown</body></html>'

            return SafeResponse(
                status_code=200,
                headers=httpx.Headers({"content-type": "text/html"}),
                content=content,
                elapsed_ms=10.0,
                url=url,
            )

        mock_client.request.side_effect = mock_request

        agent = ReconnaissanceAgent(client=mock_client)
        report = await agent.execute_reconnaissance(base_plan)

        discovered_urls = {e.url for e in report.endpoints_discovered}
        assert "https://app.example.com" in discovered_urls
        assert "https://app.example.com/depth1" in discovered_urls
        assert "https://app.example.com/depth2" not in discovered_urls
        assert report.total_requests_made == 2

    @pytest.mark.anyio
    async def test_duplicate_urls_prevented(self, base_plan):
        """Duplicate links are fetched exactly once."""
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        # Seed page links to /about twice, with different fragments
        html = b'<html><body><a href="/about#team">About 1</a><a href="/about#contact">About 2</a></body></html>'
        mock_client.request.return_value = SafeResponse(
            status_code=200,
            headers=httpx.Headers({"content-type": "text/html"}),
            content=html,
            elapsed_ms=10.0,
            url="https://app.example.com",
        )

        agent = ReconnaissanceAgent(client=mock_client)
        report = await agent.execute_reconnaissance(base_plan)

        # Total requests should be 2: seed + /about (not 3!)
        assert report.total_requests_made == 2
        urls = [e.url for e in report.endpoints_discovered]
        assert urls.count("https://app.example.com/about") == 1

    @pytest.mark.anyio
    async def test_excluded_paths_never_requested(self, base_plan):
        """Links pointing to excluded paths (/logout, /delete) are not fetched."""
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        html = (
            b'<html><body>'
            b'<a href="/logout">Logout</a>'
            b'<a href="/delete/account">Delete Account</a>'
            b'<a href="/profile">Profile</a>'
            b'</body></html>'
        )
        mock_client.request.return_value = SafeResponse(
            status_code=200,
            headers=httpx.Headers({"content-type": "text/html"}),
            content=html,
            elapsed_ms=10.0,
            url="https://app.example.com",
        )

        agent = ReconnaissanceAgent(client=mock_client)
        report = await agent.execute_reconnaissance(base_plan)

        discovered_urls = {e.url for e in report.endpoints_discovered}
        assert "https://app.example.com/logout" not in discovered_urls
        assert "https://app.example.com/delete/account" not in discovered_urls
        assert "https://app.example.com/profile" in discovered_urls

    @pytest.mark.anyio
    async def test_manual_redirect_within_scope_followed(self, base_plan):
        """In-scope redirects (e.g. /home -> /dashboard) are safely followed."""
        mock_client = AsyncMock(spec=SafeScopedHttpClient)

        def mock_request(method, url):
            if url == "https://app.example.com":
                return SafeResponse(
                    status_code=302,
                    headers=httpx.Headers({"location": "/dashboard"}),
                    content=b"",
                    elapsed_ms=10.0,
                    url=url,
                )
            elif url == "https://app.example.com/dashboard":
                return SafeResponse(
                    status_code=200,
                    headers=httpx.Headers({"content-type": "text/html"}),
                    content=b"<html><body>Dashboard</body></html>",
                    elapsed_ms=12.0,
                    url=url,
                )
            return SafeResponse(status_code=404, headers=httpx.Headers(), content=b"", elapsed_ms=5.0, url=url)

        mock_client.request.side_effect = mock_request

        agent = ReconnaissanceAgent(client=mock_client)
        report = await agent.execute_reconnaissance(base_plan)

        discovered_urls = {e.url for e in report.endpoints_discovered}
        assert "https://app.example.com" in discovered_urls
        assert "https://app.example.com/dashboard" in discovered_urls

    @pytest.mark.anyio
    async def test_out_of_scope_redirect_blocked(self, base_plan):
        """Redirects to external hosts or subdomains are intercepted and blocked."""
        mock_client = AsyncMock(spec=SafeScopedHttpClient)
        mock_client.request.return_value = SafeResponse(
            status_code=302,
            headers=httpx.Headers({"location": "https://malicious.org/phish"}),
            content=b"",
            elapsed_ms=10.0,
            url="https://app.example.com",
        )

        agent = ReconnaissanceAgent(client=mock_client)
        report = await agent.execute_reconnaissance(base_plan)

        assert "https://malicious.org/phish" in report.out_of_scope_redirects_blocked
        # Malicious destination is never added to discovered endpoints
        discovered_urls = {e.url for e in report.endpoints_discovered}
        assert "https://malicious.org/phish" not in discovered_urls
        # Total requests remains 1 (redirect was NOT fetched)
        assert report.total_requests_made == 1


# ===========================================================================
# 4. Inaccessible Endpoints & Observation Invariants
# ===========================================================================

class TestReconnaissanceObservationInvariants:
    @pytest.mark.anyio
    async def test_inaccessible_pages_recorded_as_observations_not_findings(self, base_plan):
        """4xx/5xx responses are recorded as neutral observations and do not alter FindingRecord."""
        mock_client = AsyncMock(spec=SafeScopedHttpClient)
        mock_client.request.return_value = SafeResponse(
            status_code=404,
            headers=httpx.Headers({"content-type": "text/plain"}),
            content=b"Not Found",
            elapsed_ms=15.0,
            url="https://app.example.com",
        )

        agent = ReconnaissanceAgent(client=mock_client)
        report = await agent.execute_reconnaissance(base_plan)

        assert len(report.inaccessible_endpoints) == 1
        assert "404" in report.inaccessible_endpoints[0]

        # Invariant: Finding repository is NOT touched
        findings = finding_repository.get_by_assessment_id(base_plan.assessment_id)
        assert len(findings) == 0

    @pytest.mark.anyio
    async def test_no_scanners_or_llm_invoked(self, base_plan):
        """Reconnaissance Agent must not execute Semgrep, pip-audit, or OpenRouter."""
        mock_client = AsyncMock(spec=SafeScopedHttpClient)
        mock_client.request.return_value = SafeResponse(
            status_code=200,
            headers=httpx.Headers({"content-type": "text/html"}),
            content=b"<html><body>Test</body></html>",
            elapsed_ms=10.0,
            url="https://app.example.com",
        )

        with patch("subprocess.run") as mock_subproc, \
             patch("app.llm.openrouter.OpenRouterProvider.get_advisory") as mock_llm:
            agent = ReconnaissanceAgent(client=mock_client)
            report = await agent.execute_reconnaissance(base_plan)

            assert report.total_requests_made == 1
            assert mock_subproc.call_count == 0
            assert mock_llm.call_count == 0
