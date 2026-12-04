"""Reconnaissance Agent for the Vigil Runtime Security Assessment Engine.

Performs controlled, non-destructive surface discovery strictly within an
authorized AssessmentPlanRecord.

Safety & Scope Invariants:
- Must consume an existing AssessmentPlanRecord with status READY.
- Bounded to exact authorized scheme, host, and port.
- Manual redirect verification: redirects outside the authorized scope are blocked.
- HTML links extracted using standard html.parser (no JavaScript execution).
- Strictly non-destructive: only GET and HEAD methods used. No forms submitted.
- Rate limits and maximum crawl depth enforced across the assessment.
- Neutral observations only: does not create or alter FindingRecord validation_status.
"""

import asyncio
from datetime import datetime, timezone
from html.parser import HTMLParser
import time
from typing import Dict, List, Optional, Set, Tuple
import urllib.parse
import uuid

from app.agents.safe_client import SafeResponse, SafeScopedHttpClient
from app.core.config import settings
from app.core.resource_limits import (
    MAX_RECONNAISSANCE_DURATION_SECONDS,
    MAX_RECONNAISSANCE_REQUESTS,
)
from app.models.plan import AssessmentPlanRecord, PlanStatus
from app.models.reconnaissance import (
    DiscoveredEndpoint,
    HeaderStatus,
    ReconnaissanceCompletionStatus,
    ReconnaissanceReport,
    ReconnaissanceRequest,
    ReconnaissanceTerminationReason,
    SecurityHeaderObservation,
    TechnologyObservation,
)


class ReconnaissanceError(Exception):
    """Base exception for reconnaissance agent failures."""


class InvalidPlanStateError(ReconnaissanceError):
    """Raised when the plan is not in a READY state."""


class InvalidReconnaissanceRequestError(ReconnaissanceError):
    """Raised when reconnaissance overrides exceed the governing plan limits."""


class SimpleHtmlExtractor(HTMLParser):
    """Standard library parser extracting links and generator meta tags without executing code."""

    def __init__(self) -> None:
        super().__init__()
        self.links: List[str] = []
        self.generator_tag: Optional[str] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr_dict = {k.lower(): v for k, v in attrs if v is not None}
        lower_tag = tag.lower()

        if lower_tag == "a":
            href = attr_dict.get("href")
            if href and len(self.links) < 500:  # reasonable cap per page
                self.links.append(href)
        elif lower_tag == "meta":
            if attr_dict.get("name", "").lower() == "generator":
                self.generator_tag = attr_dict.get("content")


# Standard security headers to audit on responses
_SECURITY_HEADER_CHECKS = [
    (
        "Strict-Transport-Security",
        "Enforces HTTPS connections and protects against man-in-the-middle attacks.",
    ),
    (
        "Content-Security-Policy",
        "Restricts sources of executable scripts, stylesheets, and resources to mitigate XSS.",
    ),
    (
        "X-Content-Type-Options",
        "Prevents MIME-type sniffing (recommended: 'nosniff').",
    ),
    (
        "X-Frame-Options",
        "Protects against clickjacking by controlling if the page can be framed (DENY or SAMEORIGIN).",
    ),
    (
        "Referrer-Policy",
        "Controls how much referrer information is sent with requests.",
    ),
    (
        "Permissions-Policy",
        "Controls browser features and APIs (e.g. camera, geolocation, microphone).",
    ),
]


class ReconnaissanceAgent:
    """Agent that performs passive and active surface discovery within an authorized plan."""

    def __init__(
        self,
        client: Optional[SafeScopedHttpClient] = None,
        *,
        monotonic_clock=time.monotonic,
    ) -> None:
        self.client = client
        self._monotonic_clock = monotonic_clock

    async def execute_reconnaissance(
        self,
        plan: AssessmentPlanRecord,
        request_overrides: Optional[ReconnaissanceRequest] = None,
    ) -> ReconnaissanceReport:
        """Execute bounded reconnaissance against the planned target origin.

        Preconditions:
        - plan.status must be PlanStatus.READY.
        - plan.authorization_confirmed must be True.
        """
        if plan.status != PlanStatus.READY:
            raise InvalidPlanStateError(
                f"Assessment plan '{plan.plan_id}' is in status '{plan.status.value}'. "
                "Reconnaissance can only proceed against plans in 'ready' status."
            )

        if not plan.authorization_confirmed:
            raise InvalidPlanStateError(
                f"Assessment plan '{plan.plan_id}' does not have confirmed operator authorization."
            )

        if request_overrides is not None:
            if (
                request_overrides.max_depth is not None
                and request_overrides.max_depth > plan.max_crawl_depth
            ):
                raise InvalidReconnaissanceRequestError(
                    "Requested crawl depth exceeds the assessment plan limit."
                )
            if (
                request_overrides.rate_limit is not None
                and request_overrides.rate_limit
                > plan.max_requests_per_second
            ):
                raise InvalidReconnaissanceRequestError(
                    "Requested rate limit exceeds the assessment plan limit."
                )
            if (
                request_overrides.max_requests is not None
                and request_overrides.max_requests > MAX_RECONNAISSANCE_REQUESTS
            ):
                raise InvalidReconnaissanceRequestError(
                    "Requested request budget exceeds Vigil's hard limit."
                )
            if (
                request_overrides.max_duration_seconds is not None
                and request_overrides.max_duration_seconds
                > MAX_RECONNAISSANCE_DURATION_SECONDS
            ):
                raise InvalidReconnaissanceRequestError(
                    "Requested duration exceeds Vigil's hard limit."
                )

        # 1. Resolve limits
        max_depth = (
            request_overrides.max_depth
            if request_overrides and request_overrides.max_depth is not None
            else plan.max_crawl_depth
        )
        rate_limit = (
            request_overrides.rate_limit
            if request_overrides and request_overrides.rate_limit is not None
            else plan.max_requests_per_second
        )
        min_request_interval = 1.0 / max(1, rate_limit)
        request_budget = (
            request_overrides.max_requests
            if request_overrides and request_overrides.max_requests is not None
            else MAX_RECONNAISSANCE_REQUESTS
        )
        duration_budget = (
            request_overrides.max_duration_seconds
            if request_overrides
            and request_overrides.max_duration_seconds is not None
            else MAX_RECONNAISSANCE_DURATION_SECONDS
        )

        # 2. Initialize safe client if not supplied
        client = self.client or SafeScopedHttpClient(
            allow_local_targets=(
                plan.local_target_authorized or settings.allow_local_targets
            ),
            planned_local_host=plan.allowed_host,
            loopback_only=plan.local_target_authorized,
        )

        started_at = datetime.now(timezone.utc)
        start_monotonic = self._monotonic_clock()
        deadline = start_monotonic + duration_budget

        # Crawl state
        # Queue item: (url: str, depth: int, parent_url: Optional[str], redirect_hops: int)
        queue: List[Tuple[str, int, Optional[str], int]] = [(plan.target_url, 0, None, 0)]
        queued_urls = {plan.target_url}
        visited_urls: Set[str] = set()
        endpoints_discovered: List[DiscoveredEndpoint] = []
        security_headers_map: Dict[str, SecurityHeaderObservation] = {}
        technologies_map: Dict[str, TechnologyObservation] = {}
        out_of_scope_redirects_blocked: List[str] = []
        inaccessible_endpoints: List[str] = []
        errors_encountered: List[str] = []
        total_requests = 0
        termination_reason: Optional[ReconnaissanceTerminationReason] = None

        last_request_time = 0.0

        def count_dispatched_request() -> None:
            nonlocal total_requests
            total_requests += 1

        # Sequential BFS crawling
        while queue:
            if total_requests >= request_budget:
                termination_reason = (
                    ReconnaissanceTerminationReason.REQUEST_BUDGET_EXHAUSTED
                )
                break

            current_url, depth, parent_url, redirect_hops = queue.pop(0)

            # Normalize URL (strip fragment)
            parsed_current = urllib.parse.urlsplit(current_url)
            clean_url = urllib.parse.urlunsplit(
                (parsed_current.scheme, parsed_current.netloc, parsed_current.path or "", parsed_current.query, "")
            )

            if clean_url in visited_urls:
                continue
            queued_urls.discard(clean_url)
            visited_urls.add(clean_url)

            # Double check in-scope invariant before making request
            if not plan.is_in_scope(clean_url):
                out_of_scope_redirects_blocked.append(clean_url)
                continue

            remaining = deadline - self._monotonic_clock()
            if remaining <= 0:
                termination_reason = (
                    ReconnaissanceTerminationReason.DEADLINE_EXCEEDED
                )
                break
            # Enforce assessment-wide rate limiting
            now = self._monotonic_clock()
            elapsed_since_last = now - last_request_time
            if elapsed_since_last < min_request_interval:
                await asyncio.sleep(
                    min(min_request_interval - elapsed_since_last, remaining)
                )

            remaining = deadline - self._monotonic_clock()
            if remaining <= 0:
                termination_reason = (
                    ReconnaissanceTerminationReason.DEADLINE_EXCEEDED
                )
                break

            last_request_time = self._monotonic_clock()

            # Fetch endpoint safely
            try:
                if type(client) is SafeScopedHttpClient:
                    request_kwargs = {
                        "timeout": remaining,
                        "on_dispatch": count_dispatched_request,
                    }
                else:
                    request_kwargs = {}
                    count_dispatched_request()
                async with asyncio.timeout(remaining):
                    response: SafeResponse = await client.request(
                        "GET", clean_url, **request_kwargs
                    )
            except TimeoutError:
                errors_encountered.append(
                    f"Request deadline exceeded for {clean_url}."
                )
                inaccessible_endpoints.append(
                    f"{clean_url} (Error: RequestTimeoutError)"
                )
                termination_reason = (
                    ReconnaissanceTerminationReason.DEADLINE_EXCEEDED
                )
                break
            except Exception as exc:
                errors_encountered.append(f"Request failed for {clean_url}: {exc}")
                inaccessible_endpoints.append(f"{clean_url} (Error: {type(exc).__name__})")
                if self._monotonic_clock() >= deadline:
                    termination_reason = (
                        ReconnaissanceTerminationReason.DEADLINE_EXCEEDED
                    )
                    break
                continue

            content_type = response.headers.get("content-type", "")

            # Record discovered endpoint
            endpoints_discovered.append(
                DiscoveredEndpoint(
                    url=clean_url,
                    method="GET",
                    status_code=response.status_code,
                    content_type=content_type,
                    response_time_ms=round(response.elapsed_ms, 2),
                    crawl_depth=depth,
                    discovered_via=parent_url,
                    response_size_bytes=len(response.content),
                )
            )

            # Record inaccessible endpoints (4xx / 5xx) as neutral observations
            if response.status_code >= 400:
                inaccessible_endpoints.append(f"{clean_url} (HTTP {response.status_code})")

            # 3. Handle Manual Redirects (301, 302, 303, 307, 308)
            if response.status_code in (301, 302, 303, 307, 308):
                location = response.headers.get("location")
                if location:
                    resolved_redirect = urllib.parse.urljoin(clean_url, location.strip())
                    # Strip fragment
                    parsed_red = urllib.parse.urlsplit(resolved_redirect)
                    clean_redirect = urllib.parse.urlunsplit(
                        (parsed_red.scheme, parsed_red.netloc, parsed_red.path or "", parsed_red.query, "")
                    )

                    # Validate redirect against plan scope
                    if plan.is_in_scope(clean_redirect):
                        if (
                            redirect_hops < 5
                            and clean_redirect not in visited_urls
                            and clean_redirect not in queued_urls
                        ):
                            queue.append((clean_redirect, depth, clean_url, redirect_hops + 1))
                            queued_urls.add(clean_redirect)
                    else:
                        out_of_scope_redirects_blocked.append(clean_redirect)
                continue

            # 4. Passive Technology Extraction from Response Headers
            server_header = response.headers.get("server")
            if server_header and "server" not in technologies_map:
                technologies_map["server"] = TechnologyObservation(
                    name=server_header.strip(),
                    category="server",
                    confidence="high",
                    evidence=f"Server: {server_header}",
                )

            powered_by = response.headers.get("x-powered-by")
            if powered_by and "powered_by" not in technologies_map:
                technologies_map["powered_by"] = TechnologyObservation(
                    name=powered_by.strip(),
                    category="framework",
                    confidence="high",
                    evidence=f"X-Powered-By: {powered_by}",
                )

            # Passive technology inference from known cookie names
            set_cookie = response.headers.get("set-cookie", "")
            if "PHPSESSID" in set_cookie and "php" not in technologies_map:
                technologies_map["php"] = TechnologyObservation(
                    name="PHP",
                    category="language",
                    confidence="high",
                    evidence="Set-Cookie: PHPSESSID",
                )
            if ("csrftoken" in set_cookie or "sessionid" in set_cookie) and "django" not in technologies_map:
                technologies_map["django"] = TechnologyObservation(
                    name="Django",
                    category="framework",
                    confidence="medium",
                    evidence="Set-Cookie contains Django standard cookie names",
                )

            # 5. Security Headers Audit
            for header_name, recommendation in _SECURITY_HEADER_CHECKS:
                # STS is only relevant for HTTPS
                if header_name == "Strict-Transport-Security" and plan.allowed_scheme != "https":
                    continue

                if header_name not in security_headers_map:
                    val = response.headers.get(header_name)
                    if val is not None:
                        security_headers_map[header_name] = SecurityHeaderObservation(
                            header_name=header_name,
                            status=HeaderStatus.PRESENT,
                            value=val.strip(),
                            recommendation=recommendation,
                        )
                    else:
                        security_headers_map[header_name] = SecurityHeaderObservation(
                            header_name=header_name,
                            status=HeaderStatus.MISSING,
                            value=None,
                            recommendation=recommendation,
                        )

            # 6. Same-Origin HTML Link Discovery (Only for HTML content types within depth limit)
            if self._monotonic_clock() >= deadline:
                termination_reason = (
                    ReconnaissanceTerminationReason.DEADLINE_EXCEEDED
                )
                break

            is_html = any(t in content_type.lower() for t in ("text/html", "application/xhtml+xml"))
            if (
                is_html
                and depth < max_depth
            ):
                extractor = SimpleHtmlExtractor()
                try:
                    extractor.feed(response.text)
                except Exception:
                    pass

                # Inspect generator meta tag
                if extractor.generator_tag and "generator" not in technologies_map:
                    technologies_map["generator"] = TechnologyObservation(
                        name=extractor.generator_tag.strip(),
                        category="cms",
                        confidence="high",
                        evidence=f'<meta name="generator" content="{extractor.generator_tag}">',
                    )

                # Process discovered links
                for link in extractor.links:
                    cleaned_link = link.strip()
                    if not cleaned_link or cleaned_link.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
                        continue

                    resolved_link = urllib.parse.urljoin(clean_url, cleaned_link)
                    parsed_link = urllib.parse.urlsplit(resolved_link)
                    clean_child_url = urllib.parse.urlunsplit(
                        (parsed_link.scheme, parsed_link.netloc, parsed_link.path or "", parsed_link.query, "")
                    )

                    # Only enqueue links that are strictly in scope
                    if plan.is_in_scope(clean_child_url):
                        if (
                            clean_child_url not in visited_urls
                            and clean_child_url not in queued_urls
                        ):
                            queue.append((clean_child_url, depth + 1, clean_url, 0))
                            queued_urls.add(clean_child_url)

        completed_at = datetime.now(timezone.utc)
        elapsed_seconds = max(0.0, self._monotonic_clock() - start_monotonic)

        return ReconnaissanceReport(
            report_id=uuid.uuid4(),
            assessment_id=plan.assessment_id,
            plan_id=plan.plan_id,
            target_origin=plan.allowed_origin,
            total_requests_made=total_requests,
            elapsed_seconds=elapsed_seconds,
            completion_status=(
                ReconnaissanceCompletionStatus.PARTIAL
                if termination_reason is not None
                else ReconnaissanceCompletionStatus.COMPLETED
            ),
            termination_reason=termination_reason,
            endpoints_discovered=endpoints_discovered,
            security_headers=list(security_headers_map.values()),
            technologies_detected=list(technologies_map.values()),
            out_of_scope_redirects_blocked=list(dict.fromkeys(out_of_scope_redirects_blocked)),
            inaccessible_endpoints=list(dict.fromkeys(inaccessible_endpoints)),
            errors_encountered=errors_encountered,
            started_at=started_at,
            completed_at=completed_at,
        )
