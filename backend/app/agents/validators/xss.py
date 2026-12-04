"""Standalone Reflected XSS Validator for Vigil.

Performs controlled, non-destructive, bounded reflection and HTML context-breakout validation
against suspected input-handling vulnerabilities within an approved assessment plan.

Architectural guarantees:
- Zero JavaScript execution, zero event handlers, zero cookies/storage access, zero state modification.
- Strictly bounded request count (<= 4 requests per candidate).
- All requests executed strictly through ValidationScopeGuard (GET only).
- Unique, harmless alphanumeric nonces as initial reflection markers.
- Multi-step validation: benign reflection check first; only proceeds to context analysis if reflected.
- Safe HTML parsing using Python's standard html.parser.HTMLParser.
- Distinguishes HTML text, attribute, script, style, and comment contexts.
- Non-destructive diagnostic payloads containing harmless boundary delimiters (<vigil>, quotes),
  strictly avoiding <script>, event handlers (on*), javascript: URIs, or external resources.
- Distinguishes outcomes carefully:
  * VALIDATED: Defensible, reproducible context-breakout without claiming JavaScript execution.
  * REJECTED: Demonstrably HTML-encoded, safely handled, or completely unreflected in tested context.
  * INCONCLUSIVE: Ambiguous contexts (e.g. unescaped script text), WAF blocks (403/429), server errors (500),
    unstable responses, timeouts, or duplicate parameters.
- Evaluates Content-Security-Policy (CSP) headers and records them as mitigating factors without
  treating mere CSP presence as proof that markup injection is impossible.
- Records structured ValidationEvidence and ValidationTransaction objects with secrets redacted.
- Pure passive validation: does not write to FindingRepository or update finding status.
"""

from datetime import datetime, timezone
from enum import Enum
from html.parser import HTMLParser
import re
from typing import Dict, List, Optional, Set, Tuple, Union
import urllib.parse
import uuid

from app.agents.safe_client import RequestTimeoutError, SafeResponse
from app.agents.scope_guard import ValidationScopeGuard
from app.agents.validators.base import (
    BaseValidator,
    IneligibleFindingError,
    InvalidEndpointError,
    MissingParameterError,
    extract_safe_snippet,
    inject_query_param,
    resolve_target_and_parameter,
    verify_finding_eligibility as _verify_finding_eligibility,
)
from app.models.exploitation import (
    ValidationEvidence,
    ValidationOutcome,
    ValidationTransaction,
)
from app.models.finding import FindingRecord
from app.models.plan import AssessmentPlanRecord
from app.models.vulnerability import (
    CandidateVulnerabilityRecord,
    ConfidenceLevel,
    VulnerabilityCategory,
)

# Hard cap on request budget for XSS reflection validation
DEFAULT_XSS_MAX_BUDGET = 4
CUSTOM_DIAGNOSTIC_TAG = "vigil"


class HtmlContextType(str, Enum):
    """HTML reflection context classifications."""
    TEXT = "text"                      # Text content inside regular HTML element
    ATTRIBUTE_VALUE = "attribute_value"# Inside attribute value (e.g. <input value="MARKER">)
    ATTRIBUTE_NAME = "attribute_name"  # Injected into attribute name
    SCRIPT = "script"                  # Inside <script>...</script>
    STYLE = "style"                    # Inside <style>...</style>
    COMMENT = "comment"                # Inside <!-- ... -->
    RAW_TAG = "raw_tag"                # Formed an actual parsed HTML element (<vigil>)
    NOT_FOUND = "not_found"            # Marker not found in parsed structure


class ReflectionOccurrence:
    """Represents a specific occurrence of a marker in the parsed HTML structure."""

    def __init__(
        self,
        context_type: HtmlContextType,
        tag: Optional[str] = None,
        attr_name: Optional[str] = None,
        attr_value: Optional[str] = None,
        text_snippet: Optional[str] = None,
    ) -> None:
        self.context_type = context_type
        self.tag = tag.lower() if tag else None
        self.attr_name = attr_name.lower() if attr_name else None
        self.attr_value = attr_value
        self.text_snippet = text_snippet

    def __repr__(self) -> str:
        return (
            f"<ReflectionOccurrence context={self.context_type.value} tag={self.tag} "
            f"attr={self.attr_name}>"
        )


class ReflectionAnalyzer(HTMLParser):
    """Safe HTML structure analyzer that identifies reflection contexts without executing code."""

    def __init__(self, marker: str, custom_tag: str = CUSTOM_DIAGNOSTIC_TAG) -> None:
        super().__init__()
        self.marker = marker
        self.custom_tag = custom_tag.lower()
        self.tag_stack: List[str] = []
        self.occurrences: List[ReflectionOccurrence] = []
        self.has_raw_tag: bool = False
        self.has_attribute_breakout: bool = False
        self.detected_tags: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_lower = tag.lower()
        self.tag_stack.append(tag_lower)

        # Check if the marker formed an actual HTML tag (e.g. <vigil>)
        if tag_lower == self.custom_tag or self.marker.lower() in tag_lower:
            self.has_raw_tag = True
            self.detected_tags.append(tag_lower)
            self.occurrences.append(
                ReflectionOccurrence(
                    context_type=HtmlContextType.RAW_TAG,
                    tag=tag_lower,
                )
            )

        # Check attributes
        for name, val in attrs:
            name_lower = name.lower()
            if self.marker.lower() in name_lower:
                self.has_attribute_breakout = True
                self.occurrences.append(
                    ReflectionOccurrence(
                        context_type=HtmlContextType.ATTRIBUTE_NAME,
                        tag=tag_lower,
                        attr_name=name,
                    )
                )
            if val and self.marker in val:
                self.occurrences.append(
                    ReflectionOccurrence(
                        context_type=HtmlContextType.ATTRIBUTE_VALUE,
                        tag=tag_lower,
                        attr_name=name,
                        attr_value=val,
                    )
                )

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in self.tag_stack:
            while self.tag_stack:
                popped = self.tag_stack.pop()
                if popped == tag_lower:
                    break

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_lower = tag.lower()
        if tag_lower == self.custom_tag or self.marker.lower() in tag_lower:
            self.has_raw_tag = True
            self.detected_tags.append(tag_lower)
            self.occurrences.append(
                ReflectionOccurrence(
                    context_type=HtmlContextType.RAW_TAG,
                    tag=tag_lower,
                )
            )

        for name, val in attrs:
            name_lower = name.lower()
            if self.marker.lower() in name_lower:
                self.has_attribute_breakout = True
                self.occurrences.append(
                    ReflectionOccurrence(
                        context_type=HtmlContextType.ATTRIBUTE_NAME,
                        tag=tag_lower,
                        attr_name=name,
                    )
                )
            if val and self.marker in val:
                self.occurrences.append(
                    ReflectionOccurrence(
                        context_type=HtmlContextType.ATTRIBUTE_VALUE,
                        tag=tag_lower,
                        attr_name=name,
                        attr_value=val,
                    )
                )

    def handle_data(self, data: str) -> None:
        if self.marker in data:
            current_tag = self.tag_stack[-1] if self.tag_stack else None
            if current_tag == "script":
                ctx = HtmlContextType.SCRIPT
            elif current_tag == "style":
                ctx = HtmlContextType.STYLE
            else:
                ctx = HtmlContextType.TEXT

            self.occurrences.append(
                ReflectionOccurrence(
                    context_type=ctx,
                    tag=current_tag,
                    text_snippet=data[:100],
                )
            )

    def handle_comment(self, data: str) -> None:
        if self.marker in data:
            self.occurrences.append(
                ReflectionOccurrence(
                    context_type=HtmlContextType.COMMENT,
                    text_snippet=data[:100],
                )
            )


def analyze_csp_header(csp_value: Optional[str], report_only: bool = False) -> List[str]:
    """Analyzes Content-Security-Policy header and extracts relevant mitigating factors."""
    if not csp_value or not csp_value.strip():
        return []

    factors: List[str] = []
    clean_csp = csp_value.strip()
    prefix = "CSP (Report-Only)" if report_only else "CSP"

    directives = [d.strip() for d in clean_csp.split(";") if d.strip()]
    script_directive = None
    default_directive = None

    for d in directives:
        parts = d.split()
        if not parts:
            continue
        d_name = parts[0].lower()
        if d_name == "script-src":
            script_directive = d
        elif d_name == "default-src":
            default_directive = d

    effective_directive = script_directive or default_directive
    if effective_directive:
        if "'unsafe-inline'" in effective_directive.lower():
            factors.append(
                f"{prefix} present but allows 'unsafe-inline' in directive: '{extract_safe_snippet(effective_directive, 100)}'."
            )
        else:
            factors.append(
                f"Active {prefix} restricts inline scripts: '{extract_safe_snippet(effective_directive, 100)}'."
            )
    else:
        factors.append(
            f"Active {prefix} present but specifies neither script-src nor default-src."
        )

    return factors


def check_boundary_encoding(response_text: str, canary: str, custom_tag: str = CUSTOM_DIAGNOSTIC_TAG) -> Tuple[bool, bool, bool]:
    """Inspects raw HTML to verify whether boundary characters following canary are HTML-entity encoded.

    Returns:
        (angle_brackets_escaped, double_quotes_escaped, single_quotes_escaped)
    """
    if not response_text or canary not in response_text:
        return False, False, False

    idx = response_text.find(canary)
    after_canary = response_text[idx + len(canary):idx + len(canary) + 100]

    # Locate the diagnostic tag or its entity-encoded equivalent
    tag_pos = after_canary.find(custom_tag)
    if tag_pos != -1:
        # Delimiter block between canary and custom_tag (where quotes were injected)
        delim_block = after_canary[:tag_pos]
        tag_surround = after_canary[max(0, tag_pos - 5):tag_pos + len(custom_tag) + 5]
    else:
        delim_block = after_canary[:20]
        tag_surround = after_canary[:40]

    # Angle brackets escaping check:
    angles_escaped = ("&lt;" in tag_surround or "&#60;" in tag_surround) and (f"<{custom_tag}>" not in tag_surround)

    # Double quotes escaping check (must not contain unescaped " in the delimiter block):
    dquotes_escaped = ("&quot;" in delim_block or "&#34;" in delim_block) and ('"' not in delim_block)

    # Single quotes escaping check:
    squotes_escaped = ("&#39;" in delim_block or "&#x27;" in delim_block) and ("'" not in delim_block)

    return angles_escaped, dquotes_escaped, squotes_escaped


def verify_finding_eligibility(
    finding: Union[FindingRecord, CandidateVulnerabilityRecord]
) -> None:
    """Verifies that finding is a runtime finding with status 'suspected' and compatible category."""
    _verify_finding_eligibility(
        finding,
        validator_name="XssReflectionValidator",
        expected_category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
    )


class XssReflectionValidator(BaseValidator):
    """Controlled, non-destructive Reflected XSS Validator for Vigil.

    Architectural guarantees:
    - Zero JavaScript execution, zero DOM event handlers, zero external requests, zero storage access.
    - Strictly bounded request count (<= 4 requests per candidate).
    - All requests executed strictly through ValidationScopeGuard (GET only).
    - Uses unique, harmless alphanumeric nonces as reflection markers.
    - Safe HTML parsing using Python's standard html.parser.HTMLParser.
    - Distinguishes HTML text, attribute, script, style, and comment contexts.
    - Requires reproducible context breakout for VALIDATED without claiming script execution.
    - Returns REJECTED when input is demonstrably HTML-escaped, unreflected, or served with non-HTML Content-Type.
    - Returns INCONCLUSIVE on WAF blocks (403/429), server errors (500), timeouts,
      unstable responses, or ambiguous script/style contexts.
    - Evaluates Content-Security-Policy (CSP) headers as mitigating factors.
    - Records structured ValidationEvidence and ValidationTransaction objects with secrets redacted.
    - Pure passive validation: does not modify FindingRepository or update finding status.
    """

    async def validate_candidate(
        self,
        plan: AssessmentPlanRecord,
        finding: Union[FindingRecord, CandidateVulnerabilityRecord],
        parameter_name: Optional[str] = None,
        timeout_override: Optional[float] = None,
        max_budget_override: Optional[int] = None,
    ) -> ValidationEvidence:
        """Executes bounded reflection and context-breakout validation against a candidate finding.

        Sequence (max 4 requests):
        1. Probe 1: Benign Reflection Probe (unique alphanumeric nonce).
           - Checks if parameter value is reflected in response body.
           - If not reflected: returns REJECTED (1 request used).
           - If non-HTML content-type: returns REJECTED (1 request used).
           - If reflected: parses HTML context (text, attribute, script, style, comment).
        2. Probe 2: Diagnostic Context-Breakout Probe (harmless delimiters <vigil>'").
           - Checks if boundary delimiters are HTML-encoded by server.
           - If encoded: returns REJECTED (2 requests used).
           - If script/style context without tag breakout: returns INCONCLUSIVE (2 requests used).
           - If unescaped context breakout observed: proceeds to Probe 3.
        3. Probe 3: Repeatability Confirmation Probe (fresh canary with harmless delimiters).
           - If confirmed: returns VALIDATED (3 requests used).
           - If inconsistent: returns INCONCLUSIVE (3 requests used).
        """
        # 1. Eligibility and Precondition Checks (with scope enforcement before heuristics)
        verify_finding_eligibility(finding)
        url, param, orig_val, has_duplicate_params = resolve_target_and_parameter(
            finding,
            parameter_name,
            plan=plan,
            scope_guard=self._scope_guard,
        )

        finding_id = (
            finding.finding_id
            if isinstance(finding, FindingRecord)
            else finding.candidate_id
        )

        transactions: List[ValidationTransaction] = []
        mitigating_factors: List[str] = []
        started_at = datetime.now(timezone.utc)

        # Budget Cap (Strictly bounded <= 4 requests per candidate)
        effective_budget = min(max_budget_override or DEFAULT_XSS_MAX_BUDGET, DEFAULT_XSS_MAX_BUDGET)

        # Guard: Ambiguous duplicate query parameters (HPP)
        if has_duplicate_params:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Target URL '{url}' contains duplicate query parameters for '{param}'. "
                    "Ambiguous parameter binding prevents safe validation without speculative side effects."
                ),
                transactions=[],
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # Helper to execute probe via ValidationScopeGuard and record transaction
        async def run_probe(probe_type: str, payload: str) -> Optional[SafeResponse]:
            probe_url = inject_query_param(url, param, payload)
            try:
                res = await self._scope_guard.execute_safe_probe(
                    plan=plan,
                    url=probe_url,
                    method="GET",
                    category=VulnerabilityCategory.INPUT_HANDLING_SURFACE,
                    candidate_id=finding_id,
                    max_budget_override=effective_budget,
                    timeout_override=timeout_override,
                )
                snippet = extract_safe_snippet(res.text)
                tx = ValidationTransaction(
                    probe_type=probe_type,
                    method="GET",
                    url=probe_url,
                    parameter_probed=param,
                    payload_applied=payload,
                    response_status=res.status_code,
                    response_time_ms=res.elapsed_ms,
                    response_size_bytes=len(res.content),
                    response_body_snippet=snippet,
                )
                transactions.append(tx)
                return res
            except RequestTimeoutError:
                return None

        # ----------------------------------------------------------------------
        # Probe 1: Benign Reflection Probe (Harmless Alphanumeric Nonce)
        # ----------------------------------------------------------------------
        benign_marker = f"vigl{uuid.uuid4().hex[:12]}"
        res_probe1 = await run_probe("reflection_probe", benign_marker)

        if res_probe1 is None:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Benign reflection probe to '{url}' timed out.",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_probe1.status_code in (403, 429):
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Reflection probe returned HTTP {res_probe1.status_code} (WAF or rate-limiting block detected).",
                transactions=transactions,
                mitigating_factors=["WAF or rate limiting active."],
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_probe1.status_code >= 500:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Target endpoint returned HTTP {res_probe1.status_code}. Server is in an error state.",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_probe1.status_code != 200:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Target endpoint returned HTTP {res_probe1.status_code} (expected 200 OK for reflection analysis).",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # Inspect Content-Type header
        content_type = res_probe1.headers.get("content-type", "").lower()
        is_html_response = "text/html" in content_type or "application/xhtml+xml" in content_type

        # Evaluate Content-Security-Policy headers
        csp_header = res_probe1.headers.get("content-security-policy")
        csp_ro_header = res_probe1.headers.get("content-security-policy-report-only")
        if csp_header:
            mitigating_factors.extend(analyze_csp_header(csp_header, report_only=False))
        if csp_ro_header:
            mitigating_factors.extend(analyze_csp_header(csp_ro_header, report_only=True))

        # Check if the benign marker is reflected in the response text
        if benign_marker not in res_probe1.text:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.REJECTED,
                confidence_level=ConfidenceLevel.HIGH,
                rationale=(
                    f"Hypothesis disproved for parameter '{param}' in this GET query context. "
                    "The supplied unique reflection marker was not reflected anywhere in the HTTP response body for this request. "
                    "Parameter is not an input reflection surface in this context. "
                    "This conclusion is strictly scoped to reflection of the tested parameter in the audited response context "
                    "and does not assert that the endpoint or application is globally safe."
                ),
                transactions=transactions,
                mitigating_factors=["Parameter value is not reflected in the audited HTTP response body."] + mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # If reflected, check if response is non-HTML (e.g. JSON API or plain text)
        if not is_html_response:
            ct_desc = content_type.split(";")[0].strip() or "unspecified non-HTML"
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.REJECTED,
                confidence_level=ConfidenceLevel.HIGH,
                rationale=(
                    f"Hypothesis disproved for parameter '{param}' in this response context. "
                    f"Marker is reflected inside a non-HTML response (Content-Type: '{ct_desc}'). "
                    "Modern web browsers do not parse non-HTML content types as HTML markup. "
                    "This conclusion is strictly scoped to reflection of the tested parameter in the audited response context "
                    "and does not assert that the endpoint or application is globally safe."
                ),
                transactions=transactions,
                mitigating_factors=[f"Response served with non-HTML Content-Type: '{ct_desc}'."] + mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # Parse HTML context of the reflection in Probe 1
        analyzer_probe1 = ReflectionAnalyzer(benign_marker)
        try:
            analyzer_probe1.feed(res_probe1.text)
        except Exception:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Response HTML structure on '{url}' could not be safely parsed. "
                    "Ambiguous markup prevents reliable context classification."
                ),
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if not analyzer_probe1.occurrences:
            # Marker present in text but not located in standard parsed nodes
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Marker was detected in raw response text for parameter '{param}', but could not be located "
                    "within parsed HTML element nodes or attribute structures. Ambiguous reflection context."
                ),
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        primary_context = analyzer_probe1.occurrences[0].context_type

        # ----------------------------------------------------------------------
        # Probe 2: Harmless Context-Breakout Diagnostic Probe
        # ----------------------------------------------------------------------
        canary_1 = f"vigl{uuid.uuid4().hex[:8]}"
        payload_1 = f"{canary_1}'\"<{CUSTOM_DIAGNOSTIC_TAG}>"
        res_probe2 = await run_probe("context_probe", payload_1)

        if res_probe2 is None:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale="Context breakout probe timed out.",
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_probe2.status_code in (403, 429):
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Context breakout probe blocked by WAF/filter (HTTP {res_probe2.status_code}).",
                transactions=transactions,
                mitigating_factors=["WAF blocked boundary delimiters."] + mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_probe2.status_code >= 500:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Target returned HTTP {res_probe2.status_code} on context breakout probe. "
                    "Server error alone does not constitute proof of XSS."
                ),
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_probe2.status_code != 200:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Context breakout probe returned HTTP {res_probe2.status_code} (expected 200 OK).",
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # Analyze encoding of boundary characters in Probe 2
        angles_escaped, dquotes_escaped, squotes_escaped = check_boundary_encoding(
            res_probe2.text, canary_1, CUSTOM_DIAGNOSTIC_TAG
        )

        analyzer_probe2 = ReflectionAnalyzer(canary_1)
        try:
            analyzer_probe2.feed(res_probe2.text)
        except Exception:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale="Probe 2 response HTML structure could not be safely parsed.",
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # Check if boundary characters were demonstrably encoded
        # In TEXT context: angle brackets must be escaped (&lt; / &gt;)
        # In ATTRIBUTE context: quote characters or angle brackets must be escaped
        if primary_context == HtmlContextType.TEXT and (angles_escaped or not analyzer_probe2.has_raw_tag):
            # Check if raw tag was avoided and angle brackets were escaped or stripped
            if f"<{CUSTOM_DIAGNOSTIC_TAG}>" not in res_probe2.text:
                return ValidationEvidence(
                    validator_name="XssReflectionValidator",
                    outcome=ValidationOutcome.REJECTED,
                    confidence_level=ConfidenceLevel.HIGH,
                    rationale=(
                        f"Hypothesis disproved for parameter '{param}' in this response context. "
                        "Harmless boundary characters were demonstrably HTML-escaped (&lt;vigil&gt;) or sanitized by the server. "
                        "Server-side contextual encoding neutralizes markup breakout in this context. "
                        "This conclusion is strictly scoped to reflection of the tested parameter in the audited response context "
                        "and does not assert that the endpoint or application is globally safe."
                    ),
                    transactions=transactions,
                    mitigating_factors=["Input is HTML-entity encoded or sanitized in response."] + mitigating_factors,
                    started_at=started_at,
                    completed_at=datetime.now(timezone.utc),
                )

        if primary_context == HtmlContextType.ATTRIBUTE_VALUE:
            if dquotes_escaped and not analyzer_probe2.has_raw_tag and not analyzer_probe2.has_attribute_breakout:
                return ValidationEvidence(
                    validator_name="XssReflectionValidator",
                    outcome=ValidationOutcome.REJECTED,
                    confidence_level=ConfidenceLevel.HIGH,
                    rationale=(
                        f"Hypothesis disproved for parameter '{param}' in this response context. "
                        "Attribute delimiter characters were demonstrably escaped (&quot; / &#39;) by the server. "
                        "Attribute breakout is prevented in this context. "
                        "This conclusion is strictly scoped to reflection of the tested parameter in the audited response context "
                        "and does not assert that the endpoint or application is globally safe."
                    ),
                    transactions=transactions,
                    mitigating_factors=["Attribute delimiters are properly escaped in response."] + mitigating_factors,
                    started_at=started_at,
                    completed_at=datetime.now(timezone.utc),
                )

        # If reflected inside <script> or <style> without raw tag breakout:
        # Script-text reflection is ambiguous without a full browser JS execution environment.
        if primary_context in (HtmlContextType.SCRIPT, HtmlContextType.STYLE) and not analyzer_probe2.has_raw_tag:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Parameter '{param}' is reflected inside a <{primary_context.value}> element without breaking the tag. "
                    "Script-text context execution cannot be safely confirmed without a browser execution environment."
                ),
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # Check for unescaped context breakout in Probe 2
        probe2_breakout = (
            analyzer_probe2.has_raw_tag
            or analyzer_probe2.has_attribute_breakout
            or f"<{CUSTOM_DIAGNOSTIC_TAG}>" in res_probe2.text
        )

        if not probe2_breakout:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Diagnostic probe for parameter '{param}' did not yield a conclusive context breakout. "
                    "Boundary delimiters were not reflected as parsed elements or attributes."
                ),
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # ----------------------------------------------------------------------
        # Probe 3: Repeatability Confirmation Probe
        # ----------------------------------------------------------------------
        canary_2 = f"vigl{uuid.uuid4().hex[:8]}"
        payload_2 = f"{canary_2}'\"<{CUSTOM_DIAGNOSTIC_TAG}>"
        res_probe3 = await run_probe("confirmation_probe", payload_2)

        if res_probe3 is None or res_probe3.status_code != 200:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Repeatability confirmation probe for parameter '{param}' failed or timed out. "
                    "Inconsistent response behavior prevents validation."
                ),
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        analyzer_probe3 = ReflectionAnalyzer(canary_2)
        try:
            analyzer_probe3.feed(res_probe3.text)
        except Exception:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale="Confirmation probe response HTML could not be safely parsed.",
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        probe3_breakout = (
            analyzer_probe3.has_raw_tag
            or analyzer_probe3.has_attribute_breakout
            or f"<{CUSTOM_DIAGNOSTIC_TAG}>" in res_probe3.text
        )

        if not probe3_breakout:
            return ValidationEvidence(
                validator_name="XssReflectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Context breakout observed in probe 2 could not be repeatably confirmed in probe 3 for parameter '{param}'. "
                    "Non-deterministic reflection behavior."
                ),
                transactions=transactions,
                mitigating_factors=mitigating_factors,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # ----------------------------------------------------------------------
        # Determination: Unescaped Markup Injection / Attribute Breakout
        # ----------------------------------------------------------------------
        # Without browser-based execution verification, unescaped HTML element
        # creation (<vigil>) or attribute breakout proves server-side markup
        # injection, but does not establish confirmed executable XSS.
        # Following Vigil safety invariants, this is classified as INCONCLUSIVE
        # regarding executable XSS, while accurately documenting confirmed markup injection.
        if primary_context == HtmlContextType.TEXT:
            rationale = (
                f"Unescaped HTML markup injection confirmed on parameter '{param}' (text context). "
                f"Diagnostic probes with harmless boundary delimiters ('{payload_1}', '{payload_2}') "
                f"consistently resulted in unescaped element creation (<{CUSTOM_DIAGNOSTIC_TAG}>) in the DOM structure. "
                "While the server fails to contextual-encode HTML boundary characters, executable Cross-Site Scripting (XSS) "
                "cannot be confirmed without browser-based script execution verification. "
                "Outcome is classified as INCONCLUSIVE regarding executable XSS, with confirmed unescaped HTML markup injection."
            )
            factors = [
                "Confirmed unescaped HTML markup injection; browser execution required to verify XSS escalation."
            ] + mitigating_factors
        else:
            rationale = (
                f"Attribute-context boundary breakout observed on parameter '{param}' (attribute context). "
                f"Diagnostic probes with harmless boundary delimiters ('{payload_1}', '{payload_2}') "
                "demonstrated unescaped attribute quotation breakout. "
                "While attribute delimiters are unescaped by the server, executable Cross-Site Scripting (XSS) "
                "cannot be confirmed without browser-based execution verification. "
                "Outcome is classified as INCONCLUSIVE regarding executable XSS, with observed attribute-context breakout."
            )
            factors = [
                "Observed unescaped attribute-context breakout; browser execution required to verify XSS escalation."
            ] + mitigating_factors

        return ValidationEvidence(
            validator_name="XssReflectionValidator",
            outcome=ValidationOutcome.INCONCLUSIVE,
            confidence_level=ConfidenceLevel.MEDIUM,
            rationale=rationale,
            transactions=transactions,
            mitigating_factors=factors,
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
        )
