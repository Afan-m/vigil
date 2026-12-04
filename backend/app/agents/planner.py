"""Planner Agent for the Vigil Runtime Security Assessment Engine.

Prepares a safe, authorized, and structured runtime security assessment plan
before any reconnaissance or vulnerability testing occurs.

Safety and Invariant Guarantees:
- Air-Gapped Operation: Performs ZERO DNS lookups, ZERO socket connections, and
  ZERO HTTP requests. Pure deterministic lexical and IP parsing.
- Target Safety Validation:
  - Allows exact localhost and loopback targets only when assessment authorization is confirmed.
  - Rejects localhost aliases and private IP targets unless allow_local_targets is set.
  - Rejects private IP addresses (unless allow_local_targets is set).
  - Rejects link-local addresses and cloud metadata service addresses unconditionally.
  - Rejects URLs with embedded credentials (user:password@host).
  - Rejects unsupported URL schemes (anything other than http and https).
  - Rejects invalid hostnames and malformed ports.
- Strict Scope Pinning:
  - Pins exact scheme, host, and port.
  - Subdomains are excluded by default.
  - External redirects are never automatically allowed.
- Fixed Category Whitelist:
  - Only supported, non-destructive categories may be planned.
  - Custom configurations cannot override or remove prohibited actions.
- Mandatory Prohibited Actions:
  - Denies DoS, destructive ops, persistence, lateral movement, credential theft,
    data exfiltration, and out-of-scope testing.
- Status Semantics:
  - Produces PlanStatus.READY (never implies independent legal verification).
"""

import ipaddress
from typing import List, Optional, Set
import urllib.parse
import uuid

from app.core.config import settings
from app.models.assessment import (
    AssessmentRecord,
    is_loopback_host,
    is_loopback_url,
)
from app.models.plan import (
    DEFAULT_EXCLUDED_PATHS,
    MANDATORY_PROHIBITED_ACTIONS,
    SUPPORTED_CATEGORIES,
    AssessmentCategory,
    AssessmentPlanCreate,
    AssessmentPlanRecord,
    PlanStage,
    PlanStatus,
    ProhibitedAction,
)


class PlannerError(Exception):
    """Base exception for all Planner Agent errors."""


class MissingTargetURLError(PlannerError):
    """Raised when an assessment has no target URL configured."""


class UnauthorizedTargetError(PlannerError):
    """Raised when the operator has not explicitly confirmed target authorization."""


class InvalidTargetURLError(PlannerError):
    """Raised when target URL fails safety or structural validation."""


class ScopeValidationError(PlannerError):
    """Raised when requested plan scope or categories violate safety boundaries."""


# Known cloud metadata hostnames
_CLOUD_METADATA_HOSTS: Set[str] = {
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
    "metadata.tpu.google.internal",
}

# Known cloud metadata IP addresses
_CLOUD_METADATA_IPS: Set[str] = {
    "169.254.169.254",
    "169.254.169.253",
    "100.100.100.200",
}


def _validate_and_parse_target(
    target_url: str,
    *,
    allow_local_targets: bool,
) -> tuple[str, str, int, str]:
    """Deterministically validate the target URL and extract normalized scope fields.

    Returns:
        tuple[allowed_scheme, allowed_host, allowed_port, allowed_origin]

    Raises:
        InvalidTargetURLError if target URL violates any safety boundary.
    """
    if not target_url or not target_url.strip():
        raise InvalidTargetURLError("Target URL must not be empty.")

    cleaned = target_url.strip()

    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except Exception as exc:
        raise InvalidTargetURLError(f"Failed to parse target URL: {exc}") from exc

    if parsed.netloc.endswith(":"):
        raise InvalidTargetURLError(
            "Target URL contains an empty or malformed port."
        )

    # 1. Scheme Validation (strictly http or https)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidTargetURLError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted."
        )

    # 2. Embedded Credentials Check
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise InvalidTargetURLError(
            "URLs containing embedded credentials (usernames or passwords) are strictly prohibited."
        )

    # 3. Hostname Validation
    raw_host = parsed.hostname
    if not raw_host:
        raise InvalidTargetURLError(
            f"Target URL '{cleaned}' is missing a valid hostname or IP address."
        )

    host = raw_host.lower().strip()

    # Reject malformed hostname characters
    if any(char in host for char in (" ", "\t", "\r", "\n", "\\", "/")):
        raise InvalidTargetURLError(f"Target hostname contains invalid characters: '{host}'")

    # 4. Port Validation
    try:
        port = parsed.port
    except ValueError as exc:
        raise InvalidTargetURLError(
            f"Invalid or malformed target port: {exc}"
        ) from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    else:
        if port < 1 or port > 65535:
            raise InvalidTargetURLError(f"Invalid port number '{port}'. Must be between 1 and 65535.")

    # 5. Cloud Metadata Host Check
    if host in _CLOUD_METADATA_HOSTS:
        raise InvalidTargetURLError(
            f"Target host '{host}' is a cloud metadata service endpoint and is strictly prohibited."
        )

    # 6. IP vs Hostname Safety Checks (No DNS lookups)
    try:
        ip = ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        # Check cloud metadata IPs (always blocked, even in local lab mode)
        if str(ip) in _CLOUD_METADATA_IPS:
            raise InvalidTargetURLError(
                f"Target IP '{ip}' is a cloud metadata service address and is strictly prohibited."
            )

        # Check link-local (always blocked, even in local lab mode)
        if ip.is_link_local:
            raise InvalidTargetURLError(
                f"Link-local IP address '{ip}' is strictly prohibited."
            )

        # Exact loopback targets require explicit assessment authorization, which
        # PlannerAgent checks before this helper is called.

        # Check private IP
        if ip.is_private and not ip.is_loopback:
            if not allow_local_targets:
                raise InvalidTargetURLError(
                    f"Private network target IP '{ip}' is rejected. "
                    "Private IP scanning is disabled by default. "
                    "Enable via VIGIL_ALLOW_LOCAL_TARGETS only in an authorized local test lab."
                )
    else:
        # Hostname-based loopback / localhost checks
        if host in (
            "localhost.localdomain",
            "ip6-localhost",
            "ip6-loopback",
        ) or host.endswith(".localhost"):
            if not allow_local_targets:
                raise InvalidTargetURLError(
                    f"Localhost target '{host}' is rejected. "
                    "Local targets are disabled by default. "
                    "Enable via VIGIL_ALLOW_LOCAL_TARGETS only in an authorized local test lab."
                )

    # Build canonical origin
    # If default port for scheme, omit port in standard origin string, but we record exact port
    try:
        ipaddress.ip_address(host)
        host_for_origin = f"[{host}]" if ":" in host else host
    except ValueError:
        host_for_origin = host

    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        origin = f"{scheme}://{host_for_origin}"
    else:
        origin = f"{scheme}://{host_for_origin}:{port}"

    return scheme, host, port, origin


class PlannerAgent:
    """Agent responsible for preparing a safe runtime assessment plan."""

    def __init__(self, allow_local_targets: Optional[bool] = None) -> None:
        if allow_local_targets is not None:
            self._allow_local_targets = allow_local_targets
        else:
            self._allow_local_targets = getattr(settings, "allow_local_targets", False)

    def generate_plan(
        self,
        assessment: AssessmentRecord,
        options: Optional[AssessmentPlanCreate] = None,
    ) -> AssessmentPlanRecord:
        """Generate a verified, deterministic assessment plan for the given assessment.

        Preconditions:
        - Assessment must have a target_url.
        - Assessment must have authorization_confirmed == True.

        Postconditions:
        - Returned plan has status PlanStatus.READY.
        - Exactly one scheme, host, and port are permitted.
        - Mandatory prohibited actions cannot be overridden.
        - No network or scanner calls are made.
        """
        # 1. Verify target_url exists
        if not assessment.target_url or not assessment.target_url.strip():
            raise MissingTargetURLError(
                f"Assessment '{assessment.assessment_id}' does not have a target URL configured. "
                "Runtime security assessments require an explicit target URL."
            )

        # 2. Verify explicit authorization
        if not assessment.authorization_confirmed:
            raise UnauthorizedTargetError(
                f"Assessment '{assessment.assessment_id}' target authorization is not confirmed. "
                "Runtime security testing requires explicit operator authorization confirmation."
            )
        if (
            is_loopback_url(assessment.target_url)
            and not assessment.local_target_authorized
        ):
            raise UnauthorizedTargetError(
                "Localhost runtime assessment requires explicit authorization "
                "bound to this assessment target."
            )

        # 3. Deterministic Safety & Structural Validation of Target URL
        scheme, host, port, origin = _validate_and_parse_target(
            assessment.target_url,
            allow_local_targets=self._allow_local_targets,
        )

        # 4. Resolve Assessment Categories
        selected_categories: List[AssessmentCategory]
        if options and options.custom_categories is not None:
            if not options.custom_categories:
                raise ScopeValidationError("At least one assessment category must be selected.")

            # Validate against supported allowlist
            for cat in options.custom_categories:
                if cat not in SUPPORTED_CATEGORIES:
                    raise ScopeValidationError(
                        f"Unsupported assessment category '{cat}'. "
                        f"Supported categories are: {[c.value for c in SUPPORTED_CATEGORIES]}"
                    )
            selected_categories = list(dict.fromkeys(options.custom_categories))  # preserve order, unique
        else:
            # Default to all supported non-destructive categories
            selected_categories = [
                AssessmentCategory.RECONNAISSANCE,
                AssessmentCategory.CONFIGURATION_AUDIT,
                AssessmentCategory.INPUT_VALIDATION,
                AssessmentCategory.AUTHENTICATION_AUDIT,
            ]

        # 5. Resolve Excluded Paths (Default safety exclusions + custom)
        merged_excluded_paths = list(DEFAULT_EXCLUDED_PATHS)
        if options and options.excluded_paths:
            for path in options.excluded_paths:
                clean_path = path.strip()
                if clean_path and clean_path not in merged_excluded_paths:
                    merged_excluded_paths.append(clean_path)

        # 6. Build Ordered Execution Stages
        stages = [
            PlanStage(
                stage_number=1,
                name="Reconnaissance & Surface Discovery",
                description="Non-destructive discovery of endpoints, headers, and declared technologies within scope.",
                allowed_actions=[
                    "http_head_probing",
                    "options_discovery",
                    "robots_txt_analysis",
                    "sitemap_parsing",
                    "security_txt_analysis",
                ],
            ),
            PlanStage(
                stage_number=2,
                name="Configuration & Header Audit",
                description="Inspection of security response headers, TLS configurations, and cookie flags.",
                allowed_actions=[
                    "security_headers_audit",
                    "tls_configuration_check",
                    "cookie_security_audit",
                    "cors_policy_check",
                ],
            ),
            PlanStage(
                stage_number=3,
                name="Targeted Input Validation",
                description="Non-destructive parameter probing for injection and reflection within authorized scope.",
                allowed_actions=[
                    "parameter_reflection_probe",
                    "error_handling_analysis",
                    "input_sanitization_probe",
                ],
            ),
            PlanStage(
                stage_number=4,
                name="Analysis & Synthesis",
                description="Synthesize results into normalized assessment findings without active payloads.",
                allowed_actions=[
                    "finding_generation",
                    "severity_estimation",
                    "remediation_guidance",
                ],
            ),
        ]

        # 7. Safety Validation Notes
        validation_notes = [
            f"Target scheme verified: {scheme}",
            f"Target host pinned: {host} (subdomains strictly out of scope)",
            f"Target port pinned: {port}",
            f"Canonical origin: {origin}",
            f"Default excluded sensitive paths: {len(DEFAULT_EXCLUDED_PATHS)} endpoints",
            "Mandatory prohibited actions enforced (DoS, destructive ops, persistence, credential theft, out-of-scope testing)",
        ]
        if self._allow_local_targets:
            validation_notes.append("Local lab testing mode is explicitly enabled by configuration.")

        # 8. Rate & Crawl limits
        max_rps = options.max_requests_per_second if options else 5
        max_depth = options.max_crawl_depth if options else 3

        # 9. Operator Authorization Declaration
        declaration = (
            "The operator has explicitly confirmed authorization for runtime security testing "
            f"against '{origin}'. Vigil verified that the plan adheres to deterministic safety "
            "rules. This deterministic validation does NOT constitute independent legal verification "
            "or ownership confirmation."
        )

        return AssessmentPlanRecord(
            plan_id=uuid.uuid4(),
            assessment_id=assessment.assessment_id,
            target_url=assessment.target_url,
            allowed_scheme=scheme,
            allowed_host=host,
            allowed_port=port,
            allowed_origin=origin,
            allowed_hosts=[host],
            excluded_paths=merged_excluded_paths,
            allowed_categories=selected_categories,
            prohibited_actions=list(MANDATORY_PROHIBITED_ACTIONS),  # Cannot be overridden
            stages=stages,
            status=PlanStatus.READY,
            max_requests_per_second=max_rps,
            max_crawl_depth=max_depth,
            authorization_confirmed=True,
            local_target_authorized=(
                assessment.local_target_authorized
                and is_loopback_host(host)
            ),
            operator_authorization_declaration=declaration,
            validation_notes=validation_notes,
        )
