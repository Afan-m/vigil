import socket
from unittest.mock import patch
import urllib.request
import uuid

import pytest

from app.agents.planner import (
    InvalidTargetURLError,
    MissingTargetURLError,
    PlannerAgent,
    ScopeValidationError,
    UnauthorizedTargetError,
)
from app.models.assessment import AssessmentRecord, AssessmentStatus
from app.models.plan import (
    DEFAULT_EXCLUDED_PATHS,
    MANDATORY_PROHIBITED_ACTIONS,
    AssessmentCategory,
    AssessmentPlanCreate,
    PlanStatus,
    ProhibitedAction,
    is_url_in_scope,
)


@pytest.fixture
def base_assessment():
    """Provides a valid, authorized assessment targeting a public website."""
    return AssessmentRecord(
        assessment_id=uuid.uuid4(),
        source_path="/local/source",
        target_url="https://app.example.com",
        authorization_confirmed=True,
        status=AssessmentStatus.PENDING,
    )


# ===========================================================================
# 1. Target URL & Authorization Preconditions
# ===========================================================================

class TestPlannerPreconditions:
    def test_missing_target_url_raises_error(self):
        """Assessment without target_url raises MissingTargetURLError."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url=None,
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        with pytest.raises(MissingTargetURLError, match="does not have a target URL"):
            planner.generate_plan(assessment)

    def test_empty_target_url_raises_error(self):
        """Assessment with whitespace-only target_url raises MissingTargetURLError."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url="   ",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        with pytest.raises(MissingTargetURLError, match="does not have a target URL"):
            planner.generate_plan(assessment)

    def test_unconfirmed_authorization_raises_error(self):
        """Assessment with authorization_confirmed=False raises UnauthorizedTargetError."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url="https://app.example.com",
            authorization_confirmed=False,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        with pytest.raises(UnauthorizedTargetError, match="authorization is not confirmed"):
            planner.generate_plan(assessment)


# ===========================================================================
# 2. Scheme & Credentials Safety
# ===========================================================================

class TestPlannerURLSafety:
    @pytest.mark.parametrize("scheme", ["ftp", "file", "gopher", "ws", "wss", "javascript"])
    def test_unsupported_schemes_rejected(self, scheme: str):
        """Schemes other than http and https are rejected."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url=f"{scheme}://example.com/test",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        with pytest.raises(InvalidTargetURLError, match="Only HTTP and HTTPS are permitted"):
            planner.generate_plan(assessment)

    def test_embedded_credentials_rejected(self):
        """URLs containing username and password are strictly rejected."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url="https://admin:SuperSecret123@app.example.com",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        with pytest.raises(InvalidTargetURLError, match="embedded credentials"):
            planner.generate_plan(assessment)

    def test_embedded_username_only_rejected(self):
        """URLs containing embedded username are strictly rejected."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url="https://operator@app.example.com",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        with pytest.raises(InvalidTargetURLError, match="embedded credentials"):
            planner.generate_plan(assessment)

    def test_malformed_url_rejected(self):
        """Malformed URLs missing hostname are rejected."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url="https://",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        with pytest.raises(InvalidTargetURLError, match="missing a valid hostname"):
            planner.generate_plan(assessment)

    def test_invalid_port_number_rejected(self):
        """Ports outside 1-65535 are rejected."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url="https://example.com:0",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        with pytest.raises(InvalidTargetURLError, match="Invalid port number"):
            planner.generate_plan(assessment)

    @pytest.mark.parametrize(
        "target_url",
        [
            "https://example.com:notaport",
            "https://example.com:",
            "https://example.com:-1",
            "https://example.com:0",
            "https://example.com:65536",
            "https://example.com:80:443",
        ],
    )
    def test_malformed_and_out_of_range_ports_are_rejected(
        self, target_url: str
    ):
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url=target_url,
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        with pytest.raises(InvalidTargetURLError):
            planner.generate_plan(assessment)

    @pytest.mark.parametrize("port", [1, 80, 443, 8443, 65535])
    def test_valid_port_boundary_values_are_accepted(self, port: int):
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url=f"https://example.com:{port}",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        plan = planner.generate_plan(assessment)
        assert plan.allowed_port == port


# ===========================================================================
# 3. Localhost, Private, Link-Local & Metadata Safety
# ===========================================================================

class TestTargetSafetyBoundaries:
    @pytest.mark.parametrize(
        "non_exact_local_target",
        [
            "http://test.localhost",
            "http://localhost.localdomain",
        ],
    )
    def test_non_exact_local_aliases_rejected_by_default(
        self, non_exact_local_target: str
    ):
        """Local aliases other than exact localhost stay behind the existing opt-in."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url=non_exact_local_target,
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent(allow_local_targets=False)
        with pytest.raises(InvalidTargetURLError, match="(Loopback|Localhost) target"):
            planner.generate_plan(assessment)

    @pytest.mark.parametrize(
        "loopback_target",
        [
            "http://127.0.0.1",
            "http://127.1.2.3:8000",
            "http://localhost:5000",
            "http://[::1]",
        ],
    )
    def test_explicitly_authorized_loopback_targets_ready_without_global_opt_in(
        self, loopback_target: str
    ):
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url=loopback_target,
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        plan = PlannerAgent(allow_local_targets=False).generate_plan(assessment)

        assert plan.status == PlanStatus.READY
        assert plan.local_target_authorized is True

    @pytest.mark.parametrize(
        "private_ip_target",
        [
            "http://10.0.0.1",
            "http://10.255.0.1:8080",
            "http://172.16.0.1",
            "http://172.31.255.255",
            "http://192.168.1.1",
            "http://192.168.100.50:9000",
        ],
    )
    def test_private_ips_rejected_by_default(self, private_ip_target: str):
        """RFC 1918 private network targets are rejected by default."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url=private_ip_target,
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent(allow_local_targets=False)
        with pytest.raises(InvalidTargetURLError, match="Private network target IP"):
            planner.generate_plan(assessment)

    @pytest.mark.parametrize(
        "metadata_target",
        [
            "http://169.254.169.254",
            "http://169.254.169.254/latest/meta-data",
            "http://169.254.169.253",
            "http://100.100.100.200",
            "http://metadata.google.internal",
            "http://metadata.internal",
            "http://instance-data",
        ],
    )
    def test_cloud_metadata_unconditionally_rejected(self, metadata_target: str):
        """Cloud metadata service targets are rejected unconditionally, even in local-lab mode."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url=metadata_target,
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        # Verify blocked both when local_targets is False AND when True
        for allow_local in (False, True):
            planner = PlannerAgent(allow_local_targets=allow_local)
            with pytest.raises(InvalidTargetURLError, match="(cloud metadata|Link-local)"):
                planner.generate_plan(assessment)

    @pytest.mark.parametrize("link_local_ip", ["http://169.254.1.1", "http://169.254.10.20"])
    def test_link_local_unconditionally_rejected(self, link_local_ip: str):
        """Link-local IP addresses are rejected unconditionally."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url=link_local_ip,
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent(allow_local_targets=True)
        with pytest.raises(InvalidTargetURLError, match="(Link-local|cloud metadata)"):
            planner.generate_plan(assessment)

    def test_explicit_localhost_authorization_does_not_require_global_local_mode(self):
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url="http://localhost:8080/app",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent(allow_local_targets=False)
        plan = planner.generate_plan(assessment)

        assert plan.status == PlanStatus.READY
        assert plan.allowed_host == "localhost"
        assert plan.allowed_port == 8080
        assert plan.allowed_origin == "http://localhost:8080"
        assert plan.local_target_authorized is True


# ===========================================================================
# 4. Plan Generation & Structural Correctness
# ===========================================================================

class TestPlanGeneration:
    def test_valid_public_target_generates_ready_plan(self, base_assessment):
        """Valid target generates a complete, READY assessment plan."""
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment)

        assert plan.status == PlanStatus.READY
        assert plan.assessment_id == base_assessment.assessment_id
        assert plan.target_url == "https://app.example.com"
        assert plan.allowed_scheme == "https"
        assert plan.allowed_host == "app.example.com"
        assert plan.allowed_port == 443
        assert plan.allowed_origin == "https://app.example.com"
        assert plan.allowed_hosts == ["app.example.com"]
        assert plan.authorization_confirmed is True
        assert len(plan.stages) == 4
        assert len(plan.allowed_categories) == 4
        assert "does NOT constitute independent legal verification" in plan.operator_authorization_declaration

    def test_custom_port_reflected_in_origin(self):
        """Custom ports are correctly parsed and stored."""
        assessment = AssessmentRecord(
            assessment_id=uuid.uuid4(),
            source_path="/local/source",
            target_url="https://secure.example.com:8443/api",
            authorization_confirmed=True,
            status=AssessmentStatus.PENDING,
        )
        planner = PlannerAgent()
        plan = planner.generate_plan(assessment)

        assert plan.allowed_port == 8443
        assert plan.allowed_origin == "https://secure.example.com:8443"

    def test_all_mandatory_prohibited_actions_present(self, base_assessment):
        """All 8 mandatory prohibited actions are embedded in the plan."""
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment)

        for prohibited in MANDATORY_PROHIBITED_ACTIONS:
            assert prohibited in plan.prohibited_actions

    def test_default_and_custom_excluded_paths(self, base_assessment):
        """Default sensitive paths and custom excluded paths are merged."""
        options = AssessmentPlanCreate(excluded_paths=["/custom/admin", "/internal/health"])
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment, options)

        for default_path in DEFAULT_EXCLUDED_PATHS:
            assert default_path in plan.excluded_paths
        assert "/custom/admin" in plan.excluded_paths
        assert "/internal/health" in plan.excluded_paths

    def test_custom_category_allowlist_enforcement(self, base_assessment):
        """Custom categories are accepted if they belong to the supported allowlist."""
        options = AssessmentPlanCreate(
            custom_categories=[
                AssessmentCategory.RECONNAISSANCE,
                AssessmentCategory.CONFIGURATION_AUDIT,
            ]
        )
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment, options)

        assert len(plan.allowed_categories) == 2
        assert AssessmentCategory.RECONNAISSANCE in plan.allowed_categories
        assert AssessmentCategory.CONFIGURATION_AUDIT in plan.allowed_categories

    def test_empty_custom_categories_rejected(self, base_assessment):
        """Supplying an empty custom categories list raises ScopeValidationError."""
        options = AssessmentPlanCreate(custom_categories=[])
        planner = PlannerAgent()
        with pytest.raises(ScopeValidationError, match="At least one assessment category"):
            planner.generate_plan(base_assessment, options)


# ===========================================================================
# 5. Pure Scope & Redirect Validation
# ===========================================================================

class TestScopeValidationFunction:
    def test_exact_target_url_is_in_scope(self, base_assessment):
        """URLs on the exact authorized origin and host are in scope."""
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment)

        assert is_url_in_scope("https://app.example.com", plan) is True
        assert is_url_in_scope("https://app.example.com/login", plan) is True
        assert is_url_in_scope("https://app.example.com/api/v1/users", plan) is True

    def test_subdomains_are_strictly_out_of_scope(self, base_assessment):
        """Subdomains of the target host are strictly out of scope."""
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment)

        assert is_url_in_scope("https://api.app.example.com", plan) is False
        assert is_url_in_scope("https://admin.example.com", plan) is False
        assert is_url_in_scope("https://example.com", plan) is False

    def test_external_redirects_are_out_of_scope(self, base_assessment):
        """External host redirects are strictly rejected."""
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment)

        assert is_url_in_scope("https://malicious.org", plan) is False
        assert is_url_in_scope("https://auth.google.com", plan) is False

    def test_different_scheme_or_port_out_of_scope(self, base_assessment):
        """Different schemes or ports on the same hostname are out of scope."""
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment)

        assert is_url_in_scope("http://app.example.com", plan) is False  # scheme mismatch
        assert is_url_in_scope("https://app.example.com:8443", plan) is False  # port mismatch

    def test_excluded_paths_are_out_of_scope(self, base_assessment):
        """Paths starting with excluded prefixes are out of scope."""
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment)

        assert is_url_in_scope("https://app.example.com/logout", plan) is False
        assert is_url_in_scope("https://app.example.com/delete", plan) is False
        assert is_url_in_scope("https://app.example.com/delete/account", plan) is False

    def test_embedded_credentials_always_out_of_scope(self, base_assessment):
        """Candidate URLs with embedded credentials are automatically out of scope."""
        planner = PlannerAgent()
        plan = planner.generate_plan(base_assessment)

        assert is_url_in_scope("https://user:pass@app.example.com/api", plan) is False


# ===========================================================================
# 6. Zero Network & Zero Scanner Invocations Verification
# ===========================================================================

class TestPlannerAirGappedInvariants:
    def test_planner_makes_no_network_requests(self, base_assessment):
        """Planner Agent must never open network sockets or send HTTP requests."""
        with patch("socket.socket") as mock_socket, \
             patch("urllib.request.urlopen") as mock_urlopen:
            planner = PlannerAgent()
            plan = planner.generate_plan(base_assessment)

            assert plan.status == PlanStatus.READY
            assert mock_socket.call_count == 0
            assert mock_urlopen.call_count == 0

    def test_planner_invokes_no_scanners(self, base_assessment):
        """Planner Agent must never execute subprocesses or security scanners."""
        with patch("subprocess.run") as mock_run, \
             patch("subprocess.Popen") as mock_popen:
            planner = PlannerAgent()
            plan = planner.generate_plan(base_assessment)

            assert plan.status == PlanStatus.READY
            assert mock_run.call_count == 0
            assert mock_popen.call_count == 0
