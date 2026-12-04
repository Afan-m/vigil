"""Standalone SQL Injection Validator for Vigil.

Performs controlled, non-destructive, bounded boolean-differential validation
against suspected input-handling vulnerabilities within an approved assessment plan.

Architectural guarantees:
- Zero data extraction, zero data alteration, zero stacked queries, zero time delays.
- Strictly bounded request count (<= 6 requests per candidate).
- All requests executed strictly through ValidationScopeGuard.
- Normalizes response content to eliminate false positives from timestamps and dynamic tokens.
- Requires repeatable, normalized content differential between True and False conditions.
- A length difference alone NEVER produces VALIDATED.
- Incorporates negative controls (two distinct contradictions and two distinct tautologies).
- Does not guess SQL context from arbitrary parameter values; returns INCONCLUSIVE if context is unknown.
- Returns INCONCLUSIVE on unstable responses, WAF blocks (403/429), server errors (500),
  duplicate query parameters, empty parameter values, or pre-existing special characters.
- Returns REJECTED only when boolean differential is meaningfully disproved across all probes on a stable baseline.
- Records structured ValidationEvidence and ValidationTransaction objects with secrets redacted.
- Pure passive validation: does not write to FindingRepository or update finding status.
"""

from datetime import datetime, timezone
import re
from typing import List, Optional, Tuple, Union
import urllib.parse
import uuid

from app.agents.safe_client import RequestTimeoutError, SafeResponse
from app.agents.scope_guard import ValidationScopeGuard
from app.agents.validators.base import (
    BaseValidator,
    IneligibleFindingError,
    InvalidEndpointError,
    MissingParameterError,
    calculate_similarity,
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

# Known database error patterns indicating syntax disruption rather than verified exploitation
DATABASE_ERROR_PATTERNS = [
    re.compile(r"(?i)you have an error in your sql syntax"),
    re.compile(r"(?i)warning:\s+mysql_"),
    re.compile(r"(?i)pg::syntaxerror"),
    re.compile(r"(?i)syntax error at or near"),
    re.compile(r"(?i)unrecognized token:"),
    re.compile(r"(?i)ora-\d{5}"),
    re.compile(r"(?i)microsoft ole db provider for sql server"),
    re.compile(r"(?i)unclosed quotation mark before the character string"),
]

# Patterns for special characters that prevent safe boolean payload construction
SPECIAL_CHAR_PATTERN = re.compile(r"['\";\\<>]|--|/\*|\*/")


# Note: inject_query_param and resolve_target_and_parameter are imported from base.py


def resolve_sql_context(
    finding: Union[FindingRecord, CandidateVulnerabilityRecord],
    explicit_context: Optional[str] = None,
) -> Optional[str]:
    """Resolves SQL syntax context ('numeric' or 'string') without guessing.

    Returns None if context cannot be safely established.
    """
    if explicit_context:
        ctx = explicit_context.strip().lower()
        if ctx in ("numeric", "string"):
            return ctx

    metadata: dict = {}
    if isinstance(finding, FindingRecord):
        metadata = finding.runtime_metadata or {}
    elif isinstance(finding, CandidateVulnerabilityRecord):
        for step in finding.suggested_next_steps:
            hyp = step.test_vector_hypothesis.lower()
            if "numeric" in hyp or "integer" in hyp:
                return "numeric"
            if "string" in hyp or "quote" in hyp:
                return "string"

    if "sql_context" in metadata:
        ctx = str(metadata["sql_context"]).strip().lower()
        if ctx in ("numeric", "string"):
            return ctx

    if "parameter_type" in metadata:
        ptype = str(metadata["parameter_type"]).strip().lower()
        if ptype in ("numeric", "integer", "int"):
            return "numeric"
        if ptype in ("string", "text", "str"):
            return "string"

    if "suggested_next_steps" in metadata:
        for step in metadata["suggested_next_steps"]:
            if isinstance(step, dict):
                hyp = str(step.get("test_vector_hypothesis", "")).lower()
                if "numeric" in hyp or "integer" in hyp:
                    return "numeric"
                if "string" in hyp or "quote" in hyp:
                    return "string"

    return None


def verify_finding_eligibility(
    finding: Union[FindingRecord, CandidateVulnerabilityRecord]
) -> None:
    """Verifies that finding is a runtime finding with status 'suspected' and compatible category."""
    _verify_finding_eligibility(finding, validator_name="SqlInjectionValidator")


def build_sqli_payloads(orig_val: str, sql_context: str) -> Tuple[str, str, str, str]:
    """Builds (true_1, false_1, true_2, false_2) for the established SQL context.

    Uses strictly bounded harmless boolean arithmetic:
    - Numeric context: 'orig AND 1=1', 'orig AND 1=2', 'orig AND 2=2', 'orig AND 3=4'
    - String context: 'orig\' AND \'1\'=\'1', 'orig\' AND \'1\'=\'2', 'orig\' AND \'2\'=\'2', 'orig\' AND \'3\'=\'4'
    """
    clean_val = orig_val.strip()
    if sql_context == "numeric":
        true_1 = f"{clean_val} AND 1=1"
        false_1 = f"{clean_val} AND 1=2"
        true_2 = f"{clean_val} AND 2=2"
        false_2 = f"{clean_val} AND 3=4"
    elif sql_context == "string":
        true_1 = f"{clean_val}' AND '1'='1"
        false_1 = f"{clean_val}' AND '1'='2"
        true_2 = f"{clean_val}' AND '2'='2"
        false_2 = f"{clean_val}' AND '3'='4"
    else:
        raise ValueError(f"Unsupported sql_context '{sql_context}'.")

    return true_1, false_1, true_2, false_2


class SqlInjectionValidator(BaseValidator):
    """Controlled, non-destructive SQL Injection Validator for Vigil."""

    async def validate_candidate(
        self,
        plan: AssessmentPlanRecord,
        finding: Union[FindingRecord, CandidateVulnerabilityRecord],
        parameter_name: Optional[str] = None,
        sql_context: Optional[str] = None,
        timeout_override: Optional[float] = None,
        max_budget_override: Optional[int] = None,
    ) -> ValidationEvidence:
        """Executes bounded boolean-differential validation against a suspected SQLi finding.

        Sequence (max 6 requests):
        1. Baseline 1 (original parameter value).
        2. Baseline 2 (stability check of the original parameter value).
        3. True Condition 1 (tautology probe 1=1).
        4. False Condition 1 (contradiction probe 1=2).
        5. Confirmation True Condition (repeatability tautology probe 2=2).
        6. Negative Control / False Condition 2 (confirmation contradiction probe 3=4).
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
        started_at = datetime.now(timezone.utc)

        # Guard: Ambiguous duplicate query parameters
        if has_duplicate_params:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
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

        # Guard: Empty parameter value
        if not orig_val or not orig_val.strip():
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Target parameter '{param}' value is empty. "
                    "SQL injection context cannot be safely established without a valid baseline value."
                ),
                transactions=[],
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # Guard: Pre-existing quotes, comments, or special characters in parameter
        if SPECIAL_CHAR_PATTERN.search(orig_val):
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Target parameter '{param}' contains pre-existing quotes, comments, or special characters. "
                    "Cannot safely construct boolean differential without compounding syntax disruption."
                ),
                transactions=[],
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # Guard: SQL Context Determination (Must not guess arbitrary parameter values)
        resolved_context = resolve_sql_context(finding, explicit_context=sql_context)
        if resolved_context is None:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    "SQL syntax context (numeric vs string) cannot be safely established from the candidate finding. "
                    "Speculative payload injection was withheld to prevent false positives and ungrounded probes."
                ),
                transactions=[],
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # Validate that orig_val is compatible with the resolved SQL context
        clean_val = orig_val.strip()
        if resolved_context == "numeric":
            if not clean_val.isdigit():
                return ValidationEvidence(
                    validator_name="SqlInjectionValidator",
                    outcome=ValidationOutcome.INCONCLUSIVE,
                    confidence_level=ConfidenceLevel.LOW,
                    rationale=(
                        f"Numeric SQL context claimed, but parameter value '{orig_val}' is not numeric. "
                        "Cannot safely construct numeric boolean differential."
                    ),
                    transactions=[],
                    started_at=started_at,
                    completed_at=datetime.now(timezone.utc),
                )
        elif resolved_context == "string":
            if not re.fullmatch(r"[A-Za-z0-9_\-\.]+", clean_val):
                return ValidationEvidence(
                    validator_name="SqlInjectionValidator",
                    outcome=ValidationOutcome.INCONCLUSIVE,
                    confidence_level=ConfidenceLevel.LOW,
                    rationale=(
                        f"String SQL context claimed, but parameter value '{orig_val}' contains characters "
                        "incompatible with safe string boolean differential."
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
                    max_budget_override=max_budget_override,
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

        true_1, false_1, true_2, false_2 = build_sqli_payloads(clean_val, resolved_context)

        # ----------------------------------------------------------------------
        # Probe 1: Baseline 1
        # ----------------------------------------------------------------------
        res_base1 = await run_probe("baseline", clean_val)
        if res_base1 is None:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Baseline request to '{url}' timed out.",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_base1.status_code in (403, 429):
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Baseline request returned HTTP {res_base1.status_code} (WAF or rate-limiting block detected).",
                transactions=transactions,
                mitigating_factors=["WAF or rate limiting active."],
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_base1.status_code >= 500:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Baseline endpoint returned HTTP {res_base1.status_code}. Server is in an initial error state.",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_base1.status_code != 200:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Baseline endpoint returned HTTP {res_base1.status_code} (expected 200 OK for validation).",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # ----------------------------------------------------------------------
        # Probe 2: Baseline 2 (Stability Check)
        # ----------------------------------------------------------------------
        res_base2 = await run_probe("baseline_control", clean_val)
        if res_base2 is None or res_base2.status_code != 200:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale="Baseline stability confirmation failed.",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        sim_baseline = calculate_similarity(res_base1.text, res_base2.text)
        if sim_baseline < 0.95:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Baseline responses for '{url}' are inherently unstable "
                    f"(normalized similarity: {sim_baseline:.2f} < 0.95). "
                    "Unstable baseline prevents reliable boolean differential verification."
                ),
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # ----------------------------------------------------------------------
        # Probe 3: True Condition 1 (Tautology 1)
        # ----------------------------------------------------------------------
        res_true1 = await run_probe("true_condition", true_1)
        if res_true1 is None:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale="True condition probe timed out.",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_true1.status_code in (403, 429):
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"True condition probe blocked by WAF/filter (HTTP {res_true1.status_code}).",
                transactions=transactions,
                mitigating_factors=["WAF blocked boolean payload."],
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_true1.status_code >= 500:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Target returned HTTP {res_true1.status_code} on true condition probe. "
                    "Server error or syntax disruption alone does not constitute proof of SQL injection."
                ),
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # ----------------------------------------------------------------------
        # Probe 4: False Condition 1 (Contradiction 1)
        # ----------------------------------------------------------------------
        res_false1 = await run_probe("false_condition", false_1)
        if res_false1 is None:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale="False condition probe timed out.",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_false1.status_code in (403, 429):
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"False condition probe blocked by WAF/filter (HTTP {res_false1.status_code}).",
                transactions=transactions,
                mitigating_factors=["WAF blocked boolean payload."],
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_false1.status_code >= 500:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=(
                    f"Target returned HTTP {res_false1.status_code} on false condition probe. "
                    "Server errors alone do not constitute proof of boolean SQL injection."
                ),
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # ----------------------------------------------------------------------
        # Probe 5: Confirmation True Condition (Tautology 2)
        # ----------------------------------------------------------------------
        res_true2 = await run_probe("confirmation_true", true_2)
        if res_true2 is None:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale="Confirmation true probe timed out.",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_true2.status_code in (403, 429) or res_true2.status_code >= 500:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Confirmation true probe returned error or block (HTTP {res_true2.status_code}).",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # ----------------------------------------------------------------------
        # Probe 6: Negative Control (Contradiction 2)
        # ----------------------------------------------------------------------
        res_false2 = await run_probe("negative_control", false_2)
        if res_false2 is None:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale="Negative control probe timed out.",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        if res_false2.status_code in (403, 429) or res_false2.status_code >= 500:
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=f"Negative control probe returned error or block (HTTP {res_false2.status_code}).",
                transactions=transactions,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )

        # ----------------------------------------------------------------------
        # Differential Evaluation & Decision Logic
        # ----------------------------------------------------------------------
        sim_true1_base = calculate_similarity(res_true1.text, res_base1.text)
        sim_true2_base = calculate_similarity(res_true2.text, res_base1.text)
        sim_true1_true2 = calculate_similarity(res_true1.text, res_true2.text)

        sim_false1_false2 = calculate_similarity(res_false1.text, res_false2.text)
        sim_false1_true1 = calculate_similarity(res_false1.text, res_true1.text)
        sim_false2_true1 = calculate_similarity(res_false2.text, res_true1.text)
        sim_false1_base = calculate_similarity(res_false1.text, res_base1.text)
        sim_false2_base = calculate_similarity(res_false2.text, res_base1.text)

        completed_at = datetime.now(timezone.utc)

        # Check for database error strings in any response snippets
        has_db_errors = any(
            any(pat.search(tx.response_body_snippet or "") for pat in DATABASE_ERROR_PATTERNS)
            for tx in transactions
        )

        if has_db_errors:
            rationale = (
                f"Database error pattern detected in responses for parameter '{param}', but repeatable "
                "boolean differential was not established. Error strings alone do not prove "
                "exploitable SQL injection."
            )
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.INCONCLUSIVE,
                confidence_level=ConfidenceLevel.LOW,
                rationale=rationale,
                transactions=transactions,
                mitigating_factors=["Raw database error messages exposed in responses."],
                started_at=started_at,
                completed_at=completed_at,
            )

        # Criteria for VALIDATED:
        # 1. Both True conditions return HTTP 200.
        # 2. Both True conditions match baseline (similarity >= 0.95).
        # 3. Both True conditions match each other (similarity >= 0.95).
        # 4. Both False conditions (negative controls) match each other (similarity >= 0.95).
        # 5. False conditions differ meaningfully from True conditions in normalized content (similarity < 0.85).
        # 6. False conditions differ meaningfully from Baseline (similarity < 0.85).
        # NOTE: A length difference alone never produces VALIDATED.
        if (
            res_true1.status_code == 200
            and res_true2.status_code == 200
            and sim_true1_base >= 0.95
            and sim_true2_base >= 0.95
            and sim_true1_true2 >= 0.95
            and sim_false1_false2 >= 0.95
            and sim_false1_true1 < 0.85
            and sim_false2_true1 < 0.85
            and sim_false1_base < 0.85
            and sim_false2_base < 0.85
        ):
            rationale = (
                f"Reproducible boolean-differential confirmed on parameter '{param}' ({resolved_context} context). "
                f"Tautology probes ('{true_1}', '{true_2}') yielded stable outputs matching baseline "
                f"(similarity: {sim_true1_base:.2f}), while contradiction probes ('{false_1}', '{false_2}') "
                f"deterministically and repeatably altered normalized content (false/true similarity: {sim_false1_true1:.2f}, "
                f"contradiction consistency: {sim_false1_false2:.2f})."
            )
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.VALIDATED,
                confidence_level=ConfidenceLevel.HIGH,
                rationale=rationale,
                transactions=transactions,
                started_at=started_at,
                completed_at=completed_at,
            )

        # Criteria for REJECTED:
        # Hypothesis meaningfully disproved:
        # All 4 injection probes return HTTP 200 and produce identical normalized responses to the baseline.
        if (
            res_true1.status_code == 200
            and res_false1.status_code == 200
            and res_true2.status_code == 200
            and res_false2.status_code == 200
            and sim_true1_base >= 0.98
            and sim_false1_base >= 0.98
            and sim_true2_base >= 0.98
            and sim_false2_base >= 0.98
            and sim_false1_true1 >= 0.98
        ):
            rationale = (
                f"Hypothesis disproved for parameter '{param}' ({resolved_context} context). Injected boolean conditions "
                f"('{true_1}' vs '{false_1}') produced identical normalized responses to the baseline "
                f"(similarity: {sim_false1_true1:.2f}). Modifying SQL logic has no observable effect on application logic."
            )
            return ValidationEvidence(
                validator_name="SqlInjectionValidator",
                outcome=ValidationOutcome.REJECTED,
                confidence_level=ConfidenceLevel.HIGH,
                rationale=rationale,
                transactions=transactions,
                mitigating_factors=["Parameter appears to be parameterized, strongly typed, or sanitized."],
                started_at=started_at,
                completed_at=completed_at,
            )

        # Otherwise: INCONCLUSIVE
        rationale = (
            f"Response behavior for parameter '{param}' was ambiguous. Injected boolean conditions "
            f"did not yield a consistent, repeatable differential without error (true/base similarity: {sim_true1_base:.2f}, "
            f"false/true similarity: {sim_false1_true1:.2f}, false1/false2 consistency: {sim_false1_false2:.2f})."
        )
        return ValidationEvidence(
            validator_name="SqlInjectionValidator",
            outcome=ValidationOutcome.INCONCLUSIVE,
            confidence_level=ConfidenceLevel.LOW,
            rationale=rationale,
            transactions=transactions,
            started_at=started_at,
            completed_at=completed_at,
        )
