"""Build sanitized, assessment-scoped report snapshots from persisted records."""

from datetime import datetime, timezone
from enum import Enum
import re
from typing import Any, Dict, List, Optional
import uuid

from app.core.repository import await_if_async
from app.core.vulnerability_sanitization import (
    sanitize_evidence_text,
    sanitize_evidence_url,
)
from app.models.assessment import AssessmentRecord, AssessmentStatus
from app.models.exploitation import ValidationReport
from app.models.finding import FindingRecord
from app.models.execution import (
    AssessmentExecutionRecord,
    ExecutionStatus,
    ExecutionStageStatus,
)
from app.models.plan import AssessmentPlanRecord, PlanStatus
from app.models.reconnaissance import (
    ReconnaissanceCompletionStatus,
    ReconnaissanceReport,
)
from app.models.vulnerability import VulnerabilityAnalysisReport
from app.reporting.models import (
    AssessmentReportAssessment,
    ConsolidatedAssessmentReport,
    CoverageStatus,
    ReportCounts,
    ReportCoverage,
    ReportFinding,
    ReportVerdict,
)

_SECRET_FIELD = re.compile(
    r"(?i)(cookie|authorization|bearer|password|passwd|credential|secret|"
    r"api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id)"
)
_MAX_TEXT_LENGTH = 2048
_MAX_COLLECTION_ITEMS = 250
_MAX_NESTING = 12


class ReportAssessmentNotFoundError(LookupError):
    """Raised when a report is requested for an unknown assessment."""


def sanitize_report_value(
    value: Any,
    *,
    field_name: str = "",
    depth: int = 0,
    truncation: Optional[List[bool]] = None,
) -> Any:
    """Sanitize a JSON-compatible value without mutating its source."""
    if _SECRET_FIELD.search(field_name):
        return "[REDACTED]"
    if depth > _MAX_NESTING:
        if truncation is not None:
            truncation[0] = True
        return "[TRUNCATED]"
    if isinstance(value, dict):
        result: Dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_COLLECTION_ITEMS:
                if truncation is not None:
                    truncation[0] = True
                break
            safe_key = str(key)[:128]
            result[safe_key] = sanitize_report_value(
                item,
                field_name=safe_key,
                depth=depth + 1,
                truncation=truncation,
            )
        return result
    if isinstance(value, list):
        result = [
            sanitize_report_value(
                item,
                field_name=field_name,
                depth=depth + 1,
                truncation=truncation,
            )
            for item in value[:_MAX_COLLECTION_ITEMS]
        ]
        if len(value) > _MAX_COLLECTION_ITEMS:
            if truncation is not None:
                truncation[0] = True
        return result
    if isinstance(value, str):
        if field_name.endswith(("_url", "_origin", "_endpoint")):
            return sanitize_evidence_url(value)
        return sanitize_evidence_text(value, max_length=_MAX_TEXT_LENGTH)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (datetime, uuid.UUID)) or value is None:
        return value
    if isinstance(value, (bool, int, float)):
        return value
    return sanitize_evidence_text(str(value), max_length=_MAX_TEXT_LENGTH)


def _record_data(record: Any) -> Any:
    if record is None:
        return None
    return record.model_dump(mode="json")


def _coverage(
    phase: str,
    status: CoverageStatus,
    detail: str,
    record_id: Optional[uuid.UUID] = None,
    completed_at: Optional[datetime] = None,
) -> ReportCoverage:
    return ReportCoverage(
        phase=phase,
        status=status,
        detail=detail,
        record_id=record_id,
        completed_at=completed_at,
    )


def _execution_coverage(
    phase: str,
    execution: Optional[AssessmentExecutionRecord],
    fallback: ReportCoverage,
) -> ReportCoverage:
    if execution is None or phase not in execution.stages:
        return fallback
    stage = execution.stages[phase]
    status_by_stage = {
        ExecutionStageStatus.COMPLETED: CoverageStatus.COMPLETE,
        ExecutionStageStatus.PARTIAL: CoverageStatus.PARTIAL,
        ExecutionStageStatus.FAILED: CoverageStatus.FAILED,
        ExecutionStageStatus.SKIPPED: CoverageStatus.SKIPPED,
        ExecutionStageStatus.NOT_ASSESSED: CoverageStatus.NOT_ASSESSED,
        ExecutionStageStatus.PENDING: CoverageStatus.PARTIAL,
        ExecutionStageStatus.RUNNING: CoverageStatus.PARTIAL,
    }
    return _coverage(
        phase,
        status_by_stage[stage.status],
        stage.detail or fallback.detail,
        stage.result_id or fallback.record_id,
        stage.completed_at or fallback.completed_at,
    )


class AssessmentReportBuilder:
    """Aggregates existing persisted artifacts into an immutable report snapshot."""

    def __init__(
        self,
        *,
        assessment_repo: Any,
        finding_repo: Any,
        plan_repo: Any,
        reconnaissance_repo: Any,
        vulnerability_report_repo: Any,
        exploitation_repo: Any,
        correlation_repo: Any,
        execution_repo: Any = None,
    ) -> None:
        self._assessment_repo = assessment_repo
        self._finding_repo = finding_repo
        self._plan_repo = plan_repo
        self._reconnaissance_repo = reconnaissance_repo
        self._vulnerability_report_repo = vulnerability_report_repo
        self._exploitation_repo = exploitation_repo
        self._correlation_repo = correlation_repo
        self._execution_repo = execution_repo

    async def build(
        self,
        assessment_id: uuid.UUID,
        *,
        assessment_status_override: Optional[AssessmentStatus] = None,
        execution_status_override: Optional[ExecutionStatus] = None,
        execution_completed_at: Optional[datetime] = None,
    ) -> ConsolidatedAssessmentReport:
        snapshot_started_at = datetime.now(timezone.utc)
        assessment: Optional[AssessmentRecord] = await await_if_async(
            self._assessment_repo.get_by_id(assessment_id)
        )
        if assessment is None:
            raise ReportAssessmentNotFoundError(
                f"Assessment '{assessment_id}' was not found."
            )

        findings: List[FindingRecord] = await await_if_async(
            self._finding_repo.get_by_assessment_id(assessment_id)
        )
        plan: Optional[AssessmentPlanRecord] = await await_if_async(
            self._plan_repo.get_by_assessment_id(assessment_id)
        )
        reconnaissance: Optional[ReconnaissanceReport] = await await_if_async(
            self._reconnaissance_repo.get_by_assessment_id(assessment_id)
        )
        vulnerability_report: Optional[VulnerabilityAnalysisReport] = (
            await await_if_async(
                self._vulnerability_report_repo.get_by_assessment_id(
                    assessment_id
                )
            )
        )
        validation_reports: List[ValidationReport] = await await_if_async(
            self._exploitation_repo.get_by_assessment_id(assessment_id)
        )
        correlations = await await_if_async(
            self._correlation_repo.get_by_assessment_id(assessment_id)
        )
        execution: Optional[AssessmentExecutionRecord] = None
        if self._execution_repo is not None:
            execution = await await_if_async(
                self._execution_repo.get_by_assessment_id(assessment_id)
            )
        if execution is not None and execution_status_override is not None:
            execution = execution.model_copy(
                update={
                    "status": execution_status_override,
                    "completed_at": execution_completed_at,
                }
            )

        latest_validation = validation_reports[-1] if validation_reports else None
        scan_coverage = {}
        for phase in ("source_scan", "dependency_scan"):
            stage = execution.stages.get(phase) if execution is not None else None
            scan_coverage[phase] = _execution_coverage(
                phase,
                execution,
                _coverage(
                    phase,
                    CoverageStatus.UNKNOWN,
                    "Per-run scan completion is not persisted.",
                    completed_at=stage.completed_at if stage is not None else None,
                ),
            )
        coverage = [
            scan_coverage["source_scan"],
            scan_coverage["dependency_scan"],
            _execution_coverage(
                "dependency_manifest_scan",
                execution,
                _coverage(
                    "dependency_manifest_scan",
                    CoverageStatus.UNKNOWN,
                    "Manifest audit coverage is not persisted.",
                ),
            ),
            _execution_coverage(
                "dependency_environment_scan",
                execution,
                _coverage(
                    "dependency_environment_scan",
                    CoverageStatus.UNKNOWN,
                    "Installed-environment audit coverage is not persisted.",
                ),
            ),
            _execution_coverage(
                "planning",
                execution,
                _coverage(
                    "planning",
                    (
                        CoverageStatus.COMPLETE
                        if plan is not None and plan.status == PlanStatus.READY
                        else CoverageStatus.PARTIAL
                        if plan is not None
                        else CoverageStatus.UNKNOWN
                    ),
                    (
                        "A ready plan is persisted."
                        if plan is not None and plan.status == PlanStatus.READY
                        else "A plan exists but is not ready."
                        if plan is not None
                        else "No persisted plan is available."
                    ),
                    plan.plan_id if plan is not None else None,
                    plan.created_at if plan is not None else None,
                ),
            ),
            _execution_coverage(
                "reconnaissance",
                execution,
                _coverage(
                    "reconnaissance",
                    (
                        CoverageStatus.PARTIAL
                        if reconnaissance is not None
                        and (
                            reconnaissance.completion_status
                            == ReconnaissanceCompletionStatus.PARTIAL
                            or reconnaissance.errors_encountered
                        )
                        else CoverageStatus.COMPLETE
                        if reconnaissance is not None
                        else CoverageStatus.UNKNOWN
                    ),
                    (
                        "Reconnaissance stopped before completing normally."
                        if reconnaissance is not None
                        and reconnaissance.completion_status
                        == ReconnaissanceCompletionStatus.PARTIAL
                        else "The persisted report records operational errors."
                        if reconnaissance is not None
                        and reconnaissance.errors_encountered
                        else "A reconnaissance report is persisted."
                        if reconnaissance is not None
                        else "No persisted reconnaissance report is available."
                    ),
                    reconnaissance.report_id if reconnaissance is not None else None,
                    reconnaissance.completed_at if reconnaissance is not None else None,
                ),
            ),
            _execution_coverage(
                "vulnerability_analysis",
                execution,
                _coverage(
                    "vulnerability_analysis",
                    CoverageStatus.COMPLETE
                    if vulnerability_report is not None
                    else CoverageStatus.UNKNOWN,
                    (
                        "A vulnerability analysis report is persisted."
                        if vulnerability_report is not None
                        else "No persisted vulnerability analysis report is available."
                    ),
                    vulnerability_report.report_id
                    if vulnerability_report is not None
                    else None,
                    vulnerability_report.analyzed_at
                    if vulnerability_report is not None
                    else None,
                ),
            ),
            _execution_coverage(
                "validation",
                execution,
                _coverage(
                    "validation",
                    (
                        CoverageStatus.PARTIAL
                        if latest_validation is not None
                        and (
                            latest_validation.inconclusive_count > 0
                            or latest_validation.not_assessed_count > 0
                        )
                        else CoverageStatus.COMPLETE
                        if latest_validation is not None
                        else CoverageStatus.UNKNOWN
                    ),
                    (
                        "The latest validation report includes inconclusive or not-assessed candidates."
                        if latest_validation is not None
                        and (
                            latest_validation.inconclusive_count > 0
                            or latest_validation.not_assessed_count > 0
                        )
                        else "A validation report is persisted."
                        if latest_validation is not None
                        else "No persisted validation report is available."
                    ),
                    latest_validation.report_id
                    if latest_validation is not None
                    else None,
                    latest_validation.completed_at
                    if latest_validation is not None
                    else None,
                ),
            ),
            _execution_coverage(
                "correlation",
                execution,
                _coverage(
                    "correlation",
                    CoverageStatus.UNKNOWN,
                    (
                        "Persisted correlations are included, but generation completeness is not recorded."
                        if correlations
                        else "No persisted correlations are available; generation state is unknown."
                    ),
                ),
            ),
        ]

        truncation = [False]
        source_data = {
            "plan": _record_data(plan),
            "reconnaissance": _record_data(reconnaissance),
            "vulnerability_analysis": _record_data(vulnerability_report),
            "validation_reports": [
                _record_data(report) for report in validation_reports
            ],
            "correlations": [_record_data(record) for record in correlations],
        }
        if execution is not None:
            execution_data = execution.model_dump(mode="json")
            execution_data["stages"].pop("report_generation", None)
            source_data["execution"] = execution_data
        source_records = sanitize_report_value(
            source_data, truncation=truncation
        )

        all_report_findings = [
            ReportFinding.model_validate(
                sanitize_report_value(finding.model_dump(mode="json"))
            )
            for finding in findings
        ]
        by_severity: Dict[str, int] = {}
        status_counts: Dict[str, int] = {}
        for finding in all_report_findings:
            severity = (finding.severity or "unknown").lower()
            by_severity[severity] = by_severity.get(severity, 0) + 1
            finding_status = finding.validation_status.lower()
            status_counts[finding_status] = (
                status_counts.get(finding_status, 0) + 1
            )

        validated = status_counts.get("validated", 0)
        suspected = status_counts.get("suspected", 0)
        rejected = status_counts.get("rejected", 0) + status_counts.get(
            "false_positive", 0
        )
        inconclusive = status_counts.get("inconclusive", 0)
        recognized = validated + suspected + rejected + inconclusive
        other_status = len(all_report_findings) - recognized
        counts = ReportCounts(
            total_findings=len(all_report_findings),
            validated=validated,
            suspected=suspected,
            rejected=rejected,
            inconclusive=inconclusive,
            other_status=other_status,
            by_severity=by_severity,
        )
        report_findings = all_report_findings[:_MAX_COLLECTION_ITEMS]
        if len(all_report_findings) > _MAX_COLLECTION_ITEMS:
            truncation[0] = True

        coverage_complete = all(
            item.status == CoverageStatus.COMPLETE for item in coverage
        )
        unresolved_findings = suspected + inconclusive + other_status
        if validated:
            verdict = ReportVerdict.AT_RISK
            rationale = (
                "At least one canonical finding has persisted validation_status='validated'."
            )
        elif unresolved_findings or not coverage_complete:
            verdict = ReportVerdict.INCONCLUSIVE
            rationale = (
                "No validated finding is recorded, but findings remain unresolved or assessment coverage is incomplete or unknown."
            )
        else:
            verdict = ReportVerdict.NO_ISSUES_FOUND
            rationale = (
                "No validated or unresolved canonical findings remain and all reported phases have complete coverage."
            )

        limitations = []
        if execution is None:
            limitations.append(
                "Source-code and dependency scan completion cannot be verified because no per-run scan record is available."
            )
        else:
            for phase in (
                "source_scan",
                "dependency_scan",
                "reconnaissance",
                "vulnerability_analysis",
                "validation",
                "correlation",
            ):
                stage = execution.stages.get(phase)
                if (
                    stage is not None
                    and stage.status != ExecutionStageStatus.COMPLETED
                    and stage.detail
                ):
                    limitations.append(
                        f"{phase.replace('_', ' ').capitalize()}: {stage.detail}"
                    )
        limitations.extend(
            [
                "The snapshot reads multiple collections without a MongoDB transaction; it is best-effort and may include concurrent changes.",
                "A missing report is not proof that its phase was never run or that it completed without findings.",
            ]
        )
        if truncation[0]:
            limitations.append(
                "Some nested report content was truncated to the configured collection and nesting bounds."
            )

        safe_target_url = (
            sanitize_evidence_url(assessment.target_url)
            if assessment.target_url is not None
            else None
        )
        return ConsolidatedAssessmentReport(
            assessment_id=assessment_id,
            snapshot_started_at=snapshot_started_at,
            generated_at=datetime.now(timezone.utc),
            verdict=verdict,
            verdict_rationale=rationale,
            assessment=AssessmentReportAssessment(
                assessment_id=assessment.assessment_id,
                status=assessment_status_override or assessment.status,
                created_at=assessment.created_at,
                target_url=safe_target_url,
                authorization_confirmed=assessment.authorization_confirmed,
                local_target_authorized=assessment.local_target_authorized,
            ),
            coverage=coverage,
            counts=counts,
            findings=report_findings,
            source_records=source_records,
            limitations=limitations,
        )

