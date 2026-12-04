"""Evidence-based, offline source-to-runtime correlation generation."""

from typing import Dict, List, Optional, Tuple
import uuid
from urllib.parse import urlsplit

from starlette.concurrency import run_in_threadpool

from app.core.repository import (
    AssessmentRepository,
    ExploitationRepository,
    FindingRepository,
    PlanRepository,
    ReconnaissanceRepository,
    VulnerabilityAnalysisRepository,
    await_if_async,
)
from app.correlation.models import (
    CorrelationConfidence,
    CorrelationEvidence,
    CorrelationGenerationOutcome,
    CorrelationGenerationResult,
    CorrelationRecord,
    CorrelationView,
    RouteMappingEvidence,
    RuntimeEndpointEvidence,
    SourceHandlerEvidence,
    ValidationEvidenceReference,
    correlation_id_for_pair,
    provenance_status_for,
)
from app.correlation.route_mapper import (
    MappedRoute,
    RouteMappingError,
    finding_route_relationship,
    map_source_routes,
    normalize_finding_path,
    route_matches_endpoint,
)
from app.correlation.sanitization import sanitize_correlation_record
from app.models.exploitation import ValidationOutcome
from app.models.finding import FindingRecord
from app.models.plan import PlanStatus
from app.models.reconnaissance import DiscoveredEndpoint, ReconnaissanceReport
from app.models.vulnerability import (
    CandidateVulnerabilityRecord,
    VulnerabilityAnalysisReport,
)


class CorrelationGenerationError(RuntimeError):
    """Base error for correlation generation failures."""


class CorrelationAssessmentNotFoundError(CorrelationGenerationError):
    """Raised when the requested assessment does not exist."""


class CorrelationPlanError(CorrelationGenerationError):
    """Raised when the current assessment plan is not eligible for generation."""


class CorrelationEvidenceUnavailableError(CorrelationGenerationError):
    """Raised when current-plan evidence needed for mapping is unavailable."""


def _origin_and_path(value: str) -> Optional[Tuple[str, str]]:
    try:
        parsed = urlsplit(value)
        if not parsed.scheme or not parsed.hostname:
            return None
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError:
        return None
    origin = f"{parsed.scheme.lower()}://{parsed.hostname.casefold()}:{port}"
    return origin, parsed.path or "/"


def _candidate_endpoint_paths(
    candidate: CandidateVulnerabilityRecord, allowed_origin: str
) -> set[str]:
    allowed = _origin_and_path(allowed_origin)
    if allowed is None:
        return set()
    paths = set()
    values = [candidate.affected_endpoint]
    values.extend(
        observation.endpoint_url
        for observation in candidate.supporting_observations
    )
    for value in values:
        parsed = _origin_and_path(value)
        if parsed is not None and parsed[0] == allowed[0]:
            paths.add(parsed[1])
    return paths


def _runtime_candidate(
    finding: FindingRecord,
    report: VulnerabilityAnalysisReport,
    plan_id: uuid.UUID,
) -> Optional[CandidateVulnerabilityRecord]:
    metadata = finding.runtime_metadata or {}
    candidate_id = metadata.get("candidate_id")
    stored_plan_id = metadata.get("plan_id")
    try:
        if uuid.UUID(str(candidate_id)) != finding.finding_id:
            return None
        if uuid.UUID(str(stored_plan_id)) != plan_id:
            return None
    except (ValueError, TypeError, AttributeError):
        return None
    if finding.assessment_id != report.assessment_id:
        return None
    return next(
        (
            candidate
            for candidate in report.candidates
            if candidate.candidate_id == finding.finding_id
            and candidate.assessment_id == report.assessment_id
            and candidate.plan_id == plan_id
        ),
        None,
    )


def _runtime_endpoints(
    candidate: CandidateVulnerabilityRecord,
    recon_report: ReconnaissanceReport,
    plan,
) -> List[DiscoveredEndpoint]:
    paths = _candidate_endpoint_paths(candidate, plan.allowed_origin)
    allowed = _origin_and_path(plan.allowed_origin)
    if allowed is None:
        return []
    endpoints = []
    seen = set()
    for endpoint in recon_report.endpoints_discovered:
        parsed = _origin_and_path(endpoint.url)
        if (
            parsed is None
            or parsed[0] != allowed[0]
            or parsed[1] not in paths
            or not plan.is_in_scope(endpoint.url)
        ):
            continue
        identity = (endpoint.method.upper(), endpoint.url)
        if identity not in seen:
            endpoints.append(endpoint)
            seen.add(identity)
    return endpoints


def _validation_evidence(
    finding_id: uuid.UUID,
    assessment_id: uuid.UUID,
    plan_id: uuid.UUID,
    route: MappedRoute,
    allowed_origin: str,
    plan,
    validation_reports,
) -> List[ValidationEvidenceReference]:
    evidence: List[ValidationEvidenceReference] = []
    for report in validation_reports:
        if (
            report.assessment_id != assessment_id
            or report.plan_id != plan_id
        ):
            continue
        validation = report.evidence_records.get(finding_id)
        if (
            validation is None
            or validation.outcome != ValidationOutcome.VALIDATED
        ):
            continue
        for transaction in validation.transactions:
            if not plan.is_in_scope(transaction.url):
                continue
            if not route_matches_endpoint(
                route,
                transaction.url,
                transaction.method,
                allowed_origin,
            ):
                continue
            evidence.append(
                ValidationEvidenceReference(
                    validation_report_id=report.report_id,
                    finding_id=finding_id,
                    method=transaction.method.upper(),
                    endpoint_url=transaction.url,
                    response_status=transaction.response_status,
                )
            )
    return evidence


class CorrelationEngine:
    """Generates route associations from existing findings and stored evidence."""

    def __init__(
        self,
        assessment_repo: AssessmentRepository,
        plan_repo: PlanRepository,
        finding_repo: FindingRepository,
        reconnaissance_repo: ReconnaissanceRepository,
        vulnerability_report_repo: VulnerabilityAnalysisRepository,
        exploitation_repo: ExploitationRepository,
        correlation_repo,
    ) -> None:
        self._assessment_repo = assessment_repo
        self._plan_repo = plan_repo
        self._finding_repo = finding_repo
        self._reconnaissance_repo = reconnaissance_repo
        self._vulnerability_report_repo = vulnerability_report_repo
        self._exploitation_repo = exploitation_repo
        self._correlation_repo = correlation_repo

    async def generate(
        self, assessment_id: uuid.UUID
    ) -> CorrelationGenerationResult:
        assessment = await await_if_async(
            self._assessment_repo.get_by_id(assessment_id)
        )
        if assessment is None:
            raise CorrelationAssessmentNotFoundError(
                f"Assessment '{assessment_id}' was not found."
            )

        plan = await await_if_async(
            self._plan_repo.get_by_assessment_id(assessment_id)
        )
        if plan is None:
            raise CorrelationPlanError(
                "A current assessment plan is required for correlation generation."
            )
        if plan.status != PlanStatus.READY or not plan.authorization_confirmed:
            raise CorrelationPlanError(
                "Correlation generation requires a ready, authorized assessment plan."
            )

        recon_report = await await_if_async(
            self._reconnaissance_repo.get_by_assessment_id(assessment_id)
        )
        analysis_report = await await_if_async(
            self._vulnerability_report_repo.get_by_assessment_id(assessment_id)
        )
        if (
            recon_report is None
            or analysis_report is None
            or recon_report.assessment_id != assessment_id
            or analysis_report.assessment_id != assessment_id
            or recon_report.plan_id != plan.plan_id
            or analysis_report.plan_id != plan.plan_id
            or analysis_report.recon_report_id != recon_report.report_id
            or recon_report.target_origin != plan.allowed_origin
        ):
            raise CorrelationEvidenceUnavailableError(
                "Current-plan reconnaissance and vulnerability analysis evidence is unavailable."
            )

        findings = await await_if_async(
            self._finding_repo.get_by_assessment_id(assessment_id)
        )
        validation_reports = await await_if_async(
            self._exploitation_repo.get_by_assessment_id(assessment_id)
        )
        try:
            routes, snapshot_digest, mapping_issues = await run_in_threadpool(
                map_source_routes, assessment.source_path
            )
        except RouteMappingError as exc:
            raise CorrelationEvidenceUnavailableError(
                "The registered source tree could not be safely mapped."
            ) from exc

        source_findings = [
            finding
            for finding in findings
            if finding.assessment_id == assessment_id
            and finding.origin == "source"
            and finding.file_path
            and finding.line_start is not None
            and finding.line_end is not None
        ]
        runtime_findings = [
            finding
            for finding in findings
            if finding.assessment_id == assessment_id
            and finding.origin == "runtime"
        ]
        candidate_by_finding = {
            finding.finding_id: candidate
            for finding in runtime_findings
            if (
                candidate := _runtime_candidate(
                    finding, analysis_report, plan.plan_id
                )
            )
            is not None
        }

        pair_evidence: Dict[
            Tuple[uuid.UUID, uuid.UUID],
            Tuple[FindingRecord, FindingRecord, List[CorrelationEvidence]],
        ] = {}
        for runtime_finding in runtime_findings:
            candidate = candidate_by_finding.get(runtime_finding.finding_id)
            if candidate is None:
                continue
            endpoints = _runtime_endpoints(candidate, recon_report, plan)
            if not endpoints:
                continue
            for source_finding in source_findings:
                normalized_path = normalize_finding_path(
                    assessment.source_path, source_finding.file_path or ""
                )
                if normalized_path is None:
                    continue
                for route in routes:
                    if route.method not in ("GET", "HEAD"):
                        continue
                    relationship = finding_route_relationship(
                        route,
                        normalized_path,
                        source_finding.line_start,
                        source_finding.line_end,
                    )
                    if relationship is None:
                        continue
                    matching_endpoints = [
                        endpoint
                        for endpoint in endpoints
                        if route_matches_endpoint(
                            route,
                            endpoint.url,
                            endpoint.method,
                            plan.allowed_origin,
                        )
                    ]
                    if not matching_endpoints:
                        continue

                    pair = (source_finding.finding_id, runtime_finding.finding_id)
                    if pair not in pair_evidence:
                        pair_evidence[pair] = (
                            source_finding,
                            runtime_finding,
                            [],
                        )
                    evidence_items = pair_evidence[pair][2]
                    route_evidence = RouteMappingEvidence(
                        source_snapshot_digest=snapshot_digest,
                        framework=route.framework,
                        parser_version=route.parser_version,
                        source_path=route.source_path,
                        handler_name=route.handler_name,
                        handler_start_line=route.handler_start_line,
                        handler_end_line=route.handler_end_line,
                        method=route.method,
                        route_template=route.route_template,
                    )
                    source_relationship, call_path = relationship
                    source_evidence = SourceHandlerEvidence(
                        finding_id=source_finding.finding_id,
                        source_path=normalized_path,
                        finding_line_start=source_finding.line_start,
                        finding_line_end=source_finding.line_end,
                        relationship=source_relationship,
                        call_path=call_path,
                    )
                    for endpoint in matching_endpoints:
                        endpoint_evidence = RuntimeEndpointEvidence(
                            finding_id=runtime_finding.finding_id,
                            reconnaissance_report_id=recon_report.report_id,
                            endpoint_url=endpoint.url,
                            observed_origin=plan.allowed_origin,
                            method=endpoint.method.upper(),
                            status_code=endpoint.status_code,
                        )
                        for item in (
                            route_evidence,
                            source_evidence,
                            endpoint_evidence,
                        ):
                            if item not in evidence_items:
                                evidence_items.append(item)
                        for validation_item in _validation_evidence(
                            runtime_finding.finding_id,
                            assessment_id,
                            plan.plan_id,
                            route,
                            plan.allowed_origin,
                            plan,
                            validation_reports,
                        ):
                            if validation_item not in evidence_items:
                                evidence_items.append(validation_item)

        outcomes = []
        for (source_finding_id, runtime_finding_id), (
            _,
            _,
            evidence_items,
        ) in sorted(
            pair_evidence.items(),
            key=lambda item: (str(item[0][0]), str(item[0][1])),
        ):
            has_validation = any(
                isinstance(item, ValidationEvidenceReference)
                for item in evidence_items
            )
            correlation = CorrelationRecord(
                correlation_id=correlation_id_for_pair(
                    assessment_id, source_finding_id, runtime_finding_id
                ),
                assessment_id=assessment_id,
                source_finding_id=source_finding_id,
                runtime_finding_id=runtime_finding_id,
                correlation_type="route_association",
                confidence=(
                    CorrelationConfidence.HIGH
                    if has_validation
                    else CorrelationConfidence.MEDIUM
                ),
                rationale=(
                    "The source finding location is associated with a statically "
                    "mapped route whose method and path match a stored runtime "
                    "observation. This route association alone does not establish "
                    "causality or exploitability."
                ),
                evidence=evidence_items,
                plan_id=analysis_report.plan_id,
                analysis_report_id=analysis_report.report_id,
                reconnaissance_report_id=recon_report.report_id,
                algorithm_id="vigil.python-route-association",
                algorithm_version="1",
            )
            safe_correlation = sanitize_correlation_record(correlation)
            stored, outcome = await await_if_async(
                self._correlation_repo.create_or_update(safe_correlation)
            )
            outcomes.append(
                CorrelationGenerationOutcome(
                    outcome=outcome,
                    correlation=CorrelationView(
                        correlation=stored,
                        provenance_status=provenance_status_for(
                            stored.plan_id, plan.plan_id
                        ),
                        current_plan_id=plan.plan_id,
                    ),
                )
            )

        return CorrelationGenerationResult(
            assessment_id=assessment_id,
            current_plan_id=plan.plan_id,
            outcomes=outcomes,
            mapping_warnings=mapping_issues[:100],
        )
