"""Assessment-level orchestration for safe source and dependency analysis."""

import asyncio
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
from typing import Awaitable, TypeVar
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from starlette.concurrency import run_in_threadpool

from app.api.exploitation import get_exploitation_agent
from app.api.plans import get_planner_agent
from app.api.reconnaissance import get_reconnaissance_agent
from app.api.assessments import get_pip_audit_scanner, get_semgrep_scanner
from app.api.vulnerabilities import get_vulnerability_analysis_agent
from app.agents.exploitation import ExploitationAgent
from app.agents.planner import PlannerAgent, PlannerError
from app.agents.reconnaissance import (
    ReconnaissanceAgent,
    ReconnaissanceCompletionStatus,
)
from app.core.execution_repository import (
    ExecutionAlreadyRunningError,
    ExecutionOwnershipLostError,
    MongoExecutionRepository,
    execution_lease_renew_seconds,
    execution_lease_seconds,
    get_execution_repository,
)
from app.agents.vulnerability_analysis import VulnerabilityAnalysisAgent
from app.correlation.engine import CorrelationEngine
from app.core.repository import (
    FindingPersistenceError,
    MongoAssessmentRepository,
    MongoCorrelationRepository,
    MongoExploitationRepository,
    MongoFindingRepository,
    MongoPlanRepository,
    MongoReconnaissanceRepository,
    MongoVulnerabilityAnalysisRepository,
    await_if_async,
    get_assessment_repository,
    get_correlation_repository,
    get_exploitation_repository,
    get_finding_repository,
    get_plan_repository,
    get_reconnaissance_repository,
    get_vulnerability_analysis_repository,
)
from app.models.assessment import AssessmentStatus, is_loopback_url
from app.models.execution import (
    AssessmentExecutionRecord,
    ExecutionStageResult,
    ExecutionStageStatus,
    ExecutionStatus,
)
from app.models.plan import PlanStatus
from app.reporting.repository import (
    MongoAssessmentReportRepository,
    get_assessment_report_repository,
)
from app.reporting.snapshot import AssessmentReportBuilder
from app.scanners.pip_audit import (
    DependencyAuditSummary,
    NoDependencyManifestError,
    PipAuditNotFoundError,
    PipAuditScanner,
    PipAuditServiceUnavailableError,
    PipAuditTimeoutError,
)
from app.scanners.semgrep import (
    ScannerError,
    SemgrepNotFoundError,
    SemgrepScanner,
    SemgrepTimeoutError,
)

router = APIRouter(prefix="/assessments", tags=["assessment execution"])
logger = logging.getLogger(__name__)

_NOT_APPLICABLE_DETAIL = "No supported Python dependency manifest was found."
_ResultT = TypeVar("_ResultT")


def _initial_execution(assessment_id: uuid.UUID) -> AssessmentExecutionRecord:
    now = datetime.now(timezone.utc)
    stages = {
        "source_scan": ExecutionStageResult(),
        "dependency_scan": ExecutionStageResult(),
        "dependency_manifest_scan": ExecutionStageResult(),
        "dependency_environment_scan": ExecutionStageResult(),
        "planning": ExecutionStageResult(),
        "reconnaissance": ExecutionStageResult(),
        "vulnerability_analysis": ExecutionStageResult(),
        "validation": ExecutionStageResult(
            status=ExecutionStageStatus.PENDING,
        ),
        "correlation": ExecutionStageResult(),
        "report_generation": ExecutionStageResult(),
    }
    return AssessmentExecutionRecord(
        assessment_id=assessment_id,
        started_at=now,
        lease_expires_at=now + timedelta(seconds=execution_lease_seconds()),
        stages=stages,
    )


async def _save_stage(
    repository: MongoExecutionRepository,
    execution: AssessmentExecutionRecord,
    name: str,
    result: ExecutionStageResult,
) -> None:
    if hasattr(repository, "renew_lease"):
        await await_if_async(
            repository.renew_lease(execution)
        )
    execution.stages[name] = result
    execution.lease_expires_at = datetime.now(timezone.utc) + timedelta(
        seconds=execution_lease_seconds()
    )
    await await_if_async(repository.save(execution))


def _start_stage(previous: ExecutionStageResult) -> ExecutionStageResult:
    return ExecutionStageResult(
        status=ExecutionStageStatus.RUNNING,
        started_at=datetime.now(timezone.utc),
        result_id=previous.result_id,
        attempts=previous.attempts + 1,
        errors=list(previous.errors),
    )


def _finish_stage(
    stage: ExecutionStageResult,
    status_value: ExecutionStageStatus,
    detail: str,
) -> ExecutionStageResult:
    stage.status = status_value
    stage.completed_at = datetime.now(timezone.utc)
    stage.detail = detail
    if status_value == ExecutionStageStatus.FAILED:
        stage.errors.append(detail)
    return stage


async def _renew_execution_lease(
    repository: MongoExecutionRepository,
    execution: AssessmentExecutionRecord,
) -> None:
    while True:
        await asyncio.sleep(execution_lease_renew_seconds())
        await await_if_async(repository.renew_lease(execution))


async def _run_with_lease_heartbeat(
    repository: MongoExecutionRepository,
    execution: AssessmentExecutionRecord,
    operation: Awaitable[_ResultT],
) -> _ResultT:
    if not hasattr(repository, "renew_lease"):
        return await operation

    work = asyncio.ensure_future(operation)
    heartbeat = asyncio.create_task(
        _renew_execution_lease(repository, execution)
    )
    try:
        done, _ = await asyncio.wait(
            (work, heartbeat), return_when=asyncio.FIRST_COMPLETED
        )
        if heartbeat in done and not work.done():
            error = heartbeat.exception()
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)
            raise ExecutionOwnershipLostError(
                "Assessment execution lease could not be renewed."
            ) from error
        return await work
    finally:
        if not work.done():
            work.cancel()
            await asyncio.gather(work, return_exceptions=True)
        heartbeat.cancel()
        await asyncio.gather(heartbeat, return_exceptions=True)


async def _save_dependency_substage(
    repository: MongoExecutionRepository,
    execution: AssessmentExecutionRecord,
    name: str,
    status_value: ExecutionStageStatus,
    detail: str,
) -> None:
    stage = execution.stages[name]
    stage = _start_stage(stage)
    stage = _finish_stage(stage, status_value, detail)
    await _save_stage(repository, execution, name, stage)


def _final_status(
    execution: AssessmentExecutionRecord, *, include_report: bool = True
) -> ExecutionStatus:
    relevant = [
        stage.status
        for name, stage in execution.stages.items()
        if include_report or name != "report_generation"
    ]
    if any(
        stage_status in {
            ExecutionStageStatus.FAILED,
            ExecutionStageStatus.PARTIAL,
            ExecutionStageStatus.PENDING,
            ExecutionStageStatus.RUNNING,
        }
        for stage_status in relevant
    ):
        return (
            ExecutionStatus.PARTIAL
            if ExecutionStageStatus.COMPLETED in relevant
            else ExecutionStatus.FAILED
        )
    if ExecutionStageStatus.NOT_ASSESSED in relevant:
        return ExecutionStatus.PARTIAL
    if ExecutionStageStatus.SKIPPED in relevant:
        return ExecutionStatus.PARTIAL
    return ExecutionStatus.COMPLETED


@router.post(
    "/{assessment_id}/execute",
    response_model=AssessmentExecutionRecord,
    status_code=status.HTTP_200_OK,
    summary="Run available analysis stages for an assessment",
)
async def execute_assessment(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    finding_repo: MongoFindingRepository = Depends(get_finding_repository),
    execution_repo: MongoExecutionRepository = Depends(get_execution_repository),
    semgrep: SemgrepScanner = Depends(get_semgrep_scanner),
    pip_audit: PipAuditScanner = Depends(get_pip_audit_scanner),
    plan_repo: MongoPlanRepository = Depends(get_plan_repository),
    reconnaissance_repo: MongoReconnaissanceRepository = Depends(
        get_reconnaissance_repository
    ),
    vulnerability_repo: MongoVulnerabilityAnalysisRepository = Depends(
        get_vulnerability_analysis_repository
    ),
    exploitation_repo: MongoExploitationRepository = Depends(
        get_exploitation_repository
    ),
    correlation_repo: MongoCorrelationRepository = Depends(
        get_correlation_repository
    ),
    vulnerability_agent: VulnerabilityAnalysisAgent = Depends(
        get_vulnerability_analysis_agent
    ),
    planner: PlannerAgent = Depends(get_planner_agent),
    reconnaissance_agent: ReconnaissanceAgent = Depends(
        get_reconnaissance_agent
    ),
    exploitation_agent: ExploitationAgent = Depends(get_exploitation_agent),
    report_repo: MongoAssessmentReportRepository = Depends(
        get_assessment_report_repository
    ),
) -> AssessmentExecutionRecord:
    """Execute source, dependency, and explicitly authorized localhost stages."""
    assessment = await await_if_async(assessment_repo.get_by_id(assessment_id))
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{assessment_id}' was not found.",
        )
    previous_execution = await await_if_async(
        execution_repo.get_by_assessment_id(assessment_id)
    )
    if assessment.status == AssessmentStatus.RUNNING and previous_execution is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Assessment is already marked as running outside this workflow.",
        )
    if (
        previous_execution is not None
        and previous_execution.status == ExecutionStatus.RUNNING
    ):
        previous_execution = await await_if_async(
            execution_repo.mark_interrupted_if_expired(assessment_id)
        )
        if previous_execution.status == ExecutionStatus.RUNNING:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Assessment execution is already running.",
            )

    proposed_execution = _initial_execution(assessment_id)
    try:
        execution = await await_if_async(
            execution_repo.start(proposed_execution)
        )
    except ExecutionAlreadyRunningError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail=str(exc)
        ) from exc

    await await_if_async(
        assessment_repo.update_status(assessment_id, AssessmentStatus.RUNNING)
    )

    source_path = Path(assessment.source_path)
    source_stage = execution.stages["source_scan"]
    if source_stage.status == ExecutionStageStatus.PENDING:
        source_stage = _start_stage(source_stage)
        await _save_stage(
            execution_repo, execution, "source_scan", source_stage
        )
        try:
            if not source_path.exists() or not source_path.is_dir():
                raise ScannerError("Registered source directory is unavailable.")
            findings = await run_in_threadpool(
                semgrep.scan, assessment.source_path, assessment_id
            )
            stored = await await_if_async(
                finding_repo.add_findings(assessment_id, findings)
            )
            source_stage = _finish_stage(
                source_stage,
                ExecutionStageStatus.COMPLETED,
                f"Completed; {len(stored)} findings persisted.",
            )
        except SemgrepNotFoundError:
            source_stage = _finish_stage(
                source_stage, ExecutionStageStatus.FAILED, "Semgrep is unavailable."
            )
        except SemgrepTimeoutError:
            source_stage = _finish_stage(
                source_stage,
                ExecutionStageStatus.FAILED,
                "Semgrep exceeded its configured timeout.",
            )
        except FindingPersistenceError:
            source_stage = _finish_stage(
                source_stage,
                ExecutionStageStatus.FAILED,
                "Source findings could not be persisted.",
            )
        except ScannerError:
            source_stage = _finish_stage(
                source_stage,
                ExecutionStageStatus.FAILED,
                "Source analysis could not complete.",
            )
        except Exception as exc:
            logger.error(
                "Source stage failed for assessment %s (%s).",
                assessment_id,
                type(exc).__name__,
            )
            source_stage = _finish_stage(
                source_stage,
                ExecutionStageStatus.FAILED,
                "Source analysis failed unexpectedly.",
            )
        await _save_stage(
            execution_repo, execution, "source_scan", source_stage
        )

    dependency_stage = execution.stages["dependency_scan"]
    if dependency_stage.status == ExecutionStageStatus.PENDING:
        dependency_stage = _start_stage(dependency_stage)
        await _save_stage(
            execution_repo, execution, "dependency_scan", dependency_stage
        )
        try:
            findings = await run_in_threadpool(
                pip_audit.scan, assessment.source_path, assessment_id
            )
            stored = await await_if_async(
                finding_repo.add_findings(assessment_id, findings)
            )
            audit_summary = pip_audit.get_last_audit_summary()
            if not isinstance(audit_summary, DependencyAuditSummary):
                audit_summary = DependencyAuditSummary(
                    manifest_status="completed",
                    manifest_detail=(
                        f"Manifest scan returned {len(stored)} finding(s)."
                    ),
                    environment_status="not_assessed",
                    environment_detail=(
                        "Installed environment coverage was not reported."
                    ),
                    manifest_finding_count=len(stored),
                )
            manifest_stage = execution.stages["dependency_manifest_scan"]
            manifest_stage = _start_stage(manifest_stage)
            manifest_status = audit_summary.manifest_status
            if manifest_status == "completed":
                manifest_stage = _finish_stage(
                    manifest_stage,
                    ExecutionStageStatus.COMPLETED,
                    audit_summary.manifest_detail,
                )
            elif manifest_status == "partial":
                manifest_stage = _finish_stage(
                    manifest_stage,
                    ExecutionStageStatus.PARTIAL,
                    audit_summary.manifest_detail,
                )
            elif manifest_status == "failed":
                manifest_stage = _finish_stage(
                    manifest_stage,
                    ExecutionStageStatus.FAILED,
                    audit_summary.manifest_detail,
                )
            else:
                manifest_stage = _finish_stage(
                    manifest_stage,
                    ExecutionStageStatus.NOT_ASSESSED,
                    audit_summary.manifest_detail,
                )
            await _save_stage(
                execution_repo,
                execution,
                "dependency_manifest_scan",
                manifest_stage,
            )

            environment_stage = execution.stages[
                "dependency_environment_scan"
            ]
            environment_stage = _start_stage(environment_stage)
            environment_status = audit_summary.environment_status
            if environment_status == "completed":
                environment_stage = _finish_stage(
                    environment_stage,
                    ExecutionStageStatus.COMPLETED,
                    audit_summary.environment_detail,
                )
            elif environment_status == "partial":
                environment_stage = _finish_stage(
                    environment_stage,
                    ExecutionStageStatus.PARTIAL,
                    audit_summary.environment_detail,
                )
            elif environment_status == "failed":
                environment_stage = _finish_stage(
                    environment_stage,
                    ExecutionStageStatus.FAILED,
                    audit_summary.environment_detail,
                )
            else:
                environment_stage = _finish_stage(
                    environment_stage,
                    ExecutionStageStatus.NOT_ASSESSED,
                    audit_summary.environment_detail,
                )
            await _save_stage(
                execution_repo,
                execution,
                "dependency_environment_scan",
                environment_stage,
            )

            if (
                manifest_stage.status == ExecutionStageStatus.FAILED
                or environment_stage.status == ExecutionStageStatus.FAILED
                or manifest_stage.status == ExecutionStageStatus.PARTIAL
                or environment_stage.status == ExecutionStageStatus.PARTIAL
            ):
                dependency_stage = _finish_stage(
                    dependency_stage,
                    ExecutionStageStatus.PARTIAL,
                    (
                        f"Partially completed; {len(stored)} findings persisted. "
                        f"Manifest: {manifest_stage.detail} "
                        f"Environment: {environment_stage.detail}"
                    ),
                )
            else:
                dependency_stage = _finish_stage(
                    dependency_stage,
                    ExecutionStageStatus.COMPLETED,
                    (
                        f"Completed; {len(stored)} findings persisted. "
                        f"Manifest: {manifest_stage.detail} "
                        f"Environment: {environment_stage.detail}"
                    ),
                )
        except NoDependencyManifestError:
            dependency_stage = _finish_stage(
                dependency_stage,
                ExecutionStageStatus.NOT_ASSESSED,
                _NOT_APPLICABLE_DETAIL,
            )
            await _save_dependency_substage(
                execution_repo,
                execution,
                "dependency_manifest_scan",
                ExecutionStageStatus.NOT_ASSESSED,
                "No supported dependency manifest was found.",
            )
            await _save_dependency_substage(
                execution_repo,
                execution,
                "dependency_environment_scan",
                ExecutionStageStatus.NOT_ASSESSED,
                "No project-owned Python environment was discovered.",
            )
        except PipAuditNotFoundError:
            dependency_stage = _finish_stage(
                dependency_stage,
                ExecutionStageStatus.FAILED,
                "pip-audit is unavailable.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_manifest_scan",
                ExecutionStageStatus.FAILED, "pip-audit is unavailable.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_environment_scan",
                ExecutionStageStatus.FAILED, "pip-audit is unavailable.",
            )
        except PipAuditTimeoutError:
            dependency_stage = _finish_stage(
                dependency_stage,
                ExecutionStageStatus.FAILED,
                "pip-audit exceeded its configured timeout.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_manifest_scan",
                ExecutionStageStatus.FAILED,
                "pip-audit exceeded its configured timeout.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_environment_scan",
                ExecutionStageStatus.FAILED,
                "pip-audit exceeded its configured timeout.",
            )
        except PipAuditServiceUnavailableError:
            dependency_stage = _finish_stage(
                dependency_stage,
                ExecutionStageStatus.FAILED,
                "The vulnerability advisory service is unavailable.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_manifest_scan",
                ExecutionStageStatus.FAILED,
                "The vulnerability advisory service is unavailable.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_environment_scan",
                ExecutionStageStatus.FAILED,
                "The vulnerability advisory service is unavailable.",
            )
        except FindingPersistenceError:
            dependency_stage = _finish_stage(
                dependency_stage,
                ExecutionStageStatus.FAILED,
                "Dependency findings could not be persisted.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_manifest_scan",
                ExecutionStageStatus.FAILED,
                "Dependency findings could not be persisted.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_environment_scan",
                ExecutionStageStatus.FAILED,
                "Dependency findings could not be persisted.",
            )
        except ScannerError:
            dependency_stage = _finish_stage(
                dependency_stage,
                ExecutionStageStatus.FAILED,
                "Dependency analysis could not complete.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_manifest_scan",
                ExecutionStageStatus.FAILED,
                "Dependency manifest analysis could not complete.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_environment_scan",
                ExecutionStageStatus.FAILED,
                "Project environment inspection could not complete.",
            )
        except Exception as exc:
            logger.error(
                "Dependency stage failed for assessment %s (%s).",
                assessment_id,
                type(exc).__name__,
            )
            dependency_stage = _finish_stage(
                dependency_stage,
                ExecutionStageStatus.FAILED,
                "Dependency analysis failed unexpectedly.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_manifest_scan",
                ExecutionStageStatus.FAILED,
                "Dependency manifest analysis failed unexpectedly.",
            )
            await _save_dependency_substage(
                execution_repo, execution, "dependency_environment_scan",
                ExecutionStageStatus.FAILED,
                "Project environment inspection failed unexpectedly.",
            )
        await _save_stage(
            execution_repo, execution, "dependency_scan", dependency_stage
        )

    plan = await await_if_async(
        plan_repo.get_by_assessment_id(assessment_id)
    )
    planning_stage = execution.stages["planning"]
    if planning_stage.status == ExecutionStageStatus.PENDING:
        planning_stage = _start_stage(planning_stage)
        if assessment.target_url is None:
            planning_stage = _finish_stage(
                planning_stage,
                ExecutionStageStatus.NOT_ASSESSED,
                "This is a source-only assessment; runtime planning requires a target URL.",
            )
        elif not assessment.authorization_confirmed:
            planning_stage = _finish_stage(
                planning_stage,
                ExecutionStageStatus.FAILED,
                "Planning requires explicit authorization for the registered target.",
            )
        else:
            plan_is_current = bool(
                plan is not None
                and plan.assessment_id == assessment_id
                and plan.target_url == assessment.target_url
                and plan.status == PlanStatus.READY
                and plan.authorization_confirmed
                and plan.local_target_authorized
                == assessment.local_target_authorized
            )
            try:
                if not plan_is_current:
                    plan = planner.generate_plan(assessment)
                    plan = await await_if_async(
                        plan_repo.create_or_update(plan)
                    )
                planning_stage = _finish_stage(
                    planning_stage,
                    ExecutionStageStatus.COMPLETED,
                    (
                        "A READY authorized plan was generated and persisted."
                        if not plan_is_current
                        else "Using the existing READY authorized plan."
                    ),
                )
                planning_stage.result_id = plan.plan_id
            except PlannerError as exc:
                logger.info(
                    "Planning was rejected for assessment %s (%s).",
                    assessment_id,
                    type(exc).__name__,
                )
                planning_stage = _finish_stage(
                    planning_stage,
                    ExecutionStageStatus.FAILED,
                    f"Planning failed: {exc}",
                )
            except Exception as exc:
                logger.error(
                    "Planning failed for assessment %s (%s).",
                    assessment_id,
                    type(exc).__name__,
                )
                planning_stage = _finish_stage(
                    planning_stage,
                    ExecutionStageStatus.FAILED,
                    "The assessment plan could not be generated or persisted.",
                )
        await _save_stage(
            execution_repo, execution, "planning", planning_stage
        )

    recon_report = await await_if_async(
        reconnaissance_repo.get_by_assessment_id(assessment_id)
    )
    current_recon = bool(
        plan is not None
        and plan.assessment_id == assessment_id
        and assessment.authorization_confirmed
        and assessment.target_url is not None
        and plan.target_url == assessment.target_url
        and plan.status == PlanStatus.READY
        and plan.authorization_confirmed
        and plan.local_target_authorized
        == assessment.local_target_authorized
        and recon_report is not None
        and recon_report.assessment_id == assessment_id
        and recon_report.plan_id == plan.plan_id
        and recon_report.target_origin == plan.allowed_origin
    )
    reconnaissance_stage = execution.stages["reconnaissance"]
    if reconnaissance_stage.status == ExecutionStageStatus.PENDING:
        reconnaissance_stage = _start_stage(reconnaissance_stage)
        if current_recon and recon_report is not None:
            reconnaissance_stage = _finish_stage(
                reconnaissance_stage,
                (
                    ExecutionStageStatus.PARTIAL
                    if recon_report.completion_status
                    == ReconnaissanceCompletionStatus.PARTIAL
                    or recon_report.errors_encountered
                    else ExecutionStageStatus.COMPLETED
                ),
                (
                    "Using previously persisted, current-plan reconnaissance evidence; "
                    "no target requests were made by this workflow."
                ),
            )
            reconnaissance_stage.started_at = recon_report.started_at
            reconnaissance_stage.completed_at = recon_report.completed_at
            reconnaissance_stage.result_id = recon_report.report_id
        elif (
            plan is None
            or plan.status != PlanStatus.READY
            or not plan.authorization_confirmed
        ):
            reconnaissance_stage = _finish_stage(
                reconnaissance_stage,
                (
                    ExecutionStageStatus.NOT_ASSESSED
                    if assessment.target_url is None
                    else ExecutionStageStatus.SKIPPED
                ),
                (
                    "Runtime reconnaissance requires a READY authorized plan."
                    if assessment.target_url is not None
                    else "This is a source-only assessment; no target requests were made."
                ),
            )
        elif plan.local_target_authorized:
            latest_assessment = await await_if_async(
                assessment_repo.get_by_id(assessment_id)
            )
            latest_plan = await await_if_async(
                plan_repo.get_by_assessment_id(assessment_id)
            )
            scope_still_authorized = bool(
                latest_assessment is not None
                and latest_assessment.authorization_confirmed
                and latest_assessment.local_target_authorized
                and latest_assessment.target_url == plan.target_url
                and is_loopback_url(latest_assessment.target_url)
                and latest_plan is not None
                and latest_plan.plan_id == plan.plan_id
                and latest_plan.status == PlanStatus.READY
                and latest_plan.authorization_confirmed
                and latest_plan.local_target_authorized
            )
            if not scope_still_authorized:
                reconnaissance_stage = _finish_stage(
                    reconnaissance_stage,
                    ExecutionStageStatus.FAILED,
                    "Authorization or localhost scope changed before reconnaissance; no target request was made.",
                )
            else:
                await _save_stage(
                    execution_repo,
                    execution,
                    "reconnaissance",
                    reconnaissance_stage,
                )
                try:
                    recon_report = await _run_with_lease_heartbeat(
                        execution_repo,
                        execution,
                        reconnaissance_agent.execute_reconnaissance(
                            latest_plan
                        ),
                    )
                    recon_report = await await_if_async(
                        reconnaissance_repo.create_or_update(recon_report)
                    )
                    current_recon = True
                    reconnaissance_stage = _finish_stage(
                        reconnaissance_stage,
                        (
                            ExecutionStageStatus.PARTIAL
                            if recon_report.completion_status
                            == ReconnaissanceCompletionStatus.PARTIAL
                            or recon_report.errors_encountered
                            else ExecutionStageStatus.COMPLETED
                        ),
                        (
                            f"Reconnaissance persisted {recon_report.total_requests_made} "
                            f"request(s) with {len(recon_report.endpoints_discovered)} "
                            "endpoint observation(s). HTML is parsed statically; "
                            "JavaScript is not executed."
                        ),
                    )
                    reconnaissance_stage.started_at = recon_report.started_at
                    reconnaissance_stage.completed_at = recon_report.completed_at
                    reconnaissance_stage.result_id = recon_report.report_id
                except Exception as exc:
                    logger.error(
                        "Reconnaissance failed for assessment %s (%s).",
                        assessment_id,
                        type(exc).__name__,
                    )
                    reconnaissance_stage = _finish_stage(
                        reconnaissance_stage,
                        ExecutionStageStatus.FAILED,
                        "Localhost reconnaissance failed before a report was persisted.",
                    )
        else:
            reconnaissance_stage = _finish_stage(
                reconnaissance_stage,
                ExecutionStageStatus.SKIPPED,
                (
                    "Automatic runtime reconnaissance is restricted to an explicitly "
                    "authorized localhost target. No network request was made."
                ),
            )
        await _save_stage(
            execution_repo, execution, "reconnaissance", reconnaissance_stage
        )
    recon_report = await await_if_async(
        reconnaissance_repo.get_by_assessment_id(assessment_id)
    )
    current_recon = bool(
        plan is not None
        and plan.assessment_id == assessment_id
        and assessment.authorization_confirmed
        and assessment.target_url is not None
        and plan.target_url == assessment.target_url
        and plan.status == PlanStatus.READY
        and plan.authorization_confirmed
        and plan.local_target_authorized
        == assessment.local_target_authorized
        and recon_report is not None
        and recon_report.assessment_id == assessment_id
        and recon_report.plan_id == plan.plan_id
        and recon_report.target_origin == plan.allowed_origin
    )

    vulnerability_stage = execution.stages["vulnerability_analysis"]
    if vulnerability_stage.status == ExecutionStageStatus.PENDING:
        vulnerability_stage = _start_stage(vulnerability_stage)
        if not current_recon or plan is None or recon_report is None:
            vulnerability_stage = _finish_stage(
                vulnerability_stage,
                (
                    ExecutionStageStatus.NOT_ASSESSED
                    if assessment.target_url is None
                    else ExecutionStageStatus.SKIPPED
                ),
                (
                    "This is a source-only assessment; runtime vulnerability analysis was not assessed."
                    if assessment.target_url is None
                    else "Runtime vulnerability analysis requires a current READY plan and matching reconnaissance evidence."
                ),
            )
        else:
            await _save_stage(
                execution_repo,
                execution,
                "vulnerability_analysis",
                vulnerability_stage,
            )
            try:
                analysis_report = await vulnerability_agent.analyze_assessment(
                    assessment_id, plan=plan, recon_report=recon_report
                )
                vulnerability_stage = _finish_stage(
                    vulnerability_stage,
                    (
                        ExecutionStageStatus.PARTIAL
                        if reconnaissance_stage.status
                        == ExecutionStageStatus.PARTIAL
                        else ExecutionStageStatus.COMPLETED
                    ),
                    (
                        f"Offline analysis completed; {analysis_report.total_candidates} "
                        "runtime candidates remain suspected/inconclusive. "
                        + (
                            "Reconnaissance coverage was partial."
                            if reconnaissance_stage.status
                            == ExecutionStageStatus.PARTIAL
                            else "LLM output does not establish validation."
                        )
                    ),
                )
                vulnerability_stage.result_id = analysis_report.report_id
            except Exception as exc:
                logger.error(
                    "Vulnerability analysis failed for assessment %s (%s).",
                    assessment_id,
                    type(exc).__name__,
                )
                vulnerability_stage = _finish_stage(
                    vulnerability_stage,
                    ExecutionStageStatus.FAILED,
                    "Offline vulnerability analysis failed.",
                )
        await _save_stage(
            execution_repo,
            execution,
            "vulnerability_analysis",
            vulnerability_stage,
        )

    validation_stage = execution.stages["validation"]
    if validation_stage.status == ExecutionStageStatus.PENDING:
        validation_stage = _start_stage(validation_stage)
        if plan is None or plan.status != PlanStatus.READY:
            validation_stage = _finish_stage(
                validation_stage,
                (
                    ExecutionStageStatus.NOT_ASSESSED
                    if assessment.target_url is None
                    else ExecutionStageStatus.SKIPPED
                ),
                (
                    "This is a source-only assessment; target validation was not assessed."
                    if assessment.target_url is None
                    else "Target validation requires a READY authorized plan."
                ),
            )
        elif not plan.authorization_confirmed:
            validation_stage = _finish_stage(
                validation_stage,
                ExecutionStageStatus.SKIPPED,
                "Target validation was skipped because plan authorization is not confirmed.",
            )
        else:
            validation_reports = await await_if_async(
                exploitation_repo.get_by_assessment_id(assessment_id)
            )
            matching_validation = next(
                (
                    report
                    for report in reversed(validation_reports)
                    if report.assessment_id == assessment_id
                    and report.plan_id == plan.plan_id
                    and report.target_origin in (None, plan.allowed_origin)
                ),
                None,
            )
            if matching_validation is not None:
                validation_stage = _finish_stage(
                    validation_stage,
                    (
                        ExecutionStageStatus.PARTIAL
                        if matching_validation.inconclusive_count
                        or matching_validation.not_assessed_count
                        else ExecutionStageStatus.COMPLETED
                    ),
                    "Using the persisted validation report for the current plan; no new target requests were made.",
                )
                validation_stage.result_id = matching_validation.report_id
            elif not plan.local_target_authorized:
                validation_stage = _finish_stage(
                    validation_stage,
                    ExecutionStageStatus.SKIPPED,
                    (
                        "Automatic target-facing validation is restricted to an "
                        "explicitly authorized localhost assessment. No probe was sent."
                    ),
                )
            else:
                latest_assessment = await await_if_async(
                    assessment_repo.get_by_id(assessment_id)
                )
                latest_plan = await await_if_async(
                    plan_repo.get_by_assessment_id(assessment_id)
                )
                scope_still_authorized = bool(
                    latest_assessment is not None
                    and latest_assessment.authorization_confirmed
                    and latest_assessment.local_target_authorized
                    and latest_assessment.target_url == plan.target_url
                    and is_loopback_url(latest_assessment.target_url)
                    and latest_plan is not None
                    and latest_plan.plan_id == plan.plan_id
                    and latest_plan.status == PlanStatus.READY
                    and latest_plan.authorization_confirmed
                    and latest_plan.local_target_authorized
                )
                if not scope_still_authorized:
                    validation_stage = _finish_stage(
                        validation_stage,
                        ExecutionStageStatus.FAILED,
                        "Authorization or localhost scope changed before validation; no probe was sent.",
                    )
                else:
                    await _save_stage(
                        execution_repo,
                        execution,
                        "validation",
                        validation_stage,
                    )
                    try:
                        validation_report = await _run_with_lease_heartbeat(
                            execution_repo,
                            execution,
                            exploitation_agent.validate_assessment(
                                assessment_id,
                                execution_id=execution.run_id,
                            ),
                        )
                        validation_stage = _finish_stage(
                            validation_stage,
                            (
                                ExecutionStageStatus.PARTIAL
                                if validation_report.inconclusive_count
                                or validation_report.not_assessed_count
                                else ExecutionStageStatus.COMPLETED
                            ),
                            (
                                f"Controlled validation persisted "
                                f"{validation_report.total_candidates_evaluated} "
                                f"candidate result(s): "
                                f"{validation_report.validated_count} validated, "
                                f"{validation_report.rejected_count} rejected, "
                                f"{validation_report.inconclusive_count} inconclusive, "
                                f"{validation_report.not_assessed_count} not assessed."
                            ),
                        )
                        validation_stage.result_id = validation_report.report_id
                    except Exception as exc:
                        logger.error(
                            "Validation failed for assessment %s (%s).",
                            assessment_id,
                            type(exc).__name__,
                        )
                        validation_stage = _finish_stage(
                            validation_stage,
                            ExecutionStageStatus.FAILED,
                            (
                                "Controlled validation failed or its report could not "
                                "be persisted. Interrupted validation is not retried automatically."
                            ),
                        )
        await _save_stage(
            execution_repo, execution, "validation", validation_stage
        )

    analysis_report = await await_if_async(
        vulnerability_repo.get_by_assessment_id(assessment_id)
    )
    correlation_stage = execution.stages["correlation"]
    if correlation_stage.status == ExecutionStageStatus.PENDING:
        correlation_stage = _start_stage(correlation_stage)
        findings = await await_if_async(
            finding_repo.get_by_assessment_id(assessment_id)
        )
        has_source_evidence = any(
            finding.assessment_id == assessment_id
            and finding.origin == "source"
            and finding.file_path
            and finding.line_start is not None
            and finding.line_end is not None
            for finding in findings
        )
        has_runtime_candidates = any(
            finding.assessment_id == assessment_id
            and finding.origin == "runtime"
            and finding.tool == "vulnerability_analysis"
            for finding in findings
        )
        correlation_ready = (
            current_recon
            and plan is not None
            and recon_report is not None
            and analysis_report is not None
            and analysis_report.assessment_id == assessment_id
            and analysis_report.plan_id == plan.plan_id
            and analysis_report.recon_report_id == recon_report.report_id
        )
        if not correlation_ready:
            correlation_stage = _finish_stage(
                correlation_stage,
                ExecutionStageStatus.NOT_ASSESSED,
                "Current-plan reconnaissance and vulnerability-analysis evidence is unavailable.",
            )
        elif not has_runtime_candidates:
            correlation_stage = _finish_stage(
                correlation_stage,
                ExecutionStageStatus.NOT_ASSESSED,
                "No persisted runtime candidate is available; source-only findings cannot form source-to-runtime correlations.",
            )
        elif not has_source_evidence:
            correlation_stage = _finish_stage(
                correlation_stage,
                ExecutionStageStatus.NOT_ASSESSED,
                "No source finding with a mapped file/line span is available for route association.",
            )
        else:
            await _save_stage(
                execution_repo, execution, "correlation", correlation_stage
            )
            try:
                result = await CorrelationEngine(
                    assessment_repo=assessment_repo,
                    plan_repo=plan_repo,
                    finding_repo=finding_repo,
                    reconnaissance_repo=reconnaissance_repo,
                    vulnerability_report_repo=vulnerability_repo,
                    exploitation_repo=exploitation_repo,
                    correlation_repo=correlation_repo,
                ).generate(assessment_id)
                correlation_stage = _finish_stage(
                    correlation_stage,
                    ExecutionStageStatus.COMPLETED,
                    (
                        f"Offline correlation completed; {len(result.outcomes)} "
                        "supported source-to-runtime pairs were created or updated. "
                        "A zero result does not prove that no relationships exist."
                    ),
                )
            except Exception as exc:
                logger.error(
                    "Correlation failed for assessment %s (%s).",
                    assessment_id,
                    type(exc).__name__,
                )
                correlation_stage = _finish_stage(
                    correlation_stage,
                    ExecutionStageStatus.FAILED,
                    "Offline correlation generation failed.",
                )
        await _save_stage(
            execution_repo, execution, "correlation", correlation_stage
        )

    report_stage = execution.stages["report_generation"]
    stored_report = None
    if (
        report_stage.status == ExecutionStageStatus.COMPLETED
    ):
        if report_stage.result_id is not None:
            stored_report = await await_if_async(
                report_repo.get_by_id(assessment_id, report_stage.result_id)
            )
        else:
            stored_report = await await_if_async(
                report_repo.get_latest(assessment_id)
            )
            if stored_report is not None:
                report_stage.result_id = stored_report.report_id
    if stored_report is None:
        if report_stage.status == ExecutionStageStatus.COMPLETED:
            report_stage = ExecutionStageResult(
                status=ExecutionStageStatus.PENDING,
                attempts=report_stage.attempts,
                errors=list(report_stage.errors),
                detail="Previously recorded report is unavailable; regenerating it.",
            )
        report_stage = _start_stage(report_stage)
        if report_stage.result_id is None:
            report_stage.result_id = uuid.uuid4()
        await _save_stage(
            execution_repo, execution, "report_generation", report_stage
        )
        builder = AssessmentReportBuilder(
            assessment_repo=assessment_repo,
            finding_repo=finding_repo,
            plan_repo=plan_repo,
            reconnaissance_repo=reconnaissance_repo,
            vulnerability_report_repo=vulnerability_repo,
            exploitation_repo=exploitation_repo,
            correlation_repo=correlation_repo,
            execution_repo=execution_repo,
        )
        try:
            stored_report = await await_if_async(
                report_repo.get_by_id(assessment_id, report_stage.result_id)
            )
            if stored_report is None:
                projected_completed_at = datetime.now(timezone.utc)
                projected_status = _final_status(
                    execution, include_report=False
                )
                report = await builder.build(
                    assessment_id,
                    assessment_status_override=AssessmentStatus(
                        projected_status.value
                    ),
                    execution_status_override=projected_status,
                    execution_completed_at=projected_completed_at,
                )
                report = report.model_copy(
                    update={"report_id": report_stage.result_id}
                )
                stored_report = await await_if_async(report_repo.create(report))
            report_stage = _finish_stage(
                report_stage,
                ExecutionStageStatus.COMPLETED,
                "Consolidated report persisted.",
            )
            report_stage.result_id = stored_report.report_id
        except Exception as exc:
            logger.error(
                "Report stage failed for assessment %s (%s).",
                assessment_id,
                type(exc).__name__,
            )
            report_stage = _finish_stage(
                report_stage,
                ExecutionStageStatus.FAILED,
                "Consolidated report could not be generated or persisted.",
            )
        await _save_stage(
            execution_repo, execution, "report_generation", report_stage
        )
    execution.status = _final_status(execution)
    execution.completed_at = datetime.now(timezone.utc)
    await await_if_async(
        assessment_repo.update_status(
            assessment_id, AssessmentStatus(execution.status.value)
        )
    )
    await await_if_async(execution_repo.save(execution))
    return execution


@router.get(
    "/{assessment_id}/execution",
    response_model=AssessmentExecutionRecord,
    status_code=status.HTTP_200_OK,
    summary="Retrieve persisted assessment execution state",
)
async def get_assessment_execution(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    execution_repo: MongoExecutionRepository = Depends(get_execution_repository),
) -> AssessmentExecutionRecord:
    assessment = await await_if_async(assessment_repo.get_by_id(assessment_id))
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{assessment_id}' was not found.",
        )
    execution = await await_if_async(
        execution_repo.get_by_assessment_id(assessment_id)
    )
    if execution is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No workflow execution has been recorded for this assessment.",
        )
    if execution.status == ExecutionStatus.RUNNING:
        execution = await await_if_async(
            execution_repo.mark_interrupted_if_expired(assessment_id)
        )
        if execution.status == ExecutionStatus.INTERRUPTED:
            await await_if_async(
                assessment_repo.update_status(
                    assessment_id, AssessmentStatus.PARTIAL
                )
            )
    return execution
