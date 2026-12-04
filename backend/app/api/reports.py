"""Versioned consolidated assessment report API."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response

from app.core.execution_repository import (
    MongoExecutionRepository,
    get_execution_repository,
)
from app.core.repository import (
    MongoAssessmentRepository,
    MongoCorrelationRepository,
    MongoExploitationRepository,
    MongoFindingRepository,
    MongoPlanRepository,
    MongoReconnaissanceRepository,
    MongoVulnerabilityAnalysisRepository,
    get_assessment_repository,
    get_correlation_repository,
    get_exploitation_repository,
    get_finding_repository,
    get_plan_repository,
    get_reconnaissance_repository,
    get_vulnerability_analysis_repository,
    await_if_async,
)
from app.reporting.models import ConsolidatedAssessmentReport
from app.reporting.rendering import render_report_html, render_report_json
from app.reporting.repository import (
    AssessmentReportRepository,
    MongoAssessmentReportRepository,
    get_assessment_report_repository,
)
from app.reporting.snapshot import (
    AssessmentReportBuilder,
    ReportAssessmentNotFoundError,
)

router = APIRouter(prefix="/assessments", tags=["assessment reports"])


def _builder(
    assessment_repo: MongoAssessmentRepository,
    finding_repo: MongoFindingRepository,
    plan_repo: MongoPlanRepository,
    reconnaissance_repo: MongoReconnaissanceRepository,
    vulnerability_repo: MongoVulnerabilityAnalysisRepository,
    exploitation_repo: MongoExploitationRepository,
    correlation_repo: MongoCorrelationRepository,
    execution_repo: MongoExecutionRepository | None = None,
) -> AssessmentReportBuilder:
    return AssessmentReportBuilder(
        assessment_repo=assessment_repo,
        finding_repo=finding_repo,
        plan_repo=plan_repo,
        reconnaissance_repo=reconnaissance_repo,
        vulnerability_report_repo=vulnerability_repo,
        exploitation_repo=exploitation_repo,
        correlation_repo=correlation_repo,
        execution_repo=execution_repo,
    )


@router.post(
    "/{assessment_id}/reports",
    response_model=ConsolidatedAssessmentReport,
    status_code=status.HTTP_201_CREATED,
    summary="Generate and persist a versioned consolidated assessment report",
)
async def create_assessment_report(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    finding_repo: MongoFindingRepository = Depends(get_finding_repository),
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
    report_repo: MongoAssessmentReportRepository = Depends(
        get_assessment_report_repository
    ),
    execution_repo: MongoExecutionRepository = Depends(get_execution_repository),
) -> ConsolidatedAssessmentReport:
    builder = _builder(
        assessment_repo,
        finding_repo,
        plan_repo,
        reconnaissance_repo,
        vulnerability_repo,
        exploitation_repo,
        correlation_repo,
        execution_repo,
    )
    try:
        report = await builder.build(assessment_id)
    except ReportAssessmentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return await await_if_async(report_repo.create(report))


@router.get(
    "/{assessment_id}/reports",
    response_model=list[ConsolidatedAssessmentReport],
    summary="List recent consolidated assessment report versions",
)
async def list_assessment_reports(
    assessment_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=100),
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    report_repo: MongoAssessmentReportRepository = Depends(
        get_assessment_report_repository
    ),
) -> list[ConsolidatedAssessmentReport]:
    assessment = await await_if_async(assessment_repo.get_by_id(assessment_id))
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{assessment_id}' was not found.",
        )
    return await await_if_async(
        report_repo.list_by_assessment_id(assessment_id, limit=limit)
    )


@router.get(
    "/{assessment_id}/reports/latest",
    response_model=ConsolidatedAssessmentReport,
    summary="Retrieve the latest consolidated assessment report",
)
async def get_latest_assessment_report(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    report_repo: MongoAssessmentReportRepository = Depends(
        get_assessment_report_repository
    ),
) -> ConsolidatedAssessmentReport:
    assessment = await await_if_async(assessment_repo.get_by_id(assessment_id))
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{assessment_id}' was not found.",
        )
    report = await await_if_async(report_repo.get_latest(assessment_id))
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No consolidated assessment report has been generated.",
        )
    return report


async def _get_report(
    assessment_id: uuid.UUID,
    report_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository,
    report_repo: AssessmentReportRepository | MongoAssessmentReportRepository,
) -> ConsolidatedAssessmentReport:
    assessment = await await_if_async(assessment_repo.get_by_id(assessment_id))
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{assessment_id}' was not found.",
        )
    report = await await_if_async(
        report_repo.get_by_id(assessment_id, report_id)
    )
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report '{report_id}' was not found for this assessment.",
        )
    return report


@router.get(
    "/{assessment_id}/reports/{report_id}",
    response_model=ConsolidatedAssessmentReport,
    summary="Retrieve a specific consolidated assessment report version",
)
async def get_assessment_report(
    assessment_id: uuid.UUID,
    report_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    report_repo: MongoAssessmentReportRepository = Depends(
        get_assessment_report_repository
    ),
) -> ConsolidatedAssessmentReport:
    return await _get_report(
        assessment_id, report_id, assessment_repo, report_repo
    )


@router.get(
    "/{assessment_id}/reports/{report_id}/export.json",
    summary="Download a consolidated report as JSON",
)
async def export_assessment_report_json(
    assessment_id: uuid.UUID,
    report_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    report_repo: MongoAssessmentReportRepository = Depends(
        get_assessment_report_repository
    ),
) -> Response:
    report = await _get_report(
        assessment_id, report_id, assessment_repo, report_repo
    )
    return Response(
        content=render_report_json(report),
        media_type="application/json",
        headers={
            "Content-Disposition": (
                f'attachment; filename="vigil-assessment-{assessment_id}.json"'
            )
        },
    )


@router.get(
    "/{assessment_id}/reports/{report_id}/export.html",
    summary="Download a safe HTML consolidated report",
)
async def export_assessment_report_html(
    assessment_id: uuid.UUID,
    report_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    report_repo: MongoAssessmentReportRepository = Depends(
        get_assessment_report_repository
    ),
) -> Response:
    report = await _get_report(
        assessment_id, report_id, assessment_repo, report_repo
    )
    return Response(
        content=render_report_html(report),
        media_type="text/html",
        headers={
            "Content-Disposition": (
                f'attachment; filename="vigil-assessment-{assessment_id}.html"'
            )
        },
    )
