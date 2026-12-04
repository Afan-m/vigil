"""Vulnerability Analysis API endpoints for Vigil.

Exposes REST endpoints to trigger deterministic offline vulnerability analysis
and query generated candidate findings and analysis reports.
"""

from typing import List
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.agents.vulnerability_analysis import (
    AssessmentNotFoundError,
    InvalidPlanStateError,
    MissingPlanError,
    MissingReconnaissanceReportError,
    ScopeMismatchError,
    VulnerabilityAnalysisAgent,
    VulnerabilityAnalysisError,
)
from app.core.repository import (
    MongoAssessmentRepository,
    MongoFindingRepository,
    MongoPlanRepository,
    MongoReconnaissanceRepository,
    MongoVulnerabilityAnalysisRepository,
    get_assessment_repository,
    get_finding_repository,
    get_plan_repository,
    get_reconnaissance_repository,
    get_vulnerability_analysis_repository,
)
from app.models.finding import FindingRecord
from app.models.plan import PlanStatus
from app.models.vulnerability import VulnerabilityAnalysisReport

router = APIRouter(prefix="/assessments", tags=["vulnerabilities"])


async def get_vulnerability_analysis_agent(
    request: Request,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    plan_repo: MongoPlanRepository = Depends(get_plan_repository),
    recon_repo: MongoReconnaissanceRepository = Depends(
        get_reconnaissance_repository
    ),
    finding_repo: MongoFindingRepository = Depends(get_finding_repository),
    report_repo: MongoVulnerabilityAnalysisRepository = Depends(
        get_vulnerability_analysis_repository
    ),
) -> VulnerabilityAnalysisAgent:
    """Provide an agent scoped to this application's repository instances."""
    agent = getattr(request.app.state, "vulnerability_analysis_agent", None)
    if (
        agent is None
        or agent._assessment_repo is not assessment_repo
        or agent._plan_repo is not plan_repo
        or agent._recon_repo is not recon_repo
        or agent._finding_repo is not finding_repo
        or agent._report_repo is not report_repo
    ):
        agent = VulnerabilityAnalysisAgent(
            assessment_repo=assessment_repo,
            plan_repo=plan_repo,
            recon_repo=recon_repo,
            finding_repo=finding_repo,
            report_repo=report_repo,
        )
        request.app.state.vulnerability_analysis_agent = agent
    return agent


@router.post(
    "/{assessment_id}/vulnerabilities/analyze",
    response_model=VulnerabilityAnalysisReport,
    status_code=status.HTTP_200_OK,
    summary="Execute deterministic offline vulnerability analysis against stored reconnaissance observations",
)
async def analyze_vulnerabilities(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    plan_repo: MongoPlanRepository = Depends(get_plan_repository),
    recon_repo: MongoReconnaissanceRepository = Depends(
        get_reconnaissance_repository
    ),
    agent: VulnerabilityAnalysisAgent = Depends(get_vulnerability_analysis_agent),
) -> VulnerabilityAnalysisReport:
    """Performs offline deterministic vulnerability analysis against completed reconnaissance observations.

    Invariants:
    - Pure offline evaluation: zero network traffic or DNS resolutions.
    - Assessment must exist.
    - Assessment plan must exist and be in 'ready' status with authorization confirmed.
    - Reconnaissance report must exist for the assessment.
    - Stores candidate findings in canonical FindingRepository (origin='runtime').
    - Repeated calls are idempotent and preserve stable finding IDs.
    """
    assessment = await assessment_repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )

    plan = await plan_repo.get_by_assessment_id(assessment_id)
    if plan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment plan for assessment '{assessment_id}' has not been generated.",
        )

    if plan.status != PlanStatus.READY:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Assessment plan is in status '{plan.status}'. Analysis requires a plan in 'ready' status.",
        )

    if not plan.authorization_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Assessment plan authorization is not confirmed.",
        )

    recon_report = await recon_repo.get_by_assessment_id(assessment_id)
    if recon_report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Reconnaissance report for assessment '{assessment_id}' has not been generated.",
        )

    try:
        report = await agent.analyze_assessment(
            assessment_id, plan=plan, recon_report=recon_report
        )
    except (AssessmentNotFoundError, MissingPlanError, MissingReconnaissanceReportError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except (InvalidPlanStateError, ScopeMismatchError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except VulnerabilityAnalysisError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Vulnerability analysis error: {exc}",
        ) from exc

    return report


@router.get(
    "/{assessment_id}/vulnerabilities/candidates",
    response_model=List[FindingRecord],
    status_code=status.HTTP_200_OK,
    summary="Get runtime candidate vulnerabilities for an assessment",
)
async def get_vulnerability_candidates(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    finding_repo: MongoFindingRepository = Depends(get_finding_repository),
) -> List[FindingRecord]:
    """Retrieves all runtime candidate vulnerabilities (origin='runtime') stored for the assessment."""
    assessment = await assessment_repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )

    findings = await finding_repo.get_by_assessment_id(assessment_id)
    runtime_candidates = [
        f for f in findings if f.origin == "runtime" and f.tool == "vulnerability_analysis"
    ]
    return runtime_candidates


@router.get(
    "/{assessment_id}/vulnerabilities/report",
    response_model=VulnerabilityAnalysisReport,
    status_code=status.HTTP_200_OK,
    summary="Get the vulnerability analysis summary report for an assessment",
)
async def get_vulnerability_report(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    agent: VulnerabilityAnalysisAgent = Depends(get_vulnerability_analysis_agent),
) -> VulnerabilityAnalysisReport:
    """Retrieves the latest vulnerability analysis report generated for the assessment."""
    assessment = await assessment_repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )

    report = await agent.get_report(assessment_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No vulnerability analysis report found for assessment '{assessment_id}'. Run analysis first.",
        )

    return report
