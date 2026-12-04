from typing import Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, status

from app.agents.reconnaissance import (
    InvalidReconnaissanceRequestError,
    InvalidPlanStateError,
    ReconnaissanceAgent,
    ReconnaissanceError,
)
from app.core.repository import (
    MongoAssessmentRepository,
    MongoPlanRepository,
    MongoReconnaissanceRepository,
    get_assessment_repository,
    get_plan_repository,
    get_reconnaissance_repository,
)
from app.models.plan import PlanStatus
from app.models.reconnaissance import ReconnaissanceReport, ReconnaissanceRequest

router = APIRouter(prefix="/assessments", tags=["reconnaissance"])


def get_reconnaissance_agent() -> ReconnaissanceAgent:
    """Dependency provider for ReconnaissanceAgent."""
    return ReconnaissanceAgent()


@router.post(
    "/{assessment_id}/reconnaissance",
    response_model=ReconnaissanceReport,
    status_code=status.HTTP_200_OK,
    summary="Execute bounded reconnaissance scan against authorized assessment plan",
)
async def execute_reconnaissance_scan(
    assessment_id: uuid.UUID,
    payload: Optional[ReconnaissanceRequest] = None,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    plan_repo: MongoPlanRepository = Depends(get_plan_repository),
    recon_repo: MongoReconnaissanceRepository = Depends(
        get_reconnaissance_repository
    ),
    agent: ReconnaissanceAgent = Depends(get_reconnaissance_agent),
) -> ReconnaissanceReport:
    """Run non-destructive surface discovery against the plan's exact target origin.

    Safety & Invariant Guarantees:
    - Assessment plan must exist and have status 'ready'.
    - Bounded exclusively to the plan's authorized scheme, host, and port.
    - Redirects outside the authorized scope are blocked and logged.
    - SSRF protections: DNS pre-validation, connection IP pinning, cloud metadata blocking.
    - Strictly non-destructive: only GET and HEAD requests. No form submission.
    - Rate limits and crawl depth strictly enforced.
    - Results stored as neutral observations; does not alter finding validation status.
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
            detail=f"Assessment plan is in status '{plan.status}'. Reconnaissance requires a plan in 'ready' status.",
        )

    if not plan.authorization_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Assessment plan authorization is not confirmed.",
        )

    try:
        report = await agent.execute_reconnaissance(plan, payload)
    except InvalidPlanStateError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except InvalidReconnaissanceRequestError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except ReconnaissanceError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Reconnaissance execution error: {exc}",
        ) from exc

    return await recon_repo.create_or_update(report)


@router.get(
    "/{assessment_id}/reconnaissance",
    response_model=ReconnaissanceReport,
    status_code=status.HTTP_200_OK,
    summary="Retrieve the reconnaissance report for an assessment",
)
async def get_reconnaissance_report(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    recon_repo: MongoReconnaissanceRepository = Depends(
        get_reconnaissance_repository
    ),
) -> ReconnaissanceReport:
    """Retrieve an existing reconnaissance report for the assessment."""
    assessment = await assessment_repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )

    report = await recon_repo.get_by_assessment_id(assessment_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Reconnaissance report for assessment '{assessment_id}' has not been generated.",
        )

    return report
