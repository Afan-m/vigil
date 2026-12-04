from typing import Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, status

from app.agents.planner import (
    InvalidTargetURLError,
    MissingTargetURLError,
    PlannerAgent,
    PlannerError,
    ScopeValidationError,
    UnauthorizedTargetError,
)
from app.core.repository import (
    MongoAssessmentRepository,
    MongoPlanRepository,
    get_assessment_repository,
    get_plan_repository,
)
from app.models.plan import AssessmentPlanCreate, AssessmentPlanRecord

router = APIRouter(prefix="/assessments", tags=["plans"])


def get_planner_agent() -> PlannerAgent:
    """Dependency provider for PlannerAgent."""
    return PlannerAgent()


@router.post(
    "/{assessment_id}/plan",
    response_model=AssessmentPlanRecord,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a runtime security assessment plan",
)
async def create_assessment_plan(
    assessment_id: uuid.UUID,
    payload: Optional[AssessmentPlanCreate] = None,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    plan_repo: MongoPlanRepository = Depends(get_plan_repository),
    planner: PlannerAgent = Depends(get_planner_agent),
) -> AssessmentPlanRecord:
    """Prepare a verified, safe runtime security assessment plan.

    Safety Rules & Invariants:
    - Target URL must be registered and verified for HTTP/HTTPS.
    - Operator authorization must be explicitly confirmed.
    - Allows exact localhost/loopback targets only when this assessment records
      explicit authorization; private networks retain their separate configuration gate.
    - Rejects link-local and cloud metadata targets unconditionally.
    - Rejects embedded URL credentials and invalid ports.
    - Enforces immutable prohibited actions (DoS, destructive ops, persistence, etc.).
    - Pins exact authorized origin (no automatic subdomain inclusion).
    - Makes zero network requests or scanner invocations.
    """
    assessment = await assessment_repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )

    try:
        plan = planner.generate_plan(assessment, payload)
    except (
        MissingTargetURLError,
        UnauthorizedTargetError,
        InvalidTargetURLError,
        ScopeValidationError,
        PlannerError,
    ) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return await plan_repo.create_or_update(plan)


@router.get(
    "/{assessment_id}/plan",
    response_model=AssessmentPlanRecord,
    status_code=status.HTTP_200_OK,
    summary="Retrieve an existing runtime security assessment plan",
)
async def get_assessment_plan(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    plan_repo: MongoPlanRepository = Depends(get_plan_repository),
) -> AssessmentPlanRecord:
    """Retrieve the stored runtime assessment plan for an assessment."""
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

    return plan
