"""Assessment-scoped correlation generation and retrieval."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, status

from app.correlation.engine import (
    CorrelationAssessmentNotFoundError,
    CorrelationEngine,
    CorrelationEvidenceUnavailableError,
    CorrelationPlanError,
)
from app.correlation.models import (
    CorrelationGenerationResult,
    CorrelationView,
    provenance_status_for,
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

router = APIRouter(prefix="/assessments", tags=["correlations"])


@router.get(
    "/{assessment_id}/correlations",
    response_model=list[CorrelationView],
    status_code=status.HTTP_200_OK,
    summary="Retrieve assessment-scoped source-to-runtime correlations",
)
async def get_correlations(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    plan_repo: MongoPlanRepository = Depends(get_plan_repository),
    correlation_repo: MongoCorrelationRepository = Depends(
        get_correlation_repository
    ),
) -> list[CorrelationView]:
    assessment = await await_if_async(assessment_repo.get_by_id(assessment_id))
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{assessment_id}' was not found.",
        )
    current_plan = await await_if_async(
        plan_repo.get_by_assessment_id(assessment_id)
    )
    correlations = await await_if_async(
        correlation_repo.get_by_assessment_id(assessment_id)
    )
    current_plan_id = current_plan.plan_id if current_plan is not None else None
    return [
        CorrelationView(
            correlation=correlation,
            current_plan_id=current_plan_id,
            provenance_status=provenance_status_for(
                correlation.plan_id, current_plan_id
            ),
        )
        for correlation in correlations
    ]


@router.post(
    "/{assessment_id}/correlations/generate",
    response_model=CorrelationGenerationResult,
    status_code=status.HTTP_200_OK,
    summary="Generate evidence-based source-to-runtime correlations",
)
async def generate_correlations(
    assessment_id: uuid.UUID,
    assessment_repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    plan_repo: MongoPlanRepository = Depends(get_plan_repository),
    finding_repo: MongoFindingRepository = Depends(get_finding_repository),
    reconnaissance_repo: MongoReconnaissanceRepository = Depends(
        get_reconnaissance_repository
    ),
    vulnerability_report_repo: MongoVulnerabilityAnalysisRepository = Depends(
        get_vulnerability_analysis_repository
    ),
    exploitation_repo: MongoExploitationRepository = Depends(
        get_exploitation_repository
    ),
    correlation_repo: MongoCorrelationRepository = Depends(
        get_correlation_repository
    ),
) -> CorrelationGenerationResult:
    engine = CorrelationEngine(
        assessment_repo=assessment_repo,
        plan_repo=plan_repo,
        finding_repo=finding_repo,
        reconnaissance_repo=reconnaissance_repo,
        vulnerability_report_repo=vulnerability_report_repo,
        exploitation_repo=exploitation_repo,
        correlation_repo=correlation_repo,
    )
    try:
        return await engine.generate(assessment_id)
    except CorrelationAssessmentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except CorrelationPlanError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except CorrelationEvidenceUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
