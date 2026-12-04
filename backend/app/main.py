from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError

from app.api import api_router
from app.core.config import settings
from app.core.mongo import mongo_lifespan
from app.core.repository import (
    AssessmentPersistenceError,
    CorrelationConcurrentUpdateError,
    CorrelationDocumentTooLargeError,
    CorrelationFindingReferenceError,
    CorrelationIdentityConflictError,
    CorrelationPersistenceError,
    DuplicateAssessmentError,
    DuplicatePlanError,
    DuplicateValidationReportError,
    DuplicateVulnerabilityAnalysisReportError,
    ExploitationPersistenceError,
    FindingPersistenceError,
    PlanPersistenceError,
    ReconnaissancePersistenceError,
    VulnerabilityAnalysisPersistenceError,
)
from app.core.execution_repository import ExecutionPersistenceError
from app.reporting.repository import (
    AssessmentReportIdentityConflictError,
    AssessmentReportPersistenceError,
)

app = FastAPI(
    title=settings.app_name,
    description=settings.app_description,
    version=settings.app_version,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=mongo_lifespan,
)

# Register API routers
app.include_router(api_router)


@app.exception_handler(ExecutionPersistenceError)
async def execution_persistence_handler(
    _request: Request, _exc: ExecutionPersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={
            "detail": "Assessment execution state persistence is temporarily unavailable."
        },
    )


@app.exception_handler(AssessmentReportIdentityConflictError)
async def assessment_report_identity_conflict_handler(
    _request: Request, _exc: AssessmentReportIdentityConflictError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"detail": "Assessment report identity already exists."},
    )


@app.exception_handler(AssessmentReportPersistenceError)
async def assessment_report_persistence_handler(
    _request: Request, _exc: AssessmentReportPersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Assessment report persistence is temporarily unavailable."},
    )


@app.exception_handler(DuplicateAssessmentError)
async def duplicate_assessment_handler(
    _request: Request, _exc: DuplicateAssessmentError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"detail": "Assessment already exists."},
    )


@app.exception_handler(AssessmentPersistenceError)
async def assessment_persistence_handler(
    _request: Request, _exc: AssessmentPersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Assessment persistence is temporarily unavailable."},
    )


@app.exception_handler(FindingPersistenceError)
async def finding_persistence_handler(
    _request: Request, _exc: FindingPersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Finding persistence is temporarily unavailable."},
    )


@app.exception_handler(DuplicatePlanError)
async def duplicate_plan_handler(
    _request: Request, _exc: DuplicatePlanError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"detail": "Plan UUID already exists."},
    )


@app.exception_handler(PlanPersistenceError)
async def plan_persistence_handler(
    _request: Request, _exc: PlanPersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Plan persistence is temporarily unavailable."},
    )


@app.exception_handler(ReconnaissancePersistenceError)
async def reconnaissance_persistence_handler(
    _request: Request, _exc: ReconnaissancePersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={
            "detail": "Reconnaissance persistence is temporarily unavailable."
        },
    )


@app.exception_handler(DuplicateValidationReportError)
async def duplicate_validation_report_handler(
    _request: Request, _exc: DuplicateValidationReportError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"detail": "Validation report UUID already exists."},
    )


@app.exception_handler(ExploitationPersistenceError)
async def exploitation_persistence_handler(
    _request: Request, _exc: ExploitationPersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={
            "detail": "Validation report persistence is temporarily unavailable."
        },
    )


@app.exception_handler(DuplicateVulnerabilityAnalysisReportError)
async def duplicate_vulnerability_analysis_report_handler(
    _request: Request, _exc: DuplicateVulnerabilityAnalysisReportError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"detail": "Vulnerability analysis report UUID already exists."},
    )


@app.exception_handler(VulnerabilityAnalysisPersistenceError)
async def vulnerability_analysis_persistence_handler(
    _request: Request, _exc: VulnerabilityAnalysisPersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={
            "detail": "Vulnerability analysis report persistence is temporarily unavailable."
        },
    )


@app.exception_handler(CorrelationIdentityConflictError)
@app.exception_handler(CorrelationConcurrentUpdateError)
@app.exception_handler(CorrelationFindingReferenceError)
async def correlation_conflict_handler(
    _request: Request, _exc: CorrelationPersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_409_CONFLICT,
        content={"detail": "Correlation identity or provenance changed concurrently."},
    )


@app.exception_handler(CorrelationDocumentTooLargeError)
async def correlation_too_large_handler(
    _request: Request, _exc: CorrelationDocumentTooLargeError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        content={"detail": "Correlation evidence exceeds the supported size."},
    )


@app.exception_handler(CorrelationPersistenceError)
async def correlation_persistence_handler(
    _request: Request, _exc: CorrelationPersistenceError
) -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Correlation persistence is temporarily unavailable."},
    )


@app.get("/", tags=["general"])
def root() -> dict:
    """Welcome endpoint."""
    return {
        "message": f"Welcome to {settings.app_name}",
        "docs": "/docs",
    }


@app.get("/health", tags=["health"])
def health_check() -> dict:
    """Liveness check; database readiness is reported separately."""
    return {
        "status": "healthy",
        "application": settings.app_name,
        "version": settings.app_version,
    }


@app.get("/ready", tags=["health"])
async def readiness_check(request: Request) -> dict:
    """Reports ready only when the application-scoped MongoDB client responds."""
    client = getattr(request.app.state, "mongo_client", None)
    if client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        )

    try:
        await client.admin.command("ping")
    except PyMongoError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        ) from exc

    return {"status": "ready", "application": settings.app_name}


