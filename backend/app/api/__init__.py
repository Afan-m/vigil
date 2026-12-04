from fastapi import APIRouter, Depends

from app.api.assessments import router as assessments_router
from app.api.advisories import router as advisories_router
from app.api.auth import require_api_key
from app.api.plans import router as plans_router
from app.api.reconnaissance import router as reconnaissance_router
from app.api.vulnerabilities import router as vulnerabilities_router
from app.api.exploitation import router as exploitation_router
from app.api.correlations import router as correlations_router
from app.api.reports import router as reports_router
from app.api.execution import router as execution_router

api_router = APIRouter(prefix="/api", dependencies=[Depends(require_api_key)])
api_router.include_router(assessments_router)
api_router.include_router(advisories_router)
api_router.include_router(plans_router)
api_router.include_router(reconnaissance_router)
api_router.include_router(vulnerabilities_router)
api_router.include_router(exploitation_router)
api_router.include_router(correlations_router)
api_router.include_router(reports_router)
api_router.include_router(execution_router)

__all__ = ["api_router"]

