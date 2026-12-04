from pathlib import Path
import logging
from typing import List, Optional
from urllib.parse import urlparse
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from starlette.concurrency import run_in_threadpool

from app.core.repository import (
    FindingPersistenceError,
    MongoFindingRepository,
    MongoAssessmentRepository,
    get_assessment_repository,
    get_finding_repository,
)
from app.models.assessment import (
    AssessmentCreate,
    AssessmentRecord,
    AssessmentStatus,
    is_loopback_url,
)
from app.models.finding import FindingRecord
from app.scanners.pip_audit import (
    NoDependencyManifestError,
    PipAuditExecutionError,
    PipAuditNotFoundError,
    PipAuditScanner,
    PipAuditServiceUnavailableError,
    PipAuditTimeoutError,
)
from app.scanners.semgrep import (
    ScannerError,
    SemgrepExecutionError,
    SemgrepNotFoundError,
    SemgrepScanner,
    SemgrepTimeoutError,
)

router = APIRouter(prefix="/assessments", tags=["assessments"])
logger = logging.getLogger(__name__)


def get_semgrep_scanner() -> SemgrepScanner:
    """Dependency provider for SemgrepScanner."""
    return SemgrepScanner()


def get_pip_audit_scanner() -> PipAuditScanner:
    """Dependency provider for PipAuditScanner."""
    return PipAuditScanner()



def _validate_source_path(raw_path: str) -> str:
    """Validates that source_path exists, is a directory, and resolves it."""
    if not raw_path or not raw_path.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="source_path must not be empty.",
        )

    path = Path(raw_path.strip())
    if not path.exists():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Source path does not exist: '{raw_path}'",
        )

    if not path.is_dir():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Source path is not a directory: '{raw_path}'",
        )

    return str(path.resolve())


def _validate_target_url(raw_url: str) -> str:
    """Validates that target_url is a well-formed HTTP or HTTPS URL."""
    cleaned = raw_url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() not in ("http", "https"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid target_url scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted.",
        )

    if not parsed.netloc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid target_url '{cleaned}'. Missing network location (domain/host).",
        )

    return cleaned


@router.post(
    "",
    response_model=AssessmentRecord,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new security assessment",
)
async def create_assessment(
    payload: AssessmentCreate,
    repo: MongoAssessmentRepository = Depends(get_assessment_repository),
) -> AssessmentRecord:
    """Creates a new assessment record.

    - Validates that source_path exists and is a directory on disk.
    - If target_url is specified, validates it is a well-formed HTTP/HTTPS URL.
    - Requires authorization_confirmed to be True when target_url is provided.
    - Never executes active scans or makes outbound requests to target_url.
    """
    resolved_source_path = _validate_source_path(payload.source_path)

    validated_target_url: Optional[str] = None
    if payload.target_url is not None and payload.target_url.strip():
        validated_target_url = _validate_target_url(payload.target_url)

        # Safety gate: explicit authorization required for active testing targets
        if not payload.authorization_confirmed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Explicit authorization confirmation (authorization_confirmed: true) "
                    "is required when target_url is provided for active testing."
                ),
            )

    assessment = AssessmentRecord(
        assessment_id=uuid.uuid4(),
        source_path=resolved_source_path,
        target_url=validated_target_url,
        authorization_confirmed=payload.authorization_confirmed,
        local_target_authorized=(
            payload.authorization_confirmed
            and is_loopback_url(validated_target_url)
        ),
        status=AssessmentStatus.PENDING,
    )

    return await repo.create(assessment)


@router.get(
    "",
    response_model=List[AssessmentRecord],
    status_code=status.HTTP_200_OK,
    summary="List all registered assessments",
)
async def list_assessments(
    repo: MongoAssessmentRepository = Depends(get_assessment_repository),
) -> List[AssessmentRecord]:
    """Retrieves all registered assessments."""
    return await repo.list_all()


@router.get(
    "/{assessment_id}",
    response_model=AssessmentRecord,
    status_code=status.HTTP_200_OK,
    summary="Retrieve an assessment by ID",
)
async def get_assessment(
    assessment_id: uuid.UUID,
    repo: MongoAssessmentRepository = Depends(get_assessment_repository),
) -> AssessmentRecord:
    """Retrieves an assessment by its UUID."""
    record = await repo.get_by_id(assessment_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )
    return record


@router.post(
    "/{assessment_id}/scan/source",
    response_model=List[FindingRecord],
    status_code=status.HTTP_200_OK,
    summary="Execute read-only source-code security scan using Semgrep",
)
async def scan_source(
    assessment_id: uuid.UUID,
    repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    finding_repo: MongoFindingRepository = Depends(get_finding_repository),
    scanner: SemgrepScanner = Depends(get_semgrep_scanner),
) -> List[FindingRecord]:
    """Executes a read-only Semgrep static security scan against the registered source path.

    - Validates assessment existence (returns 404 if not found).
    - Uses only the pre-registered source directory from the assessment.
    - Validates directory accessibility on disk.
    - Runs Semgrep CLI safely without shell=True.
    - Stores and returns normalized findings.
    """
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )

    source_dir = Path(assessment.source_path)
    if not source_dir.exists() or not source_dir.is_dir():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Registered source path '{assessment.source_path}' is no longer accessible on disk.",
        )

    await repo.update_status(assessment_id, AssessmentStatus.RUNNING)

    try:
        findings = await run_in_threadpool(
            scanner.scan, assessment.source_path, assessment_id
        )
    except SemgrepNotFoundError as exc:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except SemgrepTimeoutError as exc:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(exc),
        ) from exc
    except (SemgrepExecutionError, ScannerError) as exc:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Source scanner execution failed.",
        ) from exc
    except Exception as exc:
        logger.error(
            "Source scanner failed unexpectedly for assessment %s (%s).",
            assessment_id,
            type(exc).__name__,
        )
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Source scanner failed unexpectedly.",
        ) from exc

    try:
        findings = await finding_repo.add_findings(assessment_id, findings)
    except FindingPersistenceError:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise
    await repo.update_status(assessment_id, AssessmentStatus.COMPLETED)
    return findings


@router.get(
    "/{assessment_id}/findings",
    response_model=List[FindingRecord],
    status_code=status.HTTP_200_OK,
    summary="Retrieve recorded findings for an assessment",
)
async def get_assessment_findings(
    assessment_id: uuid.UUID,
    repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    finding_repo: MongoFindingRepository = Depends(get_finding_repository),
) -> List[FindingRecord]:
    """Retrieves all security findings recorded for the specified assessment."""
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )

    return await finding_repo.get_by_assessment_id(assessment_id)


@router.post(
    "/{assessment_id}/scan/dependencies",
    response_model=List[FindingRecord],
    status_code=status.HTTP_200_OK,
    summary="Execute read-only Python dependency vulnerability scan using pip-audit",
)
async def scan_dependencies(
    assessment_id: uuid.UUID,
    repo: MongoAssessmentRepository = Depends(get_assessment_repository),
    finding_repo: MongoFindingRepository = Depends(get_finding_repository),
    scanner: PipAuditScanner = Depends(get_pip_audit_scanner),
) -> List[FindingRecord]:
    """Executes a read-only dependency vulnerability scan against declared manifests.

    - Validates assessment existence (returns 404 if not found).
    - Uses only the pre-registered source directory from the assessment.
    - Discovers dependency manifests (e.g. requirements.txt, pyproject.toml).
    - Returns 400 if no supported dependency manifest is found.
    - Runs pip-audit CLI safely without shell=True.
    - Reports clear error if vulnerability advisory database is unreachable.
    - Stores and returns normalized findings.
    """
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment with ID '{assessment_id}' was not found.",
        )

    source_dir = Path(assessment.source_path)
    if not source_dir.exists() or not source_dir.is_dir():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Registered source path '{assessment.source_path}' is no longer accessible on disk.",
        )

    await repo.update_status(assessment_id, AssessmentStatus.RUNNING)

    try:
        findings = await run_in_threadpool(
            scanner.scan, assessment.source_path, assessment_id
        )
    except NoDependencyManifestError as exc:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No supported Python dependency manifest found in the registered source directory.",
        ) from exc
    except PipAuditNotFoundError as exc:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except PipAuditTimeoutError as exc:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(exc),
        ) from exc
    except PipAuditServiceUnavailableError as exc:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except (PipAuditExecutionError, ScannerError) as exc:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Dependency scanner execution failed.",
        ) from exc
    except Exception as exc:
        logger.error(
            "Dependency scanner failed unexpectedly for assessment %s (%s).",
            assessment_id,
            type(exc).__name__,
        )
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Dependency scanner failed unexpectedly.",
        ) from exc

    try:
        findings = await finding_repo.add_findings(assessment_id, findings)
    except FindingPersistenceError:
        await repo.update_status(assessment_id, AssessmentStatus.FAILED)
        raise
    await repo.update_status(assessment_id, AssessmentStatus.COMPLETED)
    return findings


