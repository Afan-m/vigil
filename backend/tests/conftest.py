import uuid

import pytest

from app.core.repository import (
    AssessmentRepository,
    CorrelationRepository,
    ExploitationRepository,
    FindingRepository,
    PlanRepository,
    get_assessment_repository,
    get_correlation_repository,
    get_finding_repository,
    get_exploitation_repository,
    get_plan_repository,
    ReconnaissanceRepository,
    VulnerabilityAnalysisRepository,
    get_reconnaissance_repository,
    get_vulnerability_analysis_repository,
)
from app.core.execution_repository import (
    ExecutionRepository,
    get_execution_repository,
)
from app.reporting.repository import (
    AssessmentReportRepository,
    get_assessment_report_repository,
)
from app.api.auth import require_api_key
from app.main import app
from app.models.assessment import AssessmentRecord, AssessmentStatus
from app.models.finding import FindingRecord
from app.models.plan import AssessmentPlanRecord
from app.models.reconnaissance import ReconnaissanceReport


@pytest.fixture(autouse=True)
def allow_api_requests_in_tests():
    previous_override = app.dependency_overrides.get(require_api_key)
    app.dependency_overrides[require_api_key] = lambda: None
    try:
        yield
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(require_api_key, None)
        else:
            app.dependency_overrides[require_api_key] = previous_override


class AsyncInMemoryAssessmentRepository:
    """Async test adapter over the synchronous in-memory repository."""

    def __init__(self, repository: AssessmentRepository) -> None:
        self._repository = repository

    async def create(self, record: AssessmentRecord) -> AssessmentRecord:
        return self._repository.create(record)

    async def get_by_id(
        self, assessment_id: uuid.UUID
    ) -> AssessmentRecord | None:
        return self._repository.get_by_id(assessment_id)

    async def list_all(self) -> list[AssessmentRecord]:
        return self._repository.list_all()

    async def update_status(
        self, assessment_id: uuid.UUID, status: AssessmentStatus
    ) -> AssessmentRecord | None:
        return self._repository.update_status(assessment_id, status)


class AsyncInMemoryFindingRepository:
    """Async test adapter over the synchronous in-memory finding fake."""

    def __init__(self, repository: FindingRepository) -> None:
        self._repository = repository

    async def add_findings(
        self, assessment_id: uuid.UUID, findings: list[FindingRecord]
    ) -> list[FindingRecord]:
        return self._repository.add_findings(assessment_id, findings)

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> list[FindingRecord]:
        return self._repository.get_by_assessment_id(assessment_id)

    async def get_finding(
        self, assessment_id: uuid.UUID, finding_id: uuid.UUID
    ) -> FindingRecord | None:
        return self._repository.get_finding(assessment_id, finding_id)

    async def update_finding(
        self, assessment_id: uuid.UUID, finding: FindingRecord
    ) -> FindingRecord:
        return self._repository.update_finding(assessment_id, finding)

    async def clear(self) -> None:
        self._repository.clear()


class AsyncInMemoryPlanRepository:
    """Async test adapter over the synchronous in-memory plan fake."""

    def __init__(self, repository: PlanRepository) -> None:
        self._repository = repository

    async def create_or_update(
        self, plan: AssessmentPlanRecord
    ) -> AssessmentPlanRecord:
        return self._repository.create_or_update(plan)

    async def get_by_id(
        self, plan_id: uuid.UUID
    ) -> AssessmentPlanRecord | None:
        return self._repository.get_by_id(plan_id)

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> AssessmentPlanRecord | None:
        return self._repository.get_by_assessment_id(assessment_id)

    async def update(self, plan: AssessmentPlanRecord) -> AssessmentPlanRecord:
        return self._repository.update(plan)


class AsyncInMemoryReconnaissanceRepository:
    """Async test adapter over the synchronous reconnaissance fake."""

    def __init__(self, repository: ReconnaissanceRepository) -> None:
        self._repository = repository

    async def create_or_update(
        self, report: ReconnaissanceReport
    ) -> ReconnaissanceReport:
        return self._repository.create_or_update(report)

    async def get_by_assessment_id(
        self, assessment_id: uuid.UUID
    ) -> ReconnaissanceReport | None:
        return self._repository.get_by_assessment_id(assessment_id)


class AsyncInMemoryExploitationRepository:
    """Async test adapter over the synchronous exploitation fake."""

    def __init__(self, repository: ExploitationRepository) -> None:
        self._repository = repository

    async def create(self, report):
        return self._repository.create(report)

    async def get_by_assessment_id(self, assessment_id: uuid.UUID):
        return self._repository.get_by_assessment_id(assessment_id)

    async def get_latest_by_assessment_id(self, assessment_id: uuid.UUID):
        return self._repository.get_latest_by_assessment_id(assessment_id)

    async def store_recovery_report(self, report) -> None:
        self._repository.store_recovery_report(report)

    async def get_recovery_report(self, assessment_id: uuid.UUID):
        return self._repository.get_recovery_report(assessment_id)

    async def clear_recovery_report(self, assessment_id: uuid.UUID) -> None:
        self._repository.clear_recovery_report(assessment_id)


class AsyncInMemoryVulnerabilityAnalysisRepository:
    """Async test adapter over the synchronous vulnerability report fake."""

    def __init__(self, repository: VulnerabilityAnalysisRepository) -> None:
        self._repository = repository

    async def create_or_update(self, report):
        return self._repository.create_or_update(report)

    async def get_by_assessment_id(self, assessment_id: uuid.UUID):
        return self._repository.get_by_assessment_id(assessment_id)


class AsyncInMemoryCorrelationRepository:
    """Async test adapter over the synchronous correlation fake."""

    def __init__(self, repository: CorrelationRepository) -> None:
        self._repository = repository

    async def create_or_update(self, correlation):
        return self._repository.create_or_update(correlation)

    async def get_by_id(self, correlation_id: uuid.UUID):
        return self._repository.get_by_id(correlation_id)

    async def get_by_assessment_id(self, assessment_id: uuid.UUID):
        return self._repository.get_by_assessment_id(assessment_id)


@pytest.fixture(autouse=True)
def use_in_memory_assessment_repository():
    from app.core.repository import assessment_repository

    assessment_repository.clear()
    previous_override = app.dependency_overrides.get(get_assessment_repository)
    test_repository = AsyncInMemoryAssessmentRepository(assessment_repository)
    app.dependency_overrides[get_assessment_repository] = lambda: test_repository
    try:
        yield test_repository
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_assessment_repository, None)
        else:
            app.dependency_overrides[get_assessment_repository] = previous_override
        assessment_repository.clear()


@pytest.fixture(autouse=True)
def use_in_memory_correlation_repository():
    previous_override = app.dependency_overrides.get(get_correlation_repository)
    repository = CorrelationRepository()
    test_repository = AsyncInMemoryCorrelationRepository(repository)
    app.dependency_overrides[get_correlation_repository] = lambda: test_repository
    try:
        yield test_repository
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_correlation_repository, None)
        else:
            app.dependency_overrides[get_correlation_repository] = previous_override
        repository.clear()


@pytest.fixture(autouse=True)
def use_in_memory_assessment_report_repository():
    previous_override = app.dependency_overrides.get(
        get_assessment_report_repository
    )
    repository = AssessmentReportRepository()
    app.dependency_overrides[get_assessment_report_repository] = (
        lambda: repository
    )
    try:
        yield repository
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(
                get_assessment_report_repository, None
            )
        else:
            app.dependency_overrides[
                get_assessment_report_repository
            ] = previous_override


@pytest.fixture(autouse=True)
def use_in_memory_execution_repository():
    previous_override = app.dependency_overrides.get(get_execution_repository)
    repository = ExecutionRepository()
    app.dependency_overrides[get_execution_repository] = lambda: repository
    try:
        yield repository
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_execution_repository, None)
        else:
            app.dependency_overrides[get_execution_repository] = previous_override


@pytest.fixture(autouse=True)
def use_in_memory_exploitation_repository():
    from app.core.repository import exploitation_repository

    exploitation_repository.clear()
    previous_override = app.dependency_overrides.get(
        get_exploitation_repository
    )
    test_repository = AsyncInMemoryExploitationRepository(
        exploitation_repository
    )
    app.dependency_overrides[get_exploitation_repository] = (
        lambda: test_repository
    )
    try:
        yield test_repository
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(
                get_exploitation_repository, None
            )
        else:
            app.dependency_overrides[get_exploitation_repository] = (
                previous_override
            )
        exploitation_repository.clear()


@pytest.fixture(autouse=True)
def use_in_memory_finding_repository():
    from app.core.repository import finding_repository

    finding_repository.clear()
    previous_override = app.dependency_overrides.get(get_finding_repository)
    test_repository = AsyncInMemoryFindingRepository(finding_repository)
    app.dependency_overrides[get_finding_repository] = lambda: test_repository
    try:
        yield test_repository
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_finding_repository, None)
        else:
            app.dependency_overrides[get_finding_repository] = previous_override
        finding_repository.clear()


@pytest.fixture(autouse=True)
def use_in_memory_plan_repository():
    from app.core.repository import plan_repository

    plan_repository.clear()
    previous_override = app.dependency_overrides.get(get_plan_repository)
    test_repository = AsyncInMemoryPlanRepository(plan_repository)
    app.dependency_overrides[get_plan_repository] = lambda: test_repository
    try:
        yield test_repository
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_plan_repository, None)
        else:
            app.dependency_overrides[get_plan_repository] = previous_override
        plan_repository.clear()


@pytest.fixture(autouse=True)
def use_in_memory_vulnerability_analysis_repository():
    previous_override = app.dependency_overrides.get(
        get_vulnerability_analysis_repository
    )
    repository = VulnerabilityAnalysisRepository()
    test_repository = AsyncInMemoryVulnerabilityAnalysisRepository(repository)
    app.dependency_overrides[get_vulnerability_analysis_repository] = (
        lambda: test_repository
    )
    try:
        yield test_repository
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(
                get_vulnerability_analysis_repository, None
            )
        else:
            app.dependency_overrides[get_vulnerability_analysis_repository] = (
                previous_override
            )
        repository.clear()


@pytest.fixture(autouse=True)
def use_in_memory_reconnaissance_repository():
    from app.core.repository import reconnaissance_repository

    reconnaissance_repository.clear()
    previous_override = app.dependency_overrides.get(
        get_reconnaissance_repository
    )
    test_repository = AsyncInMemoryReconnaissanceRepository(
        reconnaissance_repository
    )
    app.dependency_overrides[get_reconnaissance_repository] = (
        lambda: test_repository
    )
    try:
        yield test_repository
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(
                get_reconnaissance_repository, None
            )
        else:
            app.dependency_overrides[get_reconnaissance_repository] = (
                previous_override
            )
        reconnaissance_repository.clear()
