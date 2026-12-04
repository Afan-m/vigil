import os
from datetime import datetime, timedelta, timezone
import json
import uuid

from pymongo import AsyncMongoClient
from pymongo.errors import PyMongoError
import pytest

from app.core.repository import (
    MongoAssessmentRepository,
    MongoCorrelationRepository,
    MongoExploitationRepository,
    MongoFindingRepository,
    MongoPlanRepository,
    MongoReconnaissanceRepository,
    MongoVulnerabilityAnalysisRepository,
)
from app.models.assessment import AssessmentRecord, AssessmentStatus
from app.models.finding import FindingRecord
from app.reporting.rendering import render_report_html, render_report_json
from app.reporting.repository import MongoAssessmentReportRepository
from app.reporting.snapshot import AssessmentReportBuilder

TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"


@pytest.mark.anyio
async def test_report_versions_persist_across_client_restart_in_test_database():
    uri = os.environ.get("VIGIL_TEST_MONGODB_URI")
    if not uri:
        pytest.skip(
            "VIGIL_TEST_MONGODB_URI is not configured; report restart test skipped."
        )
    if uri != TEST_MONGODB_URI:
        pytest.fail(
            "VIGIL_TEST_MONGODB_URI must be exactly "
            "mongodb://localhost:27017/vigil_test_db; refusing to access another database."
        )

    first_client = AsyncMongoClient(
        TEST_MONGODB_URI,
        uuidRepresentation="standard",
        serverSelectionTimeoutMS=1000,
    )
    try:
        try:
            await first_client.admin.command("ping")
        except PyMongoError as exc:
            pytest.skip(
                f"MongoDB is unavailable at the configured test URI: "
                f"{type(exc).__name__}."
            )

        database = first_client["vigil_test_db"]
        assert database.name == "vigil_test_db"
        assessment_repository = MongoAssessmentRepository(database)
        finding_repository = MongoFindingRepository(database)
        plan_repository = MongoPlanRepository(database)
        reconnaissance_repository = MongoReconnaissanceRepository(database)
        vulnerability_repository = MongoVulnerabilityAnalysisRepository(database)
        exploitation_repository = MongoExploitationRepository(database)
        correlation_repository = MongoCorrelationRepository(
            database, finding_repository=finding_repository
        )
        first_repository = MongoAssessmentReportRepository(database)
        await assessment_repository.ensure_indexes()
        await finding_repository.ensure_indexes()
        await first_repository.ensure_indexes()
        assessment_id = uuid.uuid4()
        assessment = AssessmentRecord(
            assessment_id=assessment_id,
            source_path="C:\\vigil-integration\\source",
            target_url="https://example.test",
            authorization_confirmed=True,
            status=AssessmentStatus.COMPLETED,
        )
        await assessment_repository.create(assessment)
        finding = FindingRecord(
            assessment_id=assessment_id,
            tool="semgrep",
            rule_id="integration.restart",
            title="Persisted finding & evidence",
            message="A suspected finding used to generate the report.",
            severity="medium",
            validation_status="suspected",
        )
        await finding_repository.add_findings(assessment_id, [finding])

        builder = AssessmentReportBuilder(
            assessment_repo=assessment_repository,
            finding_repo=finding_repository,
            plan_repo=plan_repository,
            reconnaissance_repo=reconnaissance_repository,
            vulnerability_report_repo=vulnerability_repository,
            exploitation_repo=exploitation_repository,
            correlation_repo=correlation_repository,
        )
        generated = await builder.build(assessment_id)
        persisted = await first_repository.create(generated)
        assert persisted.report_id == generated.report_id
        assert persisted.assessment_id == assessment_id
        assert persisted.findings[0].finding_id == finding.finding_id

        newer = persisted.model_copy(
            update={
                "report_id": uuid.uuid4(),
                "generated_at": persisted.generated_at + timedelta(seconds=1),
            }
        )
        await first_repository.create(newer)
        report_id = persisted.report_id
        created_at = persisted.generated_at
        snapshot_started_at = persisted.snapshot_started_at
        assessment_created_at = persisted.assessment.created_at
    finally:
        await first_client.close()

    second_client = AsyncMongoClient(
        TEST_MONGODB_URI,
        uuidRepresentation="standard",
        serverSelectionTimeoutMS=1000,
    )
    try:
        database = second_client["vigil_test_db"]
        repository = MongoAssessmentReportRepository(database)
        restored = await repository.get_by_id(assessment_id, report_id)
        latest = await repository.get_latest(assessment_id)
        versions = await repository.list_by_assessment_id(assessment_id)

        assert restored is not None
        assert restored.report_id == report_id
        assert restored.assessment_id == assessment_id
        assert restored.generated_at == created_at
        assert restored.generated_at.utcoffset() == timedelta(0)
        assert restored.assessment.status is AssessmentStatus.COMPLETED
        assert restored.snapshot_consistency == "best_effort_non_transactional"
        assert restored.snapshot_started_at == snapshot_started_at
        assert restored.snapshot_started_at.utcoffset() == timedelta(0)
        assert restored.assessment.created_at == assessment_created_at
        assert restored.assessment.created_at.utcoffset() == timedelta(0)
        assert restored.findings[0].finding_id == finding.finding_id
        assert restored.findings[0].title == finding.title
        assert latest is not None and latest.report_id == newer.report_id
        assert [version.report_id for version in versions] == [
            newer.report_id,
            report_id,
        ]
        assert await repository.get_by_id(uuid.uuid4(), report_id) is None

        json_data = json.loads(render_report_json(restored))
        html_data = render_report_html(restored)
        assert json_data["report_id"] == str(report_id)
        assert json_data["assessment_id"] == str(assessment_id)
        assert json_data["snapshot_consistency"] == (
            "best_effort_non_transactional"
        )
        assert json_data["findings"][0]["finding_id"] == str(finding.finding_id)
        assert json_data["findings"][0]["title"] == finding.title
        json_generated_at = datetime.fromisoformat(
            json_data["generated_at"].replace("Z", "+00:00")
        )
        assert json_generated_at == created_at
        json_snapshot_started_at = datetime.fromisoformat(
            json_data["snapshot_started_at"].replace("Z", "+00:00")
        )
        assert json_snapshot_started_at == snapshot_started_at
        assert "Persisted finding &amp; evidence" in html_data
        assert str(report_id) in html_data

        index_cursor = await database["assessment_reports"].list_indexes()
        indexes = await index_cursor.to_list(length=None)
        history_index = next(
            index
            for index in indexes
            if index["name"] == "assessment_generated_at"
        )
        assert list(history_index["key"].items()) == [
            ("assessment_id", 1),
            ("generated_at", -1),
            ("_id", -1),
        ]
    finally:
        await second_client.close()
