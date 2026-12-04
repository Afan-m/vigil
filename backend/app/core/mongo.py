"""Application-scoped MongoDB connection lifecycle."""

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from pymongo import AsyncMongoClient

from app.core.config import settings
from app.core.repository import (
    MongoAssessmentRepository,
    MongoCorrelationRepository,
    MongoFindingRepository,
    MongoExploitationRepository,
    MongoPlanRepository,
    MongoReconnaissanceRepository,
    MongoVulnerabilityAnalysisRepository,
)
from app.core.execution_repository import MongoExecutionRepository
from app.reporting.repository import MongoAssessmentReportRepository


def create_mongo_client() -> AsyncMongoClient:
    """Create a client without connecting until an operation is issued."""
    return AsyncMongoClient(
        settings.mongodb_uri.get_secret_value(),
        uuidRepresentation="standard",
        serverSelectionTimeoutMS=settings.mongodb_server_selection_timeout_ms,
        connectTimeoutMS=settings.mongodb_connect_timeout_ms,
    )


@asynccontextmanager
async def mongo_lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Connect before serving requests and close the client during shutdown."""
    app.state.mongo_client = None
    app.state.mongo_database = None
    app.state.assessment_repository = None
    app.state.finding_repository = None
    app.state.plan_repository = None
    app.state.reconnaissance_repository = None
    app.state.exploitation_repository = None
    app.state.vulnerability_analysis_repository = None
    app.state.correlation_repository = None
    app.state.assessment_report_repository = None
    app.state.execution_repository = None
    app.state.vulnerability_analysis_agent = None
    client = create_mongo_client()

    try:
        await client.admin.command("ping")
        database = client[settings.mongodb_database]
        assessment_repository = MongoAssessmentRepository(database)
        finding_repository = MongoFindingRepository(database)
        plan_repository = MongoPlanRepository(database)
        reconnaissance_repository = MongoReconnaissanceRepository(database)
        exploitation_repository = MongoExploitationRepository(database)
        vulnerability_analysis_repository = MongoVulnerabilityAnalysisRepository(
            database
        )
        correlation_repository = MongoCorrelationRepository(
            database, finding_repository=finding_repository
        )
        assessment_report_repository = MongoAssessmentReportRepository(database)
        execution_repository = MongoExecutionRepository(database)
        await assessment_repository.ensure_indexes()
        await finding_repository.ensure_indexes()
        await plan_repository.ensure_indexes()
        await reconnaissance_repository.ensure_indexes()
        await exploitation_repository.ensure_indexes()
        await vulnerability_analysis_repository.ensure_indexes()
        await correlation_repository.ensure_indexes()
        await assessment_report_repository.ensure_indexes()
        app.state.mongo_client = client
        app.state.mongo_database = database
        app.state.assessment_repository = assessment_repository
        app.state.finding_repository = finding_repository
        app.state.plan_repository = plan_repository
        app.state.reconnaissance_repository = reconnaissance_repository
        app.state.exploitation_repository = exploitation_repository
        app.state.vulnerability_analysis_repository = (
            vulnerability_analysis_repository
        )
        app.state.correlation_repository = correlation_repository
        app.state.assessment_report_repository = assessment_report_repository
        app.state.execution_repository = execution_repository
        yield
    finally:
        await client.close()
        app.state.mongo_client = None
        app.state.mongo_database = None
        app.state.assessment_repository = None
        app.state.finding_repository = None
        app.state.plan_repository = None
        app.state.reconnaissance_repository = None
        app.state.exploitation_repository = None
        app.state.vulnerability_analysis_repository = None
        app.state.correlation_repository = None
        app.state.assessment_report_repository = None
        app.state.execution_repository = None
        app.state.vulnerability_analysis_agent = None
