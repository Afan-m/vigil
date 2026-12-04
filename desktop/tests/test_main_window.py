import httpx
import pytest
from PySide6.QtCore import Qt

from desktop.api_client import VigilAPIClient
from desktop.api_client import (
    AssessmentSummary,
    AssessmentReportSummary,
    BackendHealthSummary,
    BackendAuthenticationError,
    BackendConfigurationError,
    BackendHTTPError,
    BackendUnavailableError,
    CorrelationSummary,
    ConnectionState,
    ConnectionStatus,
    ExecutionStageSummary,
    ExecutionSummary,
    FindingSummary,
    PlanSummary,
)
from desktop.main_window import (
    AssessmentMonitorScreen,
    CorrelationsScreen,
    ReportsScreen,
    SettingsScreen,
    FindingDetailsScreen,
    FindingsScreen,
    NewAssessmentScreen,
    SCREEN_NAMES,
    VigilMainWindow,
)


VALID_KEY = "test-api-key-at-least-32-characters-long"
ASSESSMENT_ID = "00000000-0000-0000-0000-000000000101"


def make_client(handler):
    return VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )


def make_finding(
    finding_id: str,
    *,
    assessment_id: str = ASSESSMENT_ID,
    origin: str = "runtime",
    validation_status: str = "suspected",
    severity: str = "medium",
    confidence: str | None = "medium",
    title: str = "Example finding",
    file_path: str | None = None,
    package_name: str | None = None,
    created_at: str = "2026-11-23T00:00:00Z",
    runtime_metadata: dict | None = None,
) -> FindingSummary:
    return FindingSummary(
        finding_id=finding_id,
        assessment_id=assessment_id,
        tool="test-tool",
        rule_id="TEST-001",
        title=title,
        message=f"Description for {title}",
        severity=severity,
        file_path=file_path,
        line_start=12 if file_path else None,
        line_end=14 if file_path else None,
        confidence=confidence,
        origin=origin,
        validation_status=validation_status,
        package_name=package_name,
        installed_version="1.0" if package_name else None,
        fixed_version="1.1" if package_name else None,
        vulnerability_id="CVE-2026-1234" if package_name else None,
        description="Dependency advisory" if package_name else None,
        runtime_metadata=(
            runtime_metadata
            if runtime_metadata is not None
            else {"category": "insecure_transport"}
            if origin == "runtime"
            else None
        ),
        created_at=created_at,
    )


def make_correlation(
    *,
    assessment_id: str = ASSESSMENT_ID,
    confidence: str = "medium",
    provenance_status: str = "current",
    source_finding_id: str = "00000000-0000-0000-0000-000000000151",
    runtime_finding_id: str = "00000000-0000-0000-0000-000000000152",
) -> CorrelationSummary:
    return CorrelationSummary(
        correlation_id="00000000-0000-0000-0000-000000000161",
        assessment_id=assessment_id,
        source_finding_id=source_finding_id,
        runtime_finding_id=runtime_finding_id,
        correlation_type="route_association",
        confidence=confidence,
        rationale=(
            "The source finding location is associated with a statically mapped "
            "route matching a runtime observation. This does not establish "
            "causality or exploitability."
        ),
        evidence=(
            {
                "kind": "route_mapping",
                "framework": "fastapi",
                "source_path": "app/main.py",
                "method": "GET",
                "route_template": "/items",
            },
        ),
        provenance_status=provenance_status,
        current_plan_id="00000000-0000-0000-0000-000000000171",
        plan_id="00000000-0000-0000-0000-000000000171",
        analysis_report_id="00000000-0000-0000-0000-000000000172",
        reconnaissance_report_id="00000000-0000-0000-0000-000000000173",
        algorithm_id="vigil.python-route-association",
        algorithm_version="1",
        created_at="2026-11-23T00:00:00Z",
        updated_at="2026-11-23T00:00:01Z",
    )


def make_report(
    *,
    assessment_id: str = ASSESSMENT_ID,
    report_id: str = "00000000-0000-0000-0000-000000000181",
    verdict: str = "inconclusive",
) -> AssessmentReportSummary:
    now = "2026-11-23T00:00:00Z"
    return AssessmentReportSummary(
        report_id=report_id,
        assessment_id=assessment_id,
        schema_version="1.0",
        generated_at=now,
        snapshot_started_at=now,
        snapshot_consistency="best_effort_non_transactional",
        verdict=verdict,
        verdict_rationale="Coverage is incomplete.",
        counts={
            "total_findings": 1,
            "validated": 0,
            "suspected": 1,
            "rejected": 0,
            "inconclusive": 0,
            "other_status": 0,
            "by_severity": {"medium": 1},
        },
        coverage=(
            {
                "phase": "source_scan",
                "status": "unknown",
                "detail": "Per-run source scan completion is not persisted.",
            },
        ),
        limitations=("The snapshot is best-effort.",),
        findings=(
            {
                "finding_id": "00000000-0000-0000-0000-000000000151",
                "origin": "source",
                "title": "<script>untrusted title</script>",
                "severity": "medium",
                "validation_status": "suspected",
            },
        ),
        assessment={
            "assessment_id": assessment_id,
            "status": "pending",
            "created_at": now,
            "authorization_confirmed": False,
        },
        source_records={},
    )


def make_execution(
    *,
    assessment_id: str = ASSESSMENT_ID,
    status: str = "partial",
) -> ExecutionSummary:
    now = "2026-11-23T00:00:00Z"
    return ExecutionSummary(
        assessment_id=assessment_id,
        status=status,
        run_id="00000000-0000-0000-0000-000000000201",
        started_at=now,
        completed_at=now,
        recovery_count=0,
        recovery_decision=None,
        stages={
            name: ExecutionStageSummary(
                status=stage_status,
                started_at=now,
                completed_at=now,
                detail=f"{name} persisted status.",
                result_id=None,
                attempts=1,
                errors=(),
            )
            for name, stage_status in (
                ("source_scan", "completed"),
                ("dependency_scan", "completed"),
                ("dependency_manifest_scan", "completed"),
                ("dependency_environment_scan", "failed"),
                ("planning", "not_assessed"),
                ("reconnaissance", "not_assessed"),
                ("vulnerability_analysis", "not_assessed"),
                ("validation", "skipped"),
                ("correlation", "not_assessed"),
                ("report_generation", "completed"),
            )
        },
    )


def execution_payload(
    assessment_id: str = ASSESSMENT_ID,
    status: str = "running",
) -> dict:
    now = "2026-11-23T00:00:00Z"
    source_status = "running" if status == "running" else "completed"
    dependency_status = "pending" if status == "running" else "completed"
    report_status = "pending" if status == "running" else "completed"
    completed_at = None if status == "running" else now
    return {
        "assessment_id": assessment_id,
        "status": status,
        "run_id": "00000000-0000-0000-0000-000000000201",
        "started_at": now,
        "completed_at": completed_at,
        "recovery_count": 0,
        "recovery_decision": None,
        "stages": {
            "source_scan": {
                "status": source_status,
                "started_at": now,
                "completed_at": completed_at,
                "detail": f"Semgrep stage is {source_status}.",
                "result_id": None,
                "attempts": 1,
                "errors": [],
            },
            "dependency_scan": {
                "status": dependency_status,
                "started_at": None,
                "completed_at": completed_at,
                "detail": None,
                "result_id": None,
                "attempts": 0,
                "errors": [],
            },
            "dependency_manifest_scan": {
                "status": "completed",
                "started_at": now,
                "completed_at": completed_at,
                "detail": "Manifest audit coverage.",
                "result_id": None,
                "attempts": 1,
                "errors": [],
            },
            "dependency_environment_scan": {
                "status": "failed",
                "started_at": now,
                "completed_at": completed_at,
                "detail": "Project environment could not be inspected.",
                "result_id": None,
                "attempts": 1,
                "errors": ["Project environment could not be inspected."],
            },
            "planning": {
                "status": "not_assessed",
                "started_at": now,
                "completed_at": now,
                "detail": "No authorized target plan.",
                "result_id": None,
                "attempts": 1,
                "errors": [],
            },
            "reconnaissance": {
                "status": "not_assessed",
                "started_at": now,
                "completed_at": now,
                "detail": "Not started by source workflow.",
                "result_id": None,
                "attempts": 1,
                "errors": [],
            },
            "vulnerability_analysis": {
                "status": "not_assessed",
                "started_at": now,
                "completed_at": now,
                "detail": "No runtime evidence.",
                "result_id": None,
                "attempts": 1,
                "errors": [],
            },
            "validation": {
                "status": "not_assessed",
                "started_at": now,
                "completed_at": now,
                "detail": "Not run.",
                "result_id": None,
                "attempts": 0,
                "errors": [],
            },
            "correlation": {
                "status": "not_assessed",
                "started_at": now,
                "completed_at": now,
                "detail": "No runtime candidates.",
                "result_id": None,
                "attempts": 1,
                "errors": [],
            },
            "report_generation": {
                "status": report_status,
                "started_at": None,
                "completed_at": completed_at,
                "detail": None,
                "result_id": None,
                "attempts": 0,
                "errors": [],
            },
        },
    }


def table_finding_ids(screen: FindingsScreen) -> list[str]:
    return [
        screen.table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        for row in range(screen.table.rowCount())
    ]


def test_shell_contains_all_eight_navigation_screens(qtbot):
    def handler(request):
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "healthy"})
        if request.url.path == "/ready":
            return httpx.Response(200, json={"status": "ready"})
        if request.url.path == "/api/assessments":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    window = VigilMainWindow(make_client(handler))
    qtbot.addWidget(window)
    window.show()

    assert list(window.nav_buttons) == SCREEN_NAMES
    assert len(SCREEN_NAMES) == 8
    for name in SCREEN_NAMES:
        window.navigate(name)
        assert window.nav_buttons[name].isChecked()


def test_overview_empty_state_uses_no_fake_assessments(qtbot):
    def handler(request):
        if request.url.path == "/api/assessments":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    window = VigilMainWindow(make_client(handler))
    qtbot.addWidget(window)
    window.show()

    window.navigate("Overview")
    window.overview.load_assessments({"assessments": []})

    assert "No assessments exist." == window.overview.status_label.text()
    assert "Assessment count: 0" == window.overview.count_label.text()


def test_overview_error_state_does_not_invent_data(qtbot):
    def handler(request):
        return httpx.Response(503, json={"detail": "Backend unavailable"})

    window = VigilMainWindow(make_client(handler))
    qtbot.addWidget(window)
    window.show()

    window.overview.load_failed("Backend unavailable")

    assert "unavailable" in window.overview.count_label.text()
    assert "unavailable" in window.overview.validated_label.text()


def test_native_directory_selection_is_testable(qtbot):
    client = make_client(
        lambda request: httpx.Response(200, json=[]),
    )
    screen = NewAssessmentScreen(
        client,
        directory_picker=lambda: r"C:\authorized\project",
    )
    qtbot.addWidget(screen)
    screen.show()
    screen.choose_directory()

    assert screen.source_path.text() == r"C:\authorized\project"


def test_active_target_requires_authorization_before_create(qtbot, tmp_path):
    client = make_client(
        lambda request: httpx.Response(201, json={
            "assessment_id": "00000000-0000-0000-0000-000000000001",
            "source_path": r"C:\authorized\project",
            "target_url": "http://127.0.0.1:8080",
            "authorization_confirmed": False,
            "status": "pending",
            "created_at": "2026-11-23T00:00:00Z",
        }),
    )
    screen = NewAssessmentScreen(
        client,
        directory_picker=lambda: str(tmp_path),
    )
    qtbot.addWidget(screen)
    screen.source_path.setText(str(tmp_path))
    screen.show()
    screen.target_url.setText("http://127.0.0.1:8080")
    screen.create_assessment()

    assert "authorization" in screen.result_label.text().lower()


def test_empty_form_validation(qtbot):
    screen = NewAssessmentScreen(make_client(lambda request: httpx.Response(404)))
    qtbot.addWidget(screen)

    screen.review_configuration()

    assert "source directory" in screen.result_label.text()


def test_source_only_assessment_does_not_require_target_or_authorization(
    qtbot,
    tmp_path,
):
    screen = NewAssessmentScreen(
        make_client(lambda request: httpx.Response(404)),
        directory_picker=lambda: str(tmp_path),
    )
    qtbot.addWidget(screen)
    screen.show()
    screen.choose_directory()
    screen.target_url.clear()
    screen.authorization_confirmed.setChecked(False)

    screen.review_configuration()

    assert "No target (source-only assessment)" in screen.review_target.text()
    assert "confirmation is not required" in screen.review_authorization.text().lower()
    assert "No target" in screen.review_target.text()
    assert screen.create_button.isVisible()


def test_invalid_target_url_and_missing_source_validation(qtbot, tmp_path):
    screen = NewAssessmentScreen(
        make_client(lambda request: httpx.Response(404)),
        directory_picker=lambda: str(tmp_path),
    )
    qtbot.addWidget(screen)
    screen.target_url.setText("ftp://example.test")

    screen.review_configuration()

    assert "HTTP or HTTPS" in screen.result_label.text()

    screen.target_url.setText("https://example.test")
    screen.authorization_confirmed.setChecked(True)
    screen.source_path.clear()
    screen.review_configuration()
    assert "source directory" in screen.result_label.text()


def test_review_requires_real_source_directory_and_authorization(qtbot, tmp_path):
    screen = NewAssessmentScreen(
        make_client(lambda request: httpx.Response(404)),
        directory_picker=lambda: str(tmp_path),
    )
    qtbot.addWidget(screen)
    screen.show()
    screen.choose_directory()
    screen.target_url.setText("https://example.test")
    screen.review_configuration()

    assert "authorization" in screen.result_label.text().lower()

    screen.authorization_confirmed.setChecked(True)
    screen.review_configuration()
    assert screen.review_panel.isVisible()
    assert screen.create_button.isVisible()


def test_backend_success_sets_real_ids_and_waits_for_explicit_monitor_action(qtbot):
    assessment = AssessmentSummary(
        assessment_id="00000000-0000-0000-0000-000000000001",
        source_path=r"C:\authorized\project",
        target_url="https://example.test",
        authorization_confirmed=True,
        status="pending",
        created_at="2026-11-23T00:00:00Z",
    )
    plan = PlanSummary(
        plan_id="00000000-0000-0000-0000-000000000002",
        assessment_id=assessment.assessment_id,
        target_url="https://example.test",
        allowed_origin="https://example.test",
        allowed_host="example.test",
        allowed_port=443,
        excluded_paths=("/logout",),
        allowed_categories=("reconnaissance",),
        status="ready",
        max_requests_per_second=5,
        max_crawl_depth=3,
        authorization_confirmed=True,
    )
    screen = NewAssessmentScreen(
        make_client(lambda request: httpx.Response(404)),
    )
    qtbot.addWidget(screen)
    screen.show()

    screen.creation_succeeded(assessment, plan)

    assert assessment.assessment_id in screen.result_label.text()
    assert plan.plan_id in screen.result_label.text()
    assert screen.monitor_button.isVisible()


def test_plan_failure_preserves_assessment_context_for_monitor(qtbot):
    assessment = AssessmentSummary(
        assessment_id="00000000-0000-0000-0000-000000000003",
        source_path=r"C:\project",
        target_url=None,
        authorization_confirmed=False,
        status="pending",
        created_at="2026-11-23T00:00:00Z",
    )
    selected = []
    screen = NewAssessmentScreen(
        make_client(lambda request: httpx.Response(404)),
        on_assessment_created=lambda record, plan: selected.append(
            (record, plan)
        ),
    )
    qtbot.addWidget(screen)

    screen.plan_generation_failed(
        assessment,
        "Assessment does not have a target URL configured.",
    )

    assert selected == [(assessment, None)]
    assert assessment.assessment_id in screen.result_label.text()
    assert not screen.monitor_button.isVisible()


def test_creation_result_does_not_navigate_until_monitor_button_clicked(qtbot):
    def handler(request):
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "healthy"})
        if request.url.path == "/ready":
            return httpx.Response(200, json={"status": "ready"})
        if request.url.path == "/api/assessments":
            return httpx.Response(200, json=[])
        if request.url.path.endswith("/plan"):
            return httpx.Response(200, json={
                "plan_id": "00000000-0000-0000-0000-000000000002",
                "assessment_id": "00000000-0000-0000-0000-000000000001",
                "target_url": "https://app.example.test",
                "allowed_origin": "https://app.example.test",
                "allowed_host": "app.example.test",
                "allowed_port": 443,
                "excluded_paths": [],
                "allowed_categories": ["reconnaissance"],
                "status": "ready",
                "max_requests_per_second": 5,
                "max_crawl_depth": 3,
                "authorization_confirmed": True,
            })
        if request.url.path.endswith("/00000000-0000-0000-0000-000000000001"):
            return httpx.Response(200, json={
                "assessment_id": "00000000-0000-0000-0000-000000000001",
                "source_path": r"C:\authorized\project",
                "target_url": "https://app.example.test",
                "authorization_confirmed": True,
                "status": "pending",
                "created_at": "2026-11-23T00:00:00Z",
            })
        return httpx.Response(404, json={"detail": "Not found"})

    window = VigilMainWindow(make_client(handler))
    qtbot.addWidget(window)
    window.navigate("New Assessment")
    previous_overview_worker = window.overview.worker
    window.new_assessment.creation_succeeded(
        AssessmentSummary(
            assessment_id="00000000-0000-0000-0000-000000000001",
            source_path=r"C:\authorized\project",
            target_url="https://app.example.test",
            authorization_confirmed=True,
            status="pending",
            created_at="2026-11-23T00:00:00Z",
        ),
        PlanSummary(
            plan_id="00000000-0000-0000-0000-000000000002",
            assessment_id="00000000-0000-0000-0000-000000000001",
            target_url="https://app.example.test",
            allowed_origin="https://app.example.test",
            allowed_host="app.example.test",
            allowed_port=443,
            excluded_paths=(),
            allowed_categories=("reconnaissance",),
            status="ready",
            max_requests_per_second=5,
            max_crawl_depth=3,
            authorization_confirmed=True,
        ),
    )

    assert window.pages.currentWidget() is window.new_assessment
    assert window.current_assessment_id == "00000000-0000-0000-0000-000000000001"
    assert window.overview.worker is not previous_overview_worker

    window.navigate("New Assessment")
    window.new_assessment.open_monitor()

    assert window.pages.currentWidget() is window.monitor_screen
    assert isinstance(window.monitor_screen, AssessmentMonitorScreen)
    qtbot.waitUntil(
        lambda: "Current backend status: pending"
        in window.monitor_screen.status_label.text(),
        timeout=2000,
    )
    assert "2026-11-23T00:00:00Z" in window.monitor_screen.created_label.text()
    assert "No persisted execution is recorded" in (
        window.monitor_screen.execution_label.text()
    )
    window.monitor_screen.overview_button.click()
    assert window.pages.currentWidget() is window.overview


def test_monitor_distinguishes_not_found_authentication_and_server_errors(qtbot):
    screen = AssessmentMonitorScreen(make_client(lambda request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.assessment_id = "00000000-0000-0000-0000-000000000001"

    screen.load_failed(BackendHTTPError(404, "missing"))
    assert screen.status_label.text() == "Assessment not found."

    screen.load_failed(BackendAuthenticationError("rejected"))
    assert "Authentication failed" in screen.status_label.text()

    screen.load_failed(BackendHTTPError(500, "server failure"))
    assert "HTTP 500" in screen.status_label.text()

    screen.load_failed(BackendUnavailableError("offline"))
    assert "Backend unavailable" in screen.status_label.text()


def test_monitor_ignores_stale_assessment_response(qtbot):
    screen = AssessmentMonitorScreen(
        make_client(lambda request: httpx.Response(404))
    )
    qtbot.addWidget(screen)
    screen.assessment_id = "00000000-0000-0000-0000-000000000102"
    screen.display_assessment(
        AssessmentSummary(
            assessment_id="00000000-0000-0000-0000-000000000101",
            source_path=r"C:\old",
            target_url="https://old.example.test",
            authorization_confirmed=True,
            status="running",
            created_at="2026-11-23T00:00:00Z",
        ),
        None,
    )
    screen.display_execution(
        "00000000-0000-0000-0000-000000000101",
        make_execution(assessment_id="00000000-0000-0000-0000-000000000101"),
    )
    assert screen.assessment_label.text() == "Assessment: unavailable"
    assert "running" not in screen.status_label.text()
    assert "Execution state: not loaded" in screen.execution_label.text()


def test_monitor_displays_only_backend_state_and_no_fabricated_timeline(qtbot):
    screen = AssessmentMonitorScreen(make_client(lambda request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.assessment_id = "00000000-0000-0000-0000-000000000001"
    assessment = AssessmentSummary(
        assessment_id="00000000-0000-0000-0000-000000000001",
        source_path=r"C:\authorized\project",
        target_url="http://localhost:8501/",
        authorization_confirmed=True,
        status="pending",
        created_at="2026-11-23T00:00:00Z",
        local_target_authorized=True,
    )
    plan = PlanSummary(
        plan_id="00000000-0000-0000-0000-000000000002",
        assessment_id=assessment.assessment_id,
        target_url="http://localhost:8501/",
        allowed_origin="http://localhost:8501",
        allowed_host="localhost",
        allowed_port=8501,
        excluded_paths=("/logout",),
        allowed_categories=("reconnaissance",),
        status="ready",
        max_requests_per_second=5,
        max_crawl_depth=3,
        authorization_confirmed=True,
        local_target_authorized=True,
    )

    screen.display_assessment(assessment, plan)

    assert "pending" in screen.status_label.text()
    assert "localhost-only scope: enabled" in screen.authorization_label.text()
    assert "ready" in screen.plan_label.text()
    assert "localhost-only scope: enabled" in screen.plan_label.text()
    assert "/logout" in screen.scope_label.text()
    assert "not exposed by the backend API" in screen.updated_label.text()
    screen.display_execution(assessment.assessment_id, make_execution())
    assert "Execution: partial" in screen.execution_label.text()
    assert "Source track: source_scan: completed" in screen.execution_label.text()
    assert "Runtime track: planning: not assessed" in screen.execution_label.text()
    assert "validation: skipped" in screen.execution_label.text()

    screen.display_assessment(assessment, None)
    assert screen.plan_label.text() == "Plan: not generated"


def test_monitor_refresh_displays_persisted_execution_stages(qtbot):
    def handler(request):
        if request.url.path == f"/api/assessments/{ASSESSMENT_ID}":
            return httpx.Response(
                200,
                json={
                    "assessment_id": ASSESSMENT_ID,
                    "source_path": r"C:\project",
                    "target_url": None,
                    "authorization_confirmed": False,
                    "status": "running",
                    "created_at": "2026-11-23T00:00:00Z",
                },
            )
        if request.url.path.endswith("/plan"):
            return httpx.Response(404, json={"detail": "No plan"})
        if request.url.path.endswith("/execution"):
            return httpx.Response(
                200, json=execution_payload(status="running")
            )
        return httpx.Response(404)

    screen = AssessmentMonitorScreen(make_client(handler))
    qtbot.addWidget(screen)
    screen.load_assessment(ASSESSMENT_ID)

    qtbot.waitUntil(
        lambda: "Execution: running" in screen.execution_label.text(),
        timeout=2000,
    )
    assert "source_scan: running" in screen.execution_label.text()
    assert "Runtime track: planning: not assessed" in screen.execution_label.text()
    assert not screen.execute_button.isEnabled()

    previous_text = screen.execution_label.text()
    screen.display_execution(
        "00000000-0000-0000-0000-000000000102",
        make_execution(assessment_id="00000000-0000-0000-0000-000000000102"),
    )
    assert screen.execution_label.text() == previous_text


def test_monitor_triggers_execution_once_and_refreshes_persisted_state(qtbot):
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.method == "POST":
            return httpx.Response(
                200,
                json=execution_payload(status="completed"),
            )
        if request.url.path == f"/api/assessments/{ASSESSMENT_ID}":
            return httpx.Response(
                200,
                json={
                    "assessment_id": ASSESSMENT_ID,
                    "source_path": r"C:\project",
                    "target_url": None,
                    "authorization_confirmed": False,
                    "status": "partial",
                    "created_at": "2026-11-23T00:00:00Z",
                },
            )
        if request.url.path.endswith("/plan"):
            return httpx.Response(404, json={"detail": "No plan"})
        if request.url.path.endswith("/execution"):
            return httpx.Response(
                200,
                json=execution_payload(status="completed"),
            )
        return httpx.Response(404)

    screen = AssessmentMonitorScreen(make_client(handler))
    qtbot.addWidget(screen)
    screen.assessment_id = ASSESSMENT_ID
    screen.display_execution(ASSESSMENT_ID, None)
    assert screen.execute_button.isEnabled()

    screen.execute_button.click()
    screen.start_execution()

    qtbot.waitUntil(
        lambda: (
            not screen._execution_pending
            and screen.current_execution is not None
            and screen.current_execution.status == "completed"
        ),
        timeout=3000,
    )
    assert calls.count(
        ("POST", f"/api/assessments/{ASSESSMENT_ID}/execute")
    ) == 1
    assert ("GET", f"/api/assessments/{ASSESSMENT_ID}/execution") in calls
    assert "Execution: completed" in screen.execution_label.text()


def test_monitor_keeps_execution_disabled_until_status_is_reconciled(qtbot):
    screen = AssessmentMonitorScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.assessment_id = ASSESSMENT_ID
    screen.execution_outcome_uncertain = True
    screen.execution_state_loaded = False

    screen.start_execution()

    assert not screen.execute_button.isEnabled()
    assert "Refresh execution status" in screen.execution_label.text()


def test_findings_select_assessment_and_retrieve_by_real_uuid(qtbot):
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path == "/api/assessments":
            return httpx.Response(
                200,
                json=[
                    {
                        "assessment_id": ASSESSMENT_ID,
                        "source_path": r"C:\project",
                        "target_url": None,
                        "authorization_confirmed": False,
                        "status": "completed",
                        "created_at": "2026-11-23T00:00:00Z",
                    }
                ],
            )
        if request.url.path == f"/api/assessments/{ASSESSMENT_ID}/findings":
            return httpx.Response(
                200,
                json=[
                    {
                        "finding_id": "00000000-0000-0000-0000-000000000111",
                        "assessment_id": ASSESSMENT_ID,
                        "tool": "semgrep",
                        "title": "Source finding",
                        "message": "A source analysis finding.",
                        "severity": "high",
                        "file_path": "src/example.py",
                        "line_start": 3,
                        "line_end": 4,
                        "confidence": "high",
                        "origin": "source",
                        "validation_status": "suspected",
                        "created_at": "2026-11-23T00:00:00Z",
                    }
                ],
            )
        return httpx.Response(404, json={"detail": "Not found"})

    screen = FindingsScreen(make_client(handler))
    qtbot.addWidget(screen)
    screen.load_assessments()
    qtbot.waitUntil(lambda: screen.assessment_filter.count() == 2, timeout=2000)
    screen.assessment_filter.setCurrentIndex(1)
    qtbot.waitUntil(lambda: screen.table.rowCount() == 1, timeout=2000)

    assert calls[-1] == (
        "GET",
        f"/api/assessments/{ASSESSMENT_ID}/findings",
    )
    assert table_finding_ids(screen) == ["00000000-0000-0000-0000-000000000111"]
    assert screen.count_label.text() == "Findings returned: 1; visible after filters: 1."


def test_findings_keep_origins_severity_confidence_and_validation_distinct(qtbot):
    screen = FindingsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    records = [
        make_finding(
            "00000000-0000-0000-0000-000000000121",
            origin="source",
            validation_status="suspected",
            severity="high",
            confidence="low",
            file_path="src/main.py",
        ),
        make_finding(
            "00000000-0000-0000-0000-000000000122",
            origin="dependency",
            validation_status="suspected",
            severity="critical",
            confidence="high",
            package_name="sample-package",
        ),
        make_finding(
            "00000000-0000-0000-0000-000000000123",
            validation_status="validated",
            severity="medium",
            confidence="high",
        ),
        make_finding(
            "00000000-0000-0000-0000-000000000124",
            validation_status="rejected",
        ),
        make_finding(
            "00000000-0000-0000-0000-000000000125",
            validation_status="inconclusive",
        ),
        make_finding(
            "00000000-0000-0000-0000-000000000126",
            validation_status="unrecognized",
        ),
    ]
    screen.current_assessment_id = ASSESSMENT_ID

    screen.findings_loaded(ASSESSMENT_ID, records)

    assert screen.table.rowCount() == 6
    rows_by_id = {
        screen.table.item(row, 0).data(Qt.ItemDataRole.UserRole): row
        for row in range(screen.table.rowCount())
    }
    source_row = rows_by_id["00000000-0000-0000-0000-000000000121"]
    dependency_row = rows_by_id["00000000-0000-0000-0000-000000000122"]
    validated_row = rows_by_id["00000000-0000-0000-0000-000000000123"]
    rejected_row = rows_by_id["00000000-0000-0000-0000-000000000124"]
    inconclusive_row = rows_by_id["00000000-0000-0000-0000-000000000125"]
    not_assessed_row = rows_by_id["00000000-0000-0000-0000-000000000126"]
    assert screen.table.item(source_row, 1).text() == "source"
    assert screen.table.item(source_row, 3).text() == "high"
    assert screen.table.item(source_row, 4).text() == "low"
    assert screen.table.item(source_row, 5).text() == "Not assessed (source/dependency)"
    assert screen.table.item(dependency_row, 3).text() == "critical"
    assert screen.table.item(dependency_row, 5).text() == "Not assessed (source/dependency)"
    assert screen.table.item(dependency_row, 4).text() == "high"
    assert screen.table.item(validated_row, 4).text() == "high"
    assert screen.table.item(validated_row, 5).text() == "Validated"
    assert screen.table.item(rejected_row, 5).text() == "Rejected"
    assert screen.table.item(inconclusive_row, 5).text() == "Inconclusive"
    assert screen.table.item(not_assessed_row, 5).text() == "Not assessed"
    assert "Not assessed" in FindingsScreen.VALIDATION_STATES

    screen.table.setCurrentCell(dependency_row, 0)
    assert "Package: sample-package" in screen.selected_detail.text()
    assert "CVE-2026-1234" in screen.selected_detail.text()


def test_findings_filter_and_sort_retrieved_records(qtbot):
    screen = FindingsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID
    screen.findings_loaded(
        ASSESSMENT_ID,
        [
            make_finding(
                "00000000-0000-0000-0000-000000000131",
                origin="source",
                severity="high",
                confidence="low",
                title="Alpha source",
            ),
            make_finding(
                "00000000-0000-0000-0000-000000000132",
                origin="runtime",
                severity="critical",
                confidence="medium",
                title="Critical runtime",
            ),
            make_finding(
                "00000000-0000-0000-0000-000000000133",
                origin="dependency",
                severity="low",
                confidence="high",
                title="Low dependency",
            ),
        ],
    )

    screen.origin_filter.setCurrentIndex(screen.origin_filter.findData("source"))
    assert table_finding_ids(screen) == ["00000000-0000-0000-0000-000000000131"]
    screen.origin_filter.setCurrentIndex(0)
    screen.status_filter.setCurrentIndex(
        screen.status_filter.findData("Not assessed (source/dependency)")
    )
    assert table_finding_ids(screen) == [
        "00000000-0000-0000-0000-000000000131",
        "00000000-0000-0000-0000-000000000133",
    ]
    screen.status_filter.setCurrentIndex(0)
    screen.confidence_filter.setCurrentIndex(
        screen.confidence_filter.findData("low")
    )
    assert table_finding_ids(screen) == ["00000000-0000-0000-0000-000000000131"]
    screen.confidence_filter.setCurrentIndex(0)
    screen.sort_filter.setCurrentIndex(screen.sort_filter.findData("severity"))
    assert table_finding_ids(screen) == [
        "00000000-0000-0000-0000-000000000132",
        "00000000-0000-0000-0000-000000000131",
        "00000000-0000-0000-0000-000000000133",
    ]
    screen.search_input.setText("Low dependency")
    assert table_finding_ids(screen) == ["00000000-0000-0000-0000-000000000133"]


def test_findings_empty_state_and_assessment_isolation(qtbot):
    screen = FindingsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID
    screen.findings_loaded(ASSESSMENT_ID, [])
    assert screen.count_label.text() == "Findings returned: 0; visible after filters: 0."
    assert "does not indicate that a scan completed" in screen.status_label.text()

    other_assessment_id = "00000000-0000-0000-0000-000000000102"
    screen.findings_loaded(
        other_assessment_id,
        [
            make_finding(
                "00000000-0000-0000-0000-000000000141",
                assessment_id=other_assessment_id,
            )
        ],
    )
    assert screen.table.rowCount() == 0
    assert screen.current_assessment_id == ASSESSMENT_ID


def test_findings_error_states_are_clear_and_do_not_show_server_details(qtbot):
    screen = FindingsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID

    cases = (
        (BackendAuthenticationError("rejected"), "Authentication failed"),
        (BackendHTTPError(404, "not found"), "HTTP 404"),
        (BackendHTTPError(503, "database unavailable"), "HTTP 503"),
        (BackendUnavailableError("offline"), "Backend unavailable"),
        (BackendHTTPError(500, "token=do-not-display"), "HTTP 500"),
        (BackendConfigurationError("missing key"), "configuration"),
    )
    for error, expected in cases:
        screen.findings_failed(ASSESSMENT_ID, error)
        assert expected.casefold() in screen.status_label.text().casefold()
        assert "do-not-display" not in screen.status_label.text()
        assert screen.count_label.text() == "Findings returned: unavailable"


def test_finding_details_uses_list_record_id_and_preserves_findings_context(qtbot):
    calls = []
    finding_id = "00000000-0000-0000-0000-000000000151"
    findings_path = f"/api/assessments/{ASSESSMENT_ID}/findings"

    def handler(request):
        calls.append(request.url.path)
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "healthy"})
        if request.url.path == "/ready":
            return httpx.Response(200, json={"status": "ready"})
        if request.url.path == "/api/assessments":
            return httpx.Response(200, json=[])
        if request.url.path == findings_path:
            return httpx.Response(
                200,
                json=[
                    {
                        "finding_id": finding_id,
                        "assessment_id": ASSESSMENT_ID,
                        "tool": "semgrep",
                        "title": "Real source finding",
                        "message": "Finding details from the list response.",
                        "severity": "high",
                        "confidence": "medium",
                        "origin": "source",
                        "validation_status": "suspected",
                        "file_path": "src/app.py",
                        "line_start": 4,
                        "line_end": 4,
                        "created_at": "2026-11-23T00:00:00Z",
                    }
                ],
            )
        if request.url.path == f"/api/assessments/{ASSESSMENT_ID}":
            return httpx.Response(
                200,
                json={
                    "assessment_id": ASSESSMENT_ID,
                    "source_path": r"C:\project",
                    "target_url": "https://app.example.test",
                    "authorization_confirmed": True,
                    "status": "pending",
                    "created_at": "2026-11-23T00:00:00Z",
                },
            )
        if request.url.path == f"/api/assessments/{ASSESSMENT_ID}/plan":
            return httpx.Response(404, json={"detail": "Plan not generated"})
        return httpx.Response(404, json={"detail": "Not found"})

    window = VigilMainWindow(make_client(handler))
    qtbot.addWidget(window)
    window.current_assessment_id = ASSESSMENT_ID
    window.navigate("Findings")
    qtbot.waitUntil(lambda: window.findings_screen.table.rowCount() == 1, timeout=2000)
    window.findings_screen.search_input.setText("Real source finding")
    window.findings_screen.table.setCurrentCell(0, 0)
    window.findings_screen.open_detail_button.click()

    assert window.pages.currentWidget() is window.finding_details
    details = window.finding_details.details_view.toPlainText()
    assert finding_id in details
    assert ASSESSMENT_ID in details
    assert "Full message: Finding details from the list response." in details
    assert "has not been runtime-validated" in details
    assert "Remediation guidance\nNot available" in details
    assert not any(path.endswith(f"/findings/{finding_id}") for path in calls)

    window.finding_details.back_button.click()
    assert window.pages.currentWidget() is window.findings_screen
    assert window.findings_screen.search_input.text() == "Real source finding"
    assert window.findings_screen.table.rowCount() == 1
    assert calls.count(findings_path) == 1

    window.findings_screen.monitor_button.click()
    assert window.pages.currentWidget() is window.monitor_screen
    qtbot.waitUntil(
        lambda: "Current backend status: pending"
        in window.monitor_screen.status_label.text(),
        timeout=2000,
    )
    window.monitor_screen.overview_button.click()
    assert window.pages.currentWidget() is window.overview
    window.current_assessment_id = "00000000-0000-0000-0000-000000000102"
    window.navigate("Finding Details")
    assert "does not belong to the current assessment" in (
        window.finding_details.status_label.text()
    )
    assert window.finding_details.details_view.toPlainText() == ""


def test_source_and_dependency_details_keep_severity_confidence_and_status_distinct(qtbot):
    screen = FindingDetailsScreen()
    qtbot.addWidget(screen)

    source = make_finding(
        "00000000-0000-0000-0000-000000000161",
        origin="source",
        validation_status="validated",
        severity="high",
        confidence="low",
        file_path="src/handler.py",
    )
    screen.display_finding(source, ASSESSMENT_ID)
    source_text = screen.details_view.toPlainText()
    assert "Severity: high" in source_text
    assert "Confidence: low" in source_text
    assert "Stored finding/validation status: validated" in source_text
    assert "has not been runtime-validated" in source_text
    assert "Runtime validation state: Validated" not in source_text
    assert "src/handler.py:12-14" in source_text

    dependency = make_finding(
        "00000000-0000-0000-0000-000000000162",
        origin="dependency",
        validation_status="validated",
        package_name="sample-package",
        severity="critical",
        confidence="medium",
    )
    screen.display_finding(dependency, ASSESSMENT_ID)
    dependency_text = screen.details_view.toPlainText()
    assert "Package: sample-package" in dependency_text
    assert "Installed version: 1.0" in dependency_text
    assert "Fixed version: 1.1" in dependency_text
    assert "Advisory / CVE ID: CVE-2026-1234" in dependency_text
    assert "has not been runtime-validated" in dependency_text
    assert "Runtime validation state: Validated" not in dependency_text
    assert "Severity: critical" in dependency_text
    assert "Confidence: medium" in dependency_text


@pytest.mark.parametrize(
    ("validation_status", "expected_label"),
    (
        ("suspected", "Suspected"),
        ("validated", "Validated"),
        ("rejected", "Rejected"),
        ("inconclusive", "Inconclusive"),
        ("not_assessed", "Not assessed"),
    ),
)
def test_runtime_details_display_each_stored_validation_state(
    qtbot, validation_status, expected_label
):
    screen = FindingDetailsScreen()
    qtbot.addWidget(screen)
    screen.display_finding(
        make_finding(
            "00000000-0000-0000-0000-000000000163",
            origin="runtime",
            validation_status=validation_status,
            file_path="https://app.example.test/account",
        ),
        ASSESSMENT_ID,
    )

    text = screen.details_view.toPlainText()
    assert f"Stored finding/validation status: {validation_status}" in text
    assert f"Runtime validation state: {expected_label}" in text
    assert "Severity: medium" in text
    assert "Confidence: medium" in text
    assert "exploitable" not in text.casefold()


def test_runtime_evidence_is_provenance_preserving_and_redacted(qtbot):
    screen = FindingDetailsScreen()
    qtbot.addWidget(screen)
    metadata = {
        "category": "insecure_transport",
        "affected_endpoint": "https://user:password@app.example.test/account",
        "validation_evidence": {
            "validator_name": "ControlledValidator",
            "outcome": "validated",
            "confidence_level": "high",
            "rationale": "Differential response recorded.",
            "transactions": [
                {
                    "transaction_id": "00000000-0000-0000-0000-000000000164",
                    "probe_type": "baseline",
                    "method": "GET",
                    "url": "https://user:password@app.example.test/account",
                    "parameter_probed": "query",
                    "payload_applied": "token=top-secret-value",
                    "response_status": 200,
                    "response_time_ms": 14.5,
                    "response_size_bytes": 64,
                    "response_body_snippet": "Authorization: Bearer abcdefghijklmnop",
                    "timestamp": "2026-11-23T00:00:00Z",
                }
            ],
            "mitigating_factors": [],
            "started_at": "2026-11-23T00:00:00Z",
            "completed_at": "2026-11-23T00:00:01Z",
        },
        "validation_history": [
            {
                "validator_name": "ControlledValidator",
                "outcome": "validated",
                "confidence_level": "high",
                "timestamp": "2026-11-23T00:00:01Z",
                "rationale": "Differential response recorded.",
            }
        ],
    }
    screen.display_finding(
        make_finding(
            "00000000-0000-0000-0000-000000000165",
            origin="runtime",
            validation_status="validated",
            runtime_metadata=metadata,
        ),
        ASSESSMENT_ID,
    )

    text = screen.details_view.toPlainText()
    assert "Runtime category: insecure_transport" in text
    assert "Runtime endpoint: https://app.example.test/account" in text
    assert "ControlledValidator" in text
    assert '"outcome": "validated"' in text
    assert '"response_status": 200' in text
    assert "Validation history" in text
    assert "top-secret-value" not in text
    assert "abcdefghijklmnop" not in text
    assert "user:password@" not in text
    assert "[REDACTED]" in text


def test_finding_details_report_absent_optional_data_without_fabrication(qtbot):
    screen = FindingDetailsScreen()
    qtbot.addWidget(screen)
    screen.display_finding(
        make_finding(
            "00000000-0000-0000-0000-000000000166",
            origin="source",
            confidence=None,
            file_path=None,
            runtime_metadata=None,
        ),
        ASSESSMENT_ID,
    )

    text = screen.details_view.toPlainText()
    assert "Confidence: Not provided in this record" in text
    assert "File / affected location: Not provided in this record" in text
    assert "Not available in this finding record." in text
    assert "the desktop does not read source files" in text
    assert "Remediation guidance\nNot available in the canonical finding record." in text
    assert "Correlation records are separate" in text


def test_finding_details_rejects_missing_malformed_and_cross_assessment_context(qtbot):
    screen = FindingDetailsScreen()
    qtbot.addWidget(screen)

    screen.display_finding(None, ASSESSMENT_ID)
    assert "no finding record was selected" in screen.status_label.text()
    assert screen.details_view.toPlainText() == ""

    screen.display_finding(
        make_finding("not-a-uuid"),
        ASSESSMENT_ID,
    )
    assert "malformed identifiers" in screen.status_label.text()
    assert screen.details_view.toPlainText() == ""

    screen.display_finding(object(), ASSESSMENT_ID)
    assert "context is malformed" in screen.status_label.text()
    assert screen.details_view.toPlainText() == ""

    other_assessment = "00000000-0000-0000-0000-000000000102"
    screen.display_finding(
        make_finding(
            "00000000-0000-0000-0000-000000000167",
            assessment_id=other_assessment,
        ),
        ASSESSMENT_ID,
    )
    assert "does not belong to the current assessment" in screen.status_label.text()
    assert screen.details_view.toPlainText() == ""

    malformed = make_finding(
        "00000000-0000-0000-0000-000000000168",
        runtime_metadata="malformed",  # type: ignore[arg-type]
    )
    screen.display_finding(malformed, ASSESSMENT_ID)
    assert "Not available as a structured object" in screen.details_view.toPlainText()

    unknown_origin = make_finding(
        "00000000-0000-0000-0000-000000000169",
        origin="unknown",
        validation_status="validated",
    )
    screen.display_finding(unknown_origin, ASSESSMENT_ID)
    assert "not applicable or unavailable for this finding origin" in (
        screen.details_view.toPlainText().casefold()
    )


def test_correlations_load_zero_and_persisted_records(qtbot):
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        if request.url.path == f"/api/assessments/{ASSESSMENT_ID}/correlations":
            return httpx.Response(200, json=[])
        if request.url.path == f"/api/assessments/{ASSESSMENT_ID}/findings":
            return httpx.Response(200, json=[])
        if request.url.path == "/api/assessments":
            return httpx.Response(200, json=[
                {
                    "assessment_id": ASSESSMENT_ID,
                    "source_path": r"C:\project",
                    "target_url": None,
                    "authorization_confirmed": False,
                    "status": "pending",
                    "created_at": "2026-11-23T00:00:00Z",
                }
            ])
        return httpx.Response(404)

    window = VigilMainWindow(make_client(handler))
    qtbot.addWidget(window)
    window.navigate("Correlations")
    window.correlations_screen.load_assessment(ASSESSMENT_ID)
    qtbot.waitUntil(
        lambda: "No correlation records" in window.correlations_screen.status_label.text(),
        timeout=2000,
    )
    assert window.correlations_screen.table.rowCount() == 0
    assert "not a claim that no relationship exists" in (
        window.correlations_screen.status_label.text()
    )
    assert window.correlations_screen.count_label.text() == (
        "Persisted correlations: 0"
    )

    screen = CorrelationsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID
    screen.correlations_loaded(
        ASSESSMENT_ID,
        [make_correlation()],
        [
            make_finding(
                "00000000-0000-0000-0000-000000000151",
                origin="source",
                title="Source route finding",
            ),
            make_finding(
                "00000000-0000-0000-0000-000000000152",
                origin="runtime",
                title="Runtime endpoint finding",
            ),
        ],
    )
    assert screen.table.rowCount() == 1
    assert "Source route finding" in screen.table.item(0, 1).text()
    assert "Runtime endpoint finding" in screen.table.item(0, 2).text()


@pytest.mark.parametrize(
    ("confidence", "provenance", "confidence_text", "provenance_text"),
    (
        ("medium", "current", "Medium", "Current"),
        ("high", "stale", "High", "Stale"),
        ("unknown", "unknown", "Unknown confidence", "Unknown"),
    ),
)
def test_correlation_confidence_and_provenance_are_explicit(
    qtbot, confidence, provenance, confidence_text, provenance_text
):
    screen = CorrelationsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID
    screen.correlations_loaded(
        ASSESSMENT_ID,
        [make_correlation(confidence=confidence, provenance_status=provenance)],
        [],
    )
    screen.table.setCurrentCell(0, 0)
    text = screen.detail_label.text()
    assert confidence_text in text
    assert provenance_text in text
    assert "Unresolved source finding ID" in text
    assert "Unresolved runtime finding ID" in text
    assert "does not establish root-cause causality or exploitability" in text
    assert "Source route finding" not in text


def test_correlation_resolves_findings_and_navigates_to_details(qtbot):
    opened = []
    screen = CorrelationsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.on_open_finding = opened.append
    source = make_finding(
        "00000000-0000-0000-0000-000000000151",
        origin="source",
        title="Source route finding",
    )
    runtime = make_finding(
        "00000000-0000-0000-0000-000000000152",
        origin="runtime",
        title="Runtime endpoint finding",
    )
    screen.current_assessment_id = ASSESSMENT_ID
    screen.correlations_loaded(
        ASSESSMENT_ID,
        [make_correlation()],
        [source, runtime],
    )
    screen.table.setCurrentCell(0, 0)
    assert screen.open_source_button.isEnabled()
    assert screen.open_runtime_button.isEnabled()
    screen.open_source_button.click()
    screen.open_runtime_button.click()
    assert opened == [source, runtime]


def test_correlations_assessment_isolation_and_error_states(qtbot):
    screen = CorrelationsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID

    screen.correlations_loaded(
        "00000000-0000-0000-0000-000000000102",
        [make_correlation(assessment_id="00000000-0000-0000-0000-000000000102")],
        [],
    )
    assert screen.table.rowCount() == 0

    cases = (
        (BackendAuthenticationError("rejected"), "Authentication failed"),
        (BackendHTTPError(404, "not found"), "HTTP 404"),
        (BackendHTTPError(503, "database unavailable"), "HTTP 503"),
        (BackendUnavailableError("offline"), "Backend unavailable"),
        (BackendHTTPError(500, "token=do-not-display"), "HTTP 500"),
        (BackendConfigurationError("missing key"), "configuration"),
    )
    for error, expected in cases:
        screen.correlations_failed(ASSESSMENT_ID, error)
        assert expected.casefold() in screen.status_label.text().casefold()
        assert "do-not-display" not in screen.status_label.text()
        assert screen.count_label.text() == "Persisted correlations: unavailable"


def test_correlations_navigation_back_to_findings_monitor_and_overview(qtbot):
    window = VigilMainWindow(make_client(
        lambda request: httpx.Response(
            404,
            json={"detail": "Not found"},
        )
    ))
    qtbot.addWidget(window)
    window.current_assessment_id = ASSESSMENT_ID
    window.navigate("Correlations")
    window.correlations_screen.findings_button.click()
    assert window.pages.currentWidget() is window.findings_screen
    window.navigate("Correlations")
    window.current_assessment_id = None
    window.correlations_screen.monitor_button.click()
    assert window.pages.currentWidget() is window.monitor_screen
    window.correlations_screen.overview_button.click()
    assert window.pages.currentWidget() is window.overview
    def workers_finished():
        workers = (
            window.connection_worker,
            window.overview.worker,
            window.monitor_screen.worker,
            window.monitor_screen.execution_worker,
            window.findings_screen.assessment_worker,
            window.findings_screen.findings_worker,
            window.correlations_screen.assessment_worker,
            window.correlations_screen.correlations_worker,
        )
        return all(worker is None or not worker.isRunning() for worker in workers)

    qtbot.waitUntil(
        workers_finished,
        timeout=2000,
    )
    qtbot.wait(250)


def test_reports_empty_history_and_assessment_selection(qtbot):
    screen = ReportsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID
    screen.history_loaded(ASSESSMENT_ID, [])
    assert "No report history is persisted" in screen.status_label.text()
    assert screen.count_label.text() == "Persisted report versions: 0"
    assert screen.table.rowCount() == 0

    screen.current_assessment_id = "00000000-0000-0000-0000-000000000102"
    screen.history_loaded(
        "00000000-0000-0000-0000-000000000102",
        [make_report(assessment_id="00000000-0000-0000-0000-000000000102")],
    )
    assert screen.table.rowCount() == 1


def test_reports_history_latest_historical_and_safe_details(qtbot):
    screen = ReportsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID
    older = make_report(report_id="00000000-0000-0000-0000-000000000182")
    latest = make_report(
        report_id="00000000-0000-0000-0000-000000000183",
        verdict="at_risk",
    )
    screen.history_loaded(ASSESSMENT_ID, [latest, older])
    assert screen.table.rowCount() == 2
    assert "At Risk" in screen.table.item(0, 3).text()
    assert "Inconclusive" in screen.table.item(1, 3).text()
    assert screen.retrieve_latest_button.isEnabled()

    screen.report_detail_loaded(
        ASSESSMENT_ID,
        latest.report_id,
        latest,
    )
    text = screen.details.toPlainText()
    assert "Verdict: At Risk" in text
    assert "Snapshot consistency: best_effort_non_transactional" in text
    assert "This snapshot does not update automatically" not in text
    assert "No issues found in tested scope is not a claim" in text
    assert "<script>" not in text
    assert "&lt;script&gt;" in text


def test_reports_navigation_refreshes_history_after_execution(qtbot, monkeypatch):
    window = VigilMainWindow(
        make_client(lambda _request: httpx.Response(404))
    )
    qtbot.addWidget(window)
    window.current_assessment_id = ASSESSMENT_ID
    screen = window.reports_screen
    screen.current_assessment_id = ASSESSMENT_ID
    screen.loaded_assessment_id = ASSESSMENT_ID
    report = make_report()
    monkeypatch.setattr(
        window.client,
        "list_reports",
        lambda assessment_id, limit=50: [report],
    )

    window.navigate("Reports")

    qtbot.waitUntil(lambda: screen.table.rowCount() == 1, timeout=2000)
    assert screen.history[0].report_id == report.report_id
    assert "Loaded persisted report snapshots" in screen.status_label.text()


def test_execution_completion_refreshes_report_assessments_and_selected_history(
    qtbot,
):
    completed_id = "00000000-0000-0000-0000-000000000199"
    history_requests = []
    assessment = AssessmentSummary(
        assessment_id=completed_id,
        source_path=r"C:\authorized\project",
        target_url="http://localhost:8501/",
        authorization_confirmed=True,
        status="partial",
        created_at="2026-11-23T00:00:00Z",
        local_target_authorized=True,
    )

    class Client:
        def list_assessments(self):
            return [assessment]

        def list_reports(self, assessment_id, limit=50):
            history_requests.append(assessment_id)
            return []

    screen = ReportsScreen(Client())
    qtbot.addWidget(screen)

    screen.assessment_execution_completed(completed_id)

    qtbot.waitUntil(
        lambda: screen.assessment_worker is None
        and screen.history_worker is None
        and screen.loaded_assessment_id == completed_id,
        timeout=2000,
    )
    assert screen.current_assessment_id == completed_id
    assert screen.assessment_filter.findData(completed_id) >= 0
    assert history_requests == [completed_id]
    assert screen.count_label.text() == "Persisted report versions: 0"


def test_latest_report_404_explains_that_no_report_is_persisted_yet(qtbot):
    screen = ReportsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID

    screen.report_detail_failed(
        ASSESSMENT_ID,
        "latest",
        BackendHTTPError(404, "No report"),
    )

    assert "No report has been persisted" in screen.status_label.text()
    assert "refresh report history" in screen.status_label.text()


def test_reports_switch_assessment_clears_old_details(qtbot):
    screen = ReportsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID
    report = make_report()
    screen.history_loaded(ASSESSMENT_ID, [report])
    screen.report_detail_loaded(ASSESSMENT_ID, report.report_id, report)
    assert screen.details.toPlainText()

    screen.current_assessment_id = "00000000-0000-0000-0000-000000000102"
    screen.history_loaded(
        "00000000-0000-0000-0000-000000000102",
        [make_report(assessment_id="00000000-0000-0000-0000-000000000102")],
    )
    assert screen.details.toPlainText() == ""


def test_reports_error_states_and_failed_export_do_not_claim_success(qtbot):
    screen = ReportsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen.current_assessment_id = ASSESSMENT_ID

    for error, expected in (
        (BackendAuthenticationError("rejected"), "Authentication failed"),
        (BackendHTTPError(404, "not found"), "HTTP 404"),
        (BackendHTTPError(503, "database unavailable"), "HTTP 503"),
        (BackendUnavailableError("offline"), "Backend unavailable"),
        (BackendHTTPError(500, "secret-detail"), "HTTP 500"),
    ):
        screen.history_failed(ASSESSMENT_ID, error)
        assert expected in screen.status_label.text()
        assert "secret-detail" not in screen.status_label.text()
        assert screen.table.rowCount() == 0

    report = make_report()
    screen.history_loaded(ASSESSMENT_ID, [report])
    screen.report_detail_loaded(ASSESSMENT_ID, report.report_id, report)
    screen.export_failed(
        ASSESSMENT_ID,
        report.report_id,
        "json",
        BackendUnavailableError("offline"),
    )
    assert "JSON export failed" in screen.status_label.text()
    assert "Saved" not in screen.status_label.text()


def test_reports_navigation_back_to_monitor_and_overview(qtbot):
    window = VigilMainWindow(make_client(
        lambda request: httpx.Response(404, json={"detail": "Not found"})
    ))
    qtbot.addWidget(window)
    window.current_assessment_id = ASSESSMENT_ID
    window.navigate("Reports")
    window.reports_screen.monitor_button.click()
    assert window.pages.currentWidget() is window.monitor_screen
    window.navigate("Reports")
    window.reports_screen.overview_button.click()
    assert window.pages.currentWidget() is window.overview


def test_settings_displays_read_only_configuration_and_masks_secrets(
    qtbot,
    monkeypatch,
):
    monkeypatch.setenv(
        "VIGIL_BACKEND_URL",
        "https://user:password@example.test:8443/api?token=do-not-display",
    )
    monkeypatch.setenv(
        "VIGIL_API_KEY",
        "test-api-key-secret-value-at-least-32-characters",
    )
    client = VigilAPIClient(
        "https://user:password@example.test:8443/api?token=do-not-display",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(lambda _request: httpx.Response(404)),
    )
    screen = SettingsScreen(client)
    qtbot.addWidget(screen)
    screen._refresh_generation = 1
    screen.refresh_button.setEnabled(True)

    assert "Backend URL: https://example.test:8443/api" in (
        screen.backend_url_label.text()
    )
    assert "password" not in screen.backend_url_label.text()
    assert "do-not-display" not in screen.backend_url_label.text()
    assert "value masked" in screen.auth_label.text()
    assert "test-api-key-secret-value" not in screen.diagnostic_text()
    assert "VIGIL_MONGODB_URI" in screen.external_config.toPlainText()


def test_settings_missing_api_key_and_invalid_url_states(qtbot, monkeypatch):
    monkeypatch.delenv("VIGIL_API_KEY", raising=False)
    monkeypatch.delenv("VIGIL_DESKTOP_API_KEY", raising=False)
    monkeypatch.setenv("VIGIL_BACKEND_URL", "ftp://secret.example.test")
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=None,
        transport=httpx.MockTransport(lambda _request: httpx.Response(404)),
    )
    screen = SettingsScreen(client)
    qtbot.addWidget(screen)
    screen._populate_environment_diagnostics()

    assert "Not configured" in screen.auth_label.text()
    assert "Invalid backend URL" not in screen.backend_url_label.text()

    screen._refresh_finished(
        screen._refresh_generation,
        ConnectionStatus(ConnectionState.CONFIG_ERROR, "Missing API key"),
        None,
    )
    assert "Configuration error" in screen.status_label.text()
    assert "Application version: unavailable" in screen.app_version_label.text()


def test_settings_readiness_states_and_stale_response(qtbot):
    screen = SettingsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen._refresh_generation = 2
    screen._refresh_finished(
        2,
        ConnectionStatus(ConnectionState.READY, "Connected"),
        BackendHealthSummary("healthy", "Vigil", "0.1.0"),
    )
    assert "Ready" in screen.status_label.text()
    assert "Application version: 0.1.0" in screen.app_version_label.text()

    screen._refresh_generation = 3
    screen._refresh_finished(
        2,
        ConnectionStatus(ConnectionState.UNAVAILABLE, "Offline"),
        None,
    )
    assert "Ready" in screen.status_label.text()
    assert "Application version: 0.1.0" in screen.app_version_label.text()


def test_settings_authentication_and_backend_unavailable_states(qtbot):
    screen = SettingsScreen(make_client(lambda _request: httpx.Response(404)))
    qtbot.addWidget(screen)
    screen._refresh_generation = 1

    screen._refresh_finished(
        1,
        ConnectionStatus(ConnectionState.AUTH_ERROR, "Rejected"),
        BackendHealthSummary("healthy", "Vigil", "0.1.0"),
    )
    assert "Authentication failed" in screen.status_label.text()

    screen._refresh_generation = 2
    screen._refresh_finished(
        2,
        ConnectionStatus(ConnectionState.UNAVAILABLE, "Offline"),
        None,
    )
    assert "Unavailable" in screen.status_label.text()
    assert "Application version: unavailable" in screen.app_version_label.text()


def test_rejected_plan_disables_monitor(qtbot):
    assessment = AssessmentSummary(
        assessment_id="00000000-0000-0000-0000-000000000011",
        source_path=r"C:\authorized\project",
        target_url="https://example.test",
        authorization_confirmed=False,
        status="pending",
        created_at="2026-11-23T00:00:00Z",
    )
    plan = PlanSummary(
        plan_id="00000000-0000-0000-0000-000000000012",
        assessment_id=assessment.assessment_id,
        target_url="https://example.test",
        allowed_origin="https://example.test",
        allowed_host="example.test",
        allowed_port=443,
        excluded_paths=(),
        allowed_categories=(),
        status="rejected",
        max_requests_per_second=5,
        max_crawl_depth=3,
        authorization_confirmed=False,
    )
    screen = NewAssessmentScreen(
        make_client(lambda request: httpx.Response(404)),
    )
    qtbot.addWidget(screen)

    screen.creation_succeeded(assessment, plan)

    assert "disabled" in screen.result_label.text()
    assert not screen.monitor_button.isVisible()
