import httpx
import pytest

from desktop.api_client import (
    BackendAuthenticationError,
    BackendConfigurationError,
    BackendHTTPError,
    BackendUnavailableError,
    ConnectionState,
    ExecutionSummary,
    VigilAPIClient,
    configured_api_key,
    validate_backend_url,
)


VALID_KEY = "test-api-key-at-least-32-characters-long"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    ],
)
def test_loopback_http_backend_url_is_allowed(url):
    assert validate_backend_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com:8000",
        "http://192.168.1.20:8000",
        "ftp://127.0.0.1:8000",
        "https://user:password@example.com",
        "https://example.com?token=secret",
        "https://example.com#fragment",
        "not-a-url",
    ],
)
def test_untrusted_backend_url_is_rejected(url):
    with pytest.raises(BackendConfigurationError):
        validate_backend_url(url)


def test_https_backend_url_is_accepted():
    assert validate_backend_url("https://example.com") == (
        "https://example.com"
    )


def test_missing_api_key_is_rejected_without_request():
    transport = httpx.MockTransport(
        lambda request: pytest.fail("An HTTP request was attempted.")
    )
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=None,
        transport=transport,
    )

    status = client.check_connection()

    assert status.state == ConnectionState.CONFIG_ERROR
    assert "VIGIL_API_KEY" in status.detail


def test_short_api_key_is_rejected_without_request():
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key="short",
        transport=httpx.MockTransport(
            lambda request: pytest.fail("An HTTP request was attempted.")
        ),
    )

    status = client.check_connection()

    assert status.state == ConnectionState.CONFIG_ERROR
    assert "at least 32 characters" in status.detail


def test_desktop_key_prefers_vigil_api_key_over_fallback(monkeypatch):
    primary_key = "p" * 32
    fallback_key = "f" * 32
    monkeypatch.setenv("VIGIL_API_KEY", primary_key)
    monkeypatch.setenv("VIGIL_DESKTOP_API_KEY", fallback_key)

    assert configured_api_key() == primary_key


def test_desktop_key_falls_back_to_desktop_variable(monkeypatch):
    fallback_key = "f" * 32
    monkeypatch.delenv("VIGIL_API_KEY", raising=False)
    monkeypatch.setenv("VIGIL_DESKTOP_API_KEY", fallback_key)

    assert configured_api_key() == fallback_key


def test_desktop_does_not_load_dotenv_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VIGIL_API_KEY", raising=False)
    monkeypatch.delenv("VIGIL_DESKTOP_API_KEY", raising=False)
    (tmp_path / ".env").write_text(
        f"VIGIL_API_KEY={'k' * 32}\n", encoding="utf-8"
    )

    assert configured_api_key() is None


def test_bearer_header_is_sent(monkeypatch):
    seen = {}

    def handler(request):
        seen["authorization"] = request.headers.get("authorization")
        return httpx.Response(200, json=[])

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    assert client.list_assessments() == []
    assert seen["authorization"] == f"Bearer {VALID_KEY}"


def test_invalid_key_maps_to_authentication_error():
    def handler(request):
        return httpx.Response(401, json={"detail": "Invalid or missing API key."})

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(BackendAuthenticationError):
        client.list_assessments()


def test_timeout_maps_to_backend_unavailable():
    def handler(request):
        raise httpx.TimeoutException("timed out")

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        timeout_seconds=0.1,
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(BackendUnavailableError):
        client.list_assessments()


def test_connection_ready_only_after_health_ready_and_authenticated_list():
    calls = []

    def handler(request):
        calls.append(request.url.path)
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "healthy"})
        if request.url.path == "/ready":
            return httpx.Response(200, json={"status": "ready"})
        if request.url.path == "/api/assessments":
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})
        return httpx.Response(404)

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    status = client.check_connection()

    assert status.state == ConnectionState.READY
    assert calls == ["/health", "/ready", "/api/assessments"]


def test_connection_reachable_but_not_ready():
    def handler(request):
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "healthy"})
        return httpx.Response(503, json={"detail": "Database unavailable"})

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    status = client.check_connection()

    assert status.state == ConnectionState.REACHABLE_NOT_READY


def test_generate_plan_uses_authenticated_api_and_returns_scope():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, request.headers.get("authorization")))
        return httpx.Response(
            201,
            json={
                "plan_id": "00000000-0000-0000-0000-000000000002",
                "assessment_id": "00000000-0000-0000-0000-000000000001",
                "target_url": "https://app.example.test",
                "allowed_origin": "https://app.example.test",
                "allowed_host": "app.example.test",
                "allowed_port": 443,
                "excluded_paths": ["/logout"],
                "allowed_categories": ["reconnaissance"],
                "status": "ready",
                "max_requests_per_second": 5,
                "max_crawl_depth": 3,
                "authorization_confirmed": True,
            },
        )

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    plan = client.generate_plan("00000000-0000-0000-0000-000000000001")

    assert plan.status == "ready"
    assert plan.allowed_origin == "https://app.example.test"
    assert plan.authorization_confirmed is True
    assert calls[0][0:2] == (
        "POST",
        "/api/assessments/00000000-0000-0000-0000-000000000001/plan",
    )
    assert calls[0][2] == f"Bearer {VALID_KEY}"


def test_get_plan_maps_backend_rejection_status():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "plan_id": "00000000-0000-0000-0000-000000000002",
                "assessment_id": "00000000-0000-0000-0000-000000000001",
                "target_url": "https://app.example.test",
                "allowed_origin": "https://app.example.test",
                "allowed_host": "app.example.test",
                "allowed_port": 443,
                "excluded_paths": [],
                "allowed_categories": [],
                "status": "rejected",
                "max_requests_per_second": 5,
                "max_crawl_depth": 3,
                "authorization_confirmed": False,
            },
        )

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    plan = client.get_plan("00000000-0000-0000-0000-000000000001")

    assert plan.status == "rejected"
    assert plan.authorization_confirmed is False


def test_get_assessment_fetches_authenticated_current_record():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, request.headers.get("authorization")))
        return httpx.Response(
            200,
            json={
                "assessment_id": "00000000-0000-0000-0000-000000000001",
                "source_path": r"C:\authorized\project",
                "target_url": "https://app.example.test",
                "authorization_confirmed": True,
                "status": "running",
                "created_at": "2026-11-23T00:00:00Z",
            },
        )

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    assessment = client.get_assessment("00000000-0000-0000-0000-000000000001")

    assert assessment.status == "running"
    assert assessment.created_at == "2026-11-23T00:00:00Z"
    assert calls == [
        (
            "GET",
            "/api/assessments/00000000-0000-0000-0000-000000000001",
            f"Bearer {VALID_KEY}",
        )
    ]


def test_list_findings_fetches_assessment_scoped_authenticated_records():
    assessment_id = "00000000-0000-0000-0000-000000000001"
    finding_id = "00000000-0000-0000-0000-000000000011"
    calls = []

    def handler(request):
        calls.append(
            (request.method, request.url.path, request.headers.get("authorization"))
        )
        return httpx.Response(
            200,
            json=[
                {
                    "finding_id": finding_id,
                    "assessment_id": assessment_id,
                    "tool": "pip-audit",
                    "rule_id": "CVE-2026-1234",
                    "title": "Vulnerable dependency: sample==1.0",
                    "message": "A test advisory.",
                    "severity": "high",
                    "file_path": "requirements.txt",
                    "line_start": None,
                    "line_end": None,
                    "confidence": "medium",
                    "origin": "dependency",
                    "validation_status": "suspected",
                    "package_name": "sample",
                    "installed_version": "1.0",
                    "fixed_version": "1.1",
                    "vulnerability_id": "CVE-2026-1234",
                    "description": "A dependency advisory.",
                    "created_at": "2026-11-23T00:00:00Z",
                }
            ],
        )

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    findings = client.list_findings(assessment_id)

    assert len(findings) == 1
    assert findings[0].finding_id == finding_id
    assert findings[0].assessment_id == assessment_id
    assert findings[0].package_name == "sample"
    assert findings[0].confidence == "medium"
    assert calls == [
        (
            "GET",
            f"/api/assessments/{assessment_id}/findings",
            f"Bearer {VALID_KEY}",
        )
    ]


@pytest.mark.parametrize(
    ("status_code", "exception_type"),
    [
        (401, BackendAuthenticationError),
        (404, BackendHTTPError),
        (503, BackendHTTPError),
        (500, BackendHTTPError),
    ],
)
def test_list_findings_preserves_auth_and_http_error_classes(
    status_code, exception_type
):
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(
                status_code,
                json={"detail": "sensitive-detail-should-not-be-shown"},
            )
        ),
    )

    with pytest.raises(exception_type) as raised:
        client.list_findings("00000000-0000-0000-0000-000000000001")
    if status_code != 401:
        assert raised.value.status_code == status_code


def test_list_findings_rejects_records_for_a_different_assessment():
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(
                200,
                json=[
                    {
                        "finding_id": "00000000-0000-0000-0000-000000000011",
                        "assessment_id": "00000000-0000-0000-0000-000000000002",
                        "title": "Unexpected finding",
                        "message": "Must not cross assessment boundary.",
                    }
                ],
            )
        ),
    )

    with pytest.raises(BackendHTTPError, match="another assessment"):
        client.list_findings("00000000-0000-0000-0000-000000000001")


def test_list_correlations_fetches_persisted_assessment_scoped_views():
    assessment_id = "00000000-0000-0000-0000-000000000001"
    calls = []

    def handler(request):
        calls.append(
            (request.method, request.url.path, request.headers.get("authorization"))
        )
        return httpx.Response(
            200,
            json=[
                {
                    "correlation": {
                        "correlation_id": "00000000-0000-0000-0000-000000000021",
                        "assessment_id": assessment_id,
                        "source_finding_id": "00000000-0000-0000-0000-000000000011",
                        "runtime_finding_id": "00000000-0000-0000-0000-000000000012",
                        "correlation_type": "route_association",
                        "confidence": "medium",
                        "rationale": "The route and runtime observation match; this is not proof of causality.",
                        "evidence": [
                            {
                                "kind": "route_mapping",
                                "source_snapshot_digest": "a" * 64,
                                "framework": "fastapi",
                                "parser_version": "1",
                                "source_path": "app/main.py",
                                "handler_name": "handler",
                                "handler_start_line": 10,
                                "handler_end_line": 12,
                                "method": "GET",
                                "route_template": "/items",
                            }
                        ],
                        "plan_id": "00000000-0000-0000-0000-000000000031",
                        "analysis_report_id": "00000000-0000-0000-0000-000000000032",
                        "reconnaissance_report_id": "00000000-0000-0000-0000-000000000033",
                        "algorithm_id": "vigil.python-route-association",
                        "algorithm_version": "1",
                        "created_at": "2026-11-23T00:00:00Z",
                        "updated_at": "2026-11-23T00:00:01Z",
                    },
                    "provenance_status": "current",
                    "current_plan_id": "00000000-0000-0000-0000-000000000031",
                }
            ],
        )

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    correlations = client.list_correlations(assessment_id)

    assert len(correlations) == 1
    correlation = correlations[0]
    assert correlation.assessment_id == assessment_id
    assert correlation.confidence == "medium"
    assert correlation.provenance_status == "current"
    assert correlation.evidence[0]["kind"] == "route_mapping"
    assert calls == [
        (
            "GET",
            f"/api/assessments/{assessment_id}/correlations",
            f"Bearer {VALID_KEY}",
        )
    ]


@pytest.mark.parametrize(
    ("status_code", "exception_type"),
    [
        (401, BackendAuthenticationError),
        (404, BackendHTTPError),
        (503, BackendHTTPError),
        (500, BackendHTTPError),
    ],
)
def test_list_correlations_preserves_error_classes(status_code, exception_type):
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(
                status_code,
                json={"detail": "sensitive-detail-should-not-be-shown"},
            )
        ),
    )

    with pytest.raises(exception_type) as raised:
        client.list_correlations("00000000-0000-0000-0000-000000000001")
    if status_code != 401:
        assert raised.value.status_code == status_code


def test_list_correlations_rejects_records_for_another_assessment():
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(
                200,
                json=[
                    {
                        "correlation": {
                            "correlation_id": "00000000-0000-0000-0000-000000000021",
                            "assessment_id": "00000000-0000-0000-0000-000000000002",
                            "source_finding_id": "00000000-0000-0000-0000-000000000011",
                            "runtime_finding_id": "00000000-0000-0000-0000-000000000012",
                            "correlation_type": "route_association",
                            "confidence": "medium",
                            "rationale": "Must not cross assessment boundary.",
                            "evidence": [],
                            "created_at": "2026-11-23T00:00:00Z",
                            "updated_at": "2026-11-23T00:00:01Z",
                        },
                        "provenance_status": "unknown",
                    }
                ],
            )
        ),
    )

    with pytest.raises(BackendHTTPError, match="another assessment"):
        client.list_correlations("00000000-0000-0000-0000-000000000001")


def make_report_payload(assessment_id: str, report_id: str) -> dict:
    now = "2026-11-23T00:00:00Z"
    return {
        "report_id": report_id,
        "schema_version": "1.0",
        "assessment_id": assessment_id,
        "generated_at": now,
        "snapshot_started_at": now,
        "snapshot_consistency": "best_effort_non_transactional",
        "verdict": "inconclusive",
        "verdict_rationale": "Coverage is incomplete.",
        "assessment": {
            "assessment_id": assessment_id,
            "status": "pending",
            "created_at": now,
            "target_url": None,
            "authorization_confirmed": False,
        },
        "coverage": [
            {
                "phase": "source_scan",
                "status": "unknown",
                "detail": "Per-run scan completion is not persisted.",
            }
        ],
        "counts": {
            "total_findings": 0,
            "validated": 0,
            "suspected": 0,
            "rejected": 0,
            "inconclusive": 0,
            "other_status": 0,
            "by_severity": {},
        },
        "findings": [],
        "source_records": {},
        "limitations": [
            "The snapshot is best-effort.",
        ],
    }


def test_report_history_latest_historical_and_exports():
    assessment_id = "00000000-0000-0000-0000-000000000001"
    older_id = "00000000-0000-0000-0000-000000000011"
    latest_id = "00000000-0000-0000-0000-000000000012"
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, request.url.params))
        if request.url.path == f"/api/assessments/{assessment_id}/reports":
            return httpx.Response(
                200,
                json=[
                    make_report_payload(assessment_id, latest_id),
                    make_report_payload(assessment_id, older_id),
                ],
            )
        if request.url.path.endswith("/reports/latest"):
            return httpx.Response(
                200,
                json=make_report_payload(assessment_id, latest_id),
            )
        if request.url.path.endswith(f"/reports/{older_id}"):
            return httpx.Response(
                200,
                json=make_report_payload(assessment_id, older_id),
            )
        if request.url.path.endswith("/export.json"):
            return httpx.Response(200, content=b'{"report_id":"safe"}')
        if request.url.path.endswith("/export.html"):
            return httpx.Response(200, content=b"<html><body>Safe report</body></html>")
        return httpx.Response(404)

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )

    history = client.list_reports(assessment_id)
    latest = client.get_latest_report(assessment_id)
    older = client.get_report(assessment_id, older_id)
    json_export = client.export_report_json(assessment_id, older_id)
    html_export = client.export_report_html(assessment_id, older_id)

    assert [report.report_id for report in history] == [latest_id, older_id]
    assert latest.report_id == latest_id
    assert older.report_id == older_id
    assert json_export == b'{"report_id":"safe"}'
    assert html_export == b"<html><body>Safe report</body></html>"
    assert str(calls[0][2]) == "limit=50"


def test_report_history_rejects_foreign_assessment_report():
    assessment_id = "00000000-0000-0000-0000-000000000001"
    payload = make_report_payload(
        "00000000-0000-0000-0000-000000000002",
        "00000000-0000-0000-0000-000000000011",
    )
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json=[payload])
        ),
    )

    with pytest.raises(BackendHTTPError, match="another assessment"):
        client.list_reports(assessment_id)


@pytest.mark.parametrize(
    ("status_code", "exception_type"),
    [
        (401, BackendAuthenticationError),
        (404, BackendHTTPError),
        (503, BackendHTTPError),
        (500, BackendHTTPError),
    ],
)
def test_report_history_and_exports_preserve_error_classes(
    status_code,
    exception_type,
):
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(
                status_code,
                json={"detail": "secret-detail-must-not-be-used"},
            )
        ),
    )

    with pytest.raises(exception_type):
        client.list_reports("00000000-0000-0000-0000-000000000001")


def make_execution_payload(assessment_id: str) -> dict:
    now = "2026-11-23T00:00:00Z"
    return {
        "assessment_id": assessment_id,
        "status": "partial",
        "run_id": "00000000-0000-0000-0000-000000000201",
        "started_at": now,
        "completed_at": now,
        "recovery_count": 1,
        "recovery_decision": "Resumed after interruption.",
        "stages": {
            "source_scan": {
                "status": "completed",
                "started_at": now,
                "completed_at": now,
                "detail": "Completed; 0 findings persisted.",
                "result_id": None,
                "attempts": 1,
                "errors": [],
            },
            "dependency_manifest_scan": {
                "status": "completed",
                "started_at": now,
                "completed_at": now,
                "detail": "Manifest audit completed.",
                "result_id": None,
                "attempts": 1,
                "errors": [],
            },
            "dependency_environment_scan": {
                "status": "failed",
                "started_at": now,
                "completed_at": now,
                "detail": "Project environment could not be inspected.",
                "result_id": None,
                "attempts": 1,
                "errors": ["Project environment could not be inspected."],
            },
            "reconnaissance": {
                "status": "not_assessed",
                "started_at": now,
                "completed_at": now,
                "detail": "No current evidence.",
                "result_id": None,
                "attempts": 1,
                "errors": [],
            },
            "validation": {
                "status": "skipped",
                "started_at": None,
                "completed_at": None,
                "detail": None,
                "result_id": None,
                "attempts": 0,
                "errors": [],
            },
        },
    }


def test_execution_api_methods_use_existing_authenticated_endpoints():
    assessment_id = "00000000-0000-0000-0000-000000000101"
    payload = make_execution_payload(assessment_id)
    calls = []

    def handler(request):
        calls.append(
            (request.method, request.url.path, request.headers.get("authorization"))
        )
        if request.method == "POST":
            assert request.url.path == (
                f"/api/assessments/{assessment_id}/execute"
            )
            assert request.extensions["timeout"]["read"] >= 600
        else:
            assert request.method == "GET"
            assert request.url.path == (
                f"/api/assessments/{assessment_id}/execution"
            )
        return httpx.Response(200, json=payload)

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )
    executed = client.execute_assessment(assessment_id)
    refreshed = client.get_execution(assessment_id)

    assert isinstance(executed, ExecutionSummary)
    assert executed.status == "partial"
    assert executed.stages["source_scan"].status == "completed"
    assert executed.stages["reconnaissance"].status == "not_assessed"
    assert executed.stages["validation"].status == "skipped"
    assert executed.recovery_count == 1
    assert refreshed == executed
    assert [call[0] for call in calls] == ["POST", "GET"]
    assert all(call[2] == f"Bearer {VALID_KEY}" for call in calls)


@pytest.mark.parametrize(
    ("method", "status_code"),
    [("execute_assessment", 409), ("get_execution", 503)],
)
def test_execution_api_methods_preserve_backend_errors(method, status_code):
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(
                status_code, json={"detail": "execution unavailable"}
            )
        ),
    )
    with pytest.raises(BackendHTTPError) as error:
        getattr(client, method)("00000000-0000-0000-0000-000000000101")
    assert error.value.status_code == status_code


def test_execution_parser_rejects_foreign_assessment_state():
    payload = make_execution_payload("00000000-0000-0000-0000-000000000102")
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(200, json=payload)
        ),
    )
    with pytest.raises(BackendHTTPError, match="another assessment"):
        client.get_execution("00000000-0000-0000-0000-000000000101")


def test_get_health_returns_real_application_metadata():
    def handler(request):
        assert request.url.path == "/health"
        assert "authorization" not in request.headers
        return httpx.Response(
            200,
            json={
                "status": "healthy",
                "application": "Vigil",
                "version": "0.1.0",
            },
        )

    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(handler),
    )
    health = client.get_health()
    assert health.status == "healthy"
    assert health.application == "Vigil"
    assert health.version == "0.1.0"


def test_get_readiness_preserves_backend_error():
    client = VigilAPIClient(
        "http://127.0.0.1:8000",
        api_key=VALID_KEY,
        transport=httpx.MockTransport(
            lambda _request: httpx.Response(
                503,
                json={"detail": "MongoDB is unavailable"},
            )
        ),
    )
    with pytest.raises(BackendHTTPError) as raised:
        client.get_readiness()
    assert raised.value.status_code == 503
