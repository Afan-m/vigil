"""Run the controlled Phase 5.2 API acceptance workflow on loopback and MongoDB."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
import urllib.parse
import uuid

import httpx
from pymongo import AsyncMongoClient


ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ROOT = Path(__file__).resolve().parent
SOURCE_ROOT = FIXTURE_ROOT / "source_fixture"
BACKEND_ROOT = ROOT / "backend"
MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
REDACTION_CANARY = "fixture-redaction-canary-not-secret"


def _free_loopback_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _verify_mongodb() -> None:
    client = AsyncMongoClient(
        MONGODB_URI,
        uuidRepresentation="standard",
        serverSelectionTimeoutMS=2000,
    )
    try:
        await client.admin.command("ping")
        if client.get_database().name != "vigil_test_db":
            raise RuntimeError("MongoDB URI did not select vigil_test_db.")
    finally:
        await client.close()


def _start_server(
    *,
    module: str,
    host_root: Path,
    port: int,
    env: dict[str, str],
) -> subprocess.Popen:
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            module,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--no-access-log",
        ],
        cwd=str(host_root),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
    )


def _stop_process(process: subprocess.Popen | None) -> None:
    if process is None or process.poll() is not None:
        return
    subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"Stop-Process -Id {int(process.pid)} -Force",
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    process.wait(timeout=10)


def _wait_ready(process: subprocess.Popen, url: str, *, api_key: str | None = None) -> None:
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else None
    deadline = time.monotonic() + 60
    last_error = "not started"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("A local acceptance server exited before becoming ready.")
        try:
            response = httpx.get(url, headers=headers, timeout=2)
            if response.status_code == 200:
                return
            last_error = f"HTTP {response.status_code}"
        except httpx.HTTPError as exc:
            last_error = type(exc).__name__
        time.sleep(0.2)
    raise RuntimeError(f"A local acceptance server did not become ready ({last_error}).")


def _api(
    client: httpx.Client,
    method: str,
    path: str,
    *,
    body: dict | None = None,
    expected: tuple[int, ...] = (200,),
) -> httpx.Response:
    response = client.request(method, path, json=body)
    if response.status_code not in expected:
        detail = ""
        try:
            detail = str(response.json().get("detail", ""))[:180]
        except (ValueError, AttributeError):
            pass
        raise RuntimeError(
            f"{method} {path} returned {response.status_code}; {detail}"
        )
    return response


def _create_assessment(
    client: httpx.Client, target_url: str, source_path: str
) -> str:
    response = _api(
        client,
        "POST",
        "/api/assessments",
        body={
            "source_path": source_path,
            "target_url": target_url,
            "authorization_confirmed": True,
        },
        expected=(201,),
    )
    return response.json()["assessment_id"]


def _fixture_stats(client: httpx.Client, fixture_url: str) -> list[dict[str, str]]:
    response = httpx.get(f"{fixture_url}/__test/stats", timeout=5)
    response.raise_for_status()
    return [
        item
        for item in response.json()["requests"]
        if item["path"] != "/__test/stats"
    ]


def _source_hashes() -> dict[str, str]:
    result = {}
    for path in sorted(SOURCE_ROOT.rglob("*")):
        if path.is_file():
            result[str(path.relative_to(SOURCE_ROOT))] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
    return result


def _plan(
    client: httpx.Client,
    assessment_id: str,
    *,
    depth: int,
    rate: int,
    excluded_paths: list[str] | None = None,
) -> dict:
    body = {
        "max_crawl_depth": depth,
        "max_requests_per_second": rate,
    }
    if excluded_paths is not None:
        body["excluded_paths"] = excluded_paths
    _api(
        client,
        "POST",
        f"/api/assessments/{assessment_id}/plan",
        body=body,
        expected=(201,),
    )
    return _api(
        client, "GET", f"/api/assessments/{assessment_id}/plan"
    ).json()


def _request_delta(before: list[dict], after: list[dict]) -> list[dict]:
    if len(after) < len(before) or after[: len(before)] != before:
        raise RuntimeError("Fixture request log changed unexpectedly.")
    return after[len(before) :]


def _main() -> dict:
    asyncio.run(_verify_mongodb())

    env = os.environ.copy()
    existing_key = env.get("VIGIL_API_KEY")
    api_key = existing_key or secrets.token_urlsafe(32)
    env["VIGIL_API_KEY"] = api_key
    env["VIGIL_MONGODB_URI"] = MONGODB_URI
    env["VIGIL_MONGODB_DATABASE"] = "vigil_test_db"
    env["VIGIL_ALLOW_LOCAL_TARGETS"] = "true"
    env["VIGIL_SEMGREP_RULESET"] = "p/python"
    env["VIGIL_PIP_AUDIT_TIMEOUT"] = "120"
    env["PYTHONPATH"] = str(BACKEND_ROOT)

    fixture_env = env.copy()
    fixture_env["PYTHONPATH"] = str(FIXTURE_ROOT)
    fixture_port = _free_loopback_port()
    backend_port = _free_loopback_port()
    fixture_url = f"http://127.0.0.1:{fixture_port}"
    backend_url = f"http://127.0.0.1:{backend_port}"
    fixture_process = None
    backend_process = None
    api_client = None

    try:
        fixture_process = _start_server(
            module="test_app.main:app",
            host_root=FIXTURE_ROOT,
            port=fixture_port,
            env=fixture_env,
        )
        _wait_ready(fixture_process, fixture_url + "/")

        backend_process = _start_server(
            module="app.main:app",
            host_root=BACKEND_ROOT,
            port=backend_port,
            env=env,
        )
        _wait_ready(backend_process, backend_url + "/ready")
        if httpx.get(backend_url + "/health", timeout=5).json().get("status") != "healthy":
            raise RuntimeError("Backend liveness check did not report healthy.")

        api_client = httpx.Client(
            base_url=backend_url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=httpx.Timeout(180),
        )
        unauthenticated = httpx.Client(base_url=backend_url, timeout=10)
        try:
            if unauthenticated.get("/api/assessments").status_code != 401:
                raise RuntimeError("Protected assessment listing accepted missing credentials.")
            if unauthenticated.get(
                "/api/assessments",
                headers={"Authorization": "Bearer invalid-test-credential"},
            ).status_code != 401:
                raise RuntimeError("Protected assessment listing accepted invalid credentials.")
            if unauthenticated.post(
                f"/api/assessments/{uuid.uuid4()}/plan", json={}
            ).status_code != 401:
                raise RuntimeError("Protected plan API accepted missing credentials.")
        finally:
            unauthenticated.close()

        source_path = str(SOURCE_ROOT.resolve())
        unauthorized = api_client.post(
            "/api/assessments",
            json={
                "source_path": source_path,
                "target_url": fixture_url + "/",
                "authorization_confirmed": False,
            },
        )
        if unauthorized.status_code != 400:
            raise RuntimeError("Assessment creation did not enforce explicit authorization.")

        target_url = (
            fixture_url
            + "/?label=%3Cb%3Efixture%3C%2Fb%3E&api_key="
            + REDACTION_CANARY
        )
        main_id = _create_assessment(api_client, target_url, source_path)
        main_plan = _plan(
            api_client,
            main_id,
            depth=2,
            rate=20,
            excluded_paths=["/search"],
        )
        if main_plan["status"] != "ready" or not main_plan["authorization_confirmed"]:
            raise RuntimeError("Main plan was not ready and explicitly authorized.")
        if main_plan["allowed_origin"] != fixture_url:
            raise RuntimeError("Main plan origin differs from the loopback fixture.")

        invalid_overrides = [
            ({"max_depth": 3}, (400,)),
            ({"max_requests": 201}, (400,)),
            ({"max_duration_seconds": 301}, (400,)),
        ]
        for body, expected in invalid_overrides:
            _api(
                api_client,
                "POST",
                f"/api/assessments/{main_id}/reconnaissance",
                body=body,
                expected=expected,
            )

        before_main = _fixture_stats(api_client, fixture_url)
        main_recon = _api(
            api_client,
            "POST",
            f"/api/assessments/{main_id}/reconnaissance",
        ).json()
        main_dispatches = _request_delta(
            before_main, _fixture_stats(api_client, fixture_url)
        )
        if main_recon["completion_status"] != "completed":
            raise RuntimeError("Main reconnaissance did not complete normally.")
        if len(main_dispatches) != main_recon["total_requests_made"]:
            raise RuntimeError("Reconnaissance count differs from actual fixture dispatches.")
        if any(item["method"] != "GET" for item in main_dispatches):
            raise RuntimeError("A fixture request used a method other than GET.")
        if any(item["path"] == "/search" for item in main_dispatches):
            raise RuntimeError("An excluded path was dispatched.")
        if sum(item["path"] == "/probe/1" for item in main_dispatches) != 1:
            raise RuntimeError("Duplicate discovered URLs were not deduplicated.")
        if not any(item["path"] == "/missing-control" for item in main_dispatches):
            raise RuntimeError("The failed-request control route was not dispatched.")
        if not any(item["path"] == "/redirect-in-scope" for item in main_dispatches):
            raise RuntimeError("The in-scope redirect was not dispatched.")
        if not any(item["path"] == "/server-status" for item in main_dispatches):
            raise RuntimeError("The in-scope redirect destination was not requested.")

        hashes_before_scans = _source_hashes()
        source_findings = _api(
            api_client,
            "POST",
            f"/api/assessments/{main_id}/scan/source",
        ).json()
        dependency_findings = _api(
            api_client,
            "POST",
            f"/api/assessments/{main_id}/scan/dependencies",
        ).json()
        hashes_after_scans = _source_hashes()
        if hashes_before_scans != hashes_after_scans:
            raise RuntimeError("Source or dependency scan modified the source fixture.")
        if not any(
            item.get("tool") == "semgrep"
            and str(item.get("file_path", "")).endswith("routes.py")
            for item in source_findings
        ):
            raise RuntimeError("Configured Semgrep rules did not report the source fixture.")
        if not dependency_findings:
            raise RuntimeError("Dependency audit did not return findings.")
        if not any(item.get("package_name") == "urllib3" for item in dependency_findings):
            raise RuntimeError("Dependency audit did not report the pinned urllib3 fixture.")

        vulnerability_report = _api(
            api_client,
            "POST",
            f"/api/assessments/{main_id}/vulnerabilities/analyze",
        ).json()
        candidates = vulnerability_report["candidates"]
        if not candidates:
            raise RuntimeError("Runtime candidate analysis returned no candidates.")
        candidate_categories = sorted({item["category"] for item in candidates})

        findings_before_validation = _api(
            api_client, "GET", f"/api/assessments/{main_id}/findings"
        ).json()
        validation_report = _api(
            api_client,
            "POST",
            f"/api/assessments/{main_id}/exploitation/validate-all",
        ).json()
        outcomes = sorted(
            {item["outcome"] for item in validation_report["evidence_records"].values()}
        )
        findings_after_validation = _api(
            api_client, "GET", f"/api/assessments/{main_id}/findings"
        ).json()
        before_status = {
            item["finding_id"]: (item["origin"], item["validation_status"])
            for item in findings_before_validation
        }
        after_status = {
            item["finding_id"]: (item["origin"], item["validation_status"])
            for item in findings_after_validation
        }
        if before_status != after_status:
            raise RuntimeError("Validation changed canonical finding identities or statuses.")
        if not outcomes or any(outcome != "not_assessed" for outcome in outcomes):
            raise RuntimeError("Unsupported runtime candidates were not preserved as NOT_ASSESSED.")

        correlations_generated = _api(
            api_client,
            "POST",
            f"/api/assessments/{main_id}/correlations/generate",
        ).json()
        correlations = _api(
            api_client, "GET", f"/api/assessments/{main_id}/correlations"
        ).json()

        main_report = _api(
            api_client, "POST", f"/api/assessments/{main_id}/reports", expected=(201,)
        ).json()
        if main_report["verdict"] != "inconclusive":
            raise RuntimeError("Incomplete/unknown scan coverage did not produce an inconclusive verdict.")
        report_text = json.dumps(main_report)
        if REDACTION_CANARY in report_text:
            raise RuntimeError("Consolidated JSON report exposed the query redaction canary.")
        json_export = _api(
            api_client,
            "GET",
            f"/api/assessments/{main_id}/reports/{main_report['report_id']}/export.json",
        ).text
        html_export = _api(
            api_client,
            "GET",
            f"/api/assessments/{main_id}/reports/{main_report['report_id']}/export.html",
        ).text
        if REDACTION_CANARY in json_export or REDACTION_CANARY in html_export:
            raise RuntimeError("Report export exposed the query redaction canary.")
        if "<b>fixture</b>" in html_export or "<script>" in html_export:
            raise RuntimeError("HTML report failed to escape fixture-supplied content.")
        reports_history = _api(
            api_client, "GET", f"/api/assessments/{main_id}/reports"
        ).json()
        latest_report = _api(
            api_client, "GET", f"/api/assessments/{main_id}/reports/latest"
        ).json()
        if not reports_history or latest_report["report_id"] != main_report["report_id"]:
            raise RuntimeError("Report history/latest API did not return the generated report.")

        budget_id = _create_assessment(
            api_client, fixture_url + "/bulk", source_path
        )
        _plan(api_client, budget_id, depth=1, rate=20)
        before_budget = _fixture_stats(api_client, fixture_url)
        budget_recon = _api(
            api_client,
            "POST",
            f"/api/assessments/{budget_id}/reconnaissance",
        ).json()
        budget_dispatches = _request_delta(
            before_budget, _fixture_stats(api_client, fixture_url)
        )
        if (
            budget_recon["total_requests_made"] != 200
            or budget_recon["completion_status"] != "partial"
            or budget_recon["termination_reason"] != "request_budget_exhausted"
            or len(budget_dispatches) != 200
        ):
            raise RuntimeError("The actual request budget did not stop at exactly 200 dispatches.")
        budget_report = _api(
            api_client,
            "POST",
            f"/api/assessments/{budget_id}/reports",
            expected=(201,),
        ).json()
        budget_coverage = {
            item["phase"]: item["status"] for item in budget_report["coverage"]
        }
        if budget_coverage.get("reconnaissance") != "partial":
            raise RuntimeError(
                "A persisted partial reconnaissance run was reported as fully complete."
            )

        deadline_id = _create_assessment(
            api_client, fixture_url + "/slow", source_path
        )
        deadline_plan = _plan(api_client, deadline_id, depth=1, rate=5)
        if deadline_plan["max_requests_per_second"] != 5:
            raise RuntimeError("Deadline plan request rate was not preserved.")
        _api(
            api_client,
            "POST",
            f"/api/assessments/{deadline_id}/reconnaissance",
            body={"rate_limit": 6},
            expected=(400,),
        )
        _api(
            api_client,
            "POST",
            f"/api/assessments/{deadline_id}/reconnaissance",
            body={"max_duration_seconds": 301},
            expected=(400,),
        )
        before_deadline = _fixture_stats(api_client, fixture_url)
        deadline_recon = _api(
            api_client,
            "POST",
            f"/api/assessments/{deadline_id}/reconnaissance",
            body={"max_duration_seconds": 1},
        ).json()
        deadline_dispatches = _request_delta(
            before_deadline, _fixture_stats(api_client, fixture_url)
        )
        if (
            deadline_recon["completion_status"] != "partial"
            or deadline_recon["termination_reason"] != "deadline_exceeded"
            or deadline_recon["total_requests_made"] != 1
            or len(deadline_dispatches) != 1
            or deadline_recon["elapsed_seconds"] > 2.5
        ):
            raise RuntimeError("The local one-second deadline did not stop and count the timed-out request.")

        _stop_process(backend_process)
        backend_process = _start_server(
            module="app.main:app",
            host_root=BACKEND_ROOT,
            port=backend_port,
            env=env,
        )
        _wait_ready(backend_process, backend_url + "/ready")
        if api_client is not None:
            api_client.close()
        api_client = httpx.Client(
            base_url=backend_url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=httpx.Timeout(180),
        )

        _api(api_client, "GET", f"/api/assessments/{main_id}")
        _api(api_client, "GET", f"/api/assessments/{main_id}/plan")
        persisted_findings = _api(
            api_client, "GET", f"/api/assessments/{main_id}/findings"
        ).json()
        persisted_recon = _api(
            api_client, "GET", f"/api/assessments/{main_id}/reconnaissance"
        ).json()
        persisted_vulnerability_report = _api(
            api_client,
            "GET",
            f"/api/assessments/{main_id}/vulnerabilities/report",
        ).json()
        persisted_validation_reports = _api(
            api_client,
            "GET",
            f"/api/assessments/{main_id}/exploitation/reports",
        ).json()
        persisted_correlations = _api(
            api_client, "GET", f"/api/assessments/{main_id}/correlations"
        ).json()
        persisted_reports = _api(
            api_client, "GET", f"/api/assessments/{main_id}/reports"
        ).json()
        persisted_latest = _api(
            api_client, "GET", f"/api/assessments/{main_id}/reports/latest"
        ).json()
        persisted_export_json = _api(
            api_client,
            "GET",
            f"/api/assessments/{main_id}/reports/{main_report['report_id']}/export.json",
        )
        persisted_export_html = _api(
            api_client,
            "GET",
            f"/api/assessments/{main_id}/reports/{main_report['report_id']}/export.html",
        )
        persisted_budget_recon = _api(
            api_client, "GET", f"/api/assessments/{budget_id}/reconnaissance"
        ).json()
        persisted_deadline_recon = _api(
            api_client, "GET", f"/api/assessments/{deadline_id}/reconnaissance"
        ).json()
        persisted_budget_report = _api(
            api_client, "GET", f"/api/assessments/{budget_id}/reports/latest"
        ).json()

        restart_checks = {
            "assessment": _api(
                api_client, "GET", f"/api/assessments/{main_id}"
            ).status_code
            == 200,
            "plan": _api(
                api_client, "GET", f"/api/assessments/{main_id}/plan"
            ).status_code
            == 200,
            "reconnaissance": (
                persisted_recon["report_id"] == main_recon["report_id"]
            ),
            "findings": bool(persisted_findings),
            "vulnerability_report": (
                persisted_vulnerability_report["report_id"]
                == vulnerability_report["report_id"]
            ),
            "validation_reports": bool(persisted_validation_reports),
            "consolidated_latest": (
                persisted_latest["report_id"] == main_report["report_id"]
            ),
            "json_export": persisted_export_json.status_code == 200,
            "html_export": persisted_export_html.status_code == 200,
            "partial_budget_recon": (
                persisted_budget_recon["completion_status"] == "partial"
            ),
            "deadline_recon": (
                persisted_deadline_recon["termination_reason"]
                == "deadline_exceeded"
            ),
            "budget_report_partial_coverage": (
                {
                    item["phase"]: item["status"]
                    for item in persisted_budget_report["coverage"]
                }.get("reconnaissance")
                == "partial"
            ),
        }
        if not all(restart_checks.values()):
            raise RuntimeError(
                "Post-restart artifacts failed: "
                + json.dumps(
                    {
                        key: value
                        for key, value in restart_checks.items()
                        if not value
                    },
                    sort_keys=True,
                )
            )

        return {
            "result": "completed",
            "mongodb_database": "vigil_test_db",
            "mongodb_preflight": "passed",
            "api_key_source": (
                "preconfigured local environment"
                if existing_key
                else "ephemeral test-only key in process environment"
            ),
            "fixture_binding": "127.0.0.1 only",
            "authentication": {
                "missing_credential": "401",
                "invalid_credential": "401",
                "protected_plan_without_credential": "401",
                "authorization_confirmation_required": "400 when false",
            },
            "assessments_created": {
                "main": main_id,
                "request_budget": budget_id,
                "deadline": deadline_id,
            },
            "main_workflow": {
                "recon_requests": main_recon["total_requests_made"],
                "recon_completion": main_recon["completion_status"],
                "excluded_search_dispatched": False,
                "source_findings": len(source_findings),
                "dependency_findings": len(dependency_findings),
                "runtime_candidate_count": len(candidates),
                "runtime_candidate_categories": candidate_categories,
                "validation_outcomes": outcomes,
                "canonical_finding_statuses_preserved": True,
                "correlation_count": len(persisted_correlations),
                "correlation_generator_outcomes": len(
                    correlations_generated["outcomes"]
                ),
                "report_verdict": main_report["verdict"],
                "report_redaction_and_html_escaping": "passed",
            },
            "resource_limits": {
                "request_budget": {
                    "actual_dispatches": len(budget_dispatches),
                    "reported_requests": budget_recon["total_requests_made"],
                    "completion": budget_recon["completion_status"],
                    "termination": budget_recon["termination_reason"],
                    "report_coverage": budget_coverage["reconnaissance"],
                },
                "deadline": {
                    "actual_dispatches": len(deadline_dispatches),
                    "reported_requests": deadline_recon["total_requests_made"],
                    "elapsed_seconds": deadline_recon["elapsed_seconds"],
                    "completion": deadline_recon["completion_status"],
                    "termination": deadline_recon["termination_reason"],
                },
            },
            "source_fixture_unchanged": hashes_before_scans == hashes_after_scans,
            "restart_persistence": {
                "assessment": True,
                "plan": True,
                "findings": len(persisted_findings),
                "reconnaissance": True,
                "vulnerability_report": True,
                "validation_reports": len(persisted_validation_reports),
                "correlations": len(persisted_correlations),
                "consolidated_reports": len(persisted_reports),
                "report_exports": True,
                "partial_budget_and_deadline_reports": True,
            },
        }
    finally:
        if api_client is not None:
            api_client.close()
        _stop_process(backend_process)
        _stop_process(fixture_process)


if __name__ == "__main__":
    print(json.dumps(_main(), indent=2, sort_keys=True))
