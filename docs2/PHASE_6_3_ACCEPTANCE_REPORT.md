# Vigil Phase 6.3 Acceptance Report

## Summary

The desktop Assessment Monitor now loads the selected assessment and its plan
through the authenticated backend API. Assessment creation stores the returned
IDs and refreshes Overview without navigating away. The user must explicitly
choose **Open Assessment Monitor** to navigate.

The monitor presents only data returned by the backend. Its current assessment
API exposes `assessment_id`, `source_path`, `target_url`,
`authorization_confirmed`, `status` and `created_at`; it does not expose a
last-update timestamp, execution progress, persisted events or operational
errors. The plan API supplies plan status, authorization and scope. No polling
is used because there is no execution progress/event stream to poll.

## Requirement classification

| Requirement | Status | Evidence / limitation |
|---|---|---|
| Phase 6.2 creation result does not navigate automatically | PASS | Desktop regression test confirms page remains New Assessment after creation. |
| Overview refreshes after creation | PASS | Desktop regression test confirms a new Overview refresh worker is started. |
| Explicit Monitor action passes the real assessment UUID | PASS | Navigation regression and live API integration use the actual backend ID. |
| Monitor retrieves assessment and plan over authenticated HTTP | PASS | API client test and controlled live API retrieval. |
| Display actual status, target/source, creation time, plan status and plan scope | PASS | Mocked UI test and controlled live API retrieval. |
| Return to Overview | PASS | Desktop navigation test. |
| Not-found, authentication, unavailable and server errors are distinct | PASS | Focused desktop tests; API client retains HTTP status/error classes. |
| No fabricated progress, timestamps, events or execution state | PASS | UI tests assert backend status and explicit unavailable labels. |
| Last-update timestamp, workflow progress, concurrent tracks and event console | PARTIAL | Required fields/events are not exposed by the current backend API. |
| Runtime assessment execution from Monitor | NOT IMPLEMENTED | No assessment execution-orchestration API is exposed; READY means plan validation, not that testing ran. |
| Polling and terminal-state polling behavior | NOT IMPLEMENTED | Manual refresh only; no poll is justified without a live workflow state/event API. |
| Finding summaries and operational error history | NOT IMPLEMENTED | No corresponding Monitor API response was found. |

## Validation

Desktop suite:

```powershell
.\.venv\Scripts\python.exe -m pytest desktop\tests -v
```

Result: **22 passed, 0 failed, 0 skipped**.

Backend regression suite:

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

Result: **687 passed, 0 failed, 0 skipped, 1 warning**.

Controlled live API integration used a temporary local API key, an isolated
backend configured with `VIGIL_MONGODB_DATABASE=vigil_test_db`, and a unique
assessment. The desktop API client called:

```text
POST /api/assessments
POST /api/assessments/{returned assessment_id}/plan
GET  /api/assessments/{returned assessment_id}
GET  /api/assessments/{returned assessment_id}/plan
```

The Monitor retrieval returned assessment status `pending` and plan status
`ready` for the newly created record. Existing records were not modified or
deleted; `vigil_db` was not used. The runtime process used port 8877 and was
stopped after the integration check.

Desktop launch smoke:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
$env:VIGIL_BACKEND_URL = "http://127.0.0.1:8877"
$env:VIGIL_API_KEY = "<temporary local test key>"
.\.venv\Scripts\python.exe -m desktop
```

Result: application process remained alive for the 5-second smoke interval
with the local backend available.

## Changed files

- `desktop/api_client.py`
- `desktop/main_window.py`
- `desktop/tests/test_api_client.py`
- `desktop/tests/test_main_window.py`
- `README.md`
- `docs2/requirements_traceability_matrix.md`
- `docs2/PHASE_6_3_ACCEPTANCE_REPORT.md`
