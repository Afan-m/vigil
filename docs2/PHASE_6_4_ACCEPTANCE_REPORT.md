# Vigil Phase 6.4 Acceptance Report

## Summary

The Findings screen retrieves records only through the authenticated,
assessment-scoped `GET /api/assessments/{assessment_id}/findings` API. Users
can select an assessment from the backend assessment list or open Findings from
the Monitor with its real assessment UUID. Search, origin/severity/confidence/
runtime-validation filters, and sorting operate only on the list returned for
that assessment.

The list displays severity separately from confidence. Runtime validation
states are presented for runtime findings. Source and dependency findings are
shown as **Not assessed (source/dependency)** for runtime validation, while
their stored API status remains visible in the selected-finding summary.
Selecting a row passes the actual list record and IDs to the existing Finding
Details scaffold; no per-finding GET route was found.

## Requirement classification

| Requirement | Status | Evidence / limitation |
|---|---|---|
| Select an assessment and retrieve findings by its UUID | PASS | UI/API tests; live integration used a newly created test assessment. |
| Assessment isolation | PASS | API client rejects mismatched assessment IDs; UI ignores stale results for another assessment. |
| Display source, dependency and runtime origins | PASS | Focused Findings UI tests use records from all three origins. |
| Keep severity and confidence separate | PASS | Separate columns and assertions in the desktop suite. |
| Distinguish suspected, validated, rejected, inconclusive and not assessed | PASS | Runtime labels covered by UI tests; source/dependency are not represented as runtime-validated. |
| Display dependency package/advisory fields and available file/endpoint/created timestamp | PASS | List fields are rendered when present; `created_at` is the only timestamp exposed in the response model. |
| Filter/search/sort retrieved findings | PASS | Client-side origin, severity, confidence, runtime-validation and text filters; severity, confidence, title and recorded-time sorting. |
| Empty, unauthorized, not-found, unavailable and server-error states | PASS | Mocked API/UI tests; server-provided error details are not shown. |
| Navigate to Finding Details with the real finding ID | PASS | Uses the selected list record; test verifies no invented GET-by-ID request. |
| Navigate back to Monitor and Overview | PASS | Desktop navigation regression test. |
| Live non-empty findings retrieval | NOT TESTED | The controlled live assessment returned an actual empty list. Non-empty origin/status display is covered with mocked API responses. |
| Full Finding Details evidence/source view | BLOCKED BY BACKEND CAPABILITY | No GET-by-finding endpoint exists; current screen passes list-record context only. |
| Visual grouping by origin, correlation-availability filtering and full category metadata | PARTIAL | The findings response has no correlation-availability field or universal category field; rows identify their origin but are not rendered in separate visual groups. |
| Server-side filtering/pagination | NOT IMPLEMENTED | API returns the full list for one assessment; filters/sorting are local to the retrieved list. |
| First-seen/last-seen or updated timestamps | NOT EXPOSED | The API model exposes `created_at`; repository-only first/last-seen values are not in the response model. |

## Verified backend contract

- `GET /api/assessments` lists assessments for the assessment selector.
- `GET /api/assessments/{assessment_id}/findings` returns all persisted
  findings for one assessment and returns 404 if the assessment does not exist.
- The response model includes finding/assessment IDs, tool/rule, title/message,
  severity, confidence, origin, validation status, source location, dependency
  fields, runtime metadata and `created_at`.
- The repository sorts by `created_at` ascending. The desktop re-sorts the
  retrieved list locally.
- No HTTP GET-by-finding route, all-assessments findings route, pagination or
  server-side finding filters were found.

## Validation

Desktop suite:

```powershell
.\.venv\Scripts\python.exe -m pytest desktop\tests -v
```

Result: **34 passed, 0 failed, 0 skipped**.

Backend regression suite:

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

Result: **687 passed, 0 failed, 0 skipped, 1 warning**.

Controlled live integration:

```powershell
# Backend environment:
$env:VIGIL_MONGODB_URI = "mongodb://localhost:27017"
$env:VIGIL_MONGODB_DATABASE = "vigil_test_db"
$env:VIGIL_API_KEY = "<temporary local test key>"
$env:VIGIL_ALLOW_LOCAL_TARGETS = "true"
# From backend:
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8878
```

Using `VigilAPIClient`, the integration created a unique assessment with a
local source-directory path and no target, then opened `FindingsScreen` with
the returned UUID. The authenticated findings request returned **0** records,
and the screen displayed the real empty state without implying that a scan had
completed. The created record is
`ca2b3818-607c-481f-935f-c6cb7242bcb8`. No pre-existing record was modified or
deleted; `vigil_db` was not used. The backend process was stopped afterward.

Desktop launch smoke:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
$env:VIGIL_BACKEND_URL = "http://127.0.0.1:8000"
$env:VIGIL_API_KEY = "<temporary local test key>"
.\.venv\Scripts\python.exe -m desktop
```

Result: the desktop process stayed alive for the 5-second startup smoke
interval. Backend availability was checked separately by the live integration.

The client-side portion of the live Findings integration used:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
$env:VIGIL_BACKEND_URL = "http://127.0.0.1:8878"
$env:VIGIL_API_KEY = "<temporary local test key>"
@'
import time
from pathlib import Path
from PySide6.QtWidgets import QApplication
from desktop.api_client import VigilAPIClient
from desktop.main_window import FindingsScreen

app = QApplication([])
client = VigilAPIClient()
assessment = client.create_assessment(
    source_path=str(Path(r"C:\Users\syeda\Desktop\vigil2\desktop").resolve()),
    target_url=None,
    authorization_confirmed=False,
)
screen = FindingsScreen(client)
screen.load_assessment(assessment.assessment_id)
deadline = time.monotonic() + 10
while time.monotonic() < deadline:
    app.processEvents()
    if screen.status_label.text().startswith("No findings are recorded"):
        break
    time.sleep(0.02)
assert screen.current_assessment_id == assessment.assessment_id
assert screen.table.rowCount() == 0
assert screen.count_label.text() == (
    "Findings returned: 0; visible after filters: 0."
)
client.close()
'@ | .\.venv\Scripts\python.exe -
```

## Limitations

- A live non-empty findings list was not available in the controlled test; UI
  rendering of source, dependency and runtime findings is verified with mocks.
- No pagination means very large assessments may require more client memory.
- The backend does not expose a single-finding GET route, complete
  category/correlation metadata for all origins, or first/last-seen timestamps.
- The Findings screen does not initiate scanners or modify findings.

## Changed files

- `desktop/api_client.py`
- `desktop/main_window.py`
- `desktop/tests/test_api_client.py`
- `desktop/tests/test_main_window.py`
- `README.md`
- `docs2/requirements_traceability_matrix.md`
- `docs2/PHASE_6_4_ACCEPTANCE_REPORT.md`
