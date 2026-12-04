# Vigil Phase 6.7 Acceptance Report

## Summary

The Reports screen uses only the existing assessment report API. It lists
assessment-scoped report history, identifies the newest returned history entry,
retrieves latest or historical reports, renders the backend-persisted verdict
and rationale, authoritative counts, coverage, limitations and findings, and
downloads JSON/HTML exports.

Reports are presented as snapshots of persisted data available when generated.
The UI never infers an `At Risk`, `Inconclusive`, or `No issues found in tested
scope` verdict. It does not claim universal safety and labels coverage
limitations exactly from the report.

## Actual backend endpoints

- `POST /api/assessments/{assessment_id}/reports` — generate and persist a report.
- `GET /api/assessments/{assessment_id}/reports?limit=50` — list report history.
- `GET /api/assessments/{assessment_id}/reports/latest` — retrieve latest report.
- `GET /api/assessments/{assessment_id}/reports/{report_id}` — retrieve a historical report.
- `GET /api/assessments/{assessment_id}/reports/{report_id}/export.json` — download JSON.
- `GET /api/assessments/{assessment_id}/reports/{report_id}/export.html` — download escaped HTML.

No report generation button was added to the desktop screen. The UI only
retrieves existing reports or exports selected reports.

## Requirement classification

| Requirement | Status | Evidence / limitation |
|---|---|---|
| Assessment selection and history | PASS | Desktop/API tests and live unique-assessment integration. |
| Latest and historical retrieval | PASS | API methods and UI buttons/tests verified. |
| Report details and verdict rendering | PASS | Persisted verdict/count/coverage/limitations/findings are shown; mocked and live inconclusive snapshots verified. |
| JSON export | PASS | Existing endpoint and live byte response verified. |
| HTML export/open | PASS | Existing endpoint verified live; HTML is saved through a native file dialog and opened through the OS. |
| Loading/empty/error states | PASS | Mocked UI tests cover loading, empty, missing, auth, unavailable and server errors. |
| Assessment isolation and stale-response protection | PASS | API rejects foreign reports; UI ignores stale history/detail results and clears selected details during assessment replacement. |
| No fabricated report verdict/count | PASS | All authoritative fields come from returned report; finding counts are not recalculated in the UI. |
| Snapshot semantics and no Safe claim | PASS | UI describes generated-time snapshot behavior and explicitly rejects universal-safety interpretation. |
| Qt WebEngine HTML preview | NOT IMPLEMENTED | Qt WebEngine is not a declared desktop dependency and HTML is safely exported/opened through the operating system instead. |
| Report generation UI | NOT IMPLEMENTED | Backend POST route exists, but the UI intentionally provides no generate action in this milestone. |

## Changed files

- `desktop/api_client.py`
- `desktop/main_window.py`
- `desktop/tests/test_api_client.py`
- `desktop/tests/test_main_window.py`
- `README.md`
- `docs2/requirements_traceability_matrix.md`
- `docs2/PHASE_6_7_ACCEPTANCE_REPORT.md`

No backend source or backend behavior was changed.

## Validation

Desktop suite:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest desktop\tests -v
```

Result: **67 passed, 0 failed, 0 skipped**.

Backend suite:

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

Result: **687 passed, 0 failed, 0 skipped, 1 warning**. The warning is the
existing Starlette `anyio.abc.BlockingPortal` deprecation.

## Controlled live integration

- Backend and API used MongoDB database `vigil_test_db` only.
- The test key was supplied through `VIGIL_API_KEY`; it was not printed or committed.
- A unique assessment was created:
  `fc1666cf-8a0b-4f18-98d1-3c2d80a17893`.
- A new report was generated through the existing POST route.
- Report ID:
  `db651a61-e527-482b-9e2c-d4f328c1ee24`.
- History returned one report.
- Latest and historical GET endpoints returned the report.
- The actual persisted verdict was `inconclusive`.
- JSON export bytes contained report JSON.
- HTML export bytes contained a self-contained escaped HTML document.
- The Reports screen rendered the real assessment/report IDs and verdict.
- No existing assessments or reports were deleted or modified.
- No database collection was dropped.

Desktop launch smoke:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
$env:VIGIL_BACKEND_URL = "http://127.0.0.1:8000"
$env:VIGIL_API_KEY = "<temporary local test key>"
.\.venv\Scripts\python.exe -m desktop
```

The process launched and remained active during the smoke interval; it was
stopped afterward.

## Limitations

- The HTML report is saved and opened through the operating system. It is not
  previewed inside a Qt WebEngine widget.
- Report generation is available in the backend but is not exposed as a desktop
  generate action in this milestone.
- Source/dependency scan coverage remains unknown in the backend report model
  until per-run scan records are persisted.
- Report fields are snapshot data and may include best-effort `source_records`;
  the UI displays them only in their summarized report form and does not
  recompute counts or verdicts.

## Database confirmation

- Used `vigil_test_db`.
- Did not use or modify `vigil_db`.
- Did not drop collections or databases.
- Did not modify or delete pre-existing records.
