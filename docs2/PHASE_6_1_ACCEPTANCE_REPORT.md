# Vigil Phase 6.1 Acceptance Report

## 1. Documents and workspace inspected

Reviewed:

- `docs2/Vigil — Software Requirements Specification (SRS) v0.7.docx`
- `docs2/Vigil — Software Design Description (SDD) v0.7.docx`
- `docs2/Vigil_UI_Design_Document_v1.0.docx`
- `docs2/requirements_traceability_matrix.md`
- `docs2/phase5_3_gap_analysis.md`
- `docs2/PHASE_5_3_ACCEPTANCE_REPORT.md`

Inspection found no existing desktop or frontend implementation. The backend
provides unauthenticated `/health` and `/ready` endpoints and bearer-protected
`/api/assessments` APIs. MongoDB is not exposed to the desktop.

PySide6, pytest-qt and Qt WebEngine binaries were initially absent. PySide6 and
pytest-qt were installed into the existing virtual environment. Qt WebEngine
was not used because the Phase 6.1 shell and approved Overview/New Assessment
foundation do not require rendered web content.

## 2. Implementation

Added:

- `desktop/api_client.py`: HTTP-only API client, bearer auth, missing-key handling,
  timeout handling, structured HTTP errors and health/readiness checks.
- `desktop/main_window.py`: persistent PySide6 shell, sidebar, top bar,
  keyboard-focusable navigation, connection status and eight approved pages.
- `desktop/main.py` and `desktop/__main__.py`: desktop entry points.
- `desktop/requirements.txt`: desktop dependency declarations.
- `desktop/tests/test_api_client.py`: API client and connection-state tests.
- `desktop/tests/test_main_window.py`: shell, navigation, overview and directory
  selection tests.

Overview loads real `/api/assessments` data and does not create sample
assessments or findings. Empty, loading, error and unavailable states are
displayed honestly.

New Assessment is a scaffold with target URL, native directory picker, scope
warning and required authorization confirmation. It calls the existing
`POST /api/assessments` API only after local input validation and authorization
confirmation.

The remaining five detailed screen components are explicit placeholders. They
are not represented as functional.

## 3. Connection behavior

The desktop distinguishes:

- Checking.
- Connected and ready.
- Backend reachable but not ready.
- Backend unavailable.
- Authentication/configuration error.

Readiness requires `/health`, `/ready`, and an authenticated `/api/assessments`
request. It does not claim success unless all applicable responses confirm it.

## 4. Focused desktop test results

Command:

```powershell
.\.venv\Scripts\python.exe -m pytest desktop/tests -v
```

Result: **11 passed, 0 failed, 0 skipped**.

Covered:

- Missing API key.
- Bearer authentication.
- Invalid API key.
- Timeout handling.
- Health/readiness states.
- Eight-page shell navigation.
- Overview empty/error/loading behavior.
- Native directory selection injection.
- Authorization required before assessment creation.

## 5. Known limitations

- The desktop foundation does not start or stop the backend or MongoDB.
- Stop, assessment Monitor, Findings, Finding Details, Correlations, Reports
  and Settings detailed workflows remain unimplemented or scaffolded.
- The desktop does not report per-assessment validated finding totals when
  individual findings APIs are unavailable; it shows unavailable rather than
  inventing a metric.
- No Qt WebEngine report preview is implemented.
- SQLi/XSS live candidate and positive correlation acceptance remain outside
  this milestone.

## 6. Backend regression test

Run:

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
.\.venv\Scripts\python.exe -m pytest backend/tests -v
```

The exact full backend result is **687 passed, 0 failed, 0 skipped, 1 warning
in 8.55 seconds**.

Desktop launch smoke was run in offscreen Qt mode and passed:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -c "from PySide6.QtWidgets import QApplication; from desktop.main_window import VigilMainWindow, SCREEN_NAMES; app=QApplication([]); window=VigilMainWindow(); assert len(SCREEN_NAMES)==8; window.close(); print('desktop_launch_smoke=passed')"
```

A real local backend integration check also passed:

```text
connection=connected_ready
assessments=<live assessment count>
```

The live check returned the existing assessment count without creating sample
assessments or findings. In this run the backend returned 63 existing
assessments. No desktop operation modified MongoDB.

## 7. Completion status

Phase 6.1 is complete for the desktop foundation when the shell launches,
navigation reaches all eight approved screens, backend readiness is visible,
the Overview reads live assessment data, and no fake assessment/finding data is
rendered.
