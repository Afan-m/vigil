# Vigil Phase 6.9 Acceptance Report

## 1. Baseline inventory

Vigil remains a PySide6 modular-desktop application with a FastAPI backend,
MongoDB persistence and an authenticated HTTP API. Desktop code does not use
MongoDB directly.

The repository contains one authoritative requirements matrix:
`docs2/requirements_traceability_matrix.md`. No duplicate requirements-matrix
file was found.

Implemented:

- Overview live assessment/connection data.
- New Assessment review/create flow with native source-directory selection.
- Assessment Monitor assessment/plan retrieval.
- Assessment-scoped Findings and selected Finding Details.
- Assessment-scoped Correlations retrieval.
- Assessment-scoped Reports history, latest/history retrieval and JSON/HTML export.
- Read-only Settings/configuration diagnostics.

Known limitations:

- Runtime execution orchestration and persisted operational events are not exposed.
- Monitor has no live concurrent workflow tracks or event console.
- Finding Details has no source-content API or dedicated evidence tabs/remediation data.
- Correlations has no graph or unmapped-finding set.
- Reports HTML export is opened externally; no Qt WebEngine preview is embedded.
- Settings has no persistent editable desktop preferences or settings mutation API.
- New source-only assessments can be created, but runtime-plan generation is not applicable.

## 2. Eight-screen implementation status

| Screen | Status | Evidence |
|---|---|---|
| Overview | PASS | Live assessment list/readiness integration; no fabricated counts. |
| New Assessment | PASS | Native directory selection, optional target, explicit target authorization, source-only support and backend-confirmed creation. |
| Assessment Monitor | PARTIAL | Real assessment/plan state, stale-response protection and navigation; no backend progress/events. |
| Findings | PARTIAL | Real assessment-scoped records and filtering; no server pagination/grouped visual sections. |
| Finding Details | PARTIAL | Canonical record, runtime evidence/history and redaction; no source viewer/remediation/correlation tabs. |
| Correlations | PARTIAL | Persisted assessment-scoped records and provenance/confidence; no graph or unmapped list. |
| Reports | PASS | History/latest/historical retrieval and verified JSON/HTML export; embedded preview is blocked by the no-WebEngine/desktop-design limitation. |
| Settings | PASS | Read-only real configuration and diagnostics; no fake editable settings. |

## 3. Cross-screen workflows

| Workflow | Result | Notes |
|---|---|---|
| A — Assessment creation/navigation | PASS | Targeted tests cover explicit authorization, real returned IDs and explicit Monitor navigation. Source-only UI now validates without a target. |
| B — Monitor/findings/details | PARTIAL | Real API unit/UI coverage exists; live positive findings are fixture-dependent and runtime execution remains unavailable. |
| C — Correlations | PASS/PARTIAL | Empty and persisted mocked behavior verified; live controlled result was zero. Positive correlation was NOT TESTED. |
| D — Reports | PASS | Live unique source-only assessment generated an inconclusive report; history/latest, JSON and HTML verified. |
| E — Settings/connectivity | PASS | Live health/readiness and missing/invalid key states verified; no credential values displayed. |

## 4. Defects found and fixes

### 1. Source-only New Assessment rejected

Defect: the desktop required a target URL even though the backend
`AssessmentCreate.target_url` is optional and source-only records are supported.

Fix: target URL validation is conditional. When absent, the UI describes a
source-only assessment and does not require authorization.

Regression: `test_source_only_assessment_does_not_require_target_or_authorization`.

### 2. Monitor stale response could overwrite a newer selection

Defect: an in-flight Monitor request for one assessment could return after the
operator changed to another and display stale assessment data.

Fix: `display_assessment` rejects mismatched IDs, and the worker queues/loads
the latest selected assessment after completion.

Regression: `test_monitor_ignores_stale_assessment_response`.

### 3. Correlations stale refresh could lose a new selection

Defect: changing assessments while a Correlations request was in flight had no
pending-selection follow-up, so the new assessment might remain unloaded.

Fix: the Correlations screen stores a pending assessment ID and restarts the
worker for the latest selection after the in-flight request finishes.

Regression: existing assessment-isolation coverage plus worker follow-up logic.

### 4. Duplicate Overview refresh

Defect: repeated Overview refresh could start overlapping workers.

Fix: `OverviewScreen.refresh` now ignores duplicate refresh requests while
the existing worker is running.

## 5. UI Design Document compliance

| Requirement area | Status | Finding |
|---|---|---|
| Persistent shell and navigation | PASS | Eight native PySide6 entries and consistent navigation. |
| Light theme / blue accent | PASS | Existing theme conventions remain. |
| Overview live API data | PARTIAL | Live assessments/readiness; UI design's full cards/severity/correlation summary are not all backend-exposed. |
| New Assessment two-step | PARTIAL | Configure/review exists; assessment-name, build identity and Network/Host modes are absent. |
| Native source folder picker | PASS | Uses `QFileDialog`. |
| Monitor parallel workflows | PARTIAL | Real assessment/plan only; concurrent tracks/events cannot be truthfully fabricated. |
| Findings hybrid grouping/filtering | PARTIAL | Search/local filters exist, but no visual origin groups or server discovery-time fields. |
| Finding Details evidence/source/remediation | PARTIAL | Canonical detail/evidence metadata exists; source viewer, evidence tabs and deterministic remediation remain unavailable. |
| Correlations | PARTIAL | Persisted records/evidence/provenance exist; no graph or unmapped set. |
| Reports | PARTIAL | History/export implemented; embedded Qt WebEngine preview is not present. |
| Settings | PARTIAL | Read-only real settings/diagnostics implemented; editable AI/preferences/data management are unsupported. |

## 6. Security and data-integrity results

- Protected API calls use bearer authentication.
- API keys are not displayed or logged by desktop diagnostics.
- Backend URL credentials/query/fragment are stripped from Settings display.
- Untrusted report/finding text is rendered in plain text or escaped HTML; no
  untrusted HTML is executed by the desktop.
- Assessment-scoped Findings, Correlations and Reports reject mismatched IDs.
- Reports are retrieved by assessment/report ID.
- Navigation clears or replaces stale assessment context; in-flight responses
  are guarded against cross-assessment overwrite.
- No source files were modified by source scanning.
- Live workflows used no external target and no destructive validation.
- SQLi/XSS validators and backend security scope controls were not changed.
- No existing assessment, finding, correlation or report was deleted or altered.

## 7. Automated test results

Desktop:

```powershell
$env:QT_QPA_PLATFORM='offscreen'
.\.venv\Scripts\python.exe -m pytest desktop\tests -v
```

Result: **75 passed, 0 failed, 0 skipped**.

Backend:

```powershell
$env:VIGIL_TEST_MONGODB_URI='mongodb://localhost:27017/vigil_test_db'
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

Result: **687 passed, 0 failed, 0 skipped, 1 warning**.

Warning: existing Starlette `anyio.abc.BlockingPortal` deprecation.

Pylance/Python diagnostics:

- Changed Python files passed Pylance file syntax diagnostics.
- Workspace diagnostics contain existing unused-symbol and non-blocking
  diagnostic categories; no syntax error was found in the changed desktop files.

## 8. Controlled live MongoDB/API integration

Backend was run locally against `vigil_test_db` on port `8883`.

Unique source-only assessment:

- Assessment: `06ee7332-3ccf-4ba1-8e9e-169bdf1b8308`
- Target: none
- Authorization: false
- Source scan: existing Semgrep API, read-only
- Findings: zero
- Correlations: zero
- Report: `b7a044bf-ab2e-4fde-910a-e146e4b5037c`
- Report verdict: `inconclusive`
- JSON export: verified
- HTML export: verified

No real positive finding, correlation or runtime validation was fabricated.
No external target was contacted.

Temporary fixture directories created for the live run were removed explicitly.
No database record was deleted or modified. The generated test assessment,
findings if any, and report remain in `vigil_test_db` because cleanup was not
requested and the run did not delete records.

## 9. Manual launch and navigation

- Desktop launch smoke passed.
- All eight navigation entries opened in an offscreen Qt process.
- No Qt worker crash occurred in the final desktop suite.
- Export save/open was verified in prior live API/UI tests.
- Live HTML preview was not implemented; HTML opens externally.

## 10. Remaining limitations

- Live positive SQLi/XSS and positive correlation workflows remain untested.
- Monitor execution orchestration, operational events and confirmed stop actions remain unavailable.
- No source/remediation/evidence viewer/API additions were made.
- Qt WebEngine preview remains partial/blocked.
- Overview full design metrics and component breakdown remain backend-limited.
- Network/Host assessment UI mode and runtime orchestration remain out of scope.

## 11. Exact files changed in Phase 6.9

- `desktop/main_window.py`
- `desktop/tests/test_main_window.py`
- `README.md`
- `docs2/requirements_traceability_matrix.md`
- `docs2/PHASE_6_9_ACCEPTANCE_REPORT.md`

No backend files or backend behavior were changed.

## 12. Database confirmation

- Used `vigil_test_db` only.
- Did not use or modify `vigil_db`.
- Did not drop databases or collections.
- Did not delete or alter pre-existing MongoDB records.
- Temporary source fixture directories were cleaned up.
