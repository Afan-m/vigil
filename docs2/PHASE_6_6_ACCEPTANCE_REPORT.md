# Vigil Phase 6.6 Acceptance Report

## Summary

The Correlations screen retrieves persisted records only through the
authenticated assessment-scoped
`GET /api/assessments/{assessment_id}/correlations` route. It does not call the
generation endpoint and does not create synthetic records.

The screen resolves source/runtime titles only from the existing assessment-
scoped findings list. Missing findings remain unresolved IDs. It displays
medium/high confidence, current/stale/unknown provenance, relationship
rationale, evidence, timestamps and available report/plan identifiers. It
explicitly states that correlation is association, not causality or proof of
exploitability.

## Requirement classification

| Requirement | Status | Evidence / limitation |
|---|---|---|
| Load correlations for a real assessment UUID | PASS | API and UI workers use the assessment-scoped route; live integration used UUID `801ed4cc-4a19-4e5a-8328-1532809bd091`. |
| Zero correlations | PASS | Live GET returned zero; UI states zero persisted records and that this does not claim no relationship exists. |
| One or more persisted correlations | PASS | Mocked UI/API tests render persisted record fields. |
| Source/runtime finding resolution | PASS | Existing findings list supplies titles; unresolved IDs remain visible. |
| Missing referenced finding | PASS | UI test confirms unresolved source/runtime IDs and disabled detail actions. |
| Confidence interpretation | PASS | Medium means route association; high text requires validation/dataflow evidence. |
| Current/stale/unknown provenance | PASS | UI/API tests cover all three backend provenance values. |
| Evidence rationale display | PASS | Rationale and JSON evidence are shown from the actual response. |
| No causal or exploitability overstatement | PASS | UI copies explicitly exclude causality and exploitability; tests assert those cautions. |
| Unauthorized/not-found/unavailable/server errors | PASS | API and UI tests preserve typed error classes and safe messages. |
| Navigate to Finding Details with real records | PASS | Source/runtime buttons open only canonical records resolved from the findings list. |
| Back navigation | PASS | Tests cover Findings, Monitor and Overview. |
| Assessment isolation | PASS | API and UI reject correlation views/finding lists from another assessment. |
| No synthetic correlation creation | PASS | UI does not call the POST generation route or construct correlation records. |
| Live positive correlation | NOT TESTED / NOT FABRICATED | Live integration returned zero; no source/runtime/validation evidence chain was artificially constructed. |
| Correlation graph | NOT IMPLEMENTED | Backend is a typed list API; graph layout/data not required by the list contract. |
| Unmapped findings set | BLOCKED BY BACKEND CAPABILITY | The response only exposes persisted correlation records and does not provide an unmapped-finding list. |

## Verified backend contract

- `GET /api/assessments/{assessment_id}/correlations` returns
  `list[CorrelationView]`.
- `CorrelationView` contains `correlation` and
  `provenance_status`; `current_plan_id` is optional.
- `CorrelationRecord` contains correlation/assessment/source/runtime IDs,
  `correlation_type`, `confidence`, `rationale`, evidence, plan/report IDs,
  algorithm metadata and created/updated timestamps.
- Provenance is `current` when stored and current plan IDs match, `stale`
  when they differ, and `unknown` when either is absent.
- Medium confidence is route/source/runtime association. High confidence
  requires validation or dataflow evidence in the backend model.
- A persisted correlation is not evidence of root-cause causality or
  exploitability.

## Validation

Focused correlation/API and desktop tests:

```powershell
.\.venv\Scripts\python.exe -m pytest desktop\tests\test_api_client.py desktop\tests\test_main_window.py -v
```

Result: **56 passed, 0 failed, 0 skipped**.

Complete desktop suite:

```powershell
.\.venv\Scripts\python.exe -m pytest desktop\tests -v
```

Result: **56 passed, 0 failed, 0 skipped**.

Complete backend regression suite:

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

Result: **687 passed, 0 failed, 0 skipped, 1 warning**. The warning is the
existing Starlette `anyio.abc.BlockingPortal` deprecation.

Controlled live integration:

- Used only `vigil_test_db`; `vigil_db` was not used.
- Started FastAPI on `127.0.0.1:8880` with a temporary local API key and
  `VIGIL_MONGODB_DATABASE=vigil_test_db`.
- Created unique assessment
  `801ed4cc-4a19-4e5a-8328-1532809bd091`.
- Authenticated correlation retrieval returned a JSON list of zero records.
- The desktop `CorrelationsScreen` loaded the assessment and displayed zero,
  explicitly without claiming that no relationship exists.
- No pre-existing records were modified or deleted.

Desktop launch smoke:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
$env:VIGIL_BACKEND_URL = "http://127.0.0.1:8000"
$env:VIGIL_API_KEY = "<temporary local test key>"
.\.venv\Scripts\python.exe -m desktop
```

Result: the desktop process stayed active during the launch smoke interval and
was stopped afterward. This verifies launch, not visual acceptance.

## Remaining limitations

- No positive live correlation was produced; the controlled run returned zero
  honestly and did not alter the correlation algorithm.
- No graph view or unmapped-finding view is implemented because the backend
  contract exposes neither of those display sets.
- Correlation generation remains available only through the backend route and
  is not invoked from this screen.
- Navigation to Finding Details uses already-loaded canonical finding records;
  unresolved IDs cannot be opened.

## Changed files

- `desktop/api_client.py`
- `desktop/main_window.py`
- `desktop/tests/test_api_client.py`
- `desktop/tests/test_main_window.py`
- `README.md`
- `docs2/requirements_traceability_matrix.md`
- `docs2/PHASE_6_6_ACCEPTANCE_REPORT.md`
