# Vigil Phase 6.2 Acceptance Report

## 1. Implemented

- Complete two-step New Assessment configuration and review workflow.
- Native source-directory selection with visible selected path.
- Target URL syntax validation.
- Source-directory existence validation.
- Explicit authorization confirmation required for active targets.
- Backend assessment creation through the authenticated API client.
- Duplicate submission prevention and loading state.
- Backend validation, authentication and unavailable-service error handling.
- Automatic plan generation after assessment creation.
- Actual assessment status, plan status, allowed origin, excluded paths,
  categories, crawl depth and rate displayed from backend responses.
- Real assessment and plan IDs propagated into the application state.
- Navigation to the scaffolded Assessment Monitor using real IDs.
- Overview refresh after assessment creation.

## 2. Backend contract used

- `POST /api/assessments`
- `POST /api/assessments/{assessment_id}/plan`
- `GET /api/assessments/{assessment_id}/plan`
- `/health`
- `/ready`

No direct MongoDB access was added. Authorization is confirmed by the existing
assessment field and enforced again by planner plan generation.

## 3. Live integration

The real backend was started with:

- `VIGIL_MONGODB_URI=mongodb://localhost:27017/vigil_test_db`
- `VIGIL_MONGODB_DATABASE=vigil_test_db`
- `VIGIL_ALLOW_LOCAL_TARGETS=true`

A unique assessment was created using the existing Phase 5.2 source fixture:

```text
assessment_id=5887eeb9-392e-47b1-8692-e63ba90cfff2
assessment_status=pending
plan_status=ready
allowed_origin=http://127.0.0.1:8765
```

No existing record was modified or deleted. `vigil_db` was not accessed.

## 4. Focused desktop tests

Command:

```powershell
.\.venv\Scripts\python.exe -m pytest desktop/tests -v
```

Result: **18 passed, 0 failed, 0 skipped**.

Coverage includes empty form, invalid URL, missing source, native selection,
authorization, review, real plan scope, rejected plan, backend error states,
missing key, timeout and navigation state.

## 5. Backend regression command

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
.\.venv\Scripts\python.exe -m pytest backend/tests -v
```

Exact result: **687 passed, 0 failed, 0 skipped, 1 warning in 8.22 seconds**.

## 6. Requirement classification

| Item | Classification |
|---|---|
| Desktop shell and navigation | PASS |
| New Assessment target/source/authorization form | PASS |
| Review before creation | PASS |
| Authenticated assessment creation | PASS |
| Backend validation/error handling | PASS |
| Backend plan generation | PASS |
| READY and authorization checks | PASS |
| Real assessment ID monitor navigation | PASS |
| Overview refresh | PASS |
| Full Assessment Monitor | NOT TESTED — explicitly outside Phase 6.2 |
| Runtime reconnaissance execution | NOT TESTED — outside Phase 6.2 |
| Live SQLi/XSS/correlation | NOT TESTED — prior documented limitations |

## 7. Limitations

- If assessment creation succeeds but plan generation fails, the UI reports the
  persisted assessment and plan-generation error without enabling monitor
  navigation.
- Rejected or non-READY plans disable active monitor navigation.
- The monitor screen is intentionally a real-ID context scaffold, not full
  workflow monitoring.
- Source-only assessments are not offered in this milestone; the completed
  active-target workflow requires a target URL and authorization.
