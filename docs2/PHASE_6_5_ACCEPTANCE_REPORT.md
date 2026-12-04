# Vigil Phase 6.5 Acceptance Report

## Summary

Finding Details now presents the selected canonical `FindingRecord` passed from
the assessment-scoped Findings list. It displays the record's IDs, description
and message, origin, severity, confidence, stored status, tool/rule, available
location or package/advisory fields, timestamp, runtime category/endpoint, and
stored runtime evidence/history/observations when present. Source/dependency
findings are explicitly described as not runtime-validated. Sensitive values
are redacted before text is displayed.

The screen makes no GET-by-finding request, does not read source files, and
does not infer evidence, remediation or correlation data that is absent from
the selected record. The original eight-screen PySide6 navigation and backend
architecture are unchanged.

## Requirement classification

| Requirement | Status | Evidence / limitation |
|---|---|---|
| Display actual finding and assessment IDs, title, description/message, origin, severity and confidence | PASS | UI tests and live source-finding integration; severity and confidence are separate. |
| Display stored validation state accurately | PASS | Runtime tests cover suspected, validated, rejected, inconclusive and not assessed. Source/dependency records are labeled not runtime-validated, even when their stored status is `validated`. |
| Display source location/line range and dependency package/version/advisory fields when present | PASS | Focused source and dependency record tests. |
| Display runtime category, endpoint and actual stored evidence/history when present | PASS | Runtime-metadata tests use the persisted schema shape; live source integration verifies list-record rendering. |
| Redact secrets before display | PASS | Tests cover secret assignment, bearer credential and URL user information in message/evidence fields. |
| Missing optional fields/evidence are represented honestly | PASS | UI tests assert explicit unavailable text and no fabricated evidence or remediation. |
| Missing, malformed or cross-assessment selection context is handled safely | PASS | UI tests cover no selection, invalid UUIDs, malformed record objects/metadata and assessment mismatch. |
| Return to Findings with assessment/search context retained; navigate to Monitor and Overview | PASS | Navigation test verifies search/list state is retained without an extra findings request; Monitor and Overview buttons are exercised. |
| Persist and retrieve a non-empty finding through an existing supported workflow | PASS | Controlled local Semgrep scan created one source finding; authenticated assessment-scoped GET returned it and the details screen rendered its real IDs and fields. |
| Display remediation guidance when supplied by the canonical finding record | BLOCKED BY BACKEND CAPABILITY | `FindingRecord` has no remediation field and no deterministic guidance provider was found. The separate LLM advisory response is not persisted in the selected record and is not requested by this screen. |
| Read-only source viewer with highlighted lines | NOT IMPLEMENTED | The findings API returns a path and line range, not source content. The desktop does not read source files directly. |
| Correlation details | BLOCKED BY BACKEND CAPABILITY | Correlations are separate records/API data and are not included in the assessment findings response; this screen does not issue a separate correlations request. |
| Evidence tabs and complete evidence history | PARTIAL | Available `runtime_metadata` evidence/history is shown as plain text; the backend may omit these fields, and the screen does not add a per-finding retrieval API. |

## Verified contracts and limits

- The backend exposes authenticated
  `GET /api/assessments/{assessment_id}/findings`, not a GET-by-finding route.
- Its `FindingRecord` response includes IDs, tool/rule, title/message,
  severity, confidence, origin, validation status, source location, dependency
  fields, `runtime_metadata`, and `created_at`; it has no remediation field.
- `ExploitationAgent` stores sanitized validation evidence in
  `runtime_metadata["validation_evidence"]` and status history in
  `runtime_metadata["validation_history"]`. Source/dependency records are not
  runtime validation results.
- Correlation records have a separate assessment-scoped API and are not
  embedded in `FindingRecord`.
- An LLM advisory route exists, but its response is separate, advisory-only and
  not persisted to the finding record. It requires explicit transmission
  consent, so this details screen does not call it.

## Validation

Focused details/navigation tests:

```powershell
.\.venv\Scripts\python.exe -m pytest desktop\tests\test_main_window.py -v
```

Result: **28 passed, 0 failed, 0 skipped**.

Complete desktop suite:

```powershell
.\.venv\Scripts\python.exe -m pytest desktop\tests -v
```

Result: **43 passed, 0 failed, 0 skipped**.

Complete backend regression suite:

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

Result: **687 passed, 0 failed, 0 skipped, 1 warning**. The warning is the
existing Starlette `anyio.abc.BlockingPortal` deprecation.

Controlled live integration:

- Used only `vigil_test_db`; `vigil_db` was not used.
- Started the existing FastAPI backend on `127.0.0.1:8879` with a temporary
  local API key, `VIGIL_MONGODB_URI=mongodb://localhost:27017`, and
  `VIGIL_MONGODB_DATABASE=vigil_test_db`.
- Created a unique temporary source fixture and local Semgrep rule. The rule
  matched `eval($VALUE)` in the fixture; Semgrep scanned it read-only with
  metrics disabled and no remote ruleset. No URL/target was set and no runtime
  testing was performed.
- Created assessment
  `f79a0512-496b-4817-9bf0-d3d99fb9b128`, called the existing authenticated
  `POST /api/assessments/{id}/scan/source`, then retrieved one persisted finding
  through the authenticated assessment-scoped findings API.
- Finding `a9b3f8fc-efaa-4ce5-a012-2e97a911da28` was rendered by
  `FindingDetailsScreen` with its real source origin, severity, status, and
  assessment/finding IDs. The source scan returned one finding and the
  subsequent findings GET returned one finding.
- No pre-existing MongoDB records were modified or deleted. The unique test
  assessment and finding remain in `vigil_test_db`. The temporary source and
  local rule files were removed after the scan.

The isolated scan fixture and server were launched with:

```powershell
$testRoot = Join-Path $env:TEMP ('vigil-phase65-' + [guid]::NewGuid().ToString('N'))
$sourceDir = Join-Path $testRoot 'source'
New-Item -ItemType Directory -Path $sourceDir | Out-Null
$rulesPath = Join-Path $testRoot 'rules.yml'
$rules = @'
rules:
  - id: vigil-phase65-controlled-fixture
    pattern: eval($VALUE)
    message: Controlled read-only SAST integration finding.
    languages:
      - python
    severity: WARNING
    metadata:
      confidence: HIGH
'@
[System.IO.File]::WriteAllText($rulesPath, $rules, [System.Text.UTF8Encoding]::new($false))
@'
def controlled_fixture(value):
    return eval(value)
'@ | Set-Content -LiteralPath (Join-Path $sourceDir 'controlled_fixture.py') -Encoding utf8

$env:VIGIL_MONGODB_URI = "mongodb://localhost:27017"
$env:VIGIL_MONGODB_DATABASE = "vigil_test_db"
$env:VIGIL_API_KEY = "<temporary-local-test-key>"
$env:VIGIL_SEMGREP_PATH = "C:\Users\syeda\Desktop\vigil2\.venv\Scripts\semgrep.exe"
$env:VIGIL_SEMGREP_RULESET = $rulesPath
$env:SEMGREP_SEND_METRICS = "off"
Set-Location C:\Users\syeda\Desktop\vigil2\backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8879
```

In a second PowerShell session, with the same temporary API key and `$sourceDir`
value:

```powershell
$env:VIGIL_BACKEND_URL = "http://127.0.0.1:8879"
$env:VIGIL_API_KEY = "<temporary-local-test-key>"
$env:VIGIL_TEST_SOURCE = $sourceDir
$env:QT_QPA_PLATFORM = "offscreen"
@'
import os
import httpx
from PySide6.QtWidgets import QApplication
from desktop.api_client import VigilAPIClient
from desktop.main_window import FindingDetailsScreen

base_url = os.environ["VIGIL_BACKEND_URL"]
api_key = os.environ["VIGIL_API_KEY"]
app = QApplication([])
client = VigilAPIClient(base_url, api_key=api_key, timeout_seconds=120)
try:
    assessment = client.create_assessment(
        source_path=os.environ["VIGIL_TEST_SOURCE"],
        target_url=None,
        authorization_confirmed=False,
    )
    response = httpx.post(
        f"{base_url}/api/assessments/{assessment.assessment_id}/scan/source",
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=120,
    )
    response.raise_for_status()
    findings = client.list_findings(assessment.assessment_id)
    assert findings
    screen = FindingDetailsScreen()
    screen.display_finding(findings[0], assessment.assessment_id)
    text = screen.details_view.toPlainText()
    assert findings[0].finding_id in text
    assert assessment.assessment_id in text
    assert "has not been runtime-validated" in text
finally:
    client.close()
    app.quit()
'@ | C:\Users\syeda\Desktop\vigil2\.venv\Scripts\python.exe -
```

Desktop launch smoke:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m desktop
```

Result: the desktop process launched and remained active during the smoke
interval; it was stopped afterward. This is a process-start smoke check, not a
visual acceptance test.

## Remaining limitations

- Live integration covered a persisted source finding. Runtime validation
  evidence/history rendering is covered by UI tests, not by a live runtime
  finding.
- There is no read-only source-content API, and desktop filesystem access is
  intentionally not used.
- Remediation guidance is unavailable in the canonical finding model; the
  Phase 6.5 implementation does not invent or generate it.
- Correlation display, dedicated evidence tabs, and a per-finding retrieval API
  remain unimplemented.

## Changed files

- `desktop/main_window.py`
- `desktop/tests/test_main_window.py`
- `README.md`
- `docs2/requirements_traceability_matrix.md`
- `docs2/PHASE_6_5_ACCEPTANCE_REPORT.md`
