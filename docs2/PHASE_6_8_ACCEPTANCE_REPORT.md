# Vigil Phase 6.8 Acceptance Report

## Summary

Phase 6.8 replaces the Settings scaffold with a read-only configuration and
diagnostics screen. It does not create a second configuration system, persist
API keys, expose secret values or provide inert controls.

## Configuration inventory

### Desktop UI / desktop process

| Setting or value | Source | Editable? | Implementation |
|---|---|---|---|
| Backend URL | `VIGIL_BACKEND_URL` or desktop default `http://127.0.0.1:8000` | No | Safely rendered without credentials, query parameters or fragments. |
| Authentication configured | `VIGIL_API_KEY` or `VIGIL_DESKTOP_API_KEY` | No | Shows configured/not configured/invalid length only. No value is shown. |
| Backend application version | `/health` response | No | Retrieved asynchronously and shown when available. |
| Health/readiness | `/health`, `/ready`, existing authenticated assessment request | No | Refreshed outside the Qt UI thread. |
| Desktop request timeout | `VigilAPIClient` fixed default, currently 5 seconds | No | Displayed as fixed client behavior. |

### Backend environment (externally managed)

The Settings screen inventories names only and does not read or display their values:

- `VIGIL_MONGO`/MongoDB settings: `VIGIL_MONGODB_URI`,
  `VIGIL_MONGODB_DATABASE`, `VIGIL_MONGODB_SERVER_SELECTION_TIMEOUT_MS`,
  `VIGIL_MONGODB_CONNECT_TIMEOUT_MS`
- Local-target policy: `VIGIL_ALLOW_LOCAL_TARGETS`
- Source scanner: `VIGIL_SEMGREP_PATH`, `VIGIL_SEMGREP_RULESET`,
  `VIGIL_SEMGREP_TIMEOUT`
- Dependency scanner: `VIGIL_PIP_AUDIT_PATH`, `VIGIL_PIP_AUDIT_TIMEOUT`
- LLM advisory: `VIGIL_OPENROUTER_API_KEY`, `VIGIL_OPENROUTER_MODEL`,
  `VIGIL_OPENROUTER_BASE_URL`, `VIGIL_OPENROUTER_TIMEOUT`,
  `VIGIL_LLM_MAX_SNIPPET_CHARS`, `VIGIL_LLM_REDACT_HEX`

### Fixed application behavior

- Protected API routes require bearer authentication.
- The desktop uses no persistent preference/settings file.
- Reconnaissance budgets and destructive-action restrictions are fixed.
- Source/dependency and runtime validation behavior is not configurable through this screen.
- HTML reports are exported and opened through the OS, not embedded as trusted markup.
- Qt WebEngine is not required or used.

### UI-design settings not supported

- Editable backend URL, API key, MongoDB settings and LLM settings are not exposed.
- AI configuration has no desktop persistence/runtime-effect contract.
- Data backup/restore and settings reset controls are not implemented.

## Files changed

- `desktop/api_client.py`
- `desktop/main_window.py`
- `desktop/tests/test_api_client.py`
- `desktop/tests/test_main_window.py`
- `README.md`
- `docs2/requirements_traceability_matrix.md`
- `docs2/PHASE_6_8_ACCEPTANCE_REPORT.md`

No backend behavior or backend source files were changed.

## Test results

Desktop suite:

```powershell
$env:QT_QPA_PLATFORM='offscreen'
.\.venv\Scripts\python.exe -m pytest desktop\tests -v
```

Result: **73 passed, 0 failed, 0 skipped**.

Focused Settings/API tests:

```powershell
$env:QT_QPA_PLATFORM='offscreen'
.\.venv\Scripts\python.exe -m pytest desktop\tests\test_api_client.py desktop\tests\test_main_window.py -k "health or readiness or settings" -v
```

Result: **7 passed, 66 deselected**.

Backend suite:

```powershell
$env:VIGIL_TEST_MONGODB_URI='mongodb://localhost:27017/vigil_test_db'
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

Result: **687 passed, 0 failed, 0 skipped, 1 warning**. The warning is the
existing Starlette `anyio.abc.BlockingPortal` deprecation.

## Live connectivity and launch

The backend was started locally on port `8882` against
`mongodb://localhost:27017/vigil_test_db`.

Verified:

- `/health` returned `healthy`, application `Vigil`, version `0.1.0`.
- `/ready` plus authenticated assessment discovery returned `READY`.
- Missing bearer key state resolved to configuration error.
- An invalid bearer key resolved to authentication configuration error.
- Settings did not print or label the credential value.
- Settings refresh ran asynchronously and the UI was not frozen.
- Desktop launch smoke passed.
- All eight navigation entries opened in an offscreen process:
  Overview, New Assessment, Assessment Monitor, Findings, Finding Details,
  Correlations, Reports and Settings.

No database-backed setup or database write was necessary for Phase 6.8. The
local test database was used only for backend startup; no existing record was
changed or deleted.

## Secret-handling verification

- API keys and authorization headers are not included in diagnostic text.
- `/health` is checked unauthenticated.
- Settings reports configured/not configured/invalid length only.
- Backend URL rendering removes credentials, query parameters and fragments.
- External MongoDB and LLM values are not read or displayed.
- No key is written to settings files, logs or reports.

## Requirements classification

| Requirement | Status | Evidence |
|---|---|---|
| Settings/preferences/diagnostics | PARTIAL | Read-only real configuration and diagnostics implemented; editable preference contract absent. |
| Backend URL and readiness | PASS | `/health`, `/ready` and existing authenticated request states are live/async. |
| API key state | PASS | Masked configured/not configured/invalid states; no secret value rendered. |
| Application version | PASS | Read from `/health` in a live backend; unavailable safely otherwise. |
| Environment inventory | PASS | Actual desktop/backend environment names inventoried; values remain external. |
| No false editable controls | PASS | No settings mutation controls or persistence UI are included. |
| Stale/asynchronous protection | PASS | Duplicate refresh is prevented and stale generation callbacks are ignored. |
| Secret sanitization | PASS | Unit tests cover URL credentials/query values and key masking. |
| Persistent preferences | NOT TESTED | No persistent preference is implemented or claimed. |
| AI configuration editing | BLOCKED | Backend LLM configuration is externally managed and no safe desktop persistence/mutation contract exists. |
| Data backup/restore | BLOCKED | No backend capability/UI contract exists in this milestone. |

## Known limitations

- No desktop-editable settings are implemented because the backend environment
  variables are the source of truth and no settings persistence/mutation API is
  present.
- Backend-only MongoDB, scanner, local-target and LLM values are listed only by
  variable name; their actual values are not exposed to or verified from the desktop.
- Settings cannot change configuration in a running backend.
- Backend configuration changes require editing the process environment and
  restarting the backend.
- No production-readiness claim is made.

## Database confirmation

- Used `vigil_test_db` where MongoDB-backed backend startup was required.
- Did not use or modify `vigil_db`.
- Did not drop collections or databases.
- Did not modify or delete pre-existing records.
