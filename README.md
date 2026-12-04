# Vigil

> AI-assisted application security assessment platform.

Vigil helps developers identify security vulnerabilities in their applications before deployment. It combines static and dynamic analysis techniques with AI-powered correlation and reporting to surface actionable findings.

---

## Development Stage

**Phase 6.9 — Full Desktop Integration and Acceptance**

Vigil includes a FastAPI backend and a PySide6 desktop application. The
Assessment Monitor, Findings, Finding Details, Correlations, Reports and
Settings screens retrieve or display only supported assessment and
configuration state from the authenticated backend or process environment;
the desktop does not invent progress, findings, evidence or report verdicts.

---

## Project Structure

```
vigil/
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI application entry point
│   │   ├── api/             # Route handlers and API versioning
│   │   ├── core/            # Configuration, settings, shared utilities
│   │   ├── models/          # Pydantic data models and schemas
│   │   ├── agents/          # AI assessment agents (future)
│   │   ├── scanners/        # Security scanner integrations (future)
│   │   ├── llm/             # LLM client and prompt management (future)
│   │   ├── correlation/     # Finding correlation engine (future)
│   │   └── reporting/       # Report generation (future)
│   ├── tests/               # Backend test suite
│   └── requirements.txt     # Python dependencies
├── docs/                    # Project documentation
├── .gitignore
└── README.md
```

---

## Architecture

Vigil follows a **modular monolith** pattern. All modules live in a single deployable unit (`backend/app`) but are strictly separated by responsibility. This keeps the codebase simple to run and test while preserving clear boundaries for future extraction if needed.

---

## Getting Started

### Prerequisites

- Python 3.11+
- PowerShell (Windows)

### Setup

```powershell
# 1. Clone the repository
git clone <repo-url>
cd vigil

# 2. Create and activate the virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r backend/requirements.txt

# 4. Configure API access (required)
$env:VIGIL_API_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"

# 5. Run the development server
uvicorn backend.app.main:app --reload
```

The API will be available at `http://127.0.0.1:8000`.  
Interactive docs: `http://127.0.0.1:8000/docs`

All `/api/*` requests require `Authorization: Bearer <VIGIL_API_KEY>`.
Requests are rejected when the key is unset; `/health` and `/ready` remain
available without authentication. The key must contain at least 32 characters.

## Desktop application

The desktop foundation uses Python and PySide6 native widgets. Qt WebEngine is
not used in the foundation because no approved report-preview or browser-hosted
page requires it. The desktop communicates only with the FastAPI HTTP API; it
does not access MongoDB or backend repositories directly.

### Desktop dependencies

Install the desktop dependencies in the same virtual environment:

```powershell
.\.venv\Scripts\python.exe -m pip install -r desktop\requirements.txt
```

The desktop package is also listed in `desktop/requirements.txt`.

### Configure the backend URL and API key

Set the API key in the process environment only. Do not put a real credential
in source control or documentation:

```powershell
$env:VIGIL_API_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:VIGIL_BACKEND_URL = "http://127.0.0.1:8000"
```

The desktop requires a key of at least 32 characters. It does not silently
disable authentication when the key is missing or invalid.

### Start the backend and desktop

Start MongoDB separately if it is not already running, then start the backend:

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

For normal local operation, set `VIGIL_MONGODB_URI` and
`VIGIL_MONGODB_DATABASE` instead of the test-only URI. Start the desktop from
the repository root:

```powershell
.\.venv\Scripts\python.exe -m desktop
```

The desktop provides navigation for Overview, New Assessment, Assessment
Monitor, Findings, Finding Details, Correlations, Reports and Settings.
Overview and New Assessment support live assessment discovery, configuration
review, authenticated creation and plan generation. Assessment Monitor loads the selected assessment and plan by their backend IDs. Findings
loads persisted records for a selected assessment. Correlations loads the
assessment-scoped persisted correlation views and resolves titles only through
the existing findings list; it does not generate or infer correlations. Reports
and Settings remain scaffolds.

Assessment creation does not navigate away automatically. After backend
confirmation and a READY, authorized plan, choose **Open Assessment Monitor**
to view the assessment. The monitor can show backend-persisted assessment
status, creation time, target/source context and plan scope. The current API
does not expose operational events, and the desktop monitor does not display
workflow-stage progress. A READY plan is not proof that runtime testing has
executed. Monitor refresh is manual.

The backend exposes `POST /api/assessments/{assessment_id}/execute` for a
read-only source/dependency workflow and
`GET /api/assessments/{assessment_id}/execution` for its persisted stage
results. The workflow runs Semgrep and pip-audit, persists findings as each
stage completes, and creates a consolidated report. Runtime reconnaissance,
runtime vulnerability analysis, validation, and correlation are reported as
`not_assessed` by this workflow and are not invoked automatically. They remain
separate operations with their own plan, authorization, scope, and evidence
requirements. LLM output remains optional advisory guidance and is not part of
automated scan decisions. MongoDB execution records remain available across
backend restarts; an interrupted `running` workflow is reported but is not
automatically resumed.

Findings can be opened from the Monitor or by selecting an assessment from the
backend assessment list. The findings route is scoped to one assessment and
returns the full list without server-side pagination or filters; the desktop
filters and sorts only the retrieved records. Severity and confidence are
shown separately. Source and dependency findings are explicitly not presented
as runtime-validated. Only the API's `created_at` value is available for the
recorded timestamp; first/last-seen timestamps and correlation availability
are not exposed by the findings response.

Finding Details displays the selected canonical record from that assessment-
scoped list; it makes no GET-by-finding request and does not read source files.
It shows available source/dependency metadata and runtime metadata, including
stored validation evidence/history when present, with credentials redacted
before display. Missing evidence, remediation guidance and correlation details
are labeled unavailable rather than inferred or fabricated. Source viewing
and persisted remediation guidance remain unavailable through the details
screen/backend contract.

Correlations retrieves only
`GET /api/assessments/{assessment_id}/correlations`. It displays persisted
source/runtime IDs, resolved titles when the finding list contains them,
confidence, rationale/evidence, and current/stale/unknown plan provenance.
Medium confidence is a route/source/runtime association; high confidence
requires validation or dataflow evidence in the backend model. The UI never
claims causality or exploitability. A zero response means zero records returned,
not proof that no relationship exists.

Reports retrieve persisted assessment report history through the authenticated
backend. The screen identifies the latest or older snapshots, shows the
backend-persisted verdict and rationale, authoritative counts, coverage,
limitations and canonical finding summaries. A report is displayed as a
snapshot of data available when generated and is not automatically refreshed.
JSON and HTML exports use existing backend export routes. HTML is opened through
the operating system after a safe export is saved; Vigil does not embed a
browser or render untrusted HTML as trusted desktop markup.

Settings displays read-only desktop and backend configuration. It shows a
sanitized backend URL, whether bearer authentication is configured, application
version, request timeout and externally managed environment variables. API keys
and secrets are never displayed or persisted. There are no plaintext settings
files or editable duplicate configuration values in this milestone.

### Desktop architecture

- `desktop/api_client.py`: authenticated HTTP client, readiness checks and typed
  assessment, plan and findings retrieval.
- `desktop/main_window.py`: persistent shell, sidebar navigation, top-bar
  connection status, Overview, New Assessment, Assessment Monitor, Findings
  and Finding Details, Correlations, Reports and read-only Settings.
- `desktop/main.py` / `desktop/__main__.py`: application entry points.
- `desktop/tests/`: PySide6 shell, navigation, API client, details rendering,
  redaction, and empty/error-state tests.

The desktop has no MongoDB client dependency and never receives or stores source
findings directly from a database.

### Reconnaissance resource limits

Each reconnaissance run is bounded by a hard maximum of **200 HTTP request
attempts** and a **300-second monotonic execution deadline**. Requests are
counted before dispatch, including failed and timed-out dispatched attempts;
manual redirect requests are separate attempts. Redirects and retries cannot
reset the per-run counters (the safe client does not automatically follow or
retry redirects). Each request timeout is capped by the remaining run time.
Blocking DNS resolution runs outside the event loop so deadline cancellation
can stop the crawl while resolution is pending.

The request body may optionally lower these limits with `max_requests`
(1-200) and `max_duration_seconds` (1-300); it cannot raise them. When either
limit stops a crawl, the API returns and persists the observations already
collected with `completion_status: "partial"` and an explicit
`termination_reason`. A partial report is not evidence that the full in-scope
site was crawled. These hard maxima are centrally defined in
`backend/app/core/resource_limits.py` and are not environment-configurable.

---

## Dependencies

| Package | Version | Purpose |
|---|---|---|
| `fastapi` | 0.115.5 | Web framework |
| `uvicorn[standard]` | 0.32.1 | ASGI server |
| `pydantic` | 2.10.3 | Data validation and serialisation |
| `pydantic-settings` | 2.6.1 | Settings management |
| `PySide6` | >=6.8,<7 | Desktop application shell |
| `pytest-qt` | >=4.4,<5 | Qt widget test support |

---

## Roadmap

- [ ] Stage 1 — Core API & configuration layer
- [ ] Stage 2 — Security scanner integrations
- [ ] Stage 3 — AI agent and LLM integration
- [ ] Stage 4 — Correlation engine
- [ ] Stage 5 — Reporting module
- [~] Stage 6 — Desktop application; Monitor, Findings, Details and Correlations

---

## License

TBD
