# Vigil Phase 7.5 - Runtime Assessment Architecture Review

## 0. Review scope and evidence convention

This is a read-only architectural and security investigation. No application code,
tests, configuration, MongoDB records, or external targets were changed. No
external target was contacted.

- **Verified fact**: traced in the implementation or persisted live behavior.
- **Recommendation**: proposed implementation behavior, not current behavior.
- **Unresolved decision**: a product or safety choice not established by the
  current code.

The baseline suites remain at 713 backend tests passed and 85 desktop tests
passed. The earlier Phase 7.4 live desktop run was not repeated in this review.

## 1. Executive summary

Vigil already has the necessary runtime components:

- deterministic assessment planning;
- bounded, passive and surface-discovery reconnaissance;
- DNS resolution and IP pinning through `SafeScopedHttpClient`;
- deterministic offline vulnerability analysis;
- bounded SQLi/XSS validators;
- strict plan scope guards;
- evidence-based source-to-runtime correlation;
- MongoDB persistence and execution lease/fencing;
- desktop monitoring for the currently implemented source/dependency workflow;
- versioned consolidated reporting.

The assessment-level `POST /api/assessments/{assessment_id}/execute`
orchestrator still does not execute target-facing reconnaissance or validation.
It:

1. scans source and dependencies;
2. uses an existing READY authorized plan if present;
3. reuses an existing matching reconnaissance report;
4. runs offline vulnerability analysis and correlation only when prerequisites
   already exist;
5. leaves validation not assessed;
6. generates a report.

**Verdict: Vigil is ready to begin a staged runtime-orchestration integration,
but not to enable active orchestration immediately.** The first implementation
must address execution leases/heartbeats, artifact-freshness invalidation,
assessment-wide runtime budgets, and point-of-dispatch authorization binding.
Reconnaissance can be integrated before validation. Validation should remain
separate explicit operator intent until budgets and interruption behavior are
complete.

## 2. Current execution architecture and actual call flow

### 2.1 Assessment creation

`backend/app/api/assessments.py::create_assessment`
(`AssessmentCreate`, `MongoAssessmentRepository.create`) verifies the source
directory, validates an optional target as HTTP/HTTPS, requires explicit
authorization for an active target, and persists `AssessmentRecord`.

For source-only assessments there is no target URL and no runtime plan.
Assessment creation never executes scanners or makes target requests.

### 2.2 Planning

`backend/app/api/plans.py::create_assessment_plan` calls
`backend/app/agents/planner.py::PlannerAgent.generate_plan` and stores the
result through `MongoPlanRepository.create_or_update`.

Verified behavior includes:

- target URL and explicit authorization are required;
- scheme, exact host, exact port and origin are pinned;
- private, loopback and link-local targets are controlled by
  `VIGIL_ALLOW_LOCAL_TARGETS`;
- cloud metadata hosts/IPs are rejected;
- embedded URL credentials are rejected;
- prohibited actions cannot be overridden;
- the planner makes no DNS, socket or HTTP request.

Source-only assessments cannot generate a runtime plan through this API.

### 2.3 Assessment execution orchestrator

`backend/app/api/execution.py::execute_assessment` is the central
assessment-level workflow.

Its actual sequence is:

1. Load assessment and existing execution state.
2. Claim a run or detect an expired record through
   `MongoExecutionRepository.start` and `mark_interrupted_if_expired`.
3. Persist source and dependency stage transitions.
4. Run Semgrep and pip-audit.
5. Record manifest and installed-environment dependency substage coverage.
6. Check for an existing READY authorized plan. It does not create a plan.
7. Check for a matching persisted reconnaissance report. It does not call
   `ReconnaissanceAgent`.
8. If matching recon and plan evidence exist, run offline
   `VulnerabilityAnalysisAgent.analyze_assessment`.
9. If current plan/recon/analysis and runtime candidates are available, run
   `CorrelationEngine.generate`.
10. Persist a consolidated report.
11. Persist terminal execution status and assessment status.

The execution GET route is
`backend/app/api/execution.py::get_assessment_execution`. It retrieves persisted
state and marks expired RUNNING executions interrupted.

Desktop `desktop/api_client.py::execute_assessment` POSTs to
`/api/assessments/{assessment_id}/execute` with a worker-safe 600-second-or
longer HTTP timeout. `desktop/main_window.py::ExecutionWorker` keeps the network
request off the Qt UI thread. `AssessmentMonitorScreen` currently displays
source/dependency/runtime/report tracks but can trigger only the aggregate
source/dependency execution endpoint.

### 2.4 Independent runtime APIs

- Reconnaissance:
  `backend/app/api/reconnaissance.py::execute_reconnaissance_scan`
  -> `ReconnaissanceAgent.execute_reconnaissance`
  -> `MongoReconnaissanceRepository.create_or_update`.
- Vulnerability analysis:
  `backend/app/api/vulnerabilities.py::analyze_vulnerabilities`
  -> `VulnerabilityAnalysisAgent.analyze_assessment`
  -> candidate findings and `VulnerabilityAnalysisReport`.
- Controlled validation:
  `backend/app/api/exploitation.py::validate_candidate_endpoint` or
  `validate_all_endpoint`
  -> `ExploitationAgent.validate_assessment`
  -> SQLi/XSS validators
  -> canonical finding updates and validation reports.
- Correlation:
  `backend/app/api/correlations.py::generate_correlations`
  -> `CorrelationEngine.generate`
  -> persisted correlation records.
- Reporting:
  `backend/app/api/reports.py::create_assessment_report`
  -> `AssessmentReportBuilder.build`
  -> versioned report repository.

All these routes are under the API router and require the shared bearer key
through `backend/app/api/auth.py::require_api_key`. They do not receive
per-user roles or assessment-specific authorization objects.

## 3. Existing runtime capabilities

| Capability | Verified behavior | Orchestrator/standalone behavior |
|---|---|---|
| Planning | READY plan is deterministic and requires target and authorization. | Standalone plan POST; orchestrator only checks existing plan. |
| Reconnaissance | READY plan; exact origin; GET/HEAD; depth/rate/request/deadline bounds; manual redirects; partial status. | Standalone recon API; orchestrator only reuses persisted matching recon. |
| Vulnerability analysis | Offline deterministic rules; plan/recon matching; runtime findings remain suspected. | Standalone analysis API; orchestrator invokes only with matching persisted recon. |
| Validation | READY plan; suspected runtime input candidates; SQLi/XSS; structured evidence; finding/report updates. | Standalone validation APIs; orchestrator does not invoke. |
| Correlation | Requires current plan/recon/analysis evidence; evidence-based source-route mapping; no synthetic relationships. | Standalone generation; orchestrator may invoke offline. |
| Reporting | Versioned snapshot of findings, evidence and stage coverage. | Standalone reports API and orchestrator report stage. |
| Source scan | Semgrep read-only subprocess; findings persisted. | Integrated into orchestrator. |
| Dependency scan | Manifest and project-owned environment pip-audit; separate evidence provenance. | Integrated into orchestrator. |

### 3.1 Important runtime boundaries

The recon client in `backend/app/agents/safe_client.py::SafeScopedHttpClient`
has the following verified controls:

- GET/HEAD only;
- resolves all A/AAAA records and validates every resolved IP;
- pins the TCP connection to the first prevalidated IP;
- preserves original hostname for HTTP Host/TLS SNI;
- disables automatic redirects;
- streams decompressed content and applies a 1 MiB response cap;
- enforces request timeout;
- blocks private/loopback/link-local/reserved/multicast/metadata destinations
  unless an explicitly permitted local target mode applies.

The `ValidationScopeGuard` independently rechecks plan status, authorization,
exact scheme/host/port, excluded paths, category, HTTP method, request budget
and timeout before every safe probe.

The SQLi and XSS validators remain bounded and non-destructive. LLM advisory
output is not used to validate an SQLi/XSS finding.

## 4. Missing integration points

1. **Reconnaissance is not invoked by the orchestrator.**
   The stage only recognizes a persisted matching report.
2. **Planning is not created by the orchestrator.**
   Runtime stage integration requires an explicit planning decision and
   operator consent.
3. **Vulnerability analysis is conditional on a pre-existing recon artifact.**
   It is not reached as part of recon-first orchestration today.
4. **Validation is never selected by assessment execution.**
   The initial execution stage is always NOT_ASSESSED and standalone validation
   does not update orchestrator stage state.
5. **Standalone runtime APIs do not update execution stage state.**
   A recon report or validation report can exist while execution coverage says
   the corresponding stage was not assessed.
6. **Artifact freshness is not represented across stages.**
   There is no requirement that `planning`, `reconnaissance`, `analysis`,
   `validation`, and `correlation` record and validate a shared plan/report ID
   before use.
7. **The execution lease may be shorter than a runtime stage.**
   Reconnaissance has a 300-second hard duration, while the execution lease is
   based on the scanner timeouts plus 60 seconds.
8. **The orchestrator has no assessment-wide runtime budget.**
   Reconnaissance has 200 requests/300 seconds. Validation has per-candidate
   budgets but no assessment-wide total/request/rate/deadline policy.
9. **Desktop has no explicit runtime start/approval controls.**
   It knows execution status but not recon/validation candidate intent.
10. **Correlation status coverage is incomplete.**
    The report uses execution stage status but correlation fallback can remain
    UNKNOWN even when correlations do exist or are intentionally zero.

## 5. Security review findings

### High - execution lease can expire during active runtime work

**Verified:** `execution_lease_seconds` in
`backend/app/core/execution_repository.py` is
`max(semgrep_timeout, pip_audit_timeout) + 60`. Stage work is not heartbeat-renewed.
Reconnaissance permits 300 seconds in
`backend/app/core/resource_limits.py`, and pip-audit may audit several
manifests sequentially.

**Risk:** A running worker can lose ownership while still issuing target
requests. A second worker can mark or reclaim the run.

**Required fix:** Renew the lease as a single-owner heartbeat during every
bounded stage, not only at stage entry/exit. Preserve `run_id` fencing and stop
dispatch immediately if ownership is lost.

### High - project-owned Python executable is executed during dependency inspection

**Verified:** `PipAuditScanner.discover_python_environment` and
`_identify_environment_packages` execute project-discovered `python.exe` or
`python` for metadata discovery.

**Risk:** An untrusted project environment can contain a malicious executable
named according to project layout. This may execute code in the backend process
context.

**Required fix:** Avoid executing binaries outside the trusted Vigil
environment, or perform inspection in a sandbox with no source write/secret
access and an explicit opt-in. Parsing metadata from a known interpreter is
safer than executing an assessed-tree binary.

### High - desktop can send bearer credentials over cleartext HTTP

**Verified:** `desktop/api_client.py::VigilAPIClient.__init__` accepts HTTP and
HTTPS, and `_request` sends bearer authorization to both.

**Risk:** A remote or proxied HTTP backend URL can expose the API key.

**Required fix:** Reject remote HTTP by default. Allow plain HTTP only for an
explicit loopback development profile. Prefer HTTPS/TLS configuration and secret
handling in desktop settings.

### Medium - no aggregate validation budget

**Verified:** `ValidationScopeGuard` caps requests per candidate and has a
per-request timeout, but counters are stored on a guard instance created for
the API request. `validate-all` has no assessment/run-wide request count,
wall-clock deadline or aggregate target rate.

**Risk:** Repeated validate-all calls or many candidates can produce more
traffic than the per-candidate limits imply.

**Required fix:** Add run-wide request, deadline and rate budgets. Persist
effective values and reject dispatch after exhaustion.

### Medium - authorization binding is not revalidated against the assessment

**Verified:** Recon validates persisted plan readiness and authorization.
Validation scope guard rechecks the plan. Neither runtime recon nor validation
loads the current assessment in the network guard itself to prove that the
current assessment target and authorization still match the plan.

**Risk:** A stale, replaced or mutated plan/assessment record can authorize
work or point at an artifact from another target state.

**Required fix:** Recheck assessment authorization and exact target at
network dispatch. Include assessment ID, plan ID and artifact IDs in stage
records. Stop after mismatch.

### Medium - stale execution coverage can disagree with standalone artifacts

**Verified:** Standalone recon/analysis/validation/correlation APIs do not update
the orchestrator execution record. Report coverage gives execution-stage status
precedence over evidence-derived fallback.

**Risk:** Report can show validation not assessed while a validation report
exists, or recon not assessed while a recon report exists.

**Required fix:** Create a shared stage-result service used by standalone APIs
and orchestration. Store prerequisite IDs and recalculate downstream coverage.

### Medium - concurrent validation updates are not revision-fenced

**Verified:** `ExploitationAgent.update_finding_with_evidence` loads a finding
and calls `MongoFindingRepository.update_finding`, which replaces by finding
ID without a validation status/revision predicate.

**Risk:** Concurrent requests can overwrite a newer outcome or stale evidence.

**Required fix:** Add conditional Mongo update predicates or an optimistic
revision field. Serialize or reject concurrent validation of the same finding.

### Medium - validation reports can recover with stale plan identity

**Verified:** `ExploitationAgent.validate_assessment` and `recover_report`
recover process-local reports without matching pending `plan_id` to the current
plan. The Mongo recovery copy is process-local.

**Risk:** Evidence generated for an old plan can be presented as current after
recovery.

**Required fix:** Require exact assessment/plan/finding identities before
recovery. Make recovery copy durable or explicitly transient and quarantine
stale reports.

### Medium - runtime finding plan changes preserve old validation status

**Verified:** `_sync_findings_idempotently` in
`VulnerabilityAnalysisAgent` matches runtime findings by semantic evidence,
retains `existing.validation_status`, and updates plan metadata.

**Risk:** A finding can remain validated when governing recon/plan identity
changes.

**Required fix:** Key runtime finding identity to plan/recon identity or reset
validation status and provenance when prerequisites change.

### Medium - target URL userinfo/query secrets can reach persisted API records

**Verified:** `create_assessment` does not reject URL userinfo/query secrets;
the planner later rejects userinfo and reports target fields. Assessment
responses return stored target fields.

**Risk:** Credentials or sensitive query values are persisted and exposed.

**Required fix:** Reject userinfo and non-essential secret-bearing query values
at assessment creation. Separate operational target origin from operator input
and never echo sensitive values.

### Low - malformed planner port can escape error normalization

**Verified:** `PlannerAgent._validate_and_parse_target` does not catch
`parsed.port` `ValueError`, while plan API handling catches only PlannerError
subclasses.

**Risk:** Malformed/out-of-range ports can become HTTP 500 instead of an
explicit 400.

**Required fix:** Catch parser errors and raise `InvalidTargetURLError`.

### Low - IPv6 origin formatting needs explicit support

**Verified:** Planner origin construction is
`scheme://host:port` and does not bracket an IPv6 host.

**Risk:** IPv6 targets may parse inconsistently in URLs and allowed-origin
checks.

**Required fix:** Use `urllib.parse` origin construction and add IPv6 tests
before declaring IPv6 supported.

### Positive controls verified

- Exact-scheme, exact-host, exact-port and excluded-path checks exist in
  `ValidationScopeGuard` and `AssessmentPlanRecord.is_in_scope`.
- Reconnaissance has manual redirect verification and no automatic redirect.
- Safe HTTP client validates every resolved IP and pins one prevalidated address.
- Cloud metadata, private/loopback/link-local, multicast/reserved and metadata
  addresses are explicitly covered.
- SQLi/XSS are bounded and only validated through structured evidence.
- Validation evidence and report URLs are redacted/sanitized for persistence.
- Consolidated reports distinguish finding status and stage coverage.

## 6. Persistence and recovery analysis

### Current persistence

- `MongoExecutionRepository`: one execution document per assessment; run ID,
  lease, stage timestamps/details/result IDs, attempts/errors and recovery metadata.
- `MongoFindingRepository`: canonical source/dependency/runtime findings.
- `MongoReconnaissanceRepository`: one current report per assessment.
- `MongoVulnerabilityAnalysisRepository`: one current report per assessment.
- `MongoExploitationRepository`: validation report history and a process-local
  recovery copy.
- `MongoCorrelationRepository`: stable source/runtime pair records.
- `MongoAssessmentReportRepository`: versioned consolidated reports.

### Recovery facts

- An unexpired RUNNING execution is rejected.
- An expired RUNNING execution is marked interrupted and can be claimed with
  a conditional run-ID update.
- `_prepare_resume` preserves COMPLETED stages and resets selected FAILED/
  RUNNING local/offline stages.
- Target-facing validation is not automatically retried.
- Reconnaissance has no per-request checkpoint. Recovery would restart its
  bounded crawl unless future design adds checkpoints.
- Report ID reuse prevents a fresh report ID on each report retry.
- In-memory exploitation recovery does not survive backend restart.
- Recovery does not verify current plan ID or finding/plan freshness.

### Required recovery behavior

1. Add per-stage prerequisite artifact IDs and freshness checks.
2. Heartbeat the execution lease under run-ID ownership.
3. Persist partial recon/report evidence as it is produced or checkpoint it.
4. Preserve all existing findings and successful stage state.
5. Revalidate authorization and scope before target-facing retry.
6. Never automatically retry validation after interruption.
7. Invalidate downstream stages when plan/recon/report identities change.

## 7. Desktop integration implications

`AssessmentMonitorScreen` already retrieves assessment, plan and execution state
and renders source/dependency/runtime/report tracks. It uses workers and stale
assessment guards, and prevents duplicate execution while pending or RUNNING.

Desktop gaps:

- it cannot trigger recon/analysis/validation/correlation separately;
- it does not show request budget/authorization confirmation per runtime stage;
- it does not expose recovery ownership uncertainty as a structured state;
- it identifies runtime stages but no explicit operator approval is shown;
- report history correctly uses persisted snapshots;
- Findings and Reports currently consume assessment-scoped records.

Recommended desktop changes remain additive:

- preserve existing screens and styling;
- add an explicit runtime start confirmation to the existing Monitor;
- show target origin, exclusions, categories and effective budgets;
- require separate opt-in for validation;
- add real stage status and artifact IDs;
- provide refresh and uncertain-outcome states;
- disable blind retry after timeout/ownership uncertainty;
- never show credentials or unredacted request data.

Likely files:

- `desktop/api_client.py`
- `desktop/main_window.py`
- `desktop/tests/test_api_client.py`
- `desktop/tests/test_main_window.py`

## 8. Proposed implementation phases

### Phase A - close execution and authorization gaps

**Reuse:** execution repository, `_save_stage`, scope guard, safe HTTP client,
planner scope rules.

**Likely files:**

- `backend/app/core/execution_repository.py`
- `backend/app/api/execution.py`
- `backend/app/models/execution.py`
- `backend/app/api/assessments.py`
- `backend/app/agents/planner.py`
- `backend/app/agents/scope_guard.py`

**New functionality:**

- run heartbeat and ownership fencing;
- aggregate request/deadline/rate budgets;
- assessment/plan/target authorization recheck at dispatch;
- URL userinfo/query-secret rejection;
- normalized malformed-port errors;
- prerequisite artifact IDs in stage state.

**Tests:**

- expired lease heartbeat/second claimant;
- stale plan/target mismatch;
- revoked authorization;
- malformed ports/IPv6;
- aggregate budget exhaustion;
- ownership loss stops dispatch.

**Acceptance:**

- only one run ID can own active work;
- no target-facing request follows revoked or mismatched authorization;
- budget exhaustion is truthful and persisted.

### Phase B - planning and reconnaissance orchestration

**Reuse:** `PlannerAgent`, `ReconnaissanceAgent`, plan/recon repositories,
safe client and resource limits.

**Likely files:**

- `backend/app/api/execution.py`
- `backend/app/agents/reconnaissance.py`
- `backend/app/core/repository.py`
- `backend/app/reporting/snapshot.py`
- `desktop/api_client.py`
- `desktop/main_window.py`

**New functionality:**

- explicit runtime-stage selection;
- invoke recon only after fresh plan authorization;
- persist recon report ID and partial/failed coverage;
- add assessment-wide recon request/deadline context;
- no target requests for source-only assessments.

**Tests:**

- source-only no recon call;
- missing/stale plan;
- out-of-scope redirect;
- request/deadline/response-size limits;
- recon report persistence and partial report;
- process interruption.

**Acceptance:**

- every persisted recon result is tied to assessment and plan IDs;
- out-of-scope and excluded paths produce zero network dispatch;
- source-only execution remains successful.

### Phase C - vulnerability analysis orchestration

**Reuse:** `VulnerabilityAnalysisAgent`, its repository and deterministic rules.

**Likely files:**

- `backend/app/api/execution.py`
- `backend/app/models/execution.py`
- `backend/app/agents/vulnerability_analysis.py`
- `backend/app/reporting/snapshot.py`

**New functionality:**

- invoke analysis only after matching recon and plan evidence;
- persist analysis report ID and candidate counts;
- invalidate/refresh analysis status if recon or plan changes.

**Tests:**

- stale recon/plan mismatch;
- partial recon input;
- idempotent candidate synchronization;
- status is never promoted by analysis;
- source/dependency findings remain unchanged.

**Acceptance:**

- analysis performs zero network requests;
- runtime candidates are suspected/inconclusive only;
- report coverage identifies analysis prerequisites and failures.

### Phase D - explicitly opt-in controlled validation

**Reuse:** `ExploitationAgent`, SQLi/XSS validators,
`ValidationScopeGuard`, validation repository and evidence models.

**Likely files:**

- `backend/app/api/execution.py`
- `backend/app/api/exploitation.py`
- `backend/app/agents/exploitation.py`
- `backend/app/agents/scope_guard.py`
- `backend/app/models/execution.py`
- `backend/app/core/execution_repository.py`
- desktop API/monitor files.

**New functionality:**

- explicit validation intent and optional candidate/category selection;
- assessment-wide request/deadline/rate budget;
- plan/finding identity freshness;
- per-candidate report and stage status;
- no automatic retry after interruption.

**Tests:**

- no validation without explicit opt-in;
- no dispatch after plan/revoke/scope mismatch;
- aggregate budget exhaustion;
- concurrent validation revision fence;
- stale recovery plan quarantine;
- finding outcome/repository/update/recovery consistency.

**Acceptance:**

- only approved validators use the safe probe client;
- no state changes, persistence, lateral movement or exfiltration;
- outcome remains validated/rejected/inconclusive/not_assessed with evidence.

### Phase E - correlation and report coverage

**Reuse:** `CorrelationEngine`, route mapper, validation reports,
`AssessmentReportBuilder`.

**Likely files:**

- `backend/app/correlation/engine.py`
- `backend/app/api/execution.py`
- `backend/app/api/correlations.py`
- `backend/app/reporting/snapshot.py`
- `backend/app/reporting/models.py`

**New functionality:**

- run correlation only after matching evidence and explicit stage prerequisites;
- retain NOT_ASSESSED/FAILED/SKIPPED/NOT_ASSESSED separately;
- generate one correlation coverage result rather than UNKNOWN when no relation
  was supported;
- include evidence source, plan/report IDs and stale status.

**Tests:**

- source-only correlation no runtime candidates;
- stale plan/recon/analysis evidence;
- zero correlation honest result;
- validated transaction evidence only promotes supported association confidence;
- report snapshots remain stable and assessment-scoped.

**Acceptance:**

- a zero result is never described as proof that no relationship exists;
- high correlation confidence requires supported dataflow/validation evidence;
- report coverage matches execution stage artifacts.

### Phase F - desktop operator workflow

**Reuse:** existing monitor, findings, reports and worker architecture.

**Likely files:**

- `desktop/api_client.py`
- `desktop/main_window.py`
- desktop test modules.

**New functionality:**

- runtime execution confirmation and stage selection;
- persisted stage/coverage display;
- uncertain timeout/retry behavior;
- report/finding navigation tied to the same assessment and plan IDs.

**Acceptance:**

- desktop never starts runtime work accidentally;
- stale/duplicate execution responses cannot overwrite current state;
- source-only, recon, analysis and opt-in validation are visually distinct;
- reports accurately match API/Findings evidence.

## 9. Test and acceptance strategy

### Unit tests

- planner URL/port/IP/authorization/IPv6 cases;
- recon URL normalization, redirect, deadline, budget and HTML parsing;
- safe client DNS/IP pinning, response size, timeout and redirect behavior;
- scope guard exact origin/excluded path/category/budget/timeouts;
- SQLi/XSS evidence classification and redaction;
- execution lease heartbeat/fencing;
- report precedence, status counts and stale coverage.

### Integration tests

- POST execute with source-only and authorized runtime plans;
- Mongo execution claim/resume/report persistence;
- recon -> analysis -> validation -> correlation -> report chain;
- standalone stage APIs update shared execution coverage;
- plan/recon/analysis identity mismatch;
- concurrent/duplicate execution;
- process restart with completed stages preserved;
- failed stage without discarding successful artifacts.

### Live acceptance

Use only an operator-owned isolated local fixture. No external target.

Minimum acceptance:

1. source-only assessment works with no target;
2. authorized local recon stays exact origin and handles an excluded path;
3. partial recon remains partial and is persisted;
4. analysis creates only suspected candidates;
5. opt-in SQLi/XSS validation uses benign repeatable behavior;
6. no finding is validated without structured evidence;
7. correlation is either supported or explicitly unavailable;
8. report verdict and coverage match persisted findings/stages;
9. desktop starts/refreshes/stops and preserves the selected assessment;
10. source project is unchanged and no package state is modified.

### Existing test evidence

Relevant suites exist for recon, analysis, SQLi/XSS, correlation, execution,
Mongo persistence, reporting and desktop. The baseline measured in this review:

- backend: 713 passed;
- desktop: 85 passed.

This is not proof of live target orchestration. No external target and no
destructive scan was run during this review.

## 10. Explicit limitations and unresolved decisions

1. Runtime recon, validation and orchestration have not been live-verified
   against an isolated public-API loopback fixture.
2. The project-owned environment scanner executes an assessed-tree Python
   binary for metadata discovery. This is a concrete containment concern.
3. The execution lease needs stage/heartbeat semantics before runtime stages.
4. Standalone runtime APIs do not update the execution record.
5. Validation report recovery is process-local and does not survive restart.
6. Validation finding update semantics need revision or concurrency fencing.
7. Desktop has no runtime candidate/budget/approval controls.
8. IPv6 support is not explicitly verified.
9. Desktop base URL may allow remote HTTP bearer transport.
10. The report snapshot is best-effort across Mongo collections and has no
    transaction snapshot.
11. Correlation can be route-associated, but not every source/runtime pair
    should be considered causally connected.
12. Post-exploitation is not implemented and was not added to this plan.

## Verdict

Vigil is ready to begin runtime orchestration integration after the first
implementation gate:

1. fix execution lease heartbeat and owner fencing;
2. introduce current assessment/plan/authorization binding at dispatch;
3. add aggregate runtime budgets;
4. make standalone runtime results update shared stage/provenance state;
5. isolate project environment metadata inspection without executing
   assessed-project binaries.

Reconnaissance and offline analysis should be integrated first. Controlled
validation should remain separately opt-in until concurrency, recovery
freshness and aggregate budgets are complete. Correlation/report integration
can follow once recon/analysis/validation evidence identities are correct.

## 11. Phase 7.5.3 implementation follow-up

This section records the subsequent implementation; sections 1-10 describe the
earlier read-only baseline review.

### Implemented behavior

- `AssessmentRecord` now derives and persists `local_target_authorized` only
  when the existing authorization confirmation is true and the registered
  target host is exactly `localhost` or a loopback IP. The plan carries the
  same assessment-bound marker. No separate local-mode checkbox or global
  private-network opt-in was added.
- `PlannerAgent` accepts those exact authorized loopback targets without
  enabling private-network targets. `SafeScopedHttpClient` allows a
  localhost-only plan only when every resolved address is loopback; metadata
  and link-local blocks, IP pinning, GET/HEAD-only behavior, redirect
  enforcement and response caps remain in place.
- The execution endpoint now generates/persists a plan when a target and
  authorization are present. It automatically performs target-facing
  reconnaissance and existing controlled validation only for the explicitly
  authorized localhost scope. Non-local targets are not contacted by
  automatic orchestration. Existing current-plan reconnaissance can still
  feed offline analysis and correlation.
- Runtime analysis remains deterministic; findings remain suspected until the
  existing controlled validator records evidence. Interrupted validation is
  not automatically repeated. Long-running reconnaissance and validation
  renew the execution lease and cancel the operation if ownership is lost.
- Reconnaissance and validation retain their existing independent hard limits;
  no new shared assessment-wide request/time budget was added.
- Report snapshots project terminal assessment/execution status before the
  snapshot is persisted. The desktop refreshes its assessment list after the
  report stage succeeds and reloads history for the selected assessment.
- Reconnaissance remains static HTTP/HTML/header inspection. Streamlit
  JavaScript, widgets, browser rendering and authenticated application state
  are not inspected.

### Verification and remaining acceptance limits

- Final automated suites: 733 backend tests passed, 10 skipped; 100 desktop
  tests passed. The backend run emitted one existing Starlette/AnyIO
  deprecation warning. Mongo integration tests are guarded to use
  `vigil_test_db`; no test was configured to use `vigil_db`.
- A single bounded GET to the previously authorized local URL
  `http://localhost:8501/` passed target-scope validation but failed to connect
  (`All connection attempts failed`). No local server was listening at
  verification time, so successful live reconnaissance and persistence were
  not demonstrated.
- The Vigil desktop window was not available for a manual GUI navigation
  session. The report-refresh interaction is covered by desktop tests, not
  manual UI acceptance.
- The earlier review's remaining concerns still apply where not addressed
  above, including process-local validation recovery and the project
  environment metadata inspection boundary. The combined runtime budget is
  still stage-specific rather than assessment-wide. No external target or
  production database record was accessed for this implementation.

**Updated verdict:** localhost-only runtime orchestration is implemented and
the automated suites pass. Live acceptance remains incomplete until the
authorized local application is listening and the report is verified from a
persisted assessment; no claim is made that JavaScript-rendered Streamlit
behavior is assessed.
