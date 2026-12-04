# Phase 5.3 Gap Analysis

## Executive summary

The backend has strong evidence for authorization, scope enforcement, source/dependency scanning, reconnaissance resource limits, sanitization, report versioning, validation recovery and MongoDB persistence. The main backend gaps are:

1. Live public-API positive SQLi/XSS acceptance is not demonstrated.
2. Positive source-to-runtime correlation is unit/Mongo tested but not demonstrated through a real public-API fixture.
3. Per-run source/dependency/recon coverage is not fully persisted in separate scan records.
4. Desktop UI, network/host mode, post-exploitation, event logging, remediation library and backup/restore remain incomplete or absent.

## Highest-priority gaps

| Priority | Gap | Security/acceptance impact | Evidence | Recommended action |
|---|---|---|---|---|
| P0 | SQLi/XSS live candidate path | FR-16/FR-17 are only unit-tested in mocks or synthetic findings. | SQLi 34/34 pass; XSS 34/34 pass. The analyzer generates no input-handling candidate in the controlled app. | Determine whether the normal API can construct a supported candidate. Do not add detection rules solely to force validation. |
| P0 | Positive correlation live path | FR-22 and SDD 3.8 remain not demonstrated end-to-end. | 30 correlation tests pass, including medium/high engine cases and fail-open/fail-closed routes. No public-API positive fixture was run. | Create a supported source fixture and matching runtime/vulnerability artifacts through normal APIs/repositories, then verify restart. |
| P1 | Run/coverage provenance | Reports cannot prove source/dependency scan completion; recon partialness is not always tied to per-run coverage in source data. | Consolidated reporting marks source/dependency coverage unknown and now uses recon completion status. | Add assessment-scoped scan-run records and derive coverage from persisted completion. |
| P1 | Operational event persistence | UI and FR-14 require assessment-linked timestamps/actions. | No event repository/API was found. | Add a minimal assessment event store before desktop monitor integration. |
| P1 | Not-Assessed report structure | FR-38 requires explicit Not-Assessed areas. | Validation reports and report limitations exist, but no complete structured Not-Assessed list was found. | Add report fields or coverage entries for excluded/protected/unsupported areas. |
| P1 | Remediation guidance | FR-41 expects deterministic guidance. | No dedicated tested remediation library was found. | Implement a versioned static library or mark as future approved scope. |
| P2 | Desktop/UI implementation | FR-01/2/39 and UI 3-10 require desktop shell and live views. | No PySide6/Qt implementation exists. | Begin desktop milestone only after backend blockers above are resolved or explicitly accepted. |
| P2 | Optional network/host and post-exploitation | SRS scope includes optional modes but FR-11 and AC-Network remain open. | No implementation or tests. | Keep in a separate milestone with explicit authorization and safe tooling decisions. |
| P2 | Backup/restore | UI 10/13 lists backup/restore as approved UI extension requiring backend implementation. | No backup/restore API. | Separate implementation and test milestone. |

## SQLi/XSS gap details

- SQLi unit tests verify positive boolean differential, identical-response rejection, unknown SQL context, length-only ambiguity, database error handling, scope failure, budgets and persistence models.
- XSS unit tests verify ordinary reflection, escaped content rejection, raw tag detection, text/attribute/script contexts, CSP handling, scope protection and inconclusive outcomes.
- Neither suite proves a real loopback public-API candidate was produced by the normal vulnerability analyzer.
- The current analyzer rules generate HSTS, component-version-disclosure and sensitive-path candidates. HSTS is suppressed for loopback/private targets. The supported exploitation dispatch requires `INPUT_HANDLING_SURFACE`.
- Therefore live SQLi/XSS acceptance is **NOT VERIFIED**, not PASS.
- The correct gap closure is not to add SQLi/XSS analyzer rules or weaken validators; it is to determine whether a normal candidate can be created through an approved, evidence-producing workflow.

## Correlation gap details

- FastAPI, Flask, call-path, ambiguous-route, unrelated-location and dependency exclusion behavior are unit tested.
- The engine requires current-plan reconnaissance and vulnerability report provenance.
- Medium correlations require route/source/runtime matching.
- High correlations require persisted validation or dataflow evidence.
- No positive live public-API correlation was run against a real local source and runtime app.
- Dependency findings are excluded.
- The real implementation can theoretically support positive correlation for a `GET`/`HEAD` route if source, runtime candidate and validated evidence all meet the current engine constraints.

## Security implications

- SQLi and XSS should remain conservative; false positives can cause At Risk verdict misuse.
- Correlation is correctly a lead and must not prove root cause or exploitability.
- Reconnaissance, scope and request-budget controls passed unit/integration evidence.
- Unknown source/dependency coverage prevents a No issues found in tested scope verdict, which is the safe behavior.
- A public-API candidate bypass would weaken evidence gates and should not be used to claim acceptance.

## Recommended implementation order

1. Persist source/dependency/recon run coverage with stable record IDs.
2. Decide and implement a supported normal SQLi/XSS candidate source, if one exists in the approved analyzer model.
3. Run a real positive local correlation fixture through public APIs and Mongo restart.
4. Implement structured Not-Assessed areas and deterministic remediation guidance.
5. Add assessment event persistence and mid-run recovery tests.
6. Approve a desktop milestone with health, assessment, findings, correlation and report screens.
7. Add optional network/host/post-exploitation only in a separate authorized milestone.
