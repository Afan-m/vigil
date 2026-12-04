# Vigil Phase 5.3 Acceptance Report

## 1. Documents inspected

The following documents were present and inspected:

- [Vigil SRS v0.7](Vigil%20%E2%80%94%20Software%20Requirements%20Specification%20(SRS)%20v0.7.docx), 19 November 2026
- [Vigil SDD v0.7](Vigil%20%E2%80%94%20Software%20Design%20Description%20(SDD)%20v0.7.docx), 19 November 2026
- [Vigil UI Design Document v1.0](Vigil_UI_Design_Document_v1.0.docx)

The SRS/SDD/UI baseline was extracted with paragraph and table text. No document conflict or missing version was found.

## 2. Requirements extracted

The traceability matrix includes SRS FR-01 through FR-44, NFR-01 through NFR-08, SDD component/data/deployment/test requirements, UI screen and engineering-decision requirements, and acceptance criteria. UI-only decisions are distinguished from SRS/SDD requirements.

The traceability matrix is [requirements_traceability_matrix.md](requirements_traceability_matrix.md). The gap analysis is [phase5_3_gap_analysis.md](phase5_3_gap_analysis.md).

## 3. Traceability summary

| Status | Count |
|---|---:|
| PASS | 18 |
| PARTIAL | 17 |
| NOT IMPLEMENTED | 11 |
| NOT VERIFIED | 5 |
| FAIL | 0 |

## 4. SQLi validation results

Command:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests\test_sqli_validator.py -v
```

Result: **34 passed, 0 failed, 0 skipped**.

Verified:

- Reproducible boolean differential can produce VALIDATED.
- Identical responses produce REJECTED.
- Database errors alone remain INCONCLUSIVE.
- Timeout, unstable baseline, 500, WAF block, length-only difference and negative-control mismatch do not validate.
- Unknown context and duplicate/empty parameters fail safely.
- Scope, excluded paths and budgets fail closed.
- Finding eligibility and candidate compatibility work.

This is unit/mock evidence. A real loopback app plus normal public-API candidate workflow was not generated, so live SQLi positive acceptance is **NOT VERIFIED**.

## 5. XSS validation results

Command:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests\test_xss_validator.py -v
```

Result: **34 passed, 0 failed, 0 skipped**.

Verified:

- Ordinary text, attribute and script contexts are classified safely.
- Raw custom markup alone remains inconclusive, not executable XSS.
- Attribute breakout without execution evidence is not validated.
- HTML escaping produces REJECTED.
- 403, 500, timeout and inconsistent confirmation remain INCONCLUSIVE.
- Scope and excluded paths fail closed.
- CSP is treated as mitigating evidence, not automatic masking.

No browser automation or JavaScript execution was introduced. Live public-API candidate acceptance is **NOT VERIFIED**.

## 6. Correlation results

Commands:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests\test_correlation_mapper.py backend\tests\test_correlation_engine.py backend\tests\test_correlation_api.py backend\tests\test_correlation_repository.py -v
```

Result: **30 passed, 0 failed, 0 skipped**.

Verified:

- FastAPI and Flask route mapping.
- Route prefixes and typed path matching.
- Dynamic and unsupported routes fail closed.
- Ambiguous registrations are rejected.
- Medium route associations are created.
- High confidence requires validation or dataflow evidence.
- Dependency findings are excluded.
- Plan and provenance rules preserve/stale/prohibit evidence correctly.
- Mongo correlation serialization and isolation tests pass.

No real public-API positive source/runtime correlation was exercised. Positive live correlation is **NOT VERIFIED**. The implementation does not match titles or endpoint strings alone.

## 7. MongoDB persistence and restart results

Command:

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
.\.venv\Scripts\python.exe -m pytest backend\tests\test_exploitation_mongo.py backend\tests\test_correlation_mongo_integration.py backend\tests\test_assessment_report_mongo_integration.py backend\tests\test_reconnaissance_mongo.py -v
```

Result: **20 passed, 0 failed, 0 skipped**.

Verified:

- Exploitation report round trips and assessment isolation.
- Recovery report retention and idempotency.
- Correlation restart persistence.
- Consolidated report version restart persistence.
- Reconnaissance partial metadata round trips.
- Client recreation and vulnerability/report ingestion.
- Evidence sanitization and database error sanitization.

No database or collection was dropped, and `vigil_db` was not modified.

## 8. Security and persistence regression results

| Item | Classification | Evidence |
|---|---|---|
| Missing bearer credentials rejected | PASS | `test_api_auth.py`; public-API run returned 401. |
| Invalid bearer credentials rejected | PASS | `test_api_auth.py`; public-API run returned 401. |
| Missing production API key fails closed | PASS | API auth unit tests. |
| Assessment authorization | PASS | Planner/assessment tests and public-API 400 control. |
| Target scope/excluded paths | PASS | Scope guard, recon and validator suites. |
| Reconnaissance 200-request hard cap | PASS | Phase 5.2 public-API run and reconnaissance tests. |
| Reconnaissance 300-second deadline | PASS | Reconnaissance tests/public-API deadline fixture. |
| Redirect scope | PASS | Reconnaissance/safe-client tests and loopback run. |
| GET/HEAD-only dispatch | PASS | Reconnaissance/scope implementation and tests. |
| Source scan read-only | PASS | Controlled source-hash check; Semgrep/pip-audit API tests. |
| Runtime validation does not mutate source/dependency findings | PASS | Canonical finding preservation tests/public workflow. |
| Unsupported findings remain NOT_ASSESSED | PASS | Exploitation and public-API fixture. |
| Validation evidence persists/recoverable | PASS | Exploitation Mongo/recovery suites. |
| Partial recon remains partial in report | PASS | Reporting regression test and public-API run. |
| Only persisted validated finding produces At Risk | PASS | Reporting verdict tests. |
| Unknown coverage cannot produce No issues found | PASS | Reporting verdict tests. |
| Sensitive values redacted | PASS | Sanitizer/repository/report tests and public-API redaction check. |
| HTML report escapes untrusted content | PASS | Reporting escape test and public-API export check. |

## 9. Defects found and fixes made

One defect was found and fixed during the prior acceptance pass:

- **Partial reconnaissance coverage misreported as complete.**
  - Root: report builder checked only `errors_encountered` instead of `completion_status`.
  - Fix: `backend/app/reporting/snapshot.py` now marks a persisted partial reconnaissance report as partial.
  - Regression: `backend/tests/test_reporting.py::test_report_builder_marks_budget_partial_reconnaissance`.

No SQLi, XSS or correlation code defect was demonstrated during this Phase 5.3 review.

## 10. Controlled Phase 5.2 public-API evidence

The previous controlled loopback/Mongo workflow completed successfully:

- 3 unique assessments created.
- Main recon: 6 requests, completed.
- Budget recon: exactly 200 actual dispatches, partial.
- Deadline recon: exactly 1 dispatch, partial at 1.0 second.
- 1 Semgrep source finding.
- 10 pip-audit dependency findings.
- 2 runtime information-disclosure candidates.
- Unsupported candidates remained `NOT_ASSESSED`.
- 0 correlations were produced, honestly recorded as absent evidence.
- Consolidated report was INCONCLUSIVE.
- Restart persistence passed for assessment, plan, findings, recon, analysis, validation, reports and exports.

## 11. Focused and full test totals

| Suite | Result |
|---|---|
| SQLi validator | 34 passed |
| XSS validator | 34 passed |
| Correlation mapper/engine/API/repository | 30 passed |
| Mongo restart/persistence subset | 20 passed |
| Full backend suite | 687 passed, 0 failed, 0 skipped, 1 warning |

Full command:

```powershell
$env:VIGIL_TEST_MONGODB_URI = "mongodb://localhost:27017/vigil_test_db"
.\.venv\Scripts\python.exe -m pytest backend\tests -v
```

Exact full-suite result: **687 passed, 0 failed, 0 skipped, 1 warning in 7.76 seconds**.

## 12. Outstanding risks and limitations

- SQLi/XSS live candidate acceptance is not demonstrated.
- Positive source/runtime correlation is not demonstrated through public API and real source/runtime fixtures.
- Source/dependency per-run coverage is not persisted.
- Desktop UI is absent.
- Network/host mode and post-exploitation are not implemented.
- Event logging, deterministic remediation guidance and backup/restore are incomplete or absent.
- Optional network/host and UI-specific features must not be treated as backend requirements already satisfied.
- Unit test paths using mocks are not evidence of real target behavior.

## 13. Recommended next milestone

Proceed to desktop UI integration **only** in one of these modes:

### READY WITH DOCUMENTED LIMITATIONS

The backend is sufficiently stable for desktop UI integration if the UI milestone explicitly excludes live SQLi/XSS positive acceptance, positive live correlation, network/host mode, post-exploitation, event logging and backup/restore until dedicated backend milestones approve them.

Blocking acceptance issues remain only for claims that require actual SQLi/XSS/live correlation evidence. They do not by themselves prevent UI scaffolding and API integration when surfaced as explicit NOT VERIFIED limitations.
