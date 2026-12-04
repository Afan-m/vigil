# Consolidated Assessment Reporting Design

## Status and source requirements

This design implements the supplied Step 4.10 requirements. The named SRS v0.7,
SDD v0.7, and UI Design Document v1.0 were not available in the workspace at
implementation time; their requirements could not be independently verified.

## Scope and report lifecycle

A report is an immutable, versioned snapshot of persisted assessment data. A
`POST /api/assessments/{assessment_id}/reports` request reads the current
assessment, findings, plan, reconnaissance report, vulnerability-analysis
report, validation history, and correlations, then persists a new report UUID.
Repeated requests create new versions. They do not update or delete older
reports.

The report records a schema version (`1.0`), generation timestamps, the IDs and
sanitized content of available source records, canonical findings, phase
coverage, counts, verdict rationale, and limitations. Reads span independent
MongoDB collections without a transaction; each report labels itself as a
best-effort, non-transactional snapshot.

## Verdict precedence

The verdict is deterministic:

1. **At Risk** when at least one canonical finding has persisted
   `validation_status="validated"`.
2. **Inconclusive** when there are suspected, inconclusive, or otherwise
   unrecognized finding statuses, or any report phase is partial or unknown.
3. **No Issues Found** only when there are no validated or unresolved canonical
   findings and every represented phase has complete coverage.

Candidates in vulnerability-analysis reports are not canonical validated
findings. They are included as source artifacts but never promoted by reporting.
Rejected findings do not trigger At Risk. A persisted validated finding takes
precedence over coverage uncertainty.

## Coverage and limitations

Coverage is reported independently for planning, source scanning, dependency
scanning, reconnaissance, vulnerability analysis, validation, and correlation.
Source and dependency scan completion is always `unknown`: the current
assessment status is shared by both endpoints, and no per-run scan record is
persisted. An empty findings list is not treated as proof of a successful
zero-finding scan.

Reconnaissance, vulnerability-analysis, and validation status is derived only
from their persisted report records. Correlation documents establish that
relationships exist, but do not establish that generation ran to completion;
correlation coverage therefore remains unknown. Missing reports are not proof
that a phase was never run or that it completed without findings.

## Persistence

MongoDB stores report versions in `assessment_reports`. Each document uses the
report UUID as `_id`; `assessment_id` associates it to an assessment, and
`generated_at` supports newest-first history. UUIDs use standard BSON UUID
representation, timestamps are timezone-aware UTC, and the collection uses a
repeatable `(assessment_id, generated_at DESC)` index. The repository is
application-scoped and shares the existing MongoDB client. The in-memory
repository is only a test fake and is not durable across process restarts.

## API

- `POST /api/assessments/{assessment_id}/reports` creates a version.
- `GET /api/assessments/{assessment_id}/reports?limit=...` lists up to 100
  recent versions.
- `GET /api/assessments/{assessment_id}/reports/latest` retrieves the latest
  version.
- `GET /api/assessments/{assessment_id}/reports/{report_id}` retrieves a
  version only within its assessment.
- `GET .../{report_id}/export.json` and `GET .../{report_id}/export.html`
  export a stored version.

HTML is rendered from a fixed template and escapes every dynamic text value.
JSON uses the report's public schema. Unknown assessments and assessment/report
mismatches return 404; database failures return a sanitized 503.

## Data minimization

Assessment source paths are not copied into reports. Target URLs, finding
messages, nested runtime metadata, and source report fields are sanitized on a
copy. Secret-bearing field names (including authorization, cookie, credential,
token, and key fields) are redacted; text and nested collection sizes are
bounded; at most 250 findings are included per snapshot while aggregate counts
cover all canonical findings. Truncation is recorded as a limitation. Existing reconnaissance,
vulnerability, validation, and correlation sanitizers are reused through their
repository/model paths, with an additional recursive reporting sanitizer for
arbitrary canonical finding metadata.

No source findings, dependency findings, validation states, or scanner inputs
are modified while generating a report.
