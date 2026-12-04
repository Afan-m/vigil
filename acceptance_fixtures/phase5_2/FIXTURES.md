# Phase 5.2 controlled fixtures

These fixtures are isolated from Vigil's production application code. The API
test runner starts the target application on loopback only and authorizes each
assessment explicitly.

## `test_app`

`test_app/main.py` is a small FastAPI host for the route handlers in
`source_fixture/routes.py`. It binds to `127.0.0.1`; it must not be exposed on a
network interface.

## `source_fixture`

- `/`: healthy control route. It uses MD5 only on a fixed test string to
  provide a harmless Semgrep-detectable source finding.
- `/items?id=1`: deterministic, in-memory boolean-differential behavior. It
  parses only a numeric ID and simple integer equality; it does not execute SQL
  or access a database.
- `/search?q=...`: reflects input as inert text inside an HTML element. The
  existing XSS validator may inspect its response, but no JavaScript is present
  or executed.
- `/server-status`: returns a fixed harmless status string and supports passive
  sensitive-path candidate analysis.
- `/bulk`: returns 500 deterministic same-origin links for request-budget
  testing; each `/probe/{item_id}` route returns a fixed response.
- `/__test/stats`: loopback-only harness endpoint that reports request methods
  and paths to verify actual dispatch counts.
- `/redirect-in-scope`: redirects only to the fixture's `/server-status`.
- `/slow`: waits two seconds for the single local deadline test.
- `requirements.txt`: pins `urllib3==1.26.5` for a reproducible dependency
  audit. The application does not import or use this package.

No fixture performs state changes, data extraction, external requests, or
JavaScript execution. The SQLi-like route does not use a SQL engine. The weak
hash is computed from a fixed test string and does not protect or expose data.
