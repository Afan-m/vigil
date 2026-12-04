"""Safe JSON and HTML export for consolidated assessment reports."""

from html import escape
import json

from app.reporting.models import ConsolidatedAssessmentReport


def render_report_json(report: ConsolidatedAssessmentReport) -> str:
    """Serialize a report using its public JSON representation."""
    return json.dumps(
        report.model_dump(mode="json"),
        ensure_ascii=False,
        indent=2,
    )


def render_report_html(report: ConsolidatedAssessmentReport) -> str:
    """Render a self-contained HTML report with all dynamic text escaped."""
    finding_rows = "".join(
        "<tr>"
        f"<td>{escape(str(finding.finding_id))}</td>"
        f"<td>{escape(finding.title)}</td>"
        f"<td>{escape(finding.severity or 'unknown')}</td>"
        f"<td>{escape(finding.validation_status)}</td>"
        f"<td>{escape(finding.origin)}</td>"
        "</tr>"
        for finding in report.findings
    )
    if not finding_rows:
        finding_rows = '<tr><td colspan="5">No canonical findings recorded.</td></tr>'

    coverage_rows = "".join(
        "<tr>"
        f"<td>{escape(item.phase)}</td>"
        f"<td>{escape(item.status.value)}</td>"
        f"<td>{escape(item.detail)}</td>"
        "</tr>"
        for item in report.coverage
    )
    limitation_items = "".join(
        f"<li>{escape(limitation)}</li>" for limitation in report.limitations
    )

    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>Vigil Assessment Report</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:72rem;"
        "margin:2rem auto;padding:0 1rem;color:#17202a}table{border-collapse:"
        "collapse;width:100%;margin:1rem 0}th,td{border:1px solid #ccd1d1;"
        "padding:.5rem;text-align:left}th{background:#f2f4f4}small{color:#566573}"
        "</style></head><body>"
        "<h1>Vigil Assessment Report</h1>"
        f"<p><strong>Verdict:</strong> {escape(report.verdict.value)}</p>"
        f"<p>{escape(report.verdict_rationale)}</p>"
        f"<p><strong>Assessment:</strong> {escape(str(report.assessment_id))}"
        f" &nbsp; <strong>Report:</strong> {escape(str(report.report_id))}</p>"
        f"<small>Schema {escape(report.schema_version)} · Generated "
        f"{escape(report.generated_at.isoformat())}</small>"
        "<h2>Coverage</h2><table><thead><tr><th>Phase</th><th>Status</th>"
        f"<th>Details</th></tr></thead><tbody>{coverage_rows}</tbody></table>"
        "<h2>Findings</h2><table><thead><tr><th>ID</th><th>Title</th>"
        "<th>Severity</th><th>Validation status</th><th>Origin</th></tr>"
        f"</thead><tbody>{finding_rows}</tbody></table>"
        "<h2>Counts</h2>"
        f"<p>Total: {report.counts.total_findings}; validated: "
        f"{report.counts.validated}; suspected: {report.counts.suspected}; "
        f"rejected: {report.counts.rejected}; inconclusive: "
        f"{report.counts.inconclusive}</p>"
        f"<h2>Limitations</h2><ul>{limitation_items}</ul>"
        "</body></html>"
    )

