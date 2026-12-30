"""The HTML report of the rule findings, and the order findings are shown in.

Used by the desktop GUI. Needs no GUI framework, so that other callers
can write the same report without PyQt5.
"""

from __future__ import annotations

import html
from collections.abc import Iterable
from datetime import UTC, datetime

from corrobora.parsers.correlation_engine import NO_FINDINGS_TEXT
from corrobora.parsers.source_files import RunCoverage, not_fully_read
from corrobora.rules.base import CorrelationFinding, Severity

RULE_WEIGHT_NOTE = (
    "Severity and rule weight (0-100) are fixed for each kind of finding, to set the "
    "order of review. They are not calculated from the evidence, and the weight is not a "
    "probability."
)


NO_COVERAGE_NOTE = (
    "This report was made without a list of the files examined, so it does not say "
    "whether any file could not be read or any rule failed."
)


def _coverage_html(coverage: RunCoverage | None) -> str:
    """Render what could not be examined, then every source file's hash."""
    if coverage is None:
        return f'<p class="subtitle">{html.escape(NO_COVERAGE_NOTE)}</p>'
    problems = [
        f"{file.status.value.capitalize()}: {file.path}: {file.reason}"
        for file in not_fully_read(coverage.source_files)
    ]
    problems += [f"Not read: {path}: {reason}" for path, reason in coverage.unread]
    problems += [f"Rule failed: {rule}: {error}" for rule, error in coverage.rule_errors]
    problems += [f"Not examined, by choice: {text}" for text in coverage.skipped]
    items = "".join(f"<li>{html.escape(problem)}</li>" for problem in problems)
    rows = "".join(
        f"<tr><td>{html.escape(file.path)}</td><td>{file.status.value}</td>"
        f"<td>{file.sha256 or 'not available'}</td></tr>"
        for file in coverage.source_files
    )
    listed = f"<ul>{items}</ul>" if items else "<p>Nothing to report.</p>"
    return (
        f"<h2>Not examined, or only in part</h2>{listed}"
        "<h2>Source files</h2><table><thead><tr><th>File</th><th>Read</th><th>SHA-256</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
        f'<p class="subtitle">{html.escape(coverage.hash_note)}</p>'
    )


def findings_to_html(
    findings: list[CorrelationFinding],
    title: str = "Corrobora Findings",
    case_data: dict[str, str] | None = None,
    coverage: RunCoverage | None = None,
) -> str:
    """Render correlation findings as a self-contained HTML report.

    All text is HTML-escaped to prevent malformed/malicious artifact
    content (e.g. a crafted filename) from breaking the report.

    Args:
        findings: The findings to render, in display order.
        title: A title for the report.
        case_data: Optional case metadata (examiner, case number, etc.,
            as entered via the GUI's "Case Data" dialog) to render as
            a header block above the findings table. Blank values are
            omitted; no block is rendered if ``case_data`` is ``None``
            or every value is blank.
        coverage: What the run could and could not examine. Without it,
            the report says that this is not known.

    Returns:
        A complete, self-contained HTML document as a string.
    """
    case_data_rows = [
        f"<tr><th>{html.escape(key)}</th><td>{html.escape(value)}</td></tr>"
        for key, value in (case_data or {}).items()
        if value.strip()
    ]
    case_data_html = (
        f'<table class="case-data">{"".join(case_data_rows)}</table>' if case_data_rows else ""
    )
    rows = []
    for finding in findings:
        evidence_html = "<br>".join(html.escape(e) for e in finding.evidence)
        sources_html = "<br>".join(html.escape(s) for s in finding.source_paths)
        rows.append(
            f'<tr class="sev-{finding.severity.value}">'
            f"<td>{html.escape(finding.severity.value.upper())}</td>"
            f"<td>{finding.score}</td>"
            f"<td>{html.escape(finding.rule_name)}</td>"
            f"<td>{html.escape(finding.description)}</td>"
            f"<td>{evidence_html}</td>"
            f"<td>{sources_html}</td>"
            f"</tr>"
        )
    table_rows = "\n".join(rows) if rows else (
        f'<tr><td colspan="6">{html.escape(NO_FINDINGS_TEXT)}</td></tr>'
    )
    generated_at = datetime.now(UTC).isoformat()

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; margin: 1.5rem;
          background: #fafafa; color: #1a1a1a; }}
  h1 {{ font-size: 1.4rem; margin-bottom: 0.2rem; }}
  .subtitle {{ color: #555; margin-bottom: 1rem; font-size: 0.85rem; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff;
           box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  th, td {{ border: 1px solid #e0e0e0; padding: 6px 10px; font-size: 0.85rem;
            text-align: left; vertical-align: top; }}
  th {{ background: #2d2d2d; color: #fff; }}
  tr.sev-high {{ background: #fdecea; }}
  tr.sev-medium {{ background: #fff8e1; }}
  tr.sev-low {{ background: #eaf2f8; }}
  tr.sev-info {{ background: #f4f4f4; }}
  table.case-data {{ width: auto; margin-bottom: 1rem; }}
  table.case-data th {{ background: #eee; color: #1a1a1a; text-align: right; }}
</style>
</head>
<body>
<h1>{html.escape(title)}</h1>
<div class="subtitle">
Generated {html.escape(generated_at)} &middot; {len(findings)} finding(s)
</div>
{case_data_html}
<table>
<thead><tr>
<th>Severity</th><th>Rule weight</th><th>Rule</th><th>Description</th><th>Evidence</th><th>Sources</th>
</tr></thead>
<tbody>
{table_rows}
</tbody>
</table>
<p class="subtitle">{html.escape(RULE_WEIGHT_NOTE)}</p>
{_coverage_html(coverage)}
</body>
</html>
"""


def sort_for_review(findings: Iterable[CorrelationFinding]) -> list[CorrelationFinding]:
    """Return the findings by severity, then by rule weight, highest first.

    Findings that are equal in both keep their order.
    """
    return sorted(
        findings, key=lambda f: (list(Severity).index(f.severity), f.score), reverse=True
    )
