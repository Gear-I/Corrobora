"""The results as rows for tables. Needs no window toolkit.

The last value of each row is the record that it shows. Nothing is calculated here.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..correlation.report import STATUS_LABELS
from ..parsers.case_ingest import ARTIFACT_TYPES
from ..parsers.source_files import not_fully_read
from ..rules.base import SEVERITY_ORDER, CorrelationFinding, Severity
from ..rules.rule_registry import RULE_REGISTRY
from .checks import places
from .session import Results, presence_label
from .workflow import Notice

Shown = Callable[[str], str]

PROGRAMS_NOT_COMPARED = (
    "Not run, because there was no time window. With one, Corrobora checks whether Prefetch, "
    "Security 4688 / Sysmon 1, Registry BAM, and UserAssist agree on each program's "
    "execution. There is no validated default."
)


class SeverityText(str):
    """Is sorted by its weight, not by the alphabet."""

    def __new__(cls, severity: Severity) -> SeverityText:
        text = super().__new__(cls, severity.value.upper())
        text.order = SEVERITY_ORDER[severity]
        return text

    order: int

    def __lt__(self, other: Any) -> bool:
        return self.order < other.order if isinstance(other, SeverityText) else NotImplemented

    def __gt__(self, other: Any) -> bool:
        return self.order > other.order if isinstance(other, SeverityText) else NotImplemented

    __hash__ = str.__hash__


def finding_rows(
    results: Results, shown: Shown = str,
    covered: Callable[[CorrelationFinding], bool] = lambda _: False,
) -> list[tuple[Any, ...]]:
    """Severity, rule weight, group, rule, description.

    Covered descriptions tell only what the finding is about.
    """
    groups = {name: rule.category.replace("_", " ") for name, rule in RULE_REGISTRY.items()}
    return [
        (
            SeverityText(finding.severity), finding.score, groups.get(finding.rule_name, "other"),
            finding.rule_name,
            shown(
                f"(covered) {'; '.join(places(finding))}" if covered(finding)
                else finding.description
            ), finding,
        )
        for finding in results.findings
    ]


def program_rows(results: Results) -> list[tuple[Any, ...]]:
    """Program, result, sources that agree."""
    return [
        (
            program.subject, STATUS_LABELS[program.status],
            ", ".join(source.label for source in program.sources if source.in_window) or "-",
            program,
        )
        for program in results.programs or ()
    ]


def application_rows(results: Results) -> list[tuple[Any, ...]]:
    """Name, in how many of the examined artifact types, and then each type."""
    return [
        (
            app.application, f"{app.found_count} of {app.examined_count}",
            *(presence_label(presence) for presence in app.presence), app,
        )
        for app in results.applications
    ]


def application_types(results: Results) -> list[str]:
    """The names of the columns with artifact types."""
    return [
        presence.artifact_type for app in results.applications[:1] for presence in app.presence
    ]


def file_rows(results: Results, shown: Shown = str) -> list[tuple[Any, ...]]:
    """File, artifact type, how far it was read, SHA-256, reason."""
    kinds = {kind: name for kind, (_, name) in ARTIFACT_TYPES.items()} | {"zip": "ZIP file"}
    rows: list[tuple[Any, ...]] = [
        (
            shown(file.path), kinds.get(file.kind, file.kind), file.status.value,
            file.sha256 or "not available", shown(file.reason or ""), file,
        )
        for file in results.coverage.source_files
    ]
    return rows + [
        (shown(path), "", "not read", "not available", shown(reason), None)
        for path, reason in results.coverage.unread
    ]


def file_details(row: tuple[Any, ...]) -> str:
    """One file of :func:`file_rows`."""
    path, kind, read, sha256, reason, _ = row
    return "\n".join([
        f"File: {path}", f"Artifact type: {kind or '-'}", f"Read: {read}", f"SHA-256: {sha256}",
        *([f"\nReason: {reason}"] if reason else []),
    ])


def program_note(results: Results) -> str:
    """What the list of programs shows, and what it does not."""
    if results.programs is None or results.time_window is None:
        return PROGRAMS_NOT_COMPARED
    return (
        f"{len(results.programs):,} program(s) with execution evidence. Time window: "
        f"{int(results.time_window.total_seconds())} second(s), as entered; not a validated "
        "forensic threshold. Results short of Corroborated do not establish deletion or "
        "anti-forensic activity; examiner review is required."
    )


def coverage_notices(results: Results, shown: Shown = str) -> list[Notice]:
    """What was not examined. It belongs to the results, so it stands above them."""
    coverage = results.coverage
    notices = []
    incomplete = len(not_fully_read(coverage.source_files)) + len(coverage.unread)
    if incomplete:
        notices.append(Notice(
            "problem",
            f"{incomplete:,} file(s) or folder(s) were not read, or only in part. They are "
            "listed under “Files”.",
        ))
    notices += [
        Notice("problem", f"Rule failed: {rule}: {shown(error)}")
        for rule, error in coverage.rule_errors
    ]
    left_out = [*coverage.skipped, *(f"rule {rule}" for rule in coverage.rules_not_run)]
    if left_out:
        notices.append(Notice("check", f"Left out by choice: {', '.join(left_out)}."))
    if coverage.choice_note:
        notices.append(Notice("quiet", coverage.choice_note))
    return notices
