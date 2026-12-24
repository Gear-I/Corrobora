"""Plain-text rendering of program-execution corroboration findings.

The output is intentionally plain: what each source showed, the result,
and a short explanation. It states the configured correlation window
and never labels a discrepancy as anti-forensic activity.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from corrobora.correlation.download_execution import (
    DOWNLOAD_STATUS_LABELS,
    DownloadFinding,
    ExecutionMatch,
    comparable_path,
)
from corrobora.correlation.program_execution import (
    SOURCE_LABELS,
    UNMEASURED_STARTS,
    CorroborationStatus,
    ProgramExecutionFinding,
    SourceObservation,
    exit_follows_later_start,
)
from corrobora.models.evidence import (
    EvidenceRecord,
    EvidenceType,
    TimestampAnchor,
)
from corrobora.parsers.Base import ArtifactType

_RULE = "-" * 48

STATUS_LABELS = {
    CorroborationStatus.CORROBORATED: "CORROBORATED",
    CorroborationStatus.PARTIALLY_CORROBORATED: "PARTIALLY CORROBORATED",
    CorroborationStatus.NEEDS_REVIEW: "NEEDS REVIEW",
}


def render_program_execution_report(finding: ProgramExecutionFinding) -> str:
    """Render one finding as a plain-text report.

    Args:
        finding: The finding to render.

    Returns:
        The report text, ending with a newline.
    """
    lines = [
        "CORROBORA",
        "Cross-Artifact Analysis",
        "",
        "Finding: Program Execution",
        f"Subject: {finding.subject}",
        f"Correlation window: {_format_window(finding.window)} "
        "(configured; not a validated forensic threshold)",
        "",
        "Evidence",
        _RULE,
    ]
    for source in finding.sources:
        lines.append("")
        lines.extend(_source_lines(source, finding))
    lines += ["", _RULE, "", f"Result: {STATUS_LABELS[finding.status]}", ""]
    for sentence in finding.explanation:
        lines.append(sentence)
    return "\n".join(lines) + "\n"


def _source_lines(source: SourceObservation, finding: ProgramExecutionFinding) -> list[str]:
    lines = [source.label, f"Observed: {'Yes' if source.observed else 'No'}"]
    record = source.representative
    if record is None:
        return lines

    if record.timestamp is None:
        lines.append("Timestamp: none usable (not stored, or not readable)")
    else:
        stamp = record.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
        is_exit = record.timestamp_semantics.anchor is TimestampAnchor.PROCESS_END
        if is_exit:
            stamp += " (read as process exit; measured for BAM on one machine)"
        if record.timestamp_semantics in UNMEASURED_STARTS:
            stamp += " (last run; offset from process start not yet measured)"
        if not source.in_window and finding.status is not CorroborationStatus.NEEDS_REVIEW:
            stamp += _outside_group_note(source, finding)
        lines.append(f"Timestamp: {stamp}")
    lines.extend(_detail_lines(record))
    if record.artifact_type is ArtifactType.REGISTRY:
        # record_ref is the full key path plus value name, too long to
        # read inline; the key is summarized in the Location line above.
        lines.append(f"Source: {record.source_path}")
        lines.append(f"Value: {record.subject_raw}")
    elif record.artifact_type is ArtifactType.USERASSIST:
        # The value name is ROT13-encoded in the hive; record_ref keeps it
        # as stored, the decoded form is shown here.
        lines.append(f"Source: {record.source_path}")
        lines.append(f"Value (ROT13-decoded): {record.subject_raw}")
    else:
        lines.append(f"Source: {record.source_path} ({record.record_ref})")
    if len(source.evidence) > 1:
        lines.append(f"Records for this subject: {len(source.evidence)}")
    return lines


def _outside_group_note(source: SourceObservation, finding: ProgramExecutionFinding) -> str:
    """Why a source's time is not part of the agreeing group."""
    if exit_follows_later_start(source, finding.sources):
        return " (follows a later start than the agreeing start times)"
    record = source.representative
    if record is not None and record.timestamp_semantics.anchor is TimestampAnchor.PROCESS_END:
        return " (does not follow the agreeing start times)"
    return " (outside correlation window)"


def _detail_lines(record: EvidenceRecord) -> list[str]:
    metadata = record.metadata
    if record.artifact_type is ArtifactType.EVTX and metadata.get("event_id") is not None:
        return [f"Event ID: {metadata['event_id']}"]
    if record.artifact_type is ArtifactType.PREFETCH and metadata.get("run_count") is not None:
        return [f"Run count: {metadata['run_count']}{_zero_note(metadata['run_count'])}"]
    if record.artifact_type is ArtifactType.REGISTRY and metadata.get("moderator"):
        return [f"Location: {str(metadata['moderator']).upper()} ({metadata.get('user_sid')})"]
    if record.artifact_type is ArtifactType.USERASSIST:
        if metadata.get("run_count") is not None:
            return [
                f"Run count: {metadata['run_count']}{_zero_note(metadata['run_count'])}, "
                f"focus count: {metadata.get('focus_count')}"
            ]
        return [f"Data format: {metadata.get('data_format')}"]
    return []


def _zero_note(run_count: object) -> str:
    """Point out a record that names a program but counts no run of it."""
    return " (no run counted)" if run_count == 0 else ""


def _format_window(window: timedelta) -> str:
    seconds = window.total_seconds()
    if seconds == int(seconds):
        seconds = int(seconds)
    return f"{seconds} second{'s' if seconds != 1 else ''}"


_UNMEASURED_LEGEND = (
    "start? = compared as a process start, but its offset from process start "
    "has not been measured."
)

_ANCHOR_LABELS = {
    TimestampAnchor.PROCESS_START: "start",
    TimestampAnchor.PROCESS_END: "exit",
    TimestampAnchor.NOT_EXECUTION_TIME: "-",
}


def render_evidence_list(
    records: Iterable[EvidenceRecord], finding: ProgramExecutionFinding
) -> str:
    """List every execution record for a finding's subject, for examiner review.

    The report shows one record per source; this shows all of them, in
    time order with millisecond precision, so each recorded run can be
    checked individually. Records that make up the agreeing group in the
    report are marked with ``*``. Untimed records are listed last.

    Args:
        records: Evidence from any number of subjects; only
            ``PROGRAM_EXECUTION`` records for ``finding.subject`` are listed.
        finding: The finding the list accompanies.

    Returns:
        The listing, ending with a newline.
    """
    relevant = [
        r
        for r in records
        if r.evidence_type is EvidenceType.PROGRAM_EXECUTION and r.subject == finding.subject
    ]
    agreeing = {
        id(s.representative)
        for s in finding.sources
        if s.in_window and s.representative is not None
    }
    earliest = datetime.min.replace(tzinfo=UTC)
    relevant.sort(key=lambda r: (r.timestamp is None, r.timestamp or earliest))

    counts: dict[str, int] = {}
    for record in relevant:
        label = SOURCE_LABELS.get(record.artifact_type, record.artifact_type.value)
        counts[label] = counts.get(label, 0) + 1
    summary = ", ".join(f"{count} {label}" for label, count in counts.items())

    rows = [("", "Time (UTC)", "Source", "Marks", "Record", "Detail")]
    for record in relevant:
        rows.append(
            (
                "*" if id(record) in agreeing else "",
                _format_time_ms(record),
                SOURCE_LABELS.get(record.artifact_type, record.artifact_type.value),
                _mark(record),
                _short_ref(record),
                _list_detail(record),
            )
        )
    widths = [max(len(row[col]) for row in rows) for col in range(len(rows[0]) - 1)]
    lines = [
        f"All execution records for {finding.subject} in the examined files "
        f"({summary or 'none'})",
        _RULE,
    ]
    for row in rows:
        cells = [cell.ljust(width) for cell, width in zip(row[:-1], widths)]
        lines.append(("  ".join(cells) + "  " + row[-1]).rstrip())
    lines += [
        _RULE,
        "* = part of the agreeing group in the report above. "
        "Marks: start = process start, exit = process exit.",
    ]
    if any(
        r.timestamp is not None and r.timestamp_semantics in UNMEASURED_STARTS for r in relevant
    ):
        lines.append(_UNMEASURED_LEGEND)
    return "\n".join(lines) + "\n"


def _mark(record: EvidenceRecord) -> str:
    """The Marks cell: which point in a run the time marks, if measured."""
    if record.timestamp is None:
        return "-"
    label = _ANCHOR_LABELS[record.timestamp_semantics.anchor]
    if record.timestamp_semantics in UNMEASURED_STARTS:
        label += "?"
    return label


def _format_time_ms(record: EvidenceRecord) -> str:
    if record.timestamp is None:
        return "no timestamp"
    stamp = record.timestamp
    return f"{stamp:%Y-%m-%d %H:%M:%S}.{stamp.microsecond // 1000:03d}"


def _short_ref(record: EvidenceRecord) -> str:
    if record.artifact_type is ArtifactType.REGISTRY:
        # The full key path is too long for a table; moderator and
        # control set identify the entry within the hive.
        moderator = str(record.metadata.get("moderator", "")).upper()
        return f"{moderator} {record.metadata.get('control_set') or ''}".strip()
    if record.artifact_type is ArtifactType.USERASSIST:
        # The full key path is too long for a table; the GUID names the
        # UserAssist key the entry is under.
        return str(record.metadata.get("guid", ""))
    return record.record_ref


def _list_detail(record: EvidenceRecord) -> str:
    name = Path(record.source_path).name
    if record.artifact_type is ArtifactType.USERASSIST:
        # Every user's hive is named NTUSER.DAT: the path says whose it is.
        name = record.source_path
    metadata = record.metadata
    if record.artifact_type is ArtifactType.EVTX and metadata.get("event_id") is not None:
        return f"{name}, Event ID {metadata['event_id']}"
    if (
        record.artifact_type in (ArtifactType.PREFETCH, ArtifactType.USERASSIST)
        and metadata.get("run_count") is not None
    ):
        return f"{name}, run count {metadata['run_count']}"
    return name


# --------------------------------------------------------------------------
# Downloads
# --------------------------------------------------------------------------


def render_download_report(findings: Sequence[DownloadFinding], not_listed: int) -> str:
    """Render the download findings as plain text.

    Each download shows what the browser recorded, every execution record
    with the same file name (time, source, whether it is after the
    download, whether the full path matches), and an explanation.

    Args:
        findings: From :func:`~corrobora.correlation.download_execution.link_downloads`.
        not_listed: Downloads left out because they are not executables
            and nothing executed under their name.

    Returns:
        The section text, ending with a newline.
    """
    lines = ["Downloads (Hindsight)", _RULE]
    if not findings:
        lines += [
            "",
            "No download in the files read has a name ending in .exe, .com or .scr, or "
            "the name of a program with execution evidence (with --subject, only downloads "
            "of those programs are checked).",
        ]
    for finding in findings:
        lines += ["", *_download_lines(finding)]
    lines += ["", _RULE]
    if not_listed:
        lines.append(
            f"{not_listed} other download(s) not listed: their names do not end in .exe, "
            ".com or .scr, and no execution evidence has their names."
        )
    lines += [
        "Matching is by file name. Path: same = the execution record has the "
        "download's full path (drive or volume not compared); different = it has "
        "another full path; not comparable = one of them has no full path.",
        "Order: after / before = dated after or before the download started; "
        "- = not comparable (no time).",
    ]
    if any(_mark(m.record).endswith("?") for f in findings for m in f.matches):
        lines.append(_UNMEASURED_LEGEND)
    return "\n".join(lines) + "\n"


def _download_lines(finding: DownloadFinding) -> list[str]:
    download = finding.download
    meta = download.metadata
    started = (
        "no readable time"
        if download.timestamp is None
        else download.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    lines = [
        f"{download.subject}: {DOWNLOAD_STATUS_LABELS[finding.status]}",
        f"  Download started: {started}"
        + (f" (ended {_iso_as_utc_text(meta['end_time'])})" if meta.get("end_time") else ""),
        f"  Saved to: {download.subject_raw}",
    ]
    if meta.get("url"):
        lines.append(f"  URL: {meta['url']}")
    meta = {**meta, "opened_text": _yes_no(meta.get("opened"))}
    details = [
        f"{label}: {meta[key]}"
        for key, label in (
            ("browser", "browser engine"),
            ("state", "state"),
            ("danger_type", "browser's danger verdict"),
            ("opened_text", "opened from browser"),
            ("sha256", "SHA-256 recorded by browser (not checked)"),
        )
        if meta.get(key) not in (None, "")
    ]
    if details:
        lines.append("  " + ", ".join(details))
    lines.append(f"  Record: {Path(download.source_path).name}, {download.record_ref}")
    if finding.matches:
        rows = [("Order", "Time (UTC)", "Source", "Marks", "Path", "Recorded as", "Detail")]
        for match in finding.matches:
            record = match.record
            rows.append(
                (
                    {True: "after", False: "before", None: "-"}[match.after_download],
                    _format_time_ms(record),
                    SOURCE_LABELS.get(record.artifact_type, record.artifact_type.value),
                    _mark(record),
                    _path_cell(match, download),
                    record.subject_raw,
                    f"{_short_ref(record)}; {_list_detail(record)}",
                )
            )
        widths = [max(len(row[col]) for row in rows) for col in range(len(rows[0]) - 1)]
        lines.append("  Execution evidence with this name:")
        for row in rows:
            cells = [cell.ljust(width) for cell, width in zip(row[:-1], widths)]
            lines.append(("    " + "  ".join(cells) + "  " + row[-1]).rstrip())
    lines += [f"  {sentence}" for sentence in finding.explanation]
    return lines


def _path_cell(match: ExecutionMatch, download: EvidenceRecord) -> str:
    """The Path cell: whether two full paths were compared, and the result."""
    if match.path_match:
        return "same"
    if None in (comparable_path(match.record.subject_raw), comparable_path(download.subject_raw)):
        return "not comparable"
    return "different"


def _iso_as_utc_text(value: str) -> str:
    """Show an ISO 8601 UTC time from metadata like the other report times."""
    try:
        return datetime.fromisoformat(value).strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return value


def _yes_no(value: object) -> str | None:
    """Chromium stores ``opened`` as 0 or 1; show it as no or yes."""
    if isinstance(value, bool) or value in (0, 1):
        return "yes" if value else "no"
    return None if value is None else str(value)
