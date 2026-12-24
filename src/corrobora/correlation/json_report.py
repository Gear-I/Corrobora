"""JSON rendering of program-execution corroboration results.

The same results as the plain-text report, for other programs to read
(for example a crush-analyze module). Everything the text report shows
is here, plus every execution record behind each finding.

Shape (``format_version`` 1)::

    {
      "format_version": 1,
      "case": "...",
      "window_seconds": 30,
      "window_note": "configured; not a validated forensic threshold",
      "sources": [ {source, label, examined, parsed, failed, skipped_count,
                    incomplete, sha256} ],
      "unread_paths": [ {path, reason} ],
      "hash_note": "...",
      "mft_files_found": 0,
      "findings": [ {subject, status, status_label, sources, explanation} ],
      "subjects_without_evidence": ["cmd.exe"],
      "hindsight_files": [ {path, sha256, hindsight_versions,
                            untested_versions, downloads,
                            unfinished_download_lines, opened_rows_merged,
                            other_records_ignored, problems} ],
      "hindsight_failed": [ {path, reason} ],
      "downloads": [ {subject, status, status_label, download, matches,
                      explanation} ],
      "downloads_not_listed": 0
    }

The last four keys (added in 0.6.0) are present only when Hindsight
files were given (``--hindsight``). A download's ``status`` is a
``DownloadLinkStatus`` value (``ran_after_download``,
``execution_not_after_download``, ``no_execution_evidence``); ``download``
is a record, and each of ``matches`` is ``{after_download, path_match,
record}``, earliest first. ``after_download`` is ``null`` when the two
times cannot be compared. ``ran_after_download`` means that execution
evidence for the same *file name* is dated after the download. It does
not show that the downloaded file ran: see each match's ``path_match``,
and use ``status_label`` for text shown to an examiner.

A ``source`` is an ``ArtifactType`` value: ``prefetch``, ``evtx``,
``registry`` (BAM/DAM) or ``userassist`` (added in 0.6.0). A consumer
should accept values it doesn't know, since new evidence sources are
added without a new ``format_version``. ``incomplete`` lists parsed files
that had parts (e.g. event log records, or registry keys or values) that
could not be read, so evidence in them may be missing; these files are
also in ``parsed``. ``sha256`` gives the hash of each file in ``parsed``
or ``failed``, by path, and ``hash_note`` says what the hashes are of.
``unread_paths`` lists files and folders that could not be listed, or
copied out of a disk image.

Each finding's ``sources`` entry has ``observed``, ``in_window``, every
``evidence`` record for the subject from that source (in input order),
and ``representative_index``: the position in ``evidence`` of the record
the text report shows for that source (the one in the agreeing group
when ``in_window`` is true), or ``null`` when there is no evidence.

A record carries its ``timestamp`` (ISO 8601, UTC, to the microsecond,
or ``null``), ``timestamp_semantics``, ``anchor`` (a ``TimestampAnchor``
value such as ``process_start`` or ``process_end``), ``source_path``,
``record_ref`` and ``metadata``.

The output is deterministic: keys and lists keep a fixed order, and no
run time or tool version is included, so the same case and arguments
give the same bytes. A consumer that needs the version should record it
itself.

Status values are the stable ``CorroborationStatus`` values
(``corroborated``, ``partially_corroborated``, ``needs_review``).
Neither the status nor any explanation treats missing evidence as
deletion or anti-forensic activity.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import date, datetime, timedelta
from enum import Enum
from typing import TYPE_CHECKING, Any

from corrobora.correlation.download_execution import (
    DOWNLOAD_STATUS_LABELS,
    DownloadFinding,
    ExecutionMatch,
)
from corrobora.correlation.program_execution import (
    SOURCE_LABELS,
    ProgramExecutionFinding,
    SourceObservation,
)
from corrobora.correlation.report import STATUS_LABELS
from corrobora.models.evidence import EvidenceRecord

if TYPE_CHECKING:
    from corrobora.correlation.cli import CollectionResult

FORMAT_VERSION = 1


def build_json_document(  # pylint: disable=too-many-arguments
    case: str,
    window: timedelta,
    collection: CollectionResult,
    mft_count: int,
    *,
    findings: Sequence[ProgramExecutionFinding],
    subjects_without_evidence: Sequence[str] = (),
    downloads: tuple[Sequence[DownloadFinding], int] | None = None,
) -> dict[str, Any]:
    """Build the JSON document for corroboration results.

    Args:
        case: The case label, as shown in the text report.
        window: The configured correlation window.
        collection: The collection result (what was examined).
        mft_count: Number of MFT files discovered (not used by this
            analysis).
        findings: The findings to include, in output order.
        subjects_without_evidence: Requested subjects with no execution
            evidence in the examined sources.
        downloads: The download findings and the count not listed, from
            :func:`~corrobora.correlation.download_execution.link_downloads`,
            or ``None`` when no Hindsight file was given (the download
            keys are then left out).

    Returns:
        The document, made only of JSON types (dicts, lists, strings,
        numbers, booleans, ``None``), in output order.
    """
    document: dict[str, Any] = {
        "format_version": FORMAT_VERSION,
        "case": case,
        "window_seconds": int(window.total_seconds()),
        "window_note": "configured; not a validated forensic threshold",
        "sources": [
            {
                "source": source.value,
                "label": SOURCE_LABELS[source],
                "examined": bool(info.parsed),
                "parsed": list(info.parsed),
                "failed": [{"path": path, "reason": reason} for path, reason in info.failed],
                "skipped_count": len(info.skipped),
                "incomplete": [
                    {"path": path, "reason": reason} for path, reason in info.incomplete
                ],
                "sha256": dict(info.sha256),
            }
            for source, info in collection.sources.items()
        ],
        "unread_paths": [
            {"path": path, "reason": reason} for path, reason in collection.unread
        ],
        "hash_note": collection.hash_note,
        "mft_files_found": mft_count,
        "findings": [_finding(finding) for finding in findings],
        "subjects_without_evidence": list(subjects_without_evidence),
    }
    if downloads is not None:
        download_findings, not_listed = downloads
        document["hindsight_files"] = [
            {
                "path": file.path,
                "sha256": file.sha256,
                "hindsight_versions": list(file.versions),
                "untested_versions": list(file.untested_versions),
                "downloads": len(file.downloads),
                "unfinished_download_lines": list(file.unfinished),
                "opened_rows_merged": file.opened_rows,
                "other_records_ignored": file.other_records,
                "problems": list(file.problems),
            }
            for file in collection.hindsight
        ]
        document["hindsight_failed"] = [
            {"path": path, "reason": reason} for path, reason in collection.hindsight_failed
        ]
        document["downloads"] = [_download(finding) for finding in download_findings]
        document["downloads_not_listed"] = not_listed
    return document


def dump_json_document(document: Mapping[str, Any]) -> str:
    """Write a document from :func:`build_json_document` as JSON text.

    This is exactly what ``--format json`` writes.

    Returns:
        The JSON text, indented, ending with a newline.
    """
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _finding(finding: ProgramExecutionFinding) -> dict[str, Any]:
    return {
        "subject": finding.subject,
        "status": finding.status.value,
        "status_label": STATUS_LABELS[finding.status],
        "sources": [_observation(source) for source in finding.sources],
        "explanation": list(finding.explanation),
    }


def _download(finding: DownloadFinding) -> dict[str, Any]:
    return {
        "subject": finding.download.subject,
        "status": finding.status.value,
        "status_label": DOWNLOAD_STATUS_LABELS[finding.status],
        "download": _record(finding.download),
        "matches": [_match(match) for match in finding.matches],
        "explanation": list(finding.explanation),
    }


def _match(match: ExecutionMatch) -> dict[str, Any]:
    return {
        "after_download": match.after_download,
        "path_match": match.path_match,
        "source": match.record.artifact_type.value,
        "record": _record(match.record),
    }


def _observation(source: SourceObservation) -> dict[str, Any]:
    return {
        "source": source.artifact_type.value,
        "label": source.label,
        "observed": source.observed,
        "in_window": source.in_window,
        "representative_index": next(
            (
                index
                for index, record in enumerate(source.evidence)
                if record is source.representative
            ),
            None,
        ),
        "evidence": [_record(record) for record in source.evidence],
    }


def _record(record: EvidenceRecord) -> dict[str, Any]:
    return {
        "subject_raw": record.subject_raw,
        "timestamp": None if record.timestamp is None else record.timestamp.isoformat(),
        "timestamp_semantics": record.timestamp_semantics.value,
        "anchor": record.timestamp_semantics.anchor.value,
        "source_path": record.source_path,
        "record_ref": record.record_ref,
        "metadata": _json_safe(record.metadata),
    }


def _json_safe(value: Any) -> Any:
    """Convert artifact metadata to JSON types, keeping its order.

    Bytes become lowercase hex, dates ISO 8601, enums their value, and
    anything else unknown its ``str()``.
    """
    if isinstance(value, Enum):
        value = value.value
    if value is None or isinstance(value, (bool, int, float, str)):
        result: Any = value
    elif isinstance(value, Mapping):
        result = {str(key): _json_safe(item) for key, item in value.items()}
    elif isinstance(value, (list, tuple)):
        result = [_json_safe(item) for item in value]
    elif isinstance(value, (bytes, bytearray, memoryview)):
        result = bytes(value).hex()
    elif isinstance(value, (datetime, date)):
        result = value.isoformat()
    else:
        result = str(value)
    return result
