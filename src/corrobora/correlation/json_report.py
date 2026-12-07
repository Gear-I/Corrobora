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
                    incomplete} ],
      "mft_files_found": 0,
      "findings": [ {subject, status, status_label, sources, explanation} ],
      "subjects_without_evidence": ["cmd.exe"]
    }

A ``source`` is an ``ArtifactType`` value: ``prefetch``, ``evtx``,
``registry`` (BAM/DAM) or ``userassist`` (added after 0.5.0). A consumer
should accept values it doesn't know, since new evidence sources are
added without a new ``format_version``. ``incomplete`` lists parsed files
that had parts (e.g. registry keys or values) that could not be read, so
evidence in them may be missing; these files are also in ``parsed``.

Each finding's ``sources`` entry has ``observed``, ``in_window``, every
``evidence`` record for the subject from that source (in input order),
and ``representative_index``: the position in ``evidence`` of the record
the text report shows for that source (the one in the agreeing group
when ``in_window`` is true), or ``null`` when there is no evidence.

A record carries its ``timestamp`` (ISO 8601, UTC, full precision, or
``null``), ``timestamp_semantics``, ``anchor`` (a ``TimestampAnchor``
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

    Returns:
        The document, made only of JSON types (dicts, lists, strings,
        numbers, booleans, ``None``), in output order.
    """
    return {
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
            }
            for source, info in collection.sources.items()
        ],
        "mft_files_found": mft_count,
        "findings": [_finding(finding) for finding in findings],
        "subjects_without_evidence": list(subjects_without_evidence),
    }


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
