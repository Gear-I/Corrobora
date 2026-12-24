"""Browser download evidence from Hindsight's JSONL output.

`Hindsight <https://github.com/RyanDFIR/hindsight>`_ parses Chromium,
Firefox and Safari browser data and can write its results as JSONL: one
JSON object per line. Corrobora reads only the download records from
that file. It does not run Hindsight or import it: the examiner runs
Hindsight on the browser profile, writes the JSONL file outside the
evidence, and passes it to ``corrobora-corroborate --hindsight``.

Which records are read:
    A download record has a ``data_type`` ending in
    ``:history:file_downloaded`` (``chrome:``, ``firefox:`` or ``safari:``
    by browser engine). Hindsight writes a second row for a download that
    was opened from the browser (``timestamp_desc`` "Last Access Time");
    that row repeats the download, so it is counted and skipped, and the
    first row's ``last_access_time`` is kept instead. A download that
    did not finish (state canceled or interrupted, or no path and no
    bytes received) is counted, by line number, and not linked to
    execution. Chromium deletes the in-progress file on cancel, and
    stores no path at all if the download was canceled before its
    location was chosen; an interrupted download may leave a partial file.
    Every other record
    type is ignored: its format is still changing (Hindsight's author
    describes the download records as settled, and cache, IndexedDB and
    similar records as still in flux).

Times:
    The record's ``datetime`` is the download's start time, written as
    ISO 8601 with an offset (Hindsight can write in a chosen time zone);
    it is converted to UTC. Hindsight writes 1970-01-01 when a time could
    not be read and the end of year 9999 when it was too far in the
    future; both are treated as no time, not as real times. A time with
    no offset is reported as a problem, since its zone is unknown.

Versions:
    Each record names the Hindsight version that wrote it in ``parser``
    (``hindsight/<version>``). Versions this reader has been tested with
    are in :data:`TESTED_HINDSIGHT_VERSIONS`; output from any other
    version is still read, and the caller reports that it is untested.

Nothing is dropped silently: lines that are not JSON objects, download
records without a file path, and unreadable times are listed as problems
with their line numbers.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from corrobora.models.evidence import (
    EvidenceRecord,
    EvidenceType,
    TimestampSemantics,
    normalize_executable_name,
)
from corrobora.parsers.Base import ArtifactType

TESTED_HINDSIGHT_VERSIONS = frozenset({"2026.11"})
"""Hindsight versions whose JSONL download records this reader was
tested with: field names and time format from Hindsight's source, and one
run on a real Chrome profile (see the README's testing status)."""

_DOWNLOAD_DATA_TYPE_SUFFIX = ":history:file_downloaded"
_OPENED_ROW_DESC = "Last Access Time"
_PARSER_PREFIX = "hindsight/"
_PATH_FIELDS = ("full_path", "target_path", "current_path")
_NOT_SAVED_STATES = frozenset({"canceled", "cancelled", "interrupted"})

# Problems listed per file before summarizing the rest as a count.
MAX_LISTED_PROBLEMS = 5


class HindsightFileError(ValueError):
    """The file is not Hindsight JSONL output."""


@dataclass
class HindsightFile:  # pylint: disable=too-many-instance-attributes
    """What was read from one Hindsight JSONL file.

    Attributes:
        path: The file.
        sha256: SHA-256 of the file's bytes, computed from the same bytes
            that were parsed.
        versions: The Hindsight versions named in its records, sorted.
        downloads: The download evidence read from it.
        opened_rows: "(opened)" rows skipped because they repeat a
            download.
        other_records: Records of other types, ignored.
        unfinished: Line numbers of download records that did not finish,
            so saved no file (see the module docstring).
        problems: ``"line N: reason"`` for each line or record that could
            not be fully read.
    """

    path: str
    sha256: str
    versions: tuple[str, ...] = ()
    downloads: list[EvidenceRecord] = field(default_factory=list)
    opened_rows: int = 0
    other_records: int = 0
    unfinished: list[int] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def untested_versions(self) -> tuple[str, ...]:
        """Versions in the file that this reader has not been tested with."""
        return tuple(v for v in self.versions if v not in TESTED_HINDSIGHT_VERSIONS)


def read_hindsight_downloads(path: str | Path) -> HindsightFile:
    """Read the download records from a Hindsight JSONL file.

    Args:
        path: The JSONL file Hindsight wrote.

    Returns:
        The downloads, the file's hash and versions, and any problems.

    Raises:
        OSError: If the file cannot be read.
        HindsightFileError: If no line in it names Hindsight as its
            parser, i.e. it is not Hindsight output.
    """
    data = Path(path).read_bytes()
    result = HindsightFile(path=str(path), sha256=hashlib.sha256(data).hexdigest())
    versions: set[str] = set()
    for number, raw_line in enumerate(data.splitlines(), start=1):
        if not raw_line.strip():
            continue
        item = _decode_line(raw_line, number, result.problems)
        if item is None:
            continue
        parser = item.get("parser")
        if isinstance(parser, str) and parser.startswith(_PARSER_PREFIX):
            versions.add(parser[len(_PARSER_PREFIX) :])
        data_type = item.get("data_type")
        if not (isinstance(data_type, str) and data_type.endswith(_DOWNLOAD_DATA_TYPE_SUFFIX)):
            result.other_records += 1
            continue
        if item.get("timestamp_desc") == _OPENED_ROW_DESC:
            result.opened_rows += 1
            continue
        if _not_finished(item):
            result.unfinished.append(number)
            continue
        record = _download_record(item, number, str(path), result.sha256, result.problems)
        if record is not None:
            result.downloads.append(record)
    if not versions:
        raise HindsightFileError("no record names Hindsight as its parser; not Hindsight JSONL")
    result.versions = tuple(sorted(versions))
    return result


def _decode_line(raw_line: bytes, number: int, problems: list[str]) -> dict[str, Any] | None:
    try:
        item = json.loads(raw_line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        problems.append(f"line {number}: not valid JSON ({exc})")
        return None
    if not isinstance(item, dict):
        problems.append(f"line {number}: not a JSON object")
        return None
    return item


def _download_record(
    item: dict[str, Any],
    number: int,
    source_path: str,
    file_sha256: str,
    problems: list[str],
) -> EvidenceRecord | None:
    raw_path = _file_path(item)
    if raw_path is None:
        # A completed download should name its file; this one doesn't.
        problems.append(f"line {number}: download record has no file path")
        return None
    try:
        file_path = file_path_from_uri(raw_path)
    except ValueError as exc:
        problems.append(f"line {number}: download path is not a readable file URL ({exc})")
        return None
    subject = normalize_executable_name(file_path)
    if not subject:
        problems.append(f"line {number}: download path has no file name: {raw_path!r}")
        return None

    timestamp = _read_time(item.get("datetime"), number, "datetime", problems)
    end_time = _read_time(item.get("end_time"), number, "end_time", problems)
    data_type: str = item["data_type"]
    metadata: dict[str, Any] = {
        "browser": data_type.split(":", 1)[0],
        "profile": item.get("profile"),
        "url": item.get("url"),
        "download_path": file_path,
        "end_time": None if end_time is None else end_time.isoformat(),
        "state": item.get("state_friendly", item.get("state")),
        "danger_type": item.get("danger_type_friendly", item.get("danger_type")),
        "opened": item.get("opened"),
        "last_access_time": item.get("last_access_time"),
        "sha256": item.get("hash"),
        "received_bytes": item.get("received_bytes"),
        "total_bytes": item.get("total_bytes"),
        "hindsight_parser": item.get("parser"),
        # Which Hindsight file this came from, even when two files share a name.
        "hindsight_file_sha256": file_sha256,
        "line": number,
    }
    return EvidenceRecord(
        artifact_type=ArtifactType.BROWSER_DOWNLOAD,
        evidence_type=EvidenceType.FILE_DOWNLOAD,
        subject=subject,
        subject_raw=file_path,
        timestamp=timestamp,
        timestamp_semantics=TimestampSemantics.BROWSER_DOWNLOAD_START,
        source_path=source_path,
        record_ref=f"line {number}",
        metadata={key: value for key, value in metadata.items() if value is not None},
    )


def _file_path(item: dict[str, Any]) -> str | None:
    return next(
        (item[key] for key in _PATH_FIELDS if isinstance(item.get(key), str) and item[key]),
        None,
    )


def _not_finished(item: dict[str, Any]) -> bool:
    """Whether a download record shows that no finished file was saved."""
    state = item.get("state_friendly")
    if isinstance(state, str) and state.lower() in _NOT_SAVED_STATES:
        return True
    return _file_path(item) is None and item.get("received_bytes") == 0


def _read_time(value: Any, number: int, name: str, problems: list[str]) -> datetime | None:
    """Read one of Hindsight's ISO 8601 times as UTC, or ``None``."""
    if value is None or value == "":
        return None
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        problems.append(f"line {number}: {name} is not a readable time: {value!r}")
        return None
    if moment.utcoffset() is None:
        problems.append(f"line {number}: {name} has no time zone offset: {value!r}")
        return None
    # Hindsight's stand-ins for "could not be read" and "too far in the
    # future", in UTC or in the zone the output was written in.
    utc = None
    if moment.year != 9999:
        try:
            utc = moment.astimezone(UTC)
        except OverflowError:
            # Near year 1 or 9999, the offset can carry the time out of range.
            problems.append(f"line {number}: {name} is out of range in UTC: {value!r}")
    if utc is None or utc == _EPOCH or utc.year == 9999:
        return None
    return utc


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def file_path_from_uri(raw: str) -> str:
    """Turn a ``file:`` URI (as Firefox records downloads) into a path.

    ``file:///C:/Users/a/x.exe`` becomes ``C:\\Users\\a\\x.exe``, and
    ``file://server/share/x.exe`` becomes ``\\\\server\\share\\x.exe``;
    anything that is not a ``file:`` URI is returned unchanged.

    Raises:
        ValueError: If the URI cannot be parsed (e.g. an unmatched bracket
            in its server part).
    """
    if not raw.lower().startswith("file:"):
        return raw
    parsed = urlparse(raw)
    path = unquote(parsed.path)
    if parsed.netloc and parsed.netloc.lower() != "localhost":
        return "\\\\" + unquote(parsed.netloc) + path.replace("/", "\\")
    if len(path) > 2 and path[0] == "/" and path[2] == ":":
        return path[1:].replace("/", "\\")
    return path
