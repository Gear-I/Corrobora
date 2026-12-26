"""The times a ZIP archive stores for its files, to explain creation times.

Windows Explorer can set the creation time of a file it extracts from a ZIP
to the time stored in the ZIP for that file. In the ``$MFT`` this looks like
a backdated creation time in whole seconds. A ZIP that holds a file of the
same name with the same time is a possible ordinary explanation for it.

What Explorer does was measured with synthetic files on one Windows 11
Insider build (10.0.26300), in winter, with US Eastern time:

- It uses the MS-DOS time, which is local time in steps of 2 seconds, and
  ignores the finer times of the "extended timestamp" and NTFS extra fields.
- It converts that to UTC with the offset in use when it extracts, not the
  one of the stored date. A July time extracted in winter gets the winter
  offset.
- Folders get the time of the extraction.

Other tools may convert the time differently, so both the standard and the
daylight-saving offset are accepted for any date.

Matching uses only the list of files in a ZIP, and nothing is extracted from
it. A ZIP that could match is also hashed and, in a disk image, copied out.
"""

from __future__ import annotations

import io
import logging
import mmap
import zipfile
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import IO

from .mft import MftRecord, MftRecordExtractor, RecordExtractionError

logger = logging.getLogger(__name__)

ZIP_SUFFIX = ".zip"

_RECORD_SIZE = 1024
_FILETIME_TICKS_PER_SECOND = 10_000_000

# UTC offsets are taken to be multiples of this, so times in an unknown time
# zone can still be told apart by their minutes and seconds. A computer with
# another offset gets no match.
_OFFSET_STEP = timedelta(minutes=15)
_LOWEST_OFFSET = timedelta(hours=-12)
_HIGHEST_OFFSET = timedelta(hours=14)


@dataclass(frozen=True, slots=True)
class ZipMember:
    """One file in a ZIP archive.

    Attributes:
        path: Its path in the archive, with ``/`` separators.
        stored_time: The MS-DOS time stored for it: local time, with no
            time zone.
    """

    path: str
    stored_time: datetime

    @property
    def name(self) -> str:
        """The file's name, without its folders."""
        return self.path.rpartition("/")[2]


def read_zip_members(archive: str | Path | IO[bytes]) -> list[ZipMember]:
    """List the files in a ZIP archive that have a valid stored time.

    Raises:
        Exception: Whatever :mod:`zipfile` raises for a damaged archive,
            which is not only ``BadZipFile``.
    """
    members = []
    with zipfile.ZipFile(archive) as opened:
        for info in opened.infolist():
            path = info.filename.replace("\\", "/")
            if path.endswith("/"):
                continue
            try:
                stored_time = datetime(*info.date_time)
            except ValueError:
                continue  # Not a valid date, so it can't be compared.
            members.append(ZipMember(path, stored_time))
    return members


def is_whole_second_creation(record: MftRecord) -> bool:
    """Whether a file has an older creation time with zero fractional seconds."""
    si = record.standard_information
    return (
        record.likely_timestomped
        and not record.is_directory
        and si is not None
        and "creation_time" in si.whole_second_fields
    )


def creation_times_by_name(records: Iterable[MftRecord]) -> dict[str, set[datetime]]:
    """The creation times a ZIP could explain, by file name in lower case."""
    times: dict[str, set[datetime]] = {}
    for record in records:
        si = record.standard_information
        if is_whole_second_creation(record) and record.filename and si and si.creation_time:
            times.setdefault(record.filename.lower(), set()).add(si.creation_time)
    return times


def fits_some_time_zone(member: ZipMember, creation_time: datetime) -> bool:
    """Whether a stored time is the creation time in some time zone."""
    offset = member.stored_time - creation_time.replace(tzinfo=None)
    return _LOWEST_OFFSET <= offset <= _HIGHEST_OFFSET and not offset % _OFFSET_STEP


def may_explain(members: Iterable[ZipMember], wanted: Mapping[str, set[datetime]]) -> bool:
    """Whether a ZIP holds a file with a wanted name and a time that could fit."""
    return any(
        fits_some_time_zone(member, creation_time)
        for member in members
        for creation_time in wanted.get(member.name.lower(), ())
    )


def select_zips(
    paths: Iterable[str | Path], wanted: Mapping[str, set[datetime]]
) -> list[str | Path]:
    """The ZIP files that could explain a creation time, or can't be read.

    Those that can't be read are kept, so that reading them again reports it.
    """
    selected: list[str | Path] = []
    checked = 0
    for path in paths if wanted else ():
        checked += 1
        try:
            if not may_explain(read_zip_members(path), wanted):
                continue
        except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
            logger.debug("Could not list '%s': %s", path, exc)
        selected.append(path)
    if checked:
        logger.info(
            "Checked %d ZIP file(s) for the time of a file with an older creation time "
            "in whole seconds; %d could match or could not be read.",
            checked,
            len(selected),
        )
    return selected


def scan_mft(path: str | Path) -> tuple[dict[str, set[datetime]], list[tuple[int, str]]]:
    """Find the creation times a ZIP could explain, and the ZIP files, in an ``$MFT``.

    Parses only the records that can matter, which is much faster than
    reading the whole file. Damaged records are left out here; parsing the
    ``$MFT`` for the rules reports them.

    Returns:
        The same as :func:`creation_times_by_name`, and the record number
        and path of each ZIP file that is not deleted.

    Raises:
        OSError: If the file can't be read.
    """
    with open(path, "rb") as file:
        if not file.seek(0, io.SEEK_END):
            return {}, []  # An empty file can't be mapped.
        # Mapped, not read, as an $MFT can be larger than the free memory.
        with mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return _scan_records(data)


def _scan_records(data: mmap.mmap) -> tuple[dict[str, set[datetime]], list[tuple[int, str]]]:
    extractor = MftRecordExtractor()

    def parse(number: int) -> MftRecord | None:
        raw = data[number * _RECORD_SIZE : (number + 1) * _RECORD_SIZE]
        try:
            return extractor.extract(raw, number) if len(raw) == _RECORD_SIZE else None
        except (RecordExtractionError, IndexError):
            return None

    def full_path(record: MftRecord) -> str:
        names = [record.filename or "?"]
        parent, seen = record.parent_record_number, {record.record_number, 5}
        while parent is not None and parent not in seen:
            seen.add(parent)
            folder = parse(parent)
            names.append((folder.filename if folder else None) or "?")
            parent = folder.parent_record_number if folder else None
        return "/" + "/".join(reversed(names))

    flagged: list[MftRecord] = []
    zips: list[tuple[int, str]] = []
    for number in _numbers_to_parse(data):
        record = parse(number)
        if record is None:
            continue
        if is_whole_second_creation(record):
            flagged.append(record)
        if (
            record.is_allocated
            and not record.is_directory
            and (record.filename or "").lower().endswith(ZIP_SUFFIX)
        ):
            zips.append((number, full_path(record)))
    return creation_times_by_name(flagged), zips


def _numbers_to_parse(data: mmap.mmap) -> Iterator[int]:
    """The records with a creation time in whole seconds, or with ``.zip`` in them."""
    suffix = ZIP_SUFFIX.encode("utf-16-le")
    for start in range(0, len(data) - _RECORD_SIZE + 1, _RECORD_SIZE):
        if data[start : start + 4] != b"FILE":
            continue
        # $STANDARD_INFORMATION comes first, as attributes are sorted by type.
        first = start + int.from_bytes(data[start + 20 : start + 22], "little")
        content = first + int.from_bytes(data[first + 20 : first + 22], "little")
        ticks = int.from_bytes(data[content : content + 8], "little")
        if (
            ticks % _FILETIME_TICKS_PER_SECOND == 0
            or suffix in data[start : start + _RECORD_SIZE].lower()
        ):
            yield start // _RECORD_SIZE
