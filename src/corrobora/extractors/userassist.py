"""UserAssist evidence extractor.

Turns :class:`~corrobora.parsers.registry.RegistryValue` objects from a
user's ``NTUSER.DAT`` UserAssist keys into
:class:`~corrobora.models.evidence.EvidenceRecord` objects describing
program execution.

Where UserAssist lives, per user:

- ``Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{GUID}\\Count``

Each ``{GUID}`` groups one kind of entry; on Windows 7 and later
``{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}`` holds executables and
``{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}`` shortcuts. Every ``{GUID}`` is
read, and entries are kept or skipped by name rather than by GUID.

Value names are ROT13-encoded. Decoded, an executable entry is a path,
often starting with a known-folder GUID instead of a drive (e.g.
``{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe``, where that GUID is
System32). Only names ending in ``.exe``, ``.com`` or ``.scr`` are kept:
shortcuts (``.lnk``), documents, packaged-app IDs, and bookkeeping values
such as ``UEME_CTLSESSION`` do not name an executable that other
artifacts would record.

Value data on Windows 7 and later is 72 bytes:

========  ====  ============================================
Offset    Size  Field
========  ====  ============================================
4         4     Run count
8         4     Focus count
12        4     Focus time (milliseconds)
60        8     Last run time (FILETIME, UTC)
========  ====  ============================================

What that FILETIME records, and that it has not been measured, is
described on
:attr:`~corrobora.models.evidence.TimestampSemantics.USERASSIST_LAST_RUN`.
Data of any other size (e.g. the 16-byte Windows XP format) still yields
a record, with no timestamp and ``metadata["data_format"]`` saying why,
so the entry stays visible to the examiner.

UserAssist is written by the Windows shell, so it records only programs
started through Explorer, not programs started from a command line or by
another program.
"""

from __future__ import annotations

import codecs
import struct
from datetime import UTC, datetime, timedelta

from corrobora.models.evidence import (
    EvidenceRecord,
    EvidenceType,
    TimestampSemantics,
    normalize_executable_name,
)
from corrobora.parsers.Base import ArtifactType
from corrobora.parsers.registry import RegistryValue

USERASSIST_KEY_PATH = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"
"""Where UserAssist lives, relative to the root of an ``NTUSER.DAT`` hive."""

_REG_BINARY = 3
_WIN7_DATA_SIZE = 72
_WIN7_FORMAT = "windows7+"
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
# Executable file types Prefetch also records under their own name.
_EXECUTABLE_SUFFIXES = (".exe", ".com", ".scr")
_PARENT_SEGMENTS = ("software", "microsoft", "windows", "currentversion", "explorer", "userassist")


def extract_userassist_evidence(value: RegistryValue, source_path: str) -> list[EvidenceRecord]:
    """Extract program-execution evidence from one UserAssist registry value.

    Args:
        value: A value produced by
            :meth:`~corrobora.parsers.registry.RegistryHiveParser.parse`.
        source_path: The ``NTUSER.DAT`` hive the value was parsed from.

    Returns:
        A single-element list for a UserAssist executable entry;
        otherwise an empty list (a value outside a UserAssist ``Count``
        key, a non-binary value, or a decoded name that is not an
        ``.exe``, ``.com`` or ``.scr``). A last-run FILETIME of zero, or data in a format other
        than the 72-byte one, yields a record with ``timestamp=None``.
    """
    guid = _parse_userassist_location(value.key_path)
    if guid is None or value.value_type != _REG_BINARY:
        return []
    decoded = codecs.decode(value.name, "rot13")
    subject = normalize_executable_name(decoded)
    if not subject.endswith(_EXECUTABLE_SUFFIXES):
        return []

    data = value.raw_data_bytes
    metadata: dict[str, object] = {
        "guid": guid,
        "encoded_name": value.name,
        "key_path": value.key_path,
    }
    timestamp = None
    if len(data) == _WIN7_DATA_SIZE:
        run_count, focus_count, focus_time_ms = struct.unpack_from("<III", data, 4)
        (ticks,) = struct.unpack_from("<Q", data, 60)
        timestamp = _filetime_to_datetime(ticks)
        metadata.update(
            data_format=_WIN7_FORMAT,
            run_count=run_count,
            focus_count=focus_count,
            focus_time_ms=focus_time_ms,
        )
    else:
        metadata["data_format"] = f"unrecognized ({len(data)} bytes; expected {_WIN7_DATA_SIZE})"
    metadata["raw_data"] = value.raw_data

    return [
        EvidenceRecord(
            artifact_type=ArtifactType.USERASSIST,
            evidence_type=EvidenceType.PROGRAM_EXECUTION,
            subject=subject,
            subject_raw=decoded,
            timestamp=timestamp,
            timestamp_semantics=TimestampSemantics.USERASSIST_LAST_RUN,
            source_path=source_path,
            record_ref=f"{value.key_path}\\{value.name}",
            metadata=metadata,
        )
    ]


def _parse_userassist_location(key_path: str) -> str | None:
    """Recognize a UserAssist ``{GUID}\\Count`` key path.

    Matching is by path segment, case-insensitively, so the hive's root
    key name (which varies between hives and tools) does not matter.

    Args:
        key_path: A registry key path as produced by the registry parser.

    Returns:
        The ``{GUID}`` segment, as written in the hive, or ``None`` if the
        key is not a UserAssist ``Count`` key.
    """
    segments = key_path.split("\\")
    lowered = [segment.lower() for segment in segments]
    size = len(_PARENT_SEGMENTS)
    for index in range(len(lowered) - size + 1):
        if tuple(lowered[index : index + size]) != _PARENT_SEGMENTS:
            continue
        rest = lowered[index + size :]
        if len(rest) == 2 and rest[1] == "count":
            return segments[index + size]
        return None
    return None


def _filetime_to_datetime(ticks: int) -> datetime | None:
    """Convert FILETIME ticks to a UTC datetime.

    Returns:
        The timezone-aware UTC time, or ``None`` for zero (no time
        recorded) or a value beyond the range ``datetime`` can represent
        (corrupt data).
    """
    if ticks == 0:
        return None
    try:
        return _FILETIME_EPOCH + timedelta(microseconds=ticks // 10)
    except OverflowError:
        return None
