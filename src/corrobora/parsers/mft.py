"""Corrobora MFT Parser module.

Parses a raw NTFS Master File Table (``$MFT``) file into structured,
immutable ``MftRecord`` objects, with built-in detection of
**timestomping** -- one of the most direct anti-forensic techniques
that exists on Windows.

Background:
    NTFS stores two independent sets of timestamps for every file:

    - ``$STANDARD_INFORMATION`` (SI) -- the timestamps Windows Explorer,
      PowerShell, and most tools display. Trivially rewritten by
      common "timestomping" utilities to make a malicious file look
      old/benign.
    - ``$FILE_NAME`` (FN) -- timestamps stored in the directory index
      entry. Ordinary user-mode tools do not update or forge these;
      doing so requires direct manipulation of NTFS metadata
      structures, which is far less common and far more detectable.

    When a file is created, its SI and FN timestamps are set to the
    same time. What an SI timestamp *earlier* than the FN creation time
    means depends on the field:

    - **Creation** time: this module sets ``likely_timestomped`` if it
      is more than 1 second older. Despite the name, that is a lead, not
      proof: robocopy, a move from another volume, extracting a ZIP with
      Windows Explorer, and other programs that restore a file's
      original creation time can leave an older creation time too.
    - **Modification**, **MFT-modification** or **access** time only:
      often ordinary, though backdating only these can look the same.
      Copying a file can keep its modification time and, from
      another NTFS volume, its MFT-modification time; archive tools
      restore the modification time. The fields are listed in
      ``timestamp_anomalies``, but the record is not flagged.

    NTFS stores these times in units of 100 nanoseconds, so a time taken
    from the system clock rarely falls on a whole second, while some
    timestomping tools set whole seconds. The times that have
    zero fractional seconds are listed in
    ``MftTimestamps.whole_second_fields``, as a second sign. It is not
    proof either: a ZIP archive can store whole seconds, and a tool can
    set a fraction.

This module has no third-party dependencies: the MFT record binary
format is parsed directly from the raw ``$MFT`` file using the
standard library only, including verification and application of
NTFS's per-sector "fixup" (update sequence array) mechanism, which
also lets it flag structurally corrupted records -- themselves a
possible sign of tampering.

This module is self-contained: exceptions, data models, extraction
logic, and file-level orchestration all live here so the parser can
be dropped into a project as a single file.

Example:
    >>> from corrobora.parsers.mft import MftParser
    >>> parser = MftParser("C_MFT")
    >>> records = parser.parse()
    >>> for record in records:
    ...     if record.likely_timestomped:
    ...         print(record.record_number, record.filename, record.timestamp_anomalies)

Command-line usage:
    corrobora-mft <path-to-$MFT-file> [--record-size 1024]
"""

# pylint: disable=too-many-lines
# Intentionally a single file, like evtx.py (see the docstring above).

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

from .Base import (
    ArtifactFileError,
    ArtifactRecord,
    ArtifactType,
    BaseArtifactParser,
)
from .Base import (
    ParseFailure as CommonParseFailure,
)
from .command_log import add_logging_options, command_log
from .source_files import (
    HASH_NOTES,
    INCOMPLETE_EXIT_CODE,
    ReadStatus,
    SourceFile,
    log_source_files,
    read_result,
    try_hash_file,
)

logger = logging.getLogger(__name__)

_RECORD_SIGNATURE = b"FILE"
_CORRUPT_SIGNATURE = b"BAAD"
_DEFAULT_RECORD_SIZE = 1024
_SECTOR_SIZE = 512

_ATTR_TYPE_STANDARD_INFORMATION = 0x10
_ATTR_TYPE_FILE_NAME = 0x30
_ATTR_TYPE_DATA = 0x80
_ATTR_TYPE_END_MARKER = 0xFFFFFFFF

# The smallest header an attribute can have, where the name starts in a
# $FILE_NAME, and how much of the two attributes with times is read.
_ATTR_HEADER_SIZE = 24
_NON_RESIDENT_HEADER_SIZE = 64
_FN_NAME_OFFSET = 66
_MIN_CONTENT_SIZE = {_ATTR_TYPE_STANDARD_INFORMATION: 32, _ATTR_TYPE_FILE_NAME: _FN_NAME_OFFSET}

# $FILE_NAME "namespace" byte: 0=POSIX, 1=Win32, 2=DOS (8.3), 3=Win32 & DOS.
# Preference order for selecting a display name when multiple $FILE_NAME
# attributes exist (hard links / long+short name pairs).
_FILENAME_NAMESPACE_PREFERENCE = (1, 3, 0, 2)

_WINDOWS_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

# Tolerance for SI-vs-FN timestamp comparison, to absorb filesystem
# timestamp rounding/precision differences rather than flagging noise.
_ANOMALY_TOLERANCE = timedelta(seconds=1)

# The $STANDARD_INFORMATION fields that mark a record as likely
# timestomped when they predate $FILE_NAME creation. The other times
# alone do not: copying a file can keep its modification time and, from
# another NTFS volume, its MFT-modification time.
_TIMESTOMPING_FIELDS = frozenset({"creation_time"})

# The four times, in the order both attributes store them.
_TIME_FIELDS = ("creation_time", "modification_time", "mft_modification_time", "access_time")

_FILETIME_TICKS_PER_SECOND = 10_000_000


# --------------------------------------------------------------------------
# Exceptions
# --------------------------------------------------------------------------


class MftParsingError(Exception):
    """Base exception for all errors raised by the MFT parsing subsystem.

    All other exceptions in this module inherit from this class, so
    calling code that wants to catch any MFT-related failure can
    catch ``MftParsingError`` alone.
    """


class MftFileError(MftParsingError, ArtifactFileError):
    """Raised for file-level failures that prevent parsing from starting.

    Examples include a missing file, an unreadable file, or a file
    that is not a plausible size for the configured record size.

    Inherits from :class:`base.ArtifactFileError` so any future
    cross-artifact consumer can catch file-level failures from any
    Corrobora artifact parser with a single ``except`` clause.
    """


class RecordExtractionError(MftParsingError):
    """Raised when a single 1024-byte (or configured size) MFT record fails.

    Scoped to a single record so that :class:`MftParser` can catch
    it, log it, and continue processing the remaining records rather
    than aborting the entire ``$MFT`` file. Causes include a
    ``BAAD`` signature (NTFS's own corruption marker), an unexpected
    signature, or a fixup (update sequence array) verification
    failure -- the latter meaning the record's on-disk content does
    not match what NTFS itself expects, which is itself a corruption
    or tampering indicator worth surfacing rather than silently
    guessing at the "real" bytes.
    """


# --------------------------------------------------------------------------
# Data models
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MftTimestamps:
    """One attribute's set of four NTFS timestamps.

    Attributes:
        creation_time: UTC file creation timestamp, or ``None`` if
            unavailable/zero.
        modification_time: UTC last-content-modification timestamp,
            or ``None`` if unavailable/zero.
        mft_modification_time: UTC last-metadata-modification
            timestamp (i.e. when this MFT record itself was last
            updated), or ``None`` if unavailable/zero.
        access_time: UTC last-access timestamp, or ``None`` if
            unavailable/zero.
        whole_second_fields: Names of the times above whose fractional
            seconds are zero. Taken from the stored value, because a
            ``datetime`` can't hold its last digit (100 nanoseconds).
        raw_times: The 32 bytes the times were read from, or empty if
            unknown. See :attr:`filetimes`.
    """

    creation_time: datetime | None
    modification_time: datetime | None
    mft_modification_time: datetime | None
    access_time: datetime | None
    whole_second_fields: tuple[str, ...] = ()
    raw_times: bytes = field(default=b"", repr=False, compare=False)

    @property
    def filetimes(self) -> dict[str, int]:
        """Each time exactly as stored: steps of 100 ns since 1601-01-01 UTC.

        Empty if the stored bytes are unknown.
        """
        if not self.raw_times:
            return {}
        return {
            name: int.from_bytes(self.raw_times[index * 8 : index * 8 + 8], "little")
            for index, name in enumerate(_TIME_FIELDS)
        }


@dataclass(frozen=True, slots=True)
class MftRecord:  # pylint: disable=too-many-instance-attributes
    """A single parsed NTFS MFT file record.

    Note:
        Each field below is a distinct, independently meaningful
        forensic attribute of an MFT record; the field count reflects
        the NTFS schema itself, not incidental class complexity, so
        ``too-many-instance-attributes`` is intentionally suppressed
        for this dataclass.

    Attributes:
        record_number: This record's position (0-indexed) within the
            ``$MFT`` file, used as its stable identifier.
        embedded_record_number: The record number the record reports
            about itself, read from its own header (present in NTFS
            3.1+/Windows XP and later). Comparing this to
            ``record_number`` can reveal MFT slot manipulation; a
            mismatch is unusual and worth investigating, though this
            module does not itself flag it as an anomaly. ``None`` if
            unavailable.
        filename: The file's name, taken from its preferred
            ``$FILE_NAME`` attribute (Win32 namespace preferred over
            DOS 8.3), or ``None`` if no ``$FILE_NAME`` attribute was
            found.
        parent_record_number: The MFT record number of this file's
            parent directory, or ``None`` if unavailable.
        is_directory: Whether this record represents a directory.
        is_allocated: Whether this record is currently in use (i.e.
            not a deleted file). Deleted-but-still-readable records
            are valuable forensic evidence in their own right and are
            still parsed and returned, not filtered out.
        standard_information: This file's ``$STANDARD_INFORMATION``
            timestamps, or ``None`` if the attribute was missing.
        file_name_information: This file's ``$FILE_NAME`` timestamps
            (from the preferred name attribute), or ``None`` if no
            ``$FILE_NAME`` attribute was found.
        timestamp_anomalies: Names of the specific
            ``$STANDARD_INFORMATION`` timestamp fields found to
            predate the ``$FILE_NAME`` creation time by more than the
            comparison tolerance (e.g. ``("creation_time",)``). Empty
            if no anomaly was found or if either timestamp set is
            unavailable.
        likely_timestomped: ``True`` if ``timestamp_anomalies``
            contains the creation time. The other times alone can be
            older in a copied or extracted file and do not set this.
        damage: What is wrong with the record's list of attributes, or
            ``None``. The name or times can then be missing.
    """

    record_number: int
    embedded_record_number: int | None
    filename: str | None
    parent_record_number: int | None
    is_directory: bool
    is_allocated: bool
    standard_information: MftTimestamps | None
    file_name_information: MftTimestamps | None
    timestamp_anomalies: tuple[str, ...]
    likely_timestomped: bool
    damage: str | None = None


@dataclass(frozen=True, slots=True)
class ParseFailure:
    """Details about a single MFT record that failed extraction.

    Retaining failure details supports anti-forensic detection: a
    cluster of ``BAAD``/corrupt records at a particular offset range
    can indicate deliberate MFT corruption or slack-space wiping,
    distinct from the normal, sparse "never allocated" slots found
    throughout any ``$MFT`` file (which are not treated as failures
    at all -- see :class:`MftRecordExtractor`).

    Attributes:
        record_number: The 0-indexed position of the record that
            failed to parse, or could be read only in part.
        reason: A human-readable description of why extraction failed.
        place: What the problem is with, if it is not one record that
            could not be read (e.g. ``part of record 7``).
    """

    record_number: int
    reason: str
    place: str | None = None

    @property
    def label(self) -> str:
        """Which record or records this is about, for the examiner."""
        return self.place or f"record {self.record_number}"


# --------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------


class MftRecordExtractor:  # pylint: disable=too-few-public-methods
    """Extracts a :class:`MftRecord` from a single raw MFT record's bytes.

    Note:
        This class exposes a single public entry point (``extract``)
        backed by several private helper methods -- a deliberate
        single-responsibility design, so
        ``too-few-public-methods`` is intentionally suppressed here.

    This class is stateless and has no dependency on file I/O, which
    makes it straightforward to unit test against hand-crafted raw
    record bytes instead of a real ``$MFT`` file.

    Example:
        >>> extractor = MftRecordExtractor()
        >>> record = extractor.extract(raw_1024_bytes, record_index=5)
    """

    def extract(  # pylint: disable=too-many-locals
        self, raw_record: bytes, record_index: int
    ) -> MftRecord:
        """Convert one raw MFT record's bytes into an :class:`MftRecord`.

        Note:
            Local variable count is intentionally suppressed here:
            each local directly corresponds to one field of the
            resulting immutable, data-rich ``MftRecord``, so further
            splitting would fragment one coherent assembly step
            (already delegating to four private helpers) into
            artificial pieces.

        Args:
            raw_record: The raw, fixed-size bytes of a single MFT
                record (before fixup application).
            record_index: This record's 0-indexed position within the
                ``$MFT`` file.

        Returns:
            The populated :class:`MftRecord`.

        Raises:
            RecordExtractionError: If the record has the ``BAAD``
                corruption signature, an unrecognized signature, or
                fails NTFS fixup (update sequence array) verification.
        """
        signature = raw_record[0:4]
        if signature == _CORRUPT_SIGNATURE:
            raise RecordExtractionError(
                f"Record {record_index}: NTFS marked this record 'BAAD' (corrupt)"
            )
        if signature != _RECORD_SIGNATURE:
            raise RecordExtractionError(
                f"Record {record_index}: unrecognized signature {signature!r}"
            )

        fixed_record = self.apply_fixup(raw_record, record_index)

        flags = int.from_bytes(fixed_record[22:24], "little")
        is_allocated = bool(flags & 0x0001)
        is_directory = bool(flags & 0x0002)
        first_attribute_offset = int.from_bytes(fixed_record[20:22], "little")
        used_size = int.from_bytes(fixed_record[24:28], "little")
        embedded_record_number = self._read_embedded_record_number(fixed_record)

        standard_information, file_name_information, filename, parent_record_number = (
            self._parse_attributes(fixed_record, first_attribute_offset, used_size, record_index)
        )

        anomalies = self._detect_timestamp_anomalies(
            standard_information, file_name_information
        )

        return MftRecord(
            record_number=record_index,
            embedded_record_number=embedded_record_number,
            filename=filename,
            parent_record_number=parent_record_number,
            is_directory=is_directory,
            is_allocated=is_allocated,
            standard_information=standard_information,
            file_name_information=file_name_information,
            timestamp_anomalies=anomalies,
            likely_timestomped=not _TIMESTOMPING_FIELDS.isdisjoint(anomalies),
            damage=_find_damage(fixed_record, first_attribute_offset, used_size),
        )

    @staticmethod
    def apply_fixup(raw_record: bytes, record_index: int) -> bytes:
        """Verify and apply NTFS's per-sector fixup (update sequence array).

        NTFS replaces the last 2 bytes of every 512-byte sector in a
        record with a copy of an "update sequence number" (USN) when
        writing to disk, storing the real original bytes in the
        Update Sequence Array (USA) near the start of the record.
        This lets NTFS detect a torn/incomplete disk write: if the
        trailing bytes don't match the expected USN, the sector
        wasn't fully written (or was tampered with). Attribute data
        must have the real bytes restored before parsing, since it
        can span a sector boundary.

        Args:
            raw_record: The raw, unfixed record bytes.
            record_index: This record's 0-indexed position, used in
                the raised error message.

        Returns:
            A new ``bytes`` object with the real sector-boundary bytes
            restored.

        Raises:
            RecordExtractionError: If a sector's trailing bytes don't
                match the expected USN (fixup verification failure),
                indicating corruption or an incompletely written
                record.
        """
        usa_offset = int.from_bytes(raw_record[4:6], "little")
        usa_count = int.from_bytes(raw_record[6:8], "little")
        usa = raw_record[usa_offset : usa_offset + usa_count * 2]

        if usa_count < 1 or len(usa) < usa_count * 2:
            raise RecordExtractionError(
                f"Record {record_index}: update sequence array is truncated"
            )

        fixed = bytearray(raw_record)
        expected_usn = usa[0:2]

        for sector_index in range(1, usa_count):
            sector_end = sector_index * _SECTOR_SIZE
            if sector_end > len(fixed):
                break
            actual_bytes = bytes(fixed[sector_end - 2 : sector_end])
            if actual_bytes != expected_usn:
                raise RecordExtractionError(
                    f"Record {record_index}: fixup verification failed at sector "
                    f"{sector_index} (expected {expected_usn!r}, found {actual_bytes!r})"
                )
            real_bytes = usa[sector_index * 2 : sector_index * 2 + 2]
            fixed[sector_end - 2 : sector_end] = real_bytes

        return bytes(fixed)

    @staticmethod
    def _read_embedded_record_number(fixed_record: bytes) -> int | None:
        """Read the record's self-reported MFT record number, if present.

        This field only exists in NTFS 3.1+ (Windows XP and later);
        older volumes' records don't have it.

        Args:
            fixed_record: The fixup-applied record bytes.

        Returns:
            The embedded record number, or ``None`` if the record is
            too short to contain this field.
        """
        if len(fixed_record) < 48:
            return None
        return int.from_bytes(fixed_record[44:48], "little")

    def _parse_attributes(  # pylint: disable=too-many-locals
        self,
        fixed_record: bytes,
        first_attribute_offset: int,
        used_size: int,
        record_index: int,
    ) -> tuple[MftTimestamps | None, MftTimestamps | None, str | None, int | None]:
        """Walk a record's attribute list and extract SI/FN information.

        Note:
            Local variable count is intentionally suppressed here:
            this method walks a binary attribute list and selects the
            best-namespace ``$FILE_NAME`` candidate, a single coherent
            algorithm whose intermediate values don't decompose
            further without adding indirection for its own sake.

        Args:
            fixed_record: The fixup-applied record bytes.
            first_attribute_offset: Byte offset of the first attribute,
                from the record header.
            used_size: The record's reported used size, used as an
                upper bound while walking attributes.
            record_index: This record's 0-indexed position, used in
                warning log messages.

        Returns:
            A tuple of ``(standard_information, file_name_information,
            filename, parent_record_number)``. Any element may be
            ``None`` if the corresponding attribute was absent or
            unreadable.
        """
        standard_information: MftTimestamps | None = None
        best_file_name_attr: tuple[int, MftTimestamps, str, int] | None = None

        offset = first_attribute_offset
        upper_bound = min(used_size, len(fixed_record))

        while offset + 4 <= upper_bound:
            attr_type = int.from_bytes(fixed_record[offset : offset + 4], "little")
            if attr_type in (_ATTR_TYPE_END_MARKER, 0):
                break
            if offset + 8 > len(fixed_record):
                break
            attr_length = int.from_bytes(fixed_record[offset + 4 : offset + 8], "little")
            if attr_length == 0 or offset + attr_length > len(fixed_record):
                logger.debug(
                    "Record %d: stopping attribute walk at offset %d "
                    "(invalid attribute length)",
                    record_index,
                    offset,
                )
                break

            if attr_type == _ATTR_TYPE_STANDARD_INFORMATION:
                standard_information = self._parse_standard_information(
                    fixed_record, offset, record_index
                )
            elif attr_type == _ATTR_TYPE_FILE_NAME:
                candidate = self._parse_file_name_attribute(fixed_record, offset, record_index)
                if candidate is not None:
                    namespace, timestamps, name, parent = candidate
                    should_replace = True
                    if best_file_name_attr is not None:
                        current_namespace = best_file_name_attr[0]
                        should_replace = self._is_preferred_namespace(
                            namespace, current_namespace
                        )
                    if should_replace:
                        best_file_name_attr = (namespace, timestamps, name, parent)

            offset += attr_length

        if best_file_name_attr is not None:
            _namespace, fn_timestamps, filename, parent = best_file_name_attr
            return standard_information, fn_timestamps, filename, parent
        return standard_information, None, None, None

    @staticmethod
    def _is_preferred_namespace(candidate_namespace: int, current_namespace: int) -> bool:
        """Check whether a candidate $FILE_NAME namespace outranks the current best.

        Args:
            candidate_namespace: The namespace byte of the candidate
                attribute.
            current_namespace: The namespace byte of the currently
                selected best attribute.

        Returns:
            ``True`` if the candidate should replace the current best.
        """
        preference = _FILENAME_NAMESPACE_PREFERENCE
        candidate_rank = preference.index(candidate_namespace) if (
            candidate_namespace in preference
        ) else len(preference)
        current_rank = preference.index(current_namespace) if (
            current_namespace in preference
        ) else len(preference)
        return candidate_rank < current_rank

    def _parse_standard_information(
        self, fixed_record: bytes, attr_offset: int, record_index: int
    ) -> MftTimestamps | None:
        """Parse a $STANDARD_INFORMATION attribute's timestamps.

        Args:
            fixed_record: The fixup-applied record bytes.
            attr_offset: Byte offset of this attribute within the
                record.
            record_index: This record's 0-indexed position, used in
                warning log messages.

        Returns:
            The parsed :class:`MftTimestamps`, or ``None`` if the
            attribute's content could not be located/read.
        """
        content = self._get_resident_content(fixed_record, attr_offset, record_index, "$SI")
        if content is None or len(content) < 32:
            return None
        return self._read_timestamps(content[0:32])

    def _parse_file_name_attribute(
        self, fixed_record: bytes, attr_offset: int, record_index: int
    ) -> tuple[int, MftTimestamps, str, int] | None:
        """Parse a $FILE_NAME attribute's timestamps, name, and parent reference.

        Args:
            fixed_record: The fixup-applied record bytes.
            attr_offset: Byte offset of this attribute within the
                record.
            record_index: This record's 0-indexed position, used in
                warning log messages.

        Returns:
            A tuple of ``(namespace, timestamps, name,
            parent_record_number)``, or ``None`` if the attribute's
            content could not be located/read.
        """
        content = self._get_resident_content(fixed_record, attr_offset, record_index, "$FN")
        if content is None or len(content) < 66:
            return None

        parent_reference = int.from_bytes(content[0:8], "little")
        parent_record_number = parent_reference & 0x0000FFFFFFFFFFFF

        timestamps = self._read_timestamps(content[8:40])

        name_length_chars = content[64]
        namespace = content[65]
        name_end = 66 + name_length_chars * 2
        if name_end > len(content):
            logger.debug(
                "Record %d: $FILE_NAME name field truncated, skipping name", record_index
            )
            return namespace, timestamps, "", parent_record_number

        try:
            name = content[66:name_end].decode("utf-16-le")
        except UnicodeDecodeError:
            logger.warning("Record %d: failed to decode $FILE_NAME name", record_index)
            name = ""

        return namespace, timestamps, name, parent_record_number

    @staticmethod
    def _get_resident_content(
        fixed_record: bytes, attr_offset: int, record_index: int, attr_label: str
    ) -> bytes | None:
        """Extract a resident attribute's content bytes.

        ``$STANDARD_INFORMATION`` and ``$FILE_NAME`` are always
        resident per the NTFS specification, so non-resident content
        is not handled here.

        Args:
            fixed_record: The fixup-applied record bytes.
            attr_offset: Byte offset of the attribute within the
                record.
            record_index: This record's 0-indexed position, used in
                warning log messages.
            attr_label: A short label for the attribute (used in log
                messages only).

        Returns:
            The attribute's content bytes, or ``None`` if the
            attribute is non-resident or its content could not be
            located.
        """
        non_resident_flag = fixed_record[attr_offset + 8]
        if non_resident_flag != 0:
            logger.debug(
                "Record %d: %s attribute unexpectedly non-resident, skipping",
                record_index,
                attr_label,
            )
            return None

        content_length = int.from_bytes(fixed_record[attr_offset + 16 : attr_offset + 20], "little")
        content_offset = int.from_bytes(fixed_record[attr_offset + 20 : attr_offset + 22], "little")
        start = attr_offset + content_offset
        end = start + content_length
        if end > len(fixed_record):
            logger.warning(
                "Record %d: %s attribute content extends past record bounds",
                record_index,
                attr_label,
            )
            return None
        return fixed_record[start:end]

    def _read_timestamps(self, raw_times: bytes) -> MftTimestamps:
        """Read the four consecutive FILETIMEs that both attributes store.

        Args:
            raw_times: The 32 bytes holding the four times.

        Returns:
            The times, and which of them have zero fractional seconds.
        """
        times: dict[str, datetime | None] = {}
        whole_seconds = []
        for index, name in enumerate(_TIME_FIELDS):
            raw = raw_times[index * 8 : index * 8 + 8]
            times[name] = self._filetime_to_datetime(raw)
            is_whole = int.from_bytes(raw, "little") % _FILETIME_TICKS_PER_SECOND == 0
            if times[name] is not None and is_whole:
                whole_seconds.append(name)
        return MftTimestamps(
            **times, whole_second_fields=tuple(whole_seconds), raw_times=raw_times
        )

    @staticmethod
    def _filetime_to_datetime(raw_bytes: bytes) -> datetime | None:
        """Convert an 8-byte little-endian Windows FILETIME to a UTC datetime.

        Args:
            raw_bytes: 8 bytes representing a FILETIME (100-nanosecond
                intervals since 1601-01-01 UTC).

        Returns:
            A timezone-aware UTC :class:`~datetime.datetime`, or
            ``None`` if the value is zero (commonly used to mean
            "not set"). The last digit (100 nanoseconds) is cut off,
            since a ``datetime`` holds microseconds.
        """
        raw_value = int.from_bytes(raw_bytes, "little")
        if raw_value == 0:
            return None
        try:
            return _WINDOWS_FILETIME_EPOCH + timedelta(microseconds=raw_value // 10)
        except OverflowError:
            return None

    @staticmethod
    def _detect_timestamp_anomalies(
        standard_information: MftTimestamps | None,
        file_name_information: MftTimestamps | None,
    ) -> tuple[str, ...]:
        """Flag $STANDARD_INFORMATION fields that predate $FILE_NAME creation.

        SI is set equal to FN when a file is created, so an SI value
        earlier than FN creation (beyond the comparison tolerance) means
        that one of the two was changed later. That alone is not tampering:
        copying a file can set its modification and MFT-modification
        times to the original's.
        ``_TIMESTOMPING_FIELDS`` names the fields that count towards
        ``likely_timestomped``.

        Args:
            standard_information: The record's $SI timestamps, or
                ``None`` if unavailable.
            file_name_information: The record's $FN timestamps
                (already the preferred name attribute), or ``None``
                if unavailable.

        Returns:
            A tuple of field names (from :class:`MftTimestamps`) whose
            SI value predates FN creation time by more than the
            comparison tolerance. Empty if no anomaly was found or
            either timestamp set is unavailable.
        """
        if standard_information is None or file_name_information is None:
            return ()
        fn_creation = file_name_information.creation_time
        if fn_creation is None:
            return ()

        anomalies = []
        for field_name in _TIME_FIELDS:
            si_value = getattr(standard_information, field_name)
            if si_value is not None and si_value < fn_creation - _ANOMALY_TOLERANCE:
                anomalies.append(field_name)
        return tuple(anomalies)


def _find_damage(record: bytes, offset: int, used_size: int) -> str | None:
    """Check that a record's list of attributes is complete.

    Args:
        record: The fixup-applied record bytes.
        offset: Where the first attribute starts.
        used_size: The record's reported used size.

    Returns:
        What is wrong, or ``None`` if every attribute could be followed to
        the end marker, and every name and set of times can be read.
    """
    end = min(used_size, len(record))
    while offset + 4 <= end:
        attr_type = int.from_bytes(record[offset : offset + 4], "little")
        if attr_type == _ATTR_TYPE_END_MARKER:
            return None
        length = int.from_bytes(record[offset + 4 : offset + 8], "little")
        if attr_type == 0 or length < _ATTR_HEADER_SIZE or offset + length > end:
            return f"the attribute at offset {offset} is damaged"
        if record[offset + 8] != 0 and length < _NON_RESIDENT_HEADER_SIZE:
            return f"the attribute at offset {offset} is damaged"
        minimum = _MIN_CONTENT_SIZE.get(attr_type)
        if minimum is not None:
            size = int.from_bytes(record[offset + 16 : offset + 20], "little")
            start = int.from_bytes(record[offset + 20 : offset + 22], "little")
            fits = _ATTR_HEADER_SIZE <= start and start + size <= length
            if record[offset + 8] != 0 or size < minimum or not fits:
                return f"the times or name at offset {offset} can't be read"
            if attr_type == _ATTR_TYPE_FILE_NAME:
                if _FN_NAME_OFFSET + record[offset + start + 64] * 2 > size:
                    return f"the name at offset {offset} can't be read"
        offset += length
    return "its list of attributes has no end"


def _recorded_mft_size(first_record: MftRecord, record: bytes) -> int | None:
    """The size that the ``$MFT`` gives for itself, in its first record.

    Args:
        first_record: The parsed first record.
        record: Its bytes, with the fixup applied.

    Returns:
        The size in bytes, or ``None`` if this is not the ``$MFT``'s own
        record, or it doesn't hold the size.
    """
    if first_record.filename != "$MFT" or first_record.damage is not None:
        return None
    offset = int.from_bytes(record[20:22], "little")
    while int.from_bytes(record[offset : offset + 4], "little") != _ATTR_TYPE_END_MARKER:
        is_unnamed_data = (
            int.from_bytes(record[offset : offset + 4], "little") == _ATTR_TYPE_DATA
            and record[offset + 9] == 0
        )
        starts_at_zero = not any(record[offset + 16 : offset + 24])
        if is_unnamed_data and record[offset + 8] == 1 and starts_at_zero:
            return int.from_bytes(record[offset + 48 : offset + 56], "little")
        offset += int.from_bytes(record[offset + 4 : offset + 8], "little")
    return None


# --------------------------------------------------------------------------
# File-level orchestration
# --------------------------------------------------------------------------


class MftParser(BaseArtifactParser):
    """Parses a raw NTFS ``$MFT`` file into a list of :class:`MftRecord` objects.

    The parser is resilient to per-record corruption: if an
    individual record cannot be read (e.g. a ``BAAD`` signature or a
    fixup verification failure), the failure is logged and recorded
    in :attr:`parse_failures`, and parsing continues with the next
    record -- consistent with the resilience philosophy used
    throughout Corrobora's parsers. Never-allocated record slots
    (all-zero bytes) are silently skipped, since they are normal and
    not evidence of anything.

    Attributes:
        file_path: The path to the ``$MFT`` file being parsed.
        record_size: The size, in bytes, of each MFT record. 1024 is
            standard for the overwhelming majority of NTFS volumes;
            override only if you know your source volume uses a
            different value.
        parse_failures: Details of any records that failed to parse,
            populated after calling :meth:`parse`.

    Example:
        >>> parser = MftParser("C_MFT")
        >>> records = parser.parse()
        >>> timestomped = [r for r in records if r.likely_timestomped]

        >>> # Or via the normalized cross-artifact interface:
        >>> common_records = parser.parse_common()
    """

    artifact_type: ClassVar[ArtifactType] = ArtifactType.MFT

    def __init__(
        self,
        file_path: str | Path,
        record_size: int = _DEFAULT_RECORD_SIZE,
        extractor: MftRecordExtractor | None = None,
    ) -> None:
        """Initialize the parser for a given file.

        Args:
            file_path: Path to the raw ``$MFT`` file to parse.
            record_size: The size, in bytes, of each MFT record.
                Defaults to 1024, standard for the overwhelming
                majority of NTFS volumes.
            extractor: An :class:`MftRecordExtractor` instance to use
                for converting each record's raw bytes into an
                :class:`MftRecord`. Defaults to a new instance if not
                provided. Accepting this as a constructor parameter
                allows a mock/stub extractor to be injected in unit
                tests.
        """
        super().__init__(file_path)
        self.record_size = record_size
        self._extractor = extractor if extractor is not None else MftRecordExtractor()
        self.parse_failures: list[ParseFailure] = []

    def parse(self) -> list[MftRecord]:
        """Parse the configured ``$MFT`` file into MFT records.

        Returns:
            A list of successfully extracted :class:`MftRecord`
            objects, in the order they appear in the file. Records
            that fail to parse are omitted from this list but are
            recorded in :attr:`parse_failures`, as is a last record that
            the file holds only part of. Records with damaged attributes
            are in both. If the ``$MFT`` records a larger size for itself
            than the file has, that is recorded too. Never-allocated
            (all-zero) slots are silently omitted from both.

        Raises:
            MftFileError: If the file does not exist, is not a
                regular file, or cannot be read.
        """
        self._validate_file_path()
        self.parse_failures = []
        records: list[MftRecord] = []

        logger.info("Starting MFT parse: %s (record_size=%d)", self.file_path, self.record_size)

        try:
            with self.file_path.open("rb") as mft_file:
                record_index = 0
                recorded_size = None
                while True:
                    raw_record = mft_file.read(self.record_size)
                    if len(raw_record) < self.record_size:
                        self._note_incomplete_record(raw_record, record_index)
                        break
                    self._process_record(raw_record, record_index, records)
                    if record_index == 0 and records:
                        recorded_size = _recorded_mft_size(
                            records[0], self._extractor.apply_fixup(raw_record, 0)
                        )
                    record_index += 1
            self._note_missing_records(recorded_size)
        except OSError as exc:
            raise MftFileError(f"Failed to read MFT file '{self.file_path}': {exc}") from exc

        logger.info(
            "Completed MFT parse: %s (%d records extracted, %d failures)",
            self.file_path,
            len(records),
            len(self.parse_failures),
        )
        return records

    def parse_common(self) -> list[ArtifactRecord]:
        """Parse the file and return normalized :class:`ArtifactRecord` objects.

        Internally calls :meth:`parse` and maps each resulting
        :class:`MftRecord` to a normalized record, fulfilling the
        :class:`~base.BaseArtifactParser` contract.

        Returns:
            A list of normalized :class:`ArtifactRecord` objects, one
            per successfully extracted MFT record.

        Raises:
            MftFileError: If the file cannot be opened or parsed.
        """
        records = self.parse()
        return [self._to_common_record(record) for record in records]

    def get_common_failures(self) -> list[CommonParseFailure]:
        """Return this parser's failures normalized to the common shape.

        Returns:
            A list of normalized :class:`base.ParseFailure` objects,
            derived from :attr:`parse_failures`.
        """
        return [
            CommonParseFailure(identifier=str(f.record_number), reason=f.reason)
            for f in self.parse_failures
        ]

    def _to_common_record(self, record: MftRecord) -> ArtifactRecord:
        """Convert a single :class:`MftRecord` into an :class:`ArtifactRecord`.

        Args:
            record: The MFT record to normalize.

        Returns:
            The normalized :class:`ArtifactRecord`.
        """
        tamper_note = " [SI TIME OLDER THAN FN CREATION]" if record.likely_timestomped else ""
        si_creation = (
            record.standard_information.creation_time if record.standard_information else None
        )
        return ArtifactRecord(
            artifact_type=self.artifact_type,
            source_path=str(self.file_path),
            record_id=str(record.record_number),
            timestamp=si_creation,
            summary=f"MFT record #{record.record_number}: {record.filename}{tamper_note}",
            metadata={
                "filename": record.filename,
                "is_directory": record.is_directory,
                "is_allocated": record.is_allocated,
                "likely_timestomped": record.likely_timestomped,
                "timestamp_anomalies": record.timestamp_anomalies,
            },
            raw=record,
        )

    def _process_record(
        self, raw_record: bytes, record_index: int, records: list[MftRecord]
    ) -> None:
        """Extract a single raw record and append it to ``records`` on success.

        Never-allocated slots (all-zero bytes) are silently skipped --
        this is normal and expected throughout any ``$MFT`` file, not
        a parsing failure. Failures are caught, logged, and appended
        to :attr:`parse_failures` rather than propagated, so that one
        damaged record does not halt processing of the rest of the
        file.

        Args:
            raw_record: The raw bytes of one record.
            record_index: This record's 0-indexed position within the
                file.
            records: The accumulator list to append a successfully
                extracted :class:`MftRecord` to.
        """
        if raw_record.count(b"\x00") == len(raw_record):
            logger.debug("Record %d: never-allocated (all-zero) slot, skipping", record_index)
            return

        try:
            record = self._extractor.extract(raw_record, record_index)
            records.append(record)
            if record.damage is not None:
                reason = f"{record.damage}, so its name or times can be missing"
                logger.warning("Record %d is damaged: %s", record_index, reason)
                place = f"part of record {record_index}"
                self.parse_failures.append(ParseFailure(record_index, reason, place))
        except RecordExtractionError as exc:
            logger.warning("Skipping record %d: %s", record_index, exc)
            self.parse_failures.append(ParseFailure(record_number=record_index, reason=str(exc)))
        except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
            # Deliberately broad: isolates ANY unexpected failure to a
            # single record so one corrupt/damaged record cannot abort
            # parsing of the rest of the $MFT file.
            logger.warning(
                "Skipping record %d due to unexpected error: %s", record_index, exc
            )
            self.parse_failures.append(ParseFailure(record_number=record_index, reason=str(exc)))

    def _note_incomplete_record(self, remainder: bytes, record_index: int) -> None:
        """Record leftover bytes at the end that are too few for a record.

        Zeros are ignored, like a never-allocated slot.
        """
        if any(remainder):
            reason = (
                f"the file ends after {len(remainder)} of this record's {self.record_size} bytes"
            )
            logger.warning("Skipping record %d: %s", record_index, reason)
            self.parse_failures.append(ParseFailure(record_number=record_index, reason=reason))

    def _note_missing_records(self, recorded_size: int | None) -> None:
        """Record that the file is shorter than the ``$MFT`` says it is."""
        size = self.file_path.stat().st_size
        first_missing = -(-size // self.record_size)
        missing = (recorded_size or 0) // self.record_size - first_missing
        if missing > 0:
            reason = (
                f"the file ends before them: it has {size} bytes, but the $MFT gives "
                f"its own size as {recorded_size}, so {missing} record(s) are missing"
            )
            place = f"all records from {first_missing} on"
            logger.warning("'%s': %s: %s", self.file_path, place, reason)
            self.parse_failures.append(ParseFailure(first_missing, reason, place))

    def _validate_file_path(self) -> None:
        """Validate that the configured file path is a readable file.

        Raises:
            MftFileError: If the path does not exist or is not a
                file.
        """
        if not self.file_path.exists():
            raise MftFileError(f"File not found: {self.file_path}")
        if not self.file_path.is_file():
            raise MftFileError(f"Path is not a file: {self.file_path}")


# --------------------------------------------------------------------------
# Command-line entry point
# --------------------------------------------------------------------------


def _main(argv: Sequence[str] | None = None) -> None:
    """Run the parser as a script: ``corrobora-mft <path-to-$MFT-file>``.

    Exits with 0 if everything was read, 1 if the file could not be
    opened, 2 for a wrong command line, and 3 if some records could not
    be read.

    Args:
        argv: Arguments (without the program name); ``None`` uses
            ``sys.argv``.
    """
    parser = argparse.ArgumentParser(
        prog="mft.py",
        description=(
            "Parse an NTFS $MFT file, list records whose $SI creation time is older than "
            "$FN creation, and count those with only other older $SI times."
        ),
    )
    parser.add_argument("target", help="Path to the raw $MFT file.")
    parser.add_argument(
        "--record-size", type=int, default=_DEFAULT_RECORD_SIZE, help="MFT record size in bytes."
    )
    add_logging_options(parser)
    args = parser.parse_args(argv)

    with command_log(parser, args, evidence=[args.target]):
        _run_command(args)


def _run_command(args: argparse.Namespace) -> None:
    """Run the command with parsed arguments."""
    hashed = try_hash_file(args.target)
    mft_parser = MftParser(args.target, record_size=args.record_size)
    try:
        records = mft_parser.parse()
    except MftFileError as exc:
        logger.error("Parsing failed: %s", exc)
        failed = SourceFile(args.target, "mft", ReadStatus.FAILED, hashed[0], str(exc))
        log_source_files(logger, [failed], HASH_NOTES["files"])
        raise SystemExit(1) from exc

    flagged = [r for r in records if r.likely_timestomped]
    logger.info(
        "Parsed %d record(s), %d failure(s), %d with a $STANDARD_INFORMATION creation time "
        "more than 1 second older than the $FILE_NAME creation time.",
        len(records),
        len(mft_parser.parse_failures),
        len(flagged),
    )
    for record in flagged:
        logger.warning(
            "SI TIME OLDER THAN FN CREATION: record #%d '%s' -- older fields: %s",
            record.record_number,
            record.filename,
            ", ".join(
                f"{name} (zero fractional seconds)"
                if record.standard_information
                and name in record.standard_information.whole_second_fields
                else name
                for name in record.timestamp_anomalies
            ),
        )
    older_only = sum(1 for r in records if r.timestamp_anomalies and not r.likely_timestomped)
    if older_only:
        logger.info(
            "%d record(s) have a modification, MFT-modification or access time older than "
            "their $FILE_NAME creation time, but no creation time more than 1 second older. "
            "Copying or extracting files can cause this; "
            "backdating only these fields can look the same.",
            older_only,
        )

    parts = [(f.label, f.reason) for f in mft_parser.parse_failures]
    source_file = read_result(args.target, "mft", hashed, "record(s)", parts)
    log_source_files(logger, [source_file], HASH_NOTES["files"])
    if source_file.status is not ReadStatus.READ:
        raise SystemExit(INCOMPLETE_EXIT_CODE)


if __name__ == "__main__":
    _main()
