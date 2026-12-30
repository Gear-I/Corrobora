"""Corrobora EVTX Parser module.

Parses Windows ``.evtx`` event log files into structured, immutable
``EventRecord`` objects for use in cross-artifact consistency analysis
within the Corrobora digital forensics framework.

This module is self-contained: exceptions, data models, XML
extraction logic, and file-level orchestration all live here so the
parser can be dropped into a project as a single file. The
command-line entry point supports both a single ``.evtx`` file and a
folder of ``.evtx`` files.

Requires:
    python-evtx (``pip install python-evtx``)

Example:
    >>> from corrobora.parsers.evtx import EvtxParser
    >>> parser = EvtxParser("Security.evtx")
    >>> records = parser.parse()
    >>> for record in records:
    ...     print(record.record_number, record.event_id, record.provider_name)
    >>> for failure in parser.parse_failures:
    ...     print(failure.record_number, failure.reason)

Command-line usage:
    Single file:
        corrobora-evtx Security.evtx

    Folder of files (parses every .evtx file found):
        corrobora-evtx "C:\\path\\to\\evtx_folder"
"""

# pylint: disable=too-many-lines
# This module is intentionally kept as a single, self-contained file
# (exceptions + data models + extraction + orchestration + CLI + HTML
# export) so it can be dropped into a project without pulling in
# sibling modules. Splitting it would improve this metric but work
# against that portability goal.

from __future__ import annotations

import argparse
import html
import logging
import os
from collections.abc import Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar
from xml.etree import ElementTree

from Evtx.Evtx import ChunkHeader, Evtx, FileHeader
from Evtx.Views import evtx_record_xml_view

from .Base import (
    ArtifactFileError,
    ArtifactRecord,
    ArtifactType,
    BaseArtifactParser,
)
from .Base import (
    ParseFailure as CommonParseFailure,
)
from .command_log import (
    active_debug,
    add_logging_options,
    add_worker_lines,
    command_log,
    logs_to_file,
    run_in_worker,
)
from .output_file import OutputFileError, add_force_option, check_output_file, open_output
from .source_files import (
    HASH_NOTES,
    INCOMPLETE_EXIT_CODE,
    ReadStatus,
    SourceFile,
    log_skipped_names,
    not_fully_read,
    read_result,
    try_hash_file,
)

try:
    from tqdm import tqdm

    _HAS_TQDM = True
except ImportError:  # pragma: no cover - exercised only when tqdm is absent
    _HAS_TQDM = False

    def tqdm(iterable, **_kwargs):  # type: ignore[no-redef]
        """Minimal no-op fallback used when ``tqdm`` is not installed.

        Behaves like ``tqdm`` as a pass-through iterator wrapper (so
        calling code doesn't need conditional logic), but prints no
        progress bar. Install ``tqdm`` (``pip install tqdm``) for
        real progress bars.

        Args:
            iterable: The iterable to pass through unchanged.
            **_kwargs: Accepted for signature compatibility with the
                real ``tqdm`` (e.g. ``total``, ``desc``, ``unit``);
                intentionally unused here.
        """
        return iterable

logger = logging.getLogger(__name__)

# The Windows Event Log XML schema namespace used in EVTX record XML.
_EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

_EXPECTED_EXTENSION = ".evtx"

_CHUNK_MAGIC = b"ElfChnk\x00"
_CHUNK_SIZE = 0x10000

# Where the first chunk starts in the file, and the first record in a chunk.
_FIRST_CHUNK_OFFSET = 0x1000
_FIRST_RECORD_OFFSET = 0x200

# A flag for logs written without checksums, in the file and chunk headers.
# No checksum covers the flag itself, so it doesn't excuse a stored checksum.
_FLAG_NO_CRC32 = 0x4
_CHUNK_FLAGS_OFFSET = 0x78

# What an empty chunk has as its last record number.
_NO_RECORD = 2**64 - 1


# --------------------------------------------------------------------------
# Exceptions
# --------------------------------------------------------------------------


class EvtxParsingError(Exception):
    """Base exception for all errors raised by the EVTX parsing subsystem.

    All other exceptions in this module inherit from this class, so
    calling code that wants to catch any EVTX-related failure can
    catch ``EvtxParsingError`` alone.
    """


class EvtxFileError(EvtxParsingError, ArtifactFileError):
    """Raised for file-level failures that prevent parsing from starting.

    Examples include a missing file, an unreadable file, an incorrect
    file extension, or a file whose binary structure is so damaged
    that not even the file header can be read.

    Inherits from :class:`base.ArtifactFileError` so any future
    cross-artifact consumer can catch file-level failures from any
    Corrobora artifact parser with a single ``except`` clause.
    """


class RecordExtractionError(EvtxParsingError):
    """Raised when a single event record cannot be converted to an EventRecord.

    This exception is intentionally scoped to a *single record* so
    that :class:`EvtxParser` can catch it, log it, and continue
    processing the remaining records in the file rather than
    aborting the entire parse.
    """


# --------------------------------------------------------------------------
# Data models
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class EventRecord:  # pylint: disable=too-many-instance-attributes
    """A single parsed Windows Event Log record.

    Note:
        Each field below is a distinct, independently meaningful
        forensic attribute of a Windows event record; the field count
        reflects the EVTX schema itself, not incidental class
        complexity, so ``too-many-instance-attributes`` is
        intentionally suppressed for this dataclass.

    Attributes:
        record_number: The EVTX record number, unique within a single
            log file. Gaps or non-monotonic sequences in record
            numbers across a file can themselves be forensic
            indicators of log tampering.
        event_id: The numeric Event ID (e.g. 4624 for a successful
            logon).
        timestamp: The UTC timestamp at which the event was logged,
            taken from the record's ``TimeCreated`` XML element.
        provider_name: The name of the component that logged the
            event (the ``Provider Name`` attribute), or ``None`` if
            absent.
        computer_name: The hostname of the machine that generated the
            event, or ``None`` if absent.
        channel: The event log channel the record belongs to (e.g.
            ``"Security"``, ``"System"``), or ``None`` if absent.
        level: The numeric severity level of the event (0-5,
            corresponding to LogAlways, Critical, Error, Warning,
            Information, Verbose), or ``None`` if absent.
        message: The rendered event message/description, if available.
            ``python-evtx`` does not resolve message templates from
            provider DLLs/manifests, so this is typically ``None``
            unless the message text is embedded directly in the
            record's ``EventData``/``UserData``.
        raw_xml: The full, unmodified XML representation of the
            record as produced by ``python-evtx``. Retained for
            evidentiary and audit purposes so that any field derived
            above can be independently verified against the original
            structured representation of the record.
    """

    record_number: int
    event_id: int | None
    timestamp: datetime | None
    provider_name: str | None
    computer_name: str | None
    channel: str | None
    level: int | None
    message: str | None
    raw_xml: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class RecordParseFailure:
    """Details about a single EVTX record that failed extraction.

    Retaining failure details (rather than merely counting failures)
    supports anti-forensic detection: a cluster of corrupt records at
    a particular offset, or a suspicious gap in record numbers, can
    itself be an indicator of log tampering (e.g. partial log wiping
    tools that corrupt rather than cleanly delete records).

    Attributes:
        record_number: The record number that failed to parse, if it
            could be determined before the failure occurred.
            ``None`` if the record number itself could not be read.
        reason: A human-readable description of why extraction failed.
        place: The part of the file that is missing or damaged, if the
            problem is not with a single record (e.g. ``chunk 2 of 5``).
    """

    record_number: int | None
    reason: str
    place: str | None = None

    @property
    def label(self) -> str:
        """Which record or part this is, for the examiner."""
        if self.place is not None:
            return self.place
        if self.record_number is None:
            return "record number unknown"
        return f"record {self.record_number}"


# --------------------------------------------------------------------------
# XML extraction
# --------------------------------------------------------------------------


class EventRecordExtractor:  # pylint: disable=too-few-public-methods
    """Extracts :class:`EventRecord` instances from Windows Event XML.

    Note:
        This class exposes a single public entry point (``extract``)
        backed by several private helper methods -- a deliberate
        single-responsibility design, not a class that "should" have
        more public surface area, so ``too-few-public-methods`` is
        intentionally suppressed here.

    This class is stateless: it holds no per-file or per-record state
    between calls, so a single instance may safely be reused across
    an entire EVTX file (or across multiple files). It has no
    dependency on file I/O or ``python-evtx``, which makes it fast to
    unit test with hand-crafted XML strings.

    Example:
        >>> extractor = EventRecordExtractor()
        >>> record = extractor.extract(xml_string, record_number=1)
    """

    def extract(self, xml_string: str, record_number: int) -> EventRecord:
        """Convert a single record's XML into an :class:`EventRecord`.

        Args:
            xml_string: The full XML representation of one Windows
                Event Log record, as produced by
                ``Evtx.Views.evtx_record_xml_view``.
            record_number: The EVTX record number associated with
                this XML, used for logging and error reporting.

        Returns:
            The populated :class:`EventRecord`.

        Raises:
            RecordExtractionError: If the XML is malformed, or the
                mandatory ``System`` element cannot be located.
        """
        try:
            root = ElementTree.fromstring(xml_string)
        except ElementTree.ParseError as exc:
            raise RecordExtractionError(
                f"Record {record_number}: malformed XML ({exc})"
            ) from exc

        system_element = root.find(f"{_EVENT_NS}System")
        if system_element is None:
            raise RecordExtractionError(
                f"Record {record_number}: missing mandatory <System> element"
            )

        try:
            event_id = self._extract_event_id(system_element)
            timestamp = self._extract_timestamp(system_element)
            provider_name = self._extract_provider_name(system_element)
            computer_name = self._extract_text(system_element, "Computer")
            channel = self._extract_text(system_element, "Channel")
            level = self._extract_level(system_element)
            message = self._extract_message(root)
        except RecordExtractionError:
            raise
        except Exception as exc:
            raise RecordExtractionError(
                f"Record {record_number}: unexpected extraction failure ({exc})"
            ) from exc

        logger.debug(
            "Extracted record %s: event_id=%s, provider=%s",
            record_number,
            event_id,
            provider_name,
        )

        return EventRecord(
            record_number=record_number,
            event_id=event_id,
            timestamp=timestamp,
            provider_name=provider_name,
            computer_name=computer_name,
            channel=channel,
            level=level,
            message=message,
            raw_xml=xml_string,
        )

    def _extract_text(self, system_element: ElementTree.Element, tag: str) -> str | None:
        """Return the text content of a direct child element, if present.

        Args:
            system_element: The ``<System>`` XML element to search
                within.
            tag: The unqualified tag name of the child element to
                find (the event namespace is applied automatically).

        Returns:
            The element's text content, or ``None`` if the element is
            absent or has no text.
        """
        element = system_element.find(f"{_EVENT_NS}{tag}")
        if element is None or element.text is None:
            return None
        return element.text.strip()

    def _extract_event_id(self, system_element: ElementTree.Element) -> int | None:
        """Extract and parse the numeric Event ID.

        Args:
            system_element: The ``<System>`` XML element to search
                within.

        Returns:
            The Event ID as an integer, or ``None`` if absent or
            unparseable.
        """
        raw_value = self._extract_text(system_element, "EventID")
        if raw_value is None:
            return None
        try:
            return int(raw_value)
        except ValueError:
            logger.warning("Non-numeric EventID encountered: %r", raw_value)
            return None

    def _extract_timestamp(self, system_element: ElementTree.Element) -> datetime | None:
        """Extract and parse the event's creation timestamp.

        Args:
            system_element: The ``<System>`` XML element to search
                within.

        Returns:
            A timezone-aware UTC :class:`~datetime.datetime`, or
            ``None`` if the ``TimeCreated`` element or its
            ``SystemTime`` attribute is absent or unparseable.
        """
        time_created = system_element.find(f"{_EVENT_NS}TimeCreated")
        if time_created is None:
            return None

        raw_value = time_created.get("SystemTime")
        if raw_value is None:
            return None

        try:
            # EVTX timestamps are ISO 8601 UTC, e.g. "2024-01-01T00:00:00.123456Z".
            normalized = raw_value.replace("Z", "+00:00")
            parsed = datetime.fromisoformat(normalized)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed.astimezone(UTC)
        except ValueError:
            logger.warning("Unparseable TimeCreated value: %r", raw_value)
            return None

    def _extract_provider_name(self, system_element: ElementTree.Element) -> str | None:
        """Extract the provider name from the ``<Provider>`` element.

        Args:
            system_element: The ``<System>`` XML element to search
                within.

        Returns:
            The value of the ``Name`` attribute on ``<Provider>``, or
            ``None`` if absent.
        """
        provider = system_element.find(f"{_EVENT_NS}Provider")
        if provider is None:
            return None
        return provider.get("Name")

    def _extract_level(self, system_element: ElementTree.Element) -> int | None:
        """Extract and parse the numeric event severity level.

        Args:
            system_element: The ``<System>`` XML element to search
                within.

        Returns:
            The level as an integer, or ``None`` if absent or
            unparseable.
        """
        raw_value = self._extract_text(system_element, "Level")
        if raw_value is None:
            return None
        try:
            return int(raw_value)
        except ValueError:
            logger.warning("Non-numeric Level encountered: %r", raw_value)
            return None

    def _extract_message(self, root: ElementTree.Element) -> str | None:
        """Extract a best-effort message string from event data.

        ``python-evtx`` does not resolve message templates against
        provider message-table DLLs/manifests, so a fully rendered
        message (as seen in Event Viewer) is generally unavailable
        offline. This method falls back to concatenating any
        ``EventData``/``UserData`` string values so that at least
        some human-readable content is surfaced when present.

        Args:
            root: The root ``<Event>`` XML element.

        Returns:
            A concatenated string of available event data values, or
            ``None`` if no such data exists.
        """
        event_data = root.find(f"{_EVENT_NS}EventData")
        if event_data is None:
            event_data = root.find(f"{_EVENT_NS}UserData")
        if event_data is None:
            return None

        values = [
            elem.text.strip() for elem in event_data.iter() if elem.text and elem.text.strip()
        ]
        if not values:
            return None
        return " | ".join(values)


# --------------------------------------------------------------------------
# File-level orchestration
# --------------------------------------------------------------------------


class EvtxParser(BaseArtifactParser):
    """Parses a Windows ``.evtx`` file into a list of :class:`EventRecord` objects.

    The parser is resilient to per-record corruption: if an
    individual record cannot be read or converted, the failure is
    logged and recorded in :attr:`parse_failures`, and parsing
    continues with the next record. This is a deliberate design
    choice for forensic use: aborting on the first bad record would
    make it impossible to distinguish "a tool bug" from "an
    anti-forensic artifact," and would discard all records that
    parsed successfully.

    A log that is cut off or damaged is still read as far as possible.
    What the file and chunk headers say (the number of chunks, record
    numbers and checksums) is compared with what was found, and every
    difference is recorded in :attr:`parse_failures` too.

    Attributes:
        file_path: The path to the ``.evtx`` file being parsed.
        parse_failures: Details of any records that failed to parse, and
            of missing or damaged parts of the file, populated after
            calling :meth:`parse`.

    Example:
        >>> parser = EvtxParser("Security.evtx")
        >>> records = parser.parse()
        >>> len(parser.parse_failures)
        0

        >>> # Or via the normalized cross-artifact interface:
        >>> common_records = parser.parse_common()
    """

    artifact_type: ClassVar[ArtifactType] = ArtifactType.EVTX

    def __init__(
        self,
        file_path: str | Path,
        extractor: EventRecordExtractor | None = None,
    ) -> None:
        """Initialize the parser for a given file.

        Args:
            file_path: Path to the ``.evtx`` file to parse.
            extractor: An :class:`EventRecordExtractor` instance to
                use for converting record XML into
                :class:`EventRecord` objects. Defaults to a new
                instance if not provided. Accepting this as a
                constructor parameter allows a mock/stub extractor to
                be injected in unit tests.
        """
        super().__init__(file_path)
        self._extractor = extractor if extractor is not None else EventRecordExtractor()
        self.parse_failures: list[RecordParseFailure] = []

    def parse(self, show_progress: bool = False) -> list[EventRecord]:
        """Parse the configured ``.evtx`` file into event records.

        Args:
            show_progress: If ``True``, display a per-record progress
                bar (via ``tqdm``, if installed) while parsing. The
                total shown is an estimate taken from the file
                header's next-record-number field, since EVTX does
                not store an exact record count up front; the actual
                number of records processed may be slightly lower if
                the log has wrapped. Has no effect if ``tqdm`` is not
                installed.

        Returns:
            A list of successfully extracted :class:`EventRecord`
            objects, in the order they appear in the file. Records
            that fail to parse are omitted from this list but are
            recorded in :attr:`parse_failures`.

        Raises:
            EvtxFileError: If the file does not exist, does not have
                a ``.evtx`` extension, or cannot be opened/read as a
                valid EVTX file (e.g. the file header is corrupt).
        """
        self._validate_file_path()
        self.parse_failures = []
        records: list[EventRecord] = []

        logger.info("Starting EVTX parse: %s", self.file_path)

        try:
            with Evtx(str(self.file_path)) as evtx_log:
                record_iter = self._read_chunks(evtx_log)
                if show_progress:
                    estimated_total = self._estimate_record_count(evtx_log)
                    record_iter = tqdm(
                        record_iter,
                        total=estimated_total,
                        desc=self.file_path.name,
                        unit="rec",
                    )
                for raw_record in record_iter:
                    self._process_record(raw_record, records)
                self._check_file_header(evtx_log.get_file_header(), bool(records))
        except EvtxFileError:
            raise
        except Exception as exc:
            raise EvtxFileError(
                f"Failed to open or read EVTX file '{self.file_path}': {exc}"
            ) from exc

        logger.info(
            "Completed EVTX parse: %s (%d records extracted, %d failures)",
            self.file_path,
            len(records),
            len(self.parse_failures),
        )
        return records

    def parse_common(self) -> list[ArtifactRecord]:
        """Parse the file and return normalized :class:`ArtifactRecord` objects.

        Internally calls :meth:`parse` and maps each resulting
        :class:`EventRecord` to a normalized record, fulfilling the
        :class:`~base.BaseArtifactParser` contract so this parser can
        be used polymorphically by a future cross-artifact consumer.

        Returns:
            A list of normalized :class:`ArtifactRecord` objects, one
            per successfully extracted event.

        Raises:
            EvtxFileError: If the file cannot be opened or parsed.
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
            CommonParseFailure(
                identifier=f.place if f.record_number is None else str(f.record_number),
                reason=f.reason,
            )
            for f in self.parse_failures
        ]

    def _to_common_record(self, record: EventRecord) -> ArtifactRecord:
        """Convert a single :class:`EventRecord` into an :class:`ArtifactRecord`.

        Args:
            record: The event record to normalize.

        Returns:
            The normalized :class:`ArtifactRecord`.
        """
        return ArtifactRecord(
            artifact_type=self.artifact_type,
            source_path=str(self.file_path),
            record_id=str(record.record_number),
            timestamp=record.timestamp,
            summary=f"Event ID {record.event_id} ({record.provider_name or 'unknown provider'})",
            metadata={
                "event_id": record.event_id,
                "provider_name": record.provider_name,
                "computer_name": record.computer_name,
                "channel": record.channel,
                "level": record.level,
                "message": record.message,
            },
            raw=record,
        )

    @staticmethod
    def _estimate_record_count(evtx_log: Evtx) -> int | None:
        """Estimate the number of records in an open EVTX file.

        Used only to size the progress bar; parsing correctness never
        depends on this estimate.

        Args:
            evtx_log: An open ``Evtx`` context.

        Returns:
            The file header's ``next_record_number`` as an estimated
            upper bound on record count, or ``None`` if it cannot be
            read (in which case ``tqdm`` falls back to an
            unbounded/counting progress display).
        """
        try:
            return int(evtx_log.get_file_header().next_record_number())
        except Exception:  # noqa: BLE001 pylint: disable=broad-exception-caught
            # Progress bar sizing is best-effort only; any failure here
            # (e.g. an unusual/corrupt file header) must never abort
            # the actual parse, so we deliberately catch broadly.
            return None

    def _note_damage(self, place: str, reason: str) -> None:
        """Record that a part of the file is missing or damaged."""
        logger.warning("'%s': %s: %s", self.file_path, place, reason)
        self.parse_failures.append(RecordParseFailure(None, reason, place))

    def _read_chunks(self, evtx_log: Evtx) -> Iterator[object]:
        """Yield each record of the chunks that the file header lists.

        Chunks that are damaged are noted, and their records are read as
        far as possible.
        """
        header = evtx_log.get_file_header()
        if header.header_chunk_size() != _FIRST_CHUNK_OFFSET:
            return  # The header is damaged, which _check_file_header reports.
        for number, chunk in enumerate(evtx_log.chunks(), start=1):
            place = f"chunk {number} of {header.chunk_count()}"
            count = 0
            try:
                for record in chunk.records():
                    count += 1
                    yield record
            except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
                # Deliberately broad: one damaged chunk must not stop the others.
                self._note_damage(place, f"reading stopped after {count} record(s): {exc}")
            problem = _chunk_problem(chunk, count, bool(header.flags() & _FLAG_NO_CRC32))
            if problem:
                self._note_damage(place, problem)

    def _check_file_header(self, header: FileHeader, has_records: bool) -> None:
        """Compare the file header with the chunks that are in the file.

        Raises:
            EvtxFileError: If the file is not an event log.
        """
        no_checksums = bool(header.flags() & _FLAG_NO_CRC32)
        can_find_chunks = header.header_chunk_size() == _FIRST_CHUNK_OFFSET
        problem = None
        if not (header.check_magic() and can_find_chunks):
            problem = "it is damaged, so the number of chunks in it can be wrong"
        elif not _checksum_matches(header.checksum(), header.calculate_checksum(), no_checksums):
            problem = (
                "its checksum does not match, so the number of chunks in it can be wrong. "
                "This can also happen if the log was copied while Windows was using it"
            )
        listed = header.chunk_count() if can_find_chunks else 0
        size = max(self.file_path.stat().st_size - _FIRST_CHUNK_OFFSET, 0)
        present = size // _CHUNK_SIZE
        unlisted = self._count_unlisted_chunks(
            _FIRST_CHUNK_OFFSET + min(listed, present) * _CHUNK_SIZE
        )
        if not (header.check_magic() or has_records or unlisted):
            raise EvtxFileError(f"Not an event log: {self.file_path}")

        if problem:
            if present < listed:
                problem += f". It lists {listed} chunk(s), but the file holds only {present}"
            self._note_damage("file header", problem)
        if present < listed:
            # What is left of the file is part of a listed chunk.
            if not problem or unlisted:
                self._note_cut_chunk(present + 1, listed, size % _CHUNK_SIZE)
            if not problem:
                self._note_missing_chunks(size, listed)
        elif unlisted:
            self._note_damage(
                f"{unlisted} chunk(s) after the {listed} that the file header lists"
                if can_find_chunks
                else f"{unlisted} chunk(s)",
                "they were not read and can hold records. This can happen if the log was "
                "copied while Windows was using it"
                if not problem
                else "they were not read, because the file header can't be relied on, and can "
                "hold records",
            )

    def _note_cut_chunk(self, number: int, listed: int, rest: int) -> None:
        """Note a chunk of which only the first ``rest`` bytes are in the file."""
        if rest:
            self._note_damage(
                f"chunk {number} of {listed}",
                f"the file ends after {rest} of its {_CHUNK_SIZE} bytes. It was not read, "
                "and the part that is there can hold records",
            )

    def _note_missing_chunks(self, size: int, listed: int) -> None:
        """Note the listed chunks that start after ``size`` bytes of chunks."""
        first = -(-size // _CHUNK_SIZE) + 1
        if first <= listed:
            self._note_damage(
                f"chunk {listed} of {listed}"
                if first == listed
                else f"chunks {first} to {listed} of {listed}",
                "the file ends before this, so the records there are missing",
            )

    def _count_unlisted_chunks(self, offset: int) -> int:
        """Count the chunks from ``offset`` on, which the header doesn't list."""
        count = 0
        with self.file_path.open("rb") as log_file:
            while True:
                log_file.seek(offset)
                start = log_file.read(len(_CHUNK_MAGIC))
                if not start:
                    return count
                count += start == _CHUNK_MAGIC
                offset += _CHUNK_SIZE

    def _process_record(self, raw_record: object, records: list[EventRecord]) -> None:
        """Extract a single raw record and append it to ``records`` on success.

        Failures are caught, logged, and appended to
        :attr:`parse_failures` rather than propagated, so that one
        damaged record does not halt processing of the rest of the
        file.

        Args:
            raw_record: A record object as yielded by
                ``Evtx.records()``.
            records: The accumulator list to append successfully
                extracted :class:`EventRecord` objects to.
        """
        record_number: int | None = None
        try:
            # python-evtx ships no type stubs, so the raw record object is
            # typed as `object` at this boundary; `record_num()` is part of
            # its documented runtime interface.
            record_number = raw_record.record_num()  # type: ignore[attr-defined]
            xml_string = evtx_record_xml_view(raw_record)
            event_record = self._extractor.extract(xml_string, record_number)
            records.append(event_record)
        except RecordExtractionError as exc:
            logger.warning("Skipping record %s: %s", record_number, exc)
            self.parse_failures.append(
                RecordParseFailure(record_number=record_number, reason=str(exc))
            )
        except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
            # Deliberately broad: this isolates ANY unexpected failure to a
            # single record so one corrupt/anti-forensically-damaged record
            # cannot abort parsing of the rest of the file. See module
            # docstring / RecordExtractionError for the narrower, expected
            # failure path this complements.
            logger.warning(
                "Skipping record %s due to unexpected error: %s", record_number, exc
            )
            self.parse_failures.append(
                RecordParseFailure(record_number=record_number, reason=str(exc))
            )

    def _validate_file_path(self) -> None:
        """Validate that the configured file path is a readable ``.evtx`` file.

        Raises:
            EvtxFileError: If the path does not exist, is not a file,
                or does not have a ``.evtx`` extension.
        """
        if not self.file_path.exists():
            raise EvtxFileError(f"File not found: {self.file_path}")
        if not self.file_path.is_file():
            raise EvtxFileError(f"Path is not a file: {self.file_path}")
        if self.file_path.suffix.lower() != _EXPECTED_EXTENSION:
            raise EvtxFileError(
                f"Expected a '{_EXPECTED_EXTENSION}' file, got: {self.file_path.suffix}"
            )


def _checksum_matches(stored: int, calculated: int, no_checksums: bool) -> bool:
    """Whether a checksum is right, or was never written."""
    return stored == calculated or (no_checksums and stored == 0)


def _chunk_problem(chunk: ChunkHeader, count: int, no_checksums: bool) -> str | None:
    """What is wrong with a chunk, compared with its own header, if anything.

    Args:
        chunk: The chunk.
        count: How many records were found in it.
        no_checksums: Whether the log was written without checksums.
    """
    if not chunk.check_magic():
        return f"it has no valid chunk header; {count} record(s) were found in it"
    no_checksums = no_checksums or bool(chunk.unpack_dword(_CHUNK_FLAGS_OFFSET) & _FLAG_NO_CRC32)
    if not _checksum_matches(
        chunk.header_checksum(), chunk.calculate_header_checksum(), no_checksums
    ):
        return (
            f"the checksum of its header does not match; {count} record(s) were found in "
            "it, and others can be missing. This can also happen if the log was copied while "
            "Windows was using it"
        )

    end = chunk.next_record_offset()
    if not _FIRST_RECORD_OFFSET <= end <= _CHUNK_SIZE:
        return (
            f"its header gives an impossible end for its records; {count} record(s) were "
            "found in it, and others can be missing"
        )

    first, last = chunk.log_first_record_number(), chunk.log_last_record_number()
    listed = 0 if last == _NO_RECORD else max(last - first + 1, 0)
    if count != listed:
        return (
            f"its header lists {listed} record(s), but {count} were found. This can also "
            "happen if the log was copied while Windows was using it"
        )

    if not _checksum_matches(
        chunk.data_checksum(), chunk.calculate_data_checksum(), no_checksums
    ):
        return (
            "the checksum of its records does not match, so they can be damaged. This can "
            "also happen if the log was copied while Windows was using it"
        )
    return None


# --------------------------------------------------------------------------
# Batch (folder) orchestration
# --------------------------------------------------------------------------


def _source_file(
    file_path: Path, hashed: tuple[str | None, str | None], failures: list[RecordParseFailure]
) -> SourceFile:
    """Describe a log that was opened, and any records in it not read."""
    parts = [(f.label, f.reason) for f in failures]
    return read_result(str(file_path), "evtx", hashed, "record(s)", parts)


def _parse_file_worker(file_path: Path) -> tuple[Path, list[EventRecord], SourceFile]:
    """Parse a single file; designed to run inside a worker process.

    Must be a module-level function (not a method or closure) so it
    can be pickled and sent to worker processes by
    ``ProcessPoolExecutor``.

    Args:
        file_path: Path to the ``.evtx`` file to parse.

    Returns:
        A tuple of ``(file_path, records, source_file)``, the last
        saying how much of the file was read, with its hash.
    """
    hashed = try_hash_file(file_path)
    parser = EvtxParser(file_path)
    try:
        records = parser.parse()
    except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
        # Deliberately broad: one corrupt file must not stop the batch.
        reason = str(exc) or exc.__class__.__name__
        logger.debug("Failed to parse '%s': %s", file_path, exc)
        return file_path, [], SourceFile(
            str(file_path), "evtx", ReadStatus.FAILED, hashed[0], reason
        )
    return file_path, records, _source_file(file_path, hashed, parser.parse_failures)


def _parse_file_logged(
    file_path: Path, debug: bool | None, on_screen: bool
) -> tuple[tuple[Path, list[EventRecord], SourceFile], list[str]]:
    """Parse a file in a worker process, and return what it logged too.

    Args:
        file_path: Path to the ``.evtx`` file to parse.
        debug: Whether the detailed log is a debug log; ``None`` without one.
        on_screen: Whether the worker shows warnings on screen itself.
    """
    if debug is None:
        return _parse_file_worker(file_path), []
    return run_in_worker(_parse_file_worker, debug, on_screen, file_path)


def parse_folder(  # pylint: disable=too-many-locals
    folder_path: str | Path,
    show_progress: bool = False,
    max_workers: int | None = None,
    source_files: list[SourceFile] | None = None,
) -> dict[Path, list[EventRecord]]:
    """Parse every ``.evtx`` file found directly inside a folder.

    Files are parsed in parallel across separate processes (EVTX
    parsing is CPU-bound, so this can substantially reduce total
    wall-clock time on multi-core machines when a folder has several
    files). Files that fail to open entirely (see
    :class:`EvtxFileError`) are logged and skipped so that one
    corrupt or inaccessible file does not prevent the rest of the
    folder from being processed. Per-file parse failures (individual
    bad records within an otherwise-readable file) are logged per
    file. Both are described in ``source_files``; call
    :meth:`EvtxParser.parse` directly on a specific file if you need
    every failed record.

    Args:
        folder_path: Path to a directory containing ``.evtx`` files.
            Only files directly inside this folder are considered
            (non-recursive).
        show_progress: If ``True``, display a progress bar (via
            ``tqdm``, if installed) tracking how many files have
            completed. Has no effect if ``tqdm`` is not installed.
        max_workers: Maximum number of worker processes to use.
            Defaults to :func:`os.cpu_count` if not specified.
        source_files: Gets an entry appended for each file, in name
            order, with its hash and whether it could be read.

    Returns:
        A dict mapping each successfully parsed file's
        :class:`~pathlib.Path` to its list of extracted
        :class:`EventRecord` objects. Files that failed to open are
        omitted from the returned dict.

    Raises:
        EvtxFileError: If ``folder_path`` does not exist, is not a
            directory, or cannot be listed.
    """
    folder = Path(folder_path)
    if not folder.exists():
        raise EvtxFileError(f"Folder not found: {folder}")
    if not folder.is_dir():
        raise EvtxFileError(f"Path is not a directory: {folder}")

    results: dict[Path, list[EventRecord]] = {}
    outcomes: list[SourceFile] = []
    try:
        evtx_files = sorted(f for f in folder.iterdir() if f.suffix.lower() == ".evtx")
    except OSError as exc:
        raise EvtxFileError(f"Could not list folder {folder}: {exc}") from exc

    logger.info("Found %d .evtx file(s) in %s", len(evtx_files), folder)
    log_skipped_names(logger, folder, evtx_files)
    if not evtx_files:
        return results

    worker_count = max_workers if max_workers is not None else os.cpu_count()

    debug = active_debug()

    with ProcessPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(_parse_file_logged, evtx_file, debug, logs_to_file()): evtx_file
            for evtx_file in evtx_files
        }
        completed = as_completed(futures)
        if show_progress:
            completed = tqdm(completed, total=len(futures), desc="Files", unit="file")

        for future in completed:
            (file_path, records, outcome), log_lines = future.result()
            add_worker_lines(log_lines)
            outcomes.append(outcome)
            if outcome.status is ReadStatus.FAILED:
                logger.error("Skipping file '%s': %s", file_path.name, outcome.reason)
                continue
            results[file_path] = records
            if outcome.reason is not None:
                logger.warning("'%s': %s", file_path.name, outcome.reason)

    if source_files is not None:
        source_files.extend(sorted(outcomes, key=lambda file: file.path))
    return results


# --------------------------------------------------------------------------
# HTML export
# --------------------------------------------------------------------------

_HTML_DOCUMENT_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; margin: 1.5rem;
          color: #1a1a1a; background: #fafafa; }}
  h1 {{ font-size: 1.4rem; margin-bottom: 0.2rem; }}
  .subtitle {{ color: #555; margin-bottom: 1rem; font-size: 0.9rem; }}
  .controls {{ margin-bottom: 0.75rem; }}
  input#filterBox {{ padding: 0.4rem 0.6rem; width: 320px; font-size: 0.9rem;
                      border: 1px solid #ccc; border-radius: 4px; }}
  .count {{ color: #555; font-size: 0.85rem; margin-left: 0.75rem; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff;
           box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  th, td {{ border: 1px solid #e0e0e0; padding: 6px 10px; font-size: 0.85rem;
            text-align: left; vertical-align: top; }}
  th {{ background: #2d2d2d; color: #fff; position: sticky; top: 0; cursor: pointer;
        user-select: none; }}
  th:hover {{ background: #444; }}
  tr:nth-child(even) {{ background: #f6f6f6; }}
  tr:hover {{ background: #eef4ff; }}
  .level-1, .level-2 {{ background: #fdecea !important; }}
  .level-3 {{ background: #fff8e1 !important; }}
  .msg-cell {{ max-width: 420px; white-space: pre-wrap; word-break: break-word; }}
  .failures {{ margin-top: 1.5rem; }}
  .failures summary {{ cursor: pointer; font-weight: 600; color: #a33; }}
  .failures ul {{ font-size: 0.85rem; color: #a33; }}
  .section-title {{ margin-top: 2rem; }}
</style>
</head>
<body>
<h1>{title}</h1>
<div class="subtitle">{subtitle}</div>
<div class="controls">
  <input type="text" id="filterBox" placeholder="Filter rows..." oninput="filterTables()">
</div>
{body}
<script>
  function filterTables() {{
    var query = document.getElementById('filterBox').value.toLowerCase();
    var tables = document.querySelectorAll('table.records');
    tables.forEach(function(table) {{
      var rows = table.querySelectorAll('tbody tr');
      var visible = 0;
      rows.forEach(function(row) {{
        var match = row.textContent.toLowerCase().indexOf(query) !== -1;
        row.style.display = match ? '' : 'none';
        if (match) visible++;
      }});
      var counter = table.parentElement.querySelector('.count');
      if (counter) counter.textContent = visible + ' / ' + rows.length + ' rows shown';
    }});
  }}
  function sortTable(table, columnIndex) {{
    var tbody = table.querySelector('tbody');
    var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
    var ascending = table.getAttribute('data-sort-col') !== String(columnIndex)
                     || table.getAttribute('data-sort-dir') === 'desc';
    rows.sort(function(a, b) {{
      var av = a.children[columnIndex].textContent.trim();
      var bv = b.children[columnIndex].textContent.trim();
      var an = parseFloat(av), bn = parseFloat(bv);
      var cmp = (!isNaN(an) && !isNaN(bn)) ? (an - bn) : av.localeCompare(bv);
      return ascending ? cmp : -cmp;
    }});
    rows.forEach(function(row) {{ tbody.appendChild(row); }});
    table.setAttribute('data-sort-col', String(columnIndex));
    table.setAttribute('data-sort-dir', ascending ? 'asc' : 'desc');
  }}
  document.querySelectorAll('table.records th').forEach(function(th, idx) {{
    th.addEventListener('click', function() {{ sortTable(th.closest('table'), idx); }});
  }});
</script>
</body>
</html>
"""

_HTML_TABLE_COLUMNS = (
    "Record #",
    "Event ID",
    "Timestamp (UTC)",
    "Provider",
    "Computer",
    "Channel",
    "Level",
    "Event data values",
)


def _record_to_html_row(record: EventRecord) -> str:
    """Render a single :class:`EventRecord` as an HTML table row.

    All field values are HTML-escaped to prevent malformed or
    malicious event content (e.g. a message containing HTML markup)
    from breaking the generated report.

    Args:
        record: The event record to render.

    Returns:
        A ``<tr>...</tr>`` HTML fragment.
    """
    level_class = f' class="level-{record.level}"' if record.level is not None else ""
    cells = (
        record.record_number,
        record.event_id if record.event_id is not None else "",
        record.timestamp.isoformat() if record.timestamp else "",
        record.provider_name or "",
        record.computer_name or "",
        record.channel or "",
        record.level if record.level is not None else "",
        record.message or "",
    )
    tds = "".join(
        f'<td class="msg-cell">{html.escape(str(cell))}</td>'
        if i == len(cells) - 1
        else f"<td>{html.escape(str(cell))}</td>"
        for i, cell in enumerate(cells)
    )
    return f"<tr{level_class}>{tds}</tr>"


def _render_records_table(records: list[EventRecord]) -> str:
    """Render a list of event records as a filterable/sortable HTML table.

    Args:
        records: The event records to render.

    Returns:
        An HTML fragment containing the table and its row count.
    """
    header_cells = "".join(f"<th>{html.escape(col)}</th>" for col in _HTML_TABLE_COLUMNS)
    rows = "".join(_record_to_html_row(record) for record in records)
    return (
        f'<div class="table-block">'
        f'<div class="count">{len(records)} / {len(records)} rows shown</div>'
        f'<table class="records"><thead><tr>{header_cells}</tr></thead>'
        f"<tbody>{rows}</tbody></table></div>"
    )


def _render_failures(parse_failures: list[RecordParseFailure]) -> str:
    """Render a list of parse failures as a collapsible HTML section.

    Args:
        parse_failures: The failures to render.

    Returns:
        An HTML fragment, or an empty string if there are no failures.
    """
    if not parse_failures:
        return ""
    items = "".join(
        f"<li>{html.escape(f.label.capitalize())}: {html.escape(f.reason)}</li>"
        for f in parse_failures
    )
    return (
        f'<details class="failures"><summary>{len(parse_failures)} problem(s): '
        "records or parts of the file missing, damaged or not read</summary>"
        f"<ul>{items}</ul></details>"
    )


def _render_source_files(source_files: Sequence[SourceFile]) -> str:
    """Render each log's read status and hash as an HTML table."""
    rows = "".join(
        f"<tr><td>{html.escape(Path(file.path).name)}</td><td>{file.status.value}</td>"
        f"<td>{file.sha256 or 'not available'}</td><td>{html.escape(file.reason or '')}</td></tr>"
        for file in source_files
    )
    return (
        '<h2 class="section-title">Source files</h2><table><thead><tr><th>File</th>'
        f"<th>Read</th><th>SHA-256</th><th>Problem</th></tr></thead><tbody>{rows}</tbody></table>"
        f'<p class="subtitle">{html.escape(HASH_NOTES["files"])}</p>'
    )


def export_to_html(  # pylint: disable=too-many-arguments
    records: list[EventRecord],
    output_path: str | Path,
    source_label: str | None = None,
    parse_failures: list[RecordParseFailure] | None = None,
    source_file: SourceFile | None = None,
    *,
    replace: bool = True,
) -> Path:
    """Export a list of event records to a self-contained HTML report.

    The report includes a live text filter box and clickable
    column-sort headers (implemented in vanilla JavaScript, no
    external dependencies), so the output file can be opened and
    explored directly in a browser without any server or additional
    tooling.

    Args:
        records: The event records to export.
        output_path: Path to write the ``.html`` file to. Parent
            directories are created if they don't already exist.
        source_label: A human-readable label for the source file,
            shown in the report title/subtitle. Defaults to
            ``"EVTX Report"`` if not provided.
        parse_failures: Optional list of records that failed to
            parse, rendered as a collapsible section for visibility
            into records that are missing from the table.
        source_file: The log's hash and read status, shown above the
            table if given.
        replace: Whether an existing file is replaced.

    Returns:
        The :class:`~pathlib.Path` the report was written to.

    Raises:
        OutputFileError: If the report can't be written. An existing file
            is then unchanged.
    """
    output_path = Path(output_path)

    title = source_label or "EVTX Report"
    subtitle = f"{len(records)} record(s) extracted"
    body = _render_source_files([source_file]) if source_file is not None else ""
    body += _render_records_table(records)
    if parse_failures:
        body += _render_failures(parse_failures)

    document = _HTML_DOCUMENT_TEMPLATE.format(
        title=html.escape(title), subtitle=html.escape(subtitle), body=body
    )
    with open_output(output_path, replace=replace, newline=None, make_folder=True) as handle:
        handle.write(document)
    logger.info("Wrote HTML report: %s", output_path)
    return output_path


def export_folder_to_html(
    results: dict[Path, list[EventRecord]],
    output_path: str | Path,
    source_files: Sequence[SourceFile] | None = None,
    *,
    replace: bool = True,
) -> Path:
    """Export folder-level batch parse results to one combined HTML report.

    Each source file gets its own titled, filterable/sortable table
    within a single output document.

    Args:
        results: Mapping of source file path to its extracted
            records, as returned by :func:`parse_folder`.
        output_path: Path to write the combined ``.html`` file to.
            Parent directories are created if they don't already
            exist.
        source_files: What happened to each file, from
            :func:`parse_folder`, so files that could not be read are
            listed too.
        replace: Whether an existing file is replaced.

    Returns:
        The :class:`~pathlib.Path` the report was written to.

    Raises:
        OutputFileError: If the report can't be written. An existing file
            is then unchanged.
    """
    output_path = Path(output_path)

    total_records = sum(len(records) for records in results.values())
    sections = []
    for file_path, records in results.items():
        sections.append(
            f'<h2 class="section-title">{html.escape(file_path.name)}</h2>'
            + _render_records_table(records)
        )
    if source_files is None:
        unread_note = "Files and records that could not be read are not listed in this report."
    else:
        sections.insert(0, _render_source_files(source_files))
        failed = sum(file.status is ReadStatus.FAILED for file in source_files)
        partial = sum(file.status is ReadStatus.INCOMPLETE for file in source_files)
        unread_note = f"{failed} file(s) could not be read, {partial} only in part."
    body = "".join(sections)

    document = _HTML_DOCUMENT_TEMPLATE.format(
        title=html.escape("Corrobora EVTX Batch Report"),
        subtitle=html.escape(
            f"{len(results)} file(s) opened, {total_records} record(s) read. {unread_note}"
        ),
        body=body,
    )
    with open_output(output_path, replace=replace, newline=None, make_folder=True) as handle:
        handle.write(document)
    logger.info("Wrote HTML batch report: %s", output_path)
    return output_path


# --------------------------------------------------------------------------
# Command-line entry point
# --------------------------------------------------------------------------


def _run_single_file(
    file_path: Path, show_progress: bool, html_output: Path | None, force: bool = False
) -> None:
    """Parse and log the results of a single ``.evtx`` file.

    Args:
        file_path: Path to the ``.evtx`` file to parse.
        show_progress: Whether to display a per-record progress bar.
        html_output: If provided, export results to this HTML file
            path instead of (in addition to) logging each record.
        force: Whether an existing HTML file is replaced.
    """
    hashed = try_hash_file(file_path)
    parser = EvtxParser(file_path)
    try:
        records = parser.parse(show_progress=show_progress)
    except EvtxFileError as exc:
        logger.error("Parsing failed: %s", exc)
        raise SystemExit(1) from exc
    source_file = _source_file(file_path, hashed, parser.parse_failures)
    logger.info("SHA-256 %s | %s", source_file.sha256 or "not available", file_path)

    if html_output is not None:
        export_to_html(
            records,
            html_output,
            source_label=file_path.name,
            parse_failures=parser.parse_failures,
            source_file=source_file,
            replace=force,
        )
    else:
        for record in records:
            logger.info(
                "Record %s | EventID=%s | %s | Provider=%s | Channel=%s | Level=%s | Computer=%s",
                record.record_number,
                record.event_id,
                record.timestamp,
                record.provider_name,
                record.channel,
                record.level,
                record.computer_name,
            )

    if source_file.reason is not None:
        logger.warning("Incomplete read: %s", source_file.reason)
        raise SystemExit(INCOMPLETE_EXIT_CODE)


def _run_folder(
    folder_path: Path,
    show_progress: bool,
    max_workers: int | None,
    html_output: Path | None,
    force: bool = False,
) -> None:
    """Parse and log a summary of every ``.evtx`` file in a folder.

    Args:
        folder_path: Path to a directory containing ``.evtx`` files.
        show_progress: Whether to display a per-file progress bar.
        max_workers: Maximum number of worker processes to use for
            parallel parsing. ``None`` uses :func:`os.cpu_count`.
        html_output: If provided, export combined results to this
            HTML file path instead of (in addition to) logging a
            per-file summary.
        force: Whether an existing HTML file is replaced.
    """
    source_files: list[SourceFile] = []
    try:
        results = parse_folder(
            folder_path,
            show_progress=show_progress,
            max_workers=max_workers,
            source_files=source_files,
        )
    except EvtxFileError as exc:
        logger.error("Batch parsing failed: %s", exc)
        raise SystemExit(1) from exc

    if not source_files:
        logger.warning("No .evtx files found in %s", folder_path)
        return

    if html_output is not None:
        export_folder_to_html(results, html_output, source_files, replace=force)
    else:
        _log_folder(results, source_files)
    if unread := not_fully_read(source_files):
        logger.warning("%d file(s) could not be (fully) read.", len(unread))
        raise SystemExit(INCOMPLETE_EXIT_CODE)


def _log_folder(
    results: dict[Path, list[EventRecord]], source_files: Sequence[SourceFile]
) -> None:
    """Log a summary of each parsed file, then each file's hash and status."""
    total_records = 0
    for file_path, records in results.items():
        total_records += len(records)
        logger.info("%s: %d record(s) extracted", file_path.name, len(records))
        if records:
            first = records[0]
            logger.info(
                "  Sample: #%s | EventID=%s | %s | Provider=%s",
                first.record_number,
                first.event_id,
                first.timestamp,
                first.provider_name,
            )

    logger.info(
        "Batch complete: %d file(s) parsed, %d total record(s).",
        len(results),
        total_records,
    )
    for file in source_files:
        logger.info(
            "Source file: %s | %s | SHA-256 %s",
            file.path,
            file.status.value,
            file.sha256 or "not available",
        )


def _main(argv: Sequence[str] | None = None) -> None:
    """Run the parser as a script against either a single file or a folder.

    Usage:
        corrobora-evtx <path-to-file.evtx-or-folder> [options]

    Options:
        --progress          Show a progress bar while parsing
                             (requires ``pip install tqdm`` for a
                             real bar; otherwise silently ignored).
        --html PATH          Export results to an HTML report at
                             PATH instead of logging each record. PATH
                             can't be in the folder being parsed, or be
                             the file itself.
        --force              Replace the --html file if it exists.
        --workers N          Max parallel worker processes to use
                             when parsing a folder (default: all
                             available CPU cores).

    Args:
        argv: Arguments (without the program name); ``None`` uses
            ``sys.argv``.
    """
    parser = argparse.ArgumentParser(
        prog="evtx.py",
        description="Parse a Windows .evtx file or a folder of .evtx files.",
    )
    parser.add_argument("target", help="Path to a .evtx file or a folder of .evtx files.")
    parser.add_argument(
        "--progress",
        action="store_true",
        help="Show a progress bar while parsing (requires tqdm).",
    )
    parser.add_argument(
        "--html",
        metavar="PATH",
        default=None,
        help="Export results to an HTML report at PATH, outside the folder being parsed.",
    )
    add_force_option(parser, "--html")
    parser.add_argument(
        "--workers",
        type=int,
        default=None,
        metavar="N",
        help="Max parallel worker processes when parsing a folder (default: all cores).",
    )
    add_logging_options(parser)
    args = parser.parse_args(argv)
    html_output = check_output_file(parser, "--html", args, [args.target], make_folder=True)

    with command_log(
        parser,
        args,
        evidence=[args.target],
        outputs=[args.html] if args.html else [],
    ):
        _run_command(args, html_output)


def _run_command(args: argparse.Namespace, html_output: Path | None) -> None:
    """Run the command with parsed arguments and a checked output file."""
    if args.progress and not _HAS_TQDM:
        logger.warning("tqdm is not installed; --progress will have no visible effect. "
                        "Install it with: pip install tqdm")

    target = Path(args.target)

    try:
        if target.is_dir():
            _run_folder(target, args.progress, args.workers, html_output, args.force)
        else:
            _run_single_file(target, args.progress, html_output, args.force)
    except OutputFileError as exc:
        logger.error("%s", exc)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    _main()
