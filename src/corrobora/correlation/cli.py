"""Command-line entry point for program-execution corroboration.

Point it at a case (a folder, a ``.zip`` of one, or a disk image, via
:func:`~corrobora.parsers.case_ingest.load_case`), choose a correlation
window, and optionally name one or more programs::

    corrobora-corroborate C:\\cases\\case001 --window 300 --subject powershell.exe

With ``--subject``, a full report is printed for each named program;
adding ``--list-evidence`` also lists every execution record for it with
millisecond timestamps, so each recorded run can be checked individually.
Without it, a one-line summary is printed for every program that has
execution evidence.

``--format json`` writes the same results as JSON instead, for other
programs to read (see :mod:`corrobora.correlation.json_report`). It
always includes every execution record behind each finding.

Reproducible output:
    With ``--relative-paths``, every path is shown relative to the case
    folder with ``/`` separators, and files are processed in that order,
    so the same case gives the same output wherever it is unpacked and on
    any operating system. ``--output FILE`` writes UTF-8 with ``\n`` line
    endings, so two runs can be compared byte for byte. JSON is the same
    without it, unless it goes to a console window. Text sent to another
    program or a file has the system's encoding and line endings instead.

What is examined, and why:

- **Prefetch:** every discovered ``.pf`` file.
- **EVTX:** by default only logs that can hold the process-creation
  events the extractor understands: files named ``Security.evtx`` and
  files whose name contains ``sysmon``. Parsing every log in a full
  triage collection can take a long time; ``--all-evtx`` parses them
  all. Either way, the files examined are listed in the output.
- **Registry:** only ``SYSTEM`` hives, since BAM/DAM live there. The
  hive's ``Select`` key names the control sets in use, and only their
  ``Services\\bam`` and ``Services\\dam`` subtrees are walked.
- **UserAssist:** only ``NTUSER.DAT`` hives, and only their UserAssist
  subtree is walked. A hive with no UserAssist key counts as examined
  with no evidence.

Other hives are not examined.

Browser downloads:
    ``--hindsight FILE`` (repeatable) reads the download records from a
    JSONL file written by Hindsight, and adds a "Downloads" section that
    links each downloaded executable to execution evidence for the same
    file name (see :mod:`corrobora.correlation.download_execution`). The
    file is the examiner's own Hindsight output, not part of the case,
    so it is given separately; it is hashed (SHA-256) and the hash is
    shown. Downloads are not an execution source: they never change a
    program-execution result.

A source counts as examined only if at least one of its files parsed
successfully. Files that fail to parse are reported, not silently
dropped, and do not stop the analysis.
"""

from __future__ import annotations

import argparse
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import timedelta
from pathlib import Path

from corrobora.correlation.context import (
    is_ntuser_hive,
    is_process_creation_log,
    is_system_hive,
)
from corrobora.correlation.download_execution import DownloadFinding, link_downloads
from corrobora.correlation.json_report import build_json_document, dump_json_document
from corrobora.correlation.paths import CasePathDisplay
from corrobora.correlation.program_execution import (
    SOURCE_LABELS,
    ProgramExecutionFinding,
    correlate_all_program_execution,
    correlate_program_execution,
)
from corrobora.correlation.report import (
    STATUS_LABELS,
    render_download_report,
    render_evidence_list,
    render_program_execution_report,
)
from corrobora.extractors.evtx import extract_evtx_evidence
from corrobora.extractors.hindsight import (
    MAX_LISTED_PROBLEMS,
    TESTED_HINDSIGHT_VERSIONS,
    HindsightFile,
    read_hindsight_downloads,
)
from corrobora.extractors.prefetch import extract_prefetch_evidence
from corrobora.extractors.registry import extract_registry_evidence
from corrobora.extractors.userassist import USERASSIST_KEY_PATH, extract_userassist_evidence
from corrobora.models.evidence import EvidenceRecord, normalize_executable_name
from corrobora.parsers.Base import ArtifactType
from corrobora.parsers.case_ingest import DiscoveredArtifacts, InvalidCasePathError, load_case
from corrobora.parsers.command_log import add_logging_options, command_log
from corrobora.parsers.evtx import EvtxParser
from corrobora.parsers.output_file import (
    OutputFileError,
    add_force_option,
    check_output_file,
    open_output,
    write_json_to_stdout,
    write_text_to_stdout,
)
from corrobora.parsers.prefetch import PrefetchParser
from corrobora.parsers.registry import (
    ParseFailure,
    RegistryHiveParser,
    RegistryKeyNotFoundError,
    RegistryValue,
)
from corrobora.parsers.source_files import (
    HASH_NOTES,
    INCOMPLETE_EXIT_CODE,
    PARTIAL_COPY_REASON,
    try_hash_file,
    unread_parts_reason,
)

logger = logging.getLogger(__name__)

_SELECT_CONTROL_SET_VALUES = ("Current", "Default", "LastKnownGood")
_MODERATOR_SERVICES = ("bam", "dam")

# Parsed files listed per source before summarizing the rest as a count.
_MAX_LISTED_FILES = 5


# --------------------------------------------------------------------------
# Evidence collection
# --------------------------------------------------------------------------


@dataclass
class SourceCollection:
    """What happened when one artifact source was collected.

    Attributes:
        parsed: Files that parsed successfully.
        failed: ``(file, reason)`` for each file that failed to parse.
        skipped: Files discovered for this source but deliberately not
            examined (e.g. EVTX logs outside the default selection).
        incomplete: ``(file, reason)`` for each parsed file that had
            parts that could not be read (e.g. event log records, or
            registry keys or values), so evidence in those parts may be
            missing. These files are also in ``parsed``.
        sha256: The SHA-256 of each file in ``parsed`` or ``failed``
            that could be hashed, by path.
    """

    parsed: list[str] = field(default_factory=list)
    failed: list[tuple[str, str]] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    incomplete: list[tuple[str, str]] = field(default_factory=list)
    sha256: dict[str, str] = field(default_factory=dict)


@dataclass
class CollectionResult:
    """Evidence gathered from a case, plus an account of how.

    Attributes:
        records: All extracted execution evidence.
        sources: Per-source collection details, keyed by artifact type.
        hindsight: Each Hindsight JSONL file that was read.
        hindsight_failed: ``(file, reason)`` for each Hindsight file that
            could not be read.
        unread: ``(path, reason)`` for each file or folder that could not
            be listed, or copied out of a disk image.
        hash_note: What the source files' hashes are of.
    """

    records: list[EvidenceRecord] = field(default_factory=list)
    sources: dict[ArtifactType, SourceCollection] = field(
        default_factory=lambda: {
            ArtifactType.PREFETCH: SourceCollection(),
            ArtifactType.EVTX: SourceCollection(),
            ArtifactType.REGISTRY: SourceCollection(),
            ArtifactType.USERASSIST: SourceCollection(),
        }
    )
    hindsight: list[HindsightFile] = field(default_factory=list)
    hindsight_failed: list[tuple[str, str]] = field(default_factory=list)
    unread: list[tuple[str, str]] = field(default_factory=list)
    hash_note: str = HASH_NOTES["folder"]

    @property
    def complete(self) -> bool:
        """Whether everything selected for reading was fully read."""
        return not (
            self.unread
            or self.hindsight_failed
            or any(file.problems for file in self.hindsight)
            or any(info.failed or info.incomplete for info in self.sources.values())
        )

    @property
    def hindsight_requested(self) -> bool:
        """Whether any Hindsight file was given."""
        return bool(self.hindsight or self.hindsight_failed)

    @property
    def downloads(self) -> list[EvidenceRecord]:
        """Download records from every Hindsight file read."""
        return [record for file in self.hindsight for record in file.downloads]

    @property
    def examined(self) -> set[ArtifactType]:
        """Sources with at least one successfully parsed file."""
        return {source for source, info in self.sources.items() if info.parsed}


def collect_evidence(
    artifacts: DiscoveredArtifacts,
    all_evtx: bool = False,
    hindsight_paths: Sequence[str] = (),
) -> CollectionResult:
    """Parse a case's artifacts and extract program-execution evidence.

    Args:
        artifacts: Artifact files discovered in the case.
        all_evtx: Parse every ``.evtx`` file rather than only Security and
            Sysmon logs.
        hindsight_paths: Hindsight JSONL files to read downloads from.

    Returns:
        The extracted evidence and a per-source account of which files
        were parsed, failed, or skipped.
    """
    result = CollectionResult(
        unread=list(artifacts.unread), hash_note=artifacts.hash_note
    )

    _collect(
        artifacts.prefetch_paths,
        result.sources[ArtifactType.PREFETCH],
        result.records,
        lambda path: _extract_prefetch_file(
            path, result.sources[ArtifactType.PREFETCH].incomplete
        ),
    )

    evtx_info = result.sources[ArtifactType.EVTX]
    selected_evtx = []
    for path in artifacts.evtx_paths:
        if all_evtx or is_process_creation_log(path):
            selected_evtx.append(path)
        else:
            evtx_info.skipped.append(path)
            logger.debug("Not read, since it is not a Security or Sysmon log: %s", path)
    _collect(
        selected_evtx,
        evtx_info,
        result.records,
        lambda path: _extract_evtx_file(path, evtx_info.incomplete),
    )

    registry_info = result.sources[ArtifactType.REGISTRY]
    system_hives = []
    ntuser_hives = []
    for path in artifacts.registry_paths:
        if is_system_hive(path):
            system_hives.append(path)
        elif is_ntuser_hive(path):
            ntuser_hives.append(path)
        else:
            registry_info.skipped.append(path)
            logger.debug("Not read, since it is not a SYSTEM or NTUSER.DAT hive: %s", path)
    _collect(
        system_hives,
        registry_info,
        result.records,
        lambda path: _extract_system_hive(path, registry_info.incomplete),
    )
    userassist_info = result.sources[ArtifactType.USERASSIST]
    _collect(
        ntuser_hives,
        userassist_info,
        result.records,
        lambda path: _extract_ntuser_hive(path, userassist_info.incomplete),
    )

    for info in result.sources.values():
        info.incomplete.extend(
            (path, PARTIAL_COPY_REASON)
            for path in artifacts.partial_copies
            if path in info.parsed
        )

    for path in hindsight_paths:
        try:
            result.hindsight.append(read_hindsight_downloads(path))
        except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
            # As in _collect: one unreadable file is reported, not fatal.
            # An OSError's text repeats the path (escaped, on Windows), so
            # only its message is kept; the path is listed alongside it.
            reason = (exc.strerror or str(exc)) if isinstance(exc, OSError) else str(exc)
            logger.warning("Could not read Hindsight file '%s': %s", path, reason)
            logger.debug("Cause: %s", exc)
            result.hindsight_failed.append((path, reason))

    return result


def _collect(
    paths: Sequence[str],
    info: SourceCollection,
    records: list[EvidenceRecord],
    extract: Callable[[str], list[EvidenceRecord]],
) -> None:
    for path in paths:
        sha256, hash_error = try_hash_file(path)
        if sha256 is not None:
            info.sha256[path] = sha256
        try:
            extracted = extract(path)
        except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
            # Deliberately broad: one unreadable or corrupt artifact file
            # must not abort analysis of the rest of the case. The failure
            # is recorded and shown to the examiner.
            logger.warning("Could not parse '%s': %s", path, exc)
            info.failed.append((path, str(exc)))
            continue
        info.parsed.append(path)
        if hash_error is not None:
            logger.warning("'%s' %s", path, hash_error)
            info.incomplete.append((path, hash_error))
        records.extend(extracted)


def _extract_prefetch_file(path: str, incomplete: list[tuple[str, str]]) -> list[EvidenceRecord]:
    """Extract one Prefetch file's evidence, noting parts that could not be read."""
    parser = PrefetchParser(path)
    evidence = list(extract_prefetch_evidence(parser.parse()))
    failures = [(failure.field_group, failure.reason) for failure in parser.parse_failures]
    _note_incomplete(path, "part(s)", failures, incomplete)
    return evidence


def _extract_evtx_file(path: str, incomplete: list[tuple[str, str]]) -> list[EvidenceRecord]:
    """Extract one event log's evidence, noting records that could not be read."""
    parser = EvtxParser(path)
    evidence: list[EvidenceRecord] = []
    for record in parser.parse():
        evidence.extend(extract_evtx_evidence(record, path))
    failures = [(failure.label, failure.reason) for failure in parser.parse_failures]
    _note_incomplete(path, "record(s)", failures, incomplete)
    return evidence


def _extract_system_hive(path: str, incomplete: list[tuple[str, str]]) -> list[EvidenceRecord]:
    """Extract BAM/DAM evidence from one SYSTEM hive.

    Args:
        path: The hive file.
        incomplete: Gets ``(path, reason)`` appended if keys or values in
            the walked subtrees could not be read.

    Raises:
        RegistryFileError: If the hive cannot be opened or has no
            ``Select`` key (i.e. it is not a readable SYSTEM hive).
    """
    parser = RegistryHiveParser(path)
    _, select_values = parser.parse(root_path="Select")
    failures = list(parser.parse_failures)
    evidence: list[EvidenceRecord] = []
    for control_set in _control_sets(select_values):
        for service in _MODERATOR_SERVICES:
            root_path = f"{control_set}\\Services\\{service}"
            try:
                _, values = parser.parse(root_path=root_path)
            except RegistryKeyNotFoundError:
                # Absent on Windows versions without BAM/DAM, and DAM is
                # absent on most systems: a missing key is not a failure.
                logger.debug("No '%s' key in '%s'", root_path, path)
                continue
            failures.extend(parser.parse_failures)
            for value in values:
                evidence.extend(extract_registry_evidence(value, path))
    _note_incomplete(path, _KEYS_OR_VALUES, _hive_failures(failures), incomplete)
    return evidence


def _extract_ntuser_hive(path: str, incomplete: list[tuple[str, str]]) -> list[EvidenceRecord]:
    """Extract UserAssist evidence from one NTUSER.DAT hive.

    Args:
        path: The hive file.
        incomplete: Gets ``(path, reason)`` appended if keys or values
            under UserAssist could not be read.

    Raises:
        RegistryFileError: If the hive cannot be opened or read. A hive
            that opens but has no UserAssist key is not a failure: it
            yields no evidence.
    """
    parser = RegistryHiveParser(path)
    try:
        _, values = parser.parse(root_path=USERASSIST_KEY_PATH)
    except RegistryKeyNotFoundError:
        logger.debug("No '%s' key in '%s'", USERASSIST_KEY_PATH, path)
        return []
    evidence: list[EvidenceRecord] = []
    for value in values:
        evidence.extend(extract_userassist_evidence(value, path))
    _note_incomplete(path, _KEYS_OR_VALUES, _hive_failures(parser.parse_failures), incomplete)
    return evidence


_KEYS_OR_VALUES = "key(s) or value(s)"


def _hive_failures(failures: Sequence[ParseFailure]) -> list[tuple[str, str]]:
    return [(failure.path, failure.reason) for failure in failures]


def _note_incomplete(
    path: str,
    what: str,
    failures: Sequence[tuple[str, str]],
    incomplete: list[tuple[str, str]],
) -> None:
    """Record that a parsed file had parts that could not be read.

    Args:
        path: The file.
        what: What could not be read, for the examiner (e.g. ``record(s)``).
        failures: ``(where, reason)`` for each unreadable part.
        incomplete: Gets ``(path, reason)`` appended if there are any.
    """
    if not failures:
        return
    reason = unread_parts_reason(what, failures)
    logger.warning("Incomplete read of '%s': %s", path, reason)
    incomplete.append((path, reason))


def _control_sets(select_values: list[RegistryValue]) -> list[str]:
    """Return the distinct ``ControlSetNNN`` names referenced by ``Select``."""
    numbers: list[int] = []
    for value in select_values:
        if value.name in _SELECT_CONTROL_SET_VALUES and isinstance(value.data, int):
            if value.data > 0 and value.data not in numbers:
                numbers.append(value.data)
    return [f"ControlSet{number:03d}" for number in numbers]


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------


def render_collection_summary(
    case: str,
    window: timedelta,
    collection: CollectionResult,
    mft_count: int,
    list_all_files: bool = False,
) -> str:
    """Describe what was examined, so every result can be read in context.

    Args:
        case: The case path given on the command line.
        window: The configured correlation window.
        collection: The collection result.
        mft_count: Number of MFT files discovered (not used by this
            analysis, but listed so their omission is visible).
        list_all_files: List every parsed file. By default only the
            first few per source are listed, followed by a count; failed
            files are always listed in full.

    Returns:
        The summary text, ending with a newline.
    """
    lines = [
        "CORROBORA",
        "Program Execution Corroboration",
        "",
        f"Case: {case}",
        f"Correlation window: {int(window.total_seconds())} seconds "
        "(configured; not a validated forensic threshold)",
        "",
        "Sources",
    ]
    notes = {
        ArtifactType.EVTX: "other .evtx file(s) not examined (use --all-evtx)",
        ArtifactType.REGISTRY: (
            "other hive(s) not opened (only SYSTEM and NTUSER.DAT files are read)"
        ),
    }
    for source, info in collection.sources.items():
        label = SOURCE_LABELS[source]
        status = "examined" if info.parsed else "NOT examined"
        lines.append(
            f"  {label}: {status} -- {len(info.parsed)} file(s) parsed, "
            f"{len(info.failed)} failed"
        )
        shown = info.parsed if list_all_files else info.parsed[:_MAX_LISTED_FILES]
        for path in shown:
            lines.append(f"      parsed: {path}")
            lines.append(f"          SHA-256: {info.sha256.get(path, 'not available')}")
        if len(info.parsed) > len(shown):
            lines.append(
                f"      ... and {len(info.parsed) - len(shown)} more "
                "(use --list-files to show all, with their SHA-256)"
            )
        for path, reason in info.failed:
            lines.append(f"      failed: {path} ({reason})")
            lines.append(f"          SHA-256: {info.sha256.get(path, 'not available')}")
        for path, reason in info.incomplete:
            lines.append(f"      incomplete: {path} ({reason})")
        if info.skipped:
            lines.append(f"      {len(info.skipped)} {notes[source]}")
    if mft_count:
        lines.append(f"  MFT: {mft_count} file(s) found; not used by this analysis")
    for path, reason in collection.unread:
        lines.append(f"  Not read: {path} ({reason})")
    lines.append(f"  {collection.hash_note}")
    if collection.hindsight_requested:
        lines.extend(_hindsight_summary_lines(collection))
    return "\n".join(lines) + "\n"


def _hindsight_summary_lines(collection: CollectionResult) -> list[str]:
    label = SOURCE_LABELS[ArtifactType.BROWSER_DOWNLOAD]
    lines = [
        f"  {label}: {len(collection.hindsight)} file(s) read, "
        f"{len(collection.hindsight_failed)} failed (not an execution source)"
    ]
    tested = ", ".join(sorted(TESTED_HINDSIGHT_VERSIONS))
    for file in collection.hindsight:
        lines.append(
            f"      read: {file.path} (SHA-256 {file.sha256}; Hindsight "
            f"{', '.join(file.versions)}; {len(file.downloads)} download(s), "
            f"{len(file.unfinished)} not linked (recorded as canceled "
            f"or interrupted, or with no path and no bytes), "
            f"{file.opened_rows} opened row(s) "
            f"merged, {file.other_records} other record(s) ignored)"
        )
        if file.untested_versions:
            lines.append(
                f"      warning: {file.path} was written by Hindsight "
                f"{', '.join(file.untested_versions)}; this reader was tested with {tested}, "
                "so check the downloads against Hindsight's own output"
            )
        if file.problems:
            shown = "; ".join(file.problems[:MAX_LISTED_PROBLEMS])
            more = len(file.problems) - MAX_LISTED_PROBLEMS
            lines.append(
                f"      incomplete: {file.path} ({len(file.problems)} line(s) could not be "
                f"fully read: {shown}{f'; and {more} more' if more > 0 else ''})"
            )
    for path, reason in collection.hindsight_failed:
        lines.append(f"      failed: {path} ({reason})")
    return lines


def render_subject_summary(findings: list[ProgramExecutionFinding]) -> str:
    """Render one line per subject: result and the sources that agree.

    Args:
        findings: Findings to summarize.

    Returns:
        The summary table, ending with a newline.
    """
    if not findings:
        return "No program-execution evidence was found in the examined sources.\n"
    width = max(len("Subject"), *(len(f.subject) for f in findings))
    status_width = max(len(label) for label in STATUS_LABELS.values())
    lines = [f"{'Subject':<{width}}  {'Result':<{status_width}}  Sources agreeing"]
    for finding in findings:
        agreeing = ", ".join(s.label for s in finding.sources if s.in_window) or "-"
        status = STATUS_LABELS[finding.status]
        lines.append(f"{finding.subject:<{width}}  {status:<{status_width}}  {agreeing}")
    lines += [
        "",
        "Run again with --subject <name> for a full report on a program.",
        "Results short of CORROBORATED do not establish deletion or "
        "anti-forensic activity. Examiner review is required.",
    ]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def _positive_seconds(text: str) -> timedelta:
    try:
        seconds = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a whole number of seconds: {text!r}") from exc
    if seconds <= 0:
        raise argparse.ArgumentTypeError("window must be a positive number of seconds")
    return timedelta(seconds=seconds)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="corrobora-corroborate",
        description=(
            "Assess whether independent artifact sources (Prefetch, EVTX, "
            "Registry BAM/DAM, UserAssist) corroborate program execution."
        ),
    )
    parser.add_argument("case", help="A case folder, a .zip of one, or a disk image.")
    parser.add_argument(
        "--window",
        type=_positive_seconds,
        required=True,
        metavar="SECONDS",
        help=(
            "Maximum spread, in seconds, between start times counted as agreeing. "
            "Exit times (BAM/DAM) are not limited by it. "
            "Required: there is no validated default."
        ),
    )
    parser.add_argument(
        "--subject",
        action="append",
        metavar="NAME",
        help=(
            "Program to report on (e.g. powershell.exe). Repeatable. "
            "Omit to summarize every program with execution evidence."
        ),
    )
    parser.add_argument(
        "--hindsight",
        action="append",
        metavar="FILE",
        help=(
            "A JSONL file written by Hindsight. Its download records are linked to "
            "execution evidence for the same file name. Repeatable."
        ),
    )
    parser.add_argument(
        "--all-evtx",
        action="store_true",
        help="Parse every .evtx file, not only Security and Sysmon logs.",
    )
    parser.add_argument(
        "--list-evidence",
        action="store_true",
        help=(
            "After each --subject report, list every execution record for that program "
            "with millisecond timestamps. Requires --subject."
        ),
    )
    parser.add_argument(
        "--list-files",
        action="store_true",
        help="List every parsed file (by default only the first few per source).",
    )
    parser.add_argument(
        "--relative-paths",
        action="store_true",
        help=(
            "Show paths relative to the case folder, with '/' separators, so the "
            "output is the same on any machine and operating system."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help=(
            "Output format (default: text). JSON holds the same results plus every "
            "execution record behind each finding; --list-evidence and --list-files "
            "only affect text output."
        ),
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help=(
            "Write the output to FILE (UTF-8, '\\n' line endings) instead of standard "
            "output, for byte-for-byte comparison. FILE can't be in the case folder, or "
            "be part of a disk image or a --hindsight file."
        ),
    )
    add_force_option(parser, "--output")
    parser.add_argument("--verbose", action="store_true", help="Show parser progress logging.")
    add_logging_options(parser)
    return parser


# --------------------------------------------------------------------------
# Reproducible output
# --------------------------------------------------------------------------


def _sorted_for_display(
    artifacts: DiscoveredArtifacts, display: CasePathDisplay
) -> DiscoveredArtifacts:
    """Order every artifact list by display path, so processing order (and
    therefore output order) doesn't depend on the OS's path separator."""
    return replace(
        artifacts,
        evtx_paths=tuple(sorted(artifacts.evtx_paths, key=display)),
        registry_paths=tuple(sorted(artifacts.registry_paths, key=display)),
        prefetch_paths=tuple(sorted(artifacts.prefetch_paths, key=display)),
        mft_paths=tuple(sorted(artifacts.mft_paths, key=display)),
    )


def _relativize(collection: CollectionResult, display: CasePathDisplay) -> CollectionResult:
    """Rewrite every path in a collection result as a display path."""
    result = CollectionResult(
        records=[replace(r, source_path=display(r.source_path)) for r in collection.records],
        unread=[
            (display.unread(path), display.scrub(reason)) for path, reason in collection.unread
        ],
        hash_note=collection.hash_note,
    )
    # A Hindsight file is the examiner's own output, outside the case:
    # show only its name, so no folder (or user name) appears. Files that
    # share a name are told apart by the start of their hash.
    names = [Path(file.path).name for file in collection.hindsight]
    result.hindsight = []
    for file, name in zip(collection.hindsight, names):
        label = f"{name} ({file.sha256[:12]})" if names.count(name) > 1 else name
        result.hindsight.append(
            replace(
                file,
                path=label,
                downloads=[replace(r, source_path=label) for r in file.downloads],
            )
        )
    result.hindsight_failed = [
        (Path(path).name, reason.replace(path, Path(path).name))
        for path, reason in collection.hindsight_failed
    ]
    for source, info in collection.sources.items():
        result.sources[source] = SourceCollection(
            parsed=[display(path) for path in info.parsed],
            failed=[(display(path), display.scrub(reason)) for path, reason in info.failed],
            skipped=[display(path) for path in info.skipped],
            incomplete=[
                (display(path), display.scrub(reason)) for path, reason in info.incomplete
            ],
            sha256={display(path): sha256 for path, sha256 in info.sha256.items()},
        )
    return result


@dataclass(frozen=True)
class LoadedCase:
    """A case's evidence, collected and ready to correlate.

    Attributes:
        label: The case as shown in output: the path given, or only its
            last component with relative paths.
        collection: The evidence and what was examined. With relative
            paths, every path in it is relative to the case.
        mft_count: Number of MFT files discovered (not used by this
            analysis, but reported).
    """

    label: str
    collection: CollectionResult
    mft_count: int


def load_case_evidence(
    case: str,
    *,
    relative_paths: bool = False,
    all_evtx: bool = False,
    hindsight_paths: Sequence[str] = (),
) -> LoadedCase:
    """Discover a case's artifacts and collect program-execution evidence.

    The same steps the command runs before correlating.

    Args:
        case: A case folder, a ``.zip`` of one, or a disk image.
        relative_paths: Show paths relative to the case, with ``/``
            separators, and process files in that order (see the
            module docstring).
        all_evtx: Parse every ``.evtx`` file, not only Security and
            Sysmon logs.
        hindsight_paths: Hindsight JSONL files to read downloads from.
            With relative paths, only their names are shown.

    Returns:
        The collected evidence.

    Raises:
        InvalidCasePathError: If the case cannot be loaded.
    """
    artifacts = load_case(case, with_zips=False)
    label = case
    display: CasePathDisplay | None = None
    if relative_paths:
        display = CasePathDisplay(case, artifacts)
        artifacts = _sorted_for_display(artifacts, display)
        label = Path(case).name
    collection = collect_evidence(artifacts, all_evtx=all_evtx, hindsight_paths=hindsight_paths)
    if display is not None:
        collection = _relativize(collection, display)
    return LoadedCase(label=label, collection=collection, mft_count=len(artifacts.mft_paths))


def correlate_subjects(
    collection: CollectionResult, window: timedelta, subjects: Sequence[str] | None = None
) -> tuple[list[ProgramExecutionFinding], list[str]]:
    """Correlate every program, or only the named ones.

    Args:
        collection: The collected evidence.
        window: The correlation window.
        subjects: Programs to assess, as given (normalized here), or
            ``None`` (or empty) for every program with execution evidence.

    Returns:
        The findings, and the normalized subjects that had no execution
        evidence (always empty when every program is assessed).
    """
    if not subjects:
        findings = correlate_all_program_execution(
            collection.records, collection.examined, window
        )
        return findings, []
    found: list[ProgramExecutionFinding] = []
    missing: list[str] = []
    for raw_subject in subjects:
        subject = normalize_executable_name(raw_subject)
        finding = correlate_program_execution(
            collection.records, subject, collection.examined, window
        )
        if finding is None:
            missing.append(subject)
        else:
            found.append(finding)
    return found, missing


def correlate_downloads(
    collection: CollectionResult, subjects: Sequence[str] | None = None
) -> tuple[list[DownloadFinding], int]:
    """Link the collected downloads to execution evidence.

    Args:
        collection: The collected evidence.
        subjects: Programs to report on, as given (normalized here), or
            ``None`` (or empty) for every download.

    Returns:
        See :func:`~corrobora.correlation.download_execution.link_downloads`.
    """
    wanted = [normalize_executable_name(s) for s in subjects] if subjects else None
    return link_downloads(collection.downloads, collection.records, collection.examined, wanted)


def _main(argv: Sequence[str] | None = None) -> int:
    """Run program-execution corroboration from the command line.

    Args:
        argv: Arguments (without the program name); ``None`` uses
            ``sys.argv``.

    Returns:
        The process exit code: 0 on success, 1 if the case cannot be
        loaded, a ``--hindsight`` file does not exist or the output could
        not be written, and 3 if the
        output was written but something could not be (fully) read.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.list_evidence and not args.subject:
        parser.error("--list-evidence requires --subject")
    output = check_output_file(parser, "--output", args, [args.case, *(args.hindsight or ())])
    with command_log(
        parser,
        args,
        evidence=[args.case, *(args.hindsight or ())],
        outputs=[args.output] if args.output else [],
        console_level=logging.INFO if args.verbose else logging.WARNING,
        console_format="%(levelname)s %(name)s: %(message)s",
    ) as result:
        result.exit_code = _run_command(args, output)
        return result.exit_code


def _run_command(args: argparse.Namespace, output: Path | None) -> int:
    """Run the command with a checked output file and return its exit code."""
    missing_files = [path for path in args.hindsight or () if not Path(path).is_file()]
    if missing_files:
        logger.error("Hindsight file not found: %s", ", ".join(missing_files))
        return 1
    try:
        case = load_case_evidence(
            args.case,
            relative_paths=args.relative_paths,
            all_evtx=args.all_evtx,
            hindsight_paths=args.hindsight or (),
        )
    except InvalidCasePathError as exc:
        logger.error("Could not load case: %s", exc)
        return 1

    if args.format == "json":
        text = _json_output(args, case.label, case.collection, case.mft_count)
    else:
        text = _text_output(args, case.label, case.collection, case.mft_count)
    if output:
        try:
            with open_output(output, replace=args.force) as handle:
                handle.write(text)
        except OutputFileError as exc:
            logger.error("%s", exc)
            return 1
    elif args.format == "json":
        write_json_to_stdout(text)
    else:
        write_text_to_stdout(text)
    if not case.collection.complete:
        logger.warning("Not everything could be read; the output lists what could not.")
        return INCOMPLETE_EXIT_CODE
    return 0


def _json_output(
    args: argparse.Namespace, case_label: str, collection: CollectionResult, mft_count: int
) -> str:
    """Build the ``--format json`` output."""
    findings, missing = correlate_subjects(collection, args.window, args.subject)
    downloads = correlate_downloads(collection, args.subject)
    return dump_json_document(
        build_json_document(
            case_label,
            args.window,
            collection,
            mft_count,
            findings=findings,
            subjects_without_evidence=missing,
            downloads=downloads if collection.hindsight_requested else None,
        )
    )


def _text_output(
    args: argparse.Namespace, case_label: str, collection: CollectionResult, mft_count: int
) -> str:
    """Build the plain-text output."""
    out: list[str] = [
        render_collection_summary(
            case_label,
            args.window,
            collection,
            mft_count,
            list_all_files=args.list_files,
        )
        + "\n"
    ]

    if not args.subject:
        findings = correlate_all_program_execution(
            collection.records, collection.examined, args.window
        )
        out.append(render_subject_summary(findings))
    else:
        for raw_subject in args.subject:
            subject = normalize_executable_name(raw_subject)
            finding = correlate_program_execution(
                collection.records, subject, collection.examined, args.window
            )
            out.append("=" * 48 + "\n")
            if finding is None:
                out.append(
                    f"\nNo execution evidence for {subject} was found in the examined "
                    "sources.\n\n"
                )
                continue
            out.append("\n" + render_program_execution_report(finding) + "\n")
            if args.list_evidence:
                out.append(render_evidence_list(collection.records, finding) + "\n")
    if collection.hindsight_requested:
        out.append("\n" + "=" * 48 + "\n\n")
        out.append(render_download_report(*correlate_downloads(collection, args.subject)))
    return "".join(out)


if __name__ == "__main__":
    raise SystemExit(_main())
