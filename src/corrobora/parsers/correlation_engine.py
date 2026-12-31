"""Corrobora Correlation Engine — orchestration module.

Cross-references parsed EVTX, Registry, Prefetch, and MFT artifacts to
surface indicators of anti-forensic activity that no single artifact
reveals on its own. This is the core analytical layer of the
Corrobora digital forensics framework: individual parsers extract
data faithfully, but tampering is often only visible as a
*disagreement* between two independent sources of evidence — e.g. a
program with Prefetch evidence of execution but no corresponding
EVTX process-creation event, or registry persistence with no
supporting execution evidence at all.

Design:
    Detection logic itself lives in :mod:`corrobora.rules` as small,
    independently testable ``CorrelationRule`` subclasses grouped by
    category (``program_execution``, ``persistence``, ``integrity``),
    with :data:`corrobora.rules.rule_registry.RULE_REGISTRY` as the
    single source of truth for which rules exist. This module stays
    focused on orchestration: building a :class:`CorrelationContext`
    from source files and running a configured set of rules against
    it. It re-exports the rules-layer data model and rule classes so
    existing importers keep working unchanged. This module
    intentionally contains no AI or machine learning; every rule is
    deterministic and explainable.

This module is self-contained but depends on Corrobora's other
single-file parser modules (``evtx.py``, ``registry.py``,
``prefetch.py``, ``mft.py``) and on :mod:`corrobora.rules` being
importable from the same location.

Example:
    >>> from correlation_engine import CorrelationEngine, build_context
    >>> context = build_context(
    ...     evtx_paths=["Security.evtx"],
    ...     registry_paths=["NTUSER.DAT"],
    ...     prefetch_paths=["C:/Windows/Prefetch"],
    ... )
    >>> engine = CorrelationEngine()
    >>> findings = engine.run(context)
    >>> for finding in findings:
    ...     print(finding.severity, finding.rule_name, finding.description)

Command-line usage:
    python correlation_engine.py --evtx Security.evtx System.evtx \\
        --registry NTUSER.DAT --prefetch "C:\\Windows\\Prefetch"
"""

from __future__ import annotations

import argparse
import logging
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
from typing import TypeVar

from ..rules.app_corroboration import (
    DISCLAIMER,
    MATCHING_NOTE,
    build_app_corroboration,
    lowest_share_first,
)
from ..rules.base import (
    CorrelationContext,
    CorrelationFinding,
    CorrelationRule,
    EvtxEntry,
    MftEntry,
    PrefetchEntry,
    RegistryValueEntry,
    Severity,
    SEVERITY_ORDER,
    ZipEntry,
)
from ..rules.integrity.evtx_record_gap import EvtxRecordNumberGapRule
from ..rules.integrity.mft_timestomping import MftTimestompingRule
from ..rules.integrity.prefetch_hash_mismatch import PrefetchFilenameHashMismatchRule
from ..rules.persistence.registry_vs_prefetch import RegistryPersistenceWithoutExecutionRule
from ..rules.program_execution.prefetch_vs_evtx import PrefetchExecutionWithoutEvtxRule
from ..rules.rule_registry import DEFAULT_RULES
from .command_log import add_logging_options, command_log
from .data_streams import prefetch_streams_in_folder
from .evtx import EvtxParser
from .mft import MftParser
from .prefetch import PrefetchParser
from .registry import RegistryHiveParser
from .source_files import (
    HASH_NOTES,
    INCOMPLETE_EXIT_CODE,
    ReadStatus,
    RunCoverage,
    SourceFile,
    log_source_files,
    read_result,
    try_hash_file,
)
from .zip_times import creation_times_by_name, read_zip_members, select_zips

__all__ = [
    "CorrelationContext",
    "CorrelationEngine",
    "CorrelationFinding",
    "CorrelationRule",
    "DEFAULT_RULES",
    "EvtxEntry",
    "EvtxRecordNumberGapRule",
    "MftEntry",
    "MftTimestompingRule",
    "PrefetchEntry",
    "PrefetchExecutionWithoutEvtxRule",
    "PrefetchFilenameHashMismatchRule",
    "RegistryPersistenceWithoutExecutionRule",
    "RegistryValueEntry",
    "Severity",
    "ZipEntry",
    "build_context",
    "load_evtx_entries",
    "load_registry_value_entries",
    "load_prefetch_entries",
    "load_mft_entries",
    "load_zip_entries",
    "log_results",
]

logger = logging.getLogger(__name__)

NO_FINDINGS_TEXT = (
    "No findings from the rules that ran on the files that could be read. "
    "Files that could not be read, and rules that failed, are listed separately."
)


# --------------------------------------------------------------------------
# Exceptions
# --------------------------------------------------------------------------


class CorrelationError(Exception):
    """Base exception for all errors raised by the correlation engine."""


class ContextBuildError(CorrelationError):
    """Raised when a :class:`CorrelationContext` cannot be built from source files.

    This is intentionally not raised for individual file failures
    during context building (those are logged and skipped, matching
    the resilience philosophy used throughout Corrobora's parsers) —
    only for structural problems, such as an invalid source path.
    """


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------


class CorrelationEngine:  # pylint: disable=too-few-public-methods
    """Runs a configurable set of correlation rules against a context.

    Note:
        This class exposes a single public entry point (``run``)
        backed by a private helper method — a deliberate
        single-responsibility design, so
        ``too-few-public-methods`` is intentionally suppressed here.

    Each rule is run in isolation: if one rule raises an unexpected
    exception, it is logged and skipped so the remaining rules still
    run, consistent with the resilience philosophy used throughout
    Corrobora's parsers.

    Attributes:
        rules: The rules this engine will run, in order.

    Example:
        >>> engine = CorrelationEngine()  # uses DEFAULT_RULES
        >>> findings = engine.run(context)

        >>> # Or with a custom rule set:
        >>> engine = CorrelationEngine(rules=[PrefetchFilenameHashMismatchRule()])
        >>> findings = engine.run(context)
    """

    def __init__(self, rules: list[CorrelationRule] | None = None) -> None:
        """Initialize the engine.

        Args:
            rules: The correlation rules to run. Defaults to
                :data:`DEFAULT_RULES` if not provided.
        """
        self.rules = rules if rules is not None else list(DEFAULT_RULES)
        # (rule name, error message) for each rule that raised during the
        # last run() and was skipped.
        self.rule_errors: list[tuple[str, str]] = []

    def run(self, context: CorrelationContext) -> list[CorrelationFinding]:
        """Run all configured rules against a context and aggregate findings.

        Args:
            context: The parsed artifacts to check.

        Returns:
            All findings from all rules, sorted by severity
            (highest first).
        """
        all_findings: list[CorrelationFinding] = []
        self.rule_errors = []
        for rule in self.rules:
            findings, error = self._run_rule_safely(rule, context)
            all_findings.extend(findings)
            if error is not None:
                self.rule_errors.append((rule.rule_name, error))

        all_findings.sort(key=lambda f: SEVERITY_ORDER[f.severity], reverse=True)
        logger.info("Correlation run complete: %d finding(s).", len(all_findings))
        return all_findings

    @staticmethod
    def _run_rule_safely(
        rule: CorrelationRule, context: CorrelationContext
    ) -> tuple[list[CorrelationFinding], str | None]:
        """Run a single rule, isolating any unexpected failure.

        Args:
            rule: The rule to run.
            context: The parsed artifacts to check.

        Returns:
            The rule's findings and ``None``, or an empty list and the
            error message if the rule raised an unexpected exception.
        """
        try:
            findings = rule.evaluate(context)
        except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
            # Deliberately broad: isolates a single rule's failure so the
            # rest of the correlation run still completes.
            logger.warning("Rule '%s' failed and was skipped: %s", rule.rule_name, exc)
            return [], str(exc) or exc.__class__.__name__
        logger.debug("Rule '%s' produced %d finding(s).", rule.rule_name, len(findings))
        return findings, None


# --------------------------------------------------------------------------
# Context building
# --------------------------------------------------------------------------


_Entry = TypeVar("_Entry")


def _read_files(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    paths: Iterable[str | Path],
    kind: str,
    what: str,
    read: Callable[[str], tuple[list[_Entry], list[tuple[str, str]]]],
    source_files: list[SourceFile] | None,
) -> list[_Entry]:
    """Hash and parse files, recording what happened to each.

    Args:
        paths: The files.
        kind: Their artifact kind (see :class:`SourceFile`).
        what: What the parts of such a file are called.
        read: Parses one file, returning its entries, and ``(where,
            reason)`` for each part that could not be read.
        source_files: Gets one entry appended per file, if given.

    Returns:
        The entries of every file that could be parsed.
    """
    entries: list[_Entry] = []
    outcomes: list[SourceFile] = [] if source_files is None else source_files
    for path in map(str, paths):
        hashed = try_hash_file(path)
        try:
            file_entries, failures = read(path)
        except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
            # Deliberately broad: one corrupt file must not stop the
            # others from being read. It is recorded and reported.
            logger.error("Skipping %s file '%s': %s", kind, path, exc)
            reason = str(exc) or exc.__class__.__name__
            outcomes.append(SourceFile(path, kind, ReadStatus.FAILED, hashed[0], reason))
            continue
        entries.extend(file_entries)
        outcome = read_result(path, kind, hashed, what, failures)
        if outcome.reason is not None:
            logger.warning("Incomplete read of '%s': %s", path, outcome.reason)
        outcomes.append(outcome)
    return entries


def load_evtx_entries(
    paths: list[str | Path], source_files: list[SourceFile] | None = None
) -> list[EvtxEntry]:
    """Parse EVTX files and tag each record with its source path.

    Files that fail to open entirely are logged and skipped, matching
    the resilience philosophy of ``evtx.py``.

    Args:
        paths: Paths to ``.evtx`` files.
        source_files: Gets an entry appended for each file, with its
            hash and whether it could be read.

    Returns:
        All successfully extracted records, tagged with source.
    """

    def read(path: str) -> tuple[list[EvtxEntry], list[tuple[str, str]]]:
        parser = EvtxParser(path)
        entries = [EvtxEntry(source_path=path, record=r) for r in parser.parse()]
        return entries, [(f.label, f.reason) for f in parser.parse_failures]

    return _read_files(paths, "evtx", "record(s)", read, source_files)


def load_registry_value_entries(
    paths: list[str | Path], source_files: list[SourceFile] | None = None
) -> list[RegistryValueEntry]:
    """Parse registry hive files and tag each value with its source path.

    Files that fail to open entirely are logged and skipped, matching
    the resilience philosophy of ``registry.py``.

    Args:
        paths: Paths to registry hive files.
        source_files: As for :func:`load_evtx_entries`.

    Returns:
        All successfully extracted values, tagged with source.
    """

    def read(path: str) -> tuple[list[RegistryValueEntry], list[tuple[str, str]]]:
        parser = RegistryHiveParser(path)
        _keys, values = parser.parse()
        entries = [RegistryValueEntry(source_path=path, value=v) for v in values]
        return entries, [(f.path, f.reason) for f in parser.parse_failures]

    return _read_files(paths, "registry", "key(s) or value(s)", read, source_files)


def _prefetch_files(
    paths: Iterable[str | Path], source_files: list[SourceFile]
) -> Iterator[str | Path]:
    """Replace each folder with the ``.pf`` files directly inside it."""
    for path in paths:
        if not Path(path).is_dir():
            yield path
            continue
        try:
            yield from sorted(f for f in Path(path).iterdir() if f.suffix.lower() == ".pf")
            streams, unread = prefetch_streams_in_folder(Path(path))
        except OSError as exc:
            logger.error("Skipping Prefetch folder '%s': %s", path, exc)
            reason = f"folder could not be listed: {exc.strerror or exc}"
            source_files.append(
                SourceFile(str(path), "prefetch", ReadStatus.FAILED, None, reason)
            )
            continue
        yield from streams
        for entry, reason in unread:
            logger.warning("'%s': %s", entry, reason)
            source_files.append(
                SourceFile(str(entry), "prefetch", ReadStatus.FAILED, None, reason)
            )


def load_prefetch_entries(
    paths: list[str | Path], source_files: list[SourceFile] | None = None
) -> list[PrefetchEntry]:
    """Parse Prefetch files or folders and tag each record with its source path.

    Each path may be an individual ``.pf`` file or a folder
    containing ``.pf`` files. Files/folders that fail are logged
    and skipped, matching the resilience philosophy of ``prefetch.py``.

    Args:
        paths: Paths to ``.pf`` files and/or folders of ``.pf`` files.
        source_files: As for :func:`load_evtx_entries`.

    Returns:
        All successfully extracted records, tagged with source.
    """

    def read(path: str) -> tuple[list[PrefetchEntry], list[tuple[str, str]]]:
        parser = PrefetchParser(path)
        entry = PrefetchEntry(source_path=path, record=parser.parse())
        return [entry], [(f.field_group, f.reason) for f in parser.parse_failures]

    outcomes: list[SourceFile] = [] if source_files is None else source_files
    files = _prefetch_files(paths, outcomes)
    return _read_files(files, "prefetch", "part(s)", read, outcomes)


def load_mft_entries(
    paths: list[str | Path], source_files: list[SourceFile] | None = None
) -> list[MftEntry]:
    """Parse raw ``$MFT`` files and tag each record with its source path.

    Files that fail to open entirely are logged and skipped, matching
    the resilience philosophy of ``mft.py``.

    Args:
        paths: Paths to raw ``$MFT`` files.
        source_files: As for :func:`load_evtx_entries`.

    Returns:
        All successfully extracted records, tagged with source.
    """

    def read(path: str) -> tuple[list[MftEntry], list[tuple[str, str]]]:
        parser = MftParser(path)
        entries = [MftEntry(source_path=path, record=r) for r in parser.parse()]
        return entries, [(f.label, f.reason) for f in parser.parse_failures]

    return _read_files(paths, "mft", "record(s)", read, source_files)


def load_zip_entries(
    paths: Iterable[str | Path], source_files: list[SourceFile] | None = None
) -> list[ZipEntry]:
    """List the files in ZIP archives, each tagged with its archive.

    Args:
        paths: Paths to ZIP archives.
        source_files: As for :func:`load_evtx_entries`.

    Returns:
        The files in all archives that could be read.
    """

    def read(path: str) -> tuple[list[ZipEntry], list[tuple[str, str]]]:
        return [ZipEntry(path, member) for member in read_zip_members(path)], []

    return _read_files(paths, "zip", "file(s)", read, source_files)


def build_context(
    evtx_paths: list[str | Path] | None = None,
    registry_paths: list[str | Path] | None = None,
    prefetch_paths: list[str | Path] | None = None,
    mft_paths: list[str | Path] | None = None,
    zip_paths: Iterable[str | Path] = (),
) -> CorrelationContext:
    """Parse the given source files and build a :class:`CorrelationContext`.

    This is a convenience wrapper around :func:`load_evtx_entries`,
    :func:`load_registry_value_entries`, :func:`load_prefetch_entries`,
    and :func:`load_mft_entries`. Individual file failures are logged
    and skipped rather than raised, so a single unreadable artifact
    does not prevent correlation from running against the rest of
    the evidence. Each file, read or not, is listed with its SHA-256 in
    :attr:`CorrelationContext.source_files`.

    Args:
        evtx_paths: Paths to ``.evtx`` files. Defaults to none.
        registry_paths: Paths to registry hive files. Defaults to
            none.
        prefetch_paths: Paths to ``.pf`` files and/or folders of
            ``.pf`` files. Defaults to none.
        mft_paths: Paths to raw ``$MFT`` files. Defaults to none.
        zip_paths: Paths to ZIP archives that could explain an older
            creation time in the ``$MFT``. Only those that could, or that
            can't be read, are hashed and listed in ``source_files``.

    Returns:
        The populated :class:`CorrelationContext`.
    """
    files: list[SourceFile] = []
    evtx_entries = tuple(load_evtx_entries(evtx_paths or [], files))
    registry_value_entries = tuple(load_registry_value_entries(registry_paths or [], files))
    prefetch_entries = tuple(load_prefetch_entries(prefetch_paths or [], files))
    mft_entries = tuple(load_mft_entries(mft_paths or [], files))
    wanted = creation_times_by_name(entry.record for entry in mft_entries)
    zip_entries = tuple(load_zip_entries(select_zips(zip_paths, wanted), files))
    return CorrelationContext(
        evtx_entries=evtx_entries,
        registry_value_entries=registry_value_entries,
        prefetch_entries=prefetch_entries,
        mft_entries=mft_entries,
        source_files=tuple(files),
        zip_entries=zip_entries,
    )


def log_results(
    findings: Sequence[CorrelationFinding],
    coverage: RunCoverage,
    applications_in: CorrelationContext | None = None,
) -> None:
    """Log findings, then each source file with its hash and any failure.

    Args:
        findings: The findings, in display order.
        coverage: What the run could and could not examine.
        applications_in: If given, also log in which of these artifacts
            each program name was found.
    """
    for finding in findings:
        logger.info(
            "[%s] %s: %s", finding.severity.value.upper(), finding.rule_name, finding.description
        )
    if findings:
        counts = Counter(finding.severity.value for finding in findings)
        summary = ", ".join(f"{severity}={count}" for severity, count in counts.items())
        logger.info("Summary: %d total finding(s) (%s).", len(findings), summary)
    else:
        logger.info("%s", NO_FINDINGS_TEXT)

    log_source_files(logger, coverage.source_files, coverage.hash_note)
    for path, reason in coverage.unread:
        logger.warning("Not read: %s: %s", path, reason)
    for rule, error in coverage.rule_errors:
        logger.warning("Rule failed: %s: %s", rule, error)
    for text in coverage.skipped:
        logger.info("Not examined, by choice: %s", text)
    for rule in coverage.rules_not_run:
        logger.info("Rule not run, by choice: %s", rule)
    if coverage.choice_note:
        logger.info("%s", coverage.choice_note)
    if applications_in is not None:
        _log_applications(applications_in)


def _log_applications(context: CorrelationContext) -> None:
    """Log in which artifact types each program name was found, one line each.

    Args:
        context: The parsed artifacts.
    """
    applications = lowest_share_first(build_app_corroboration(context))
    not_found: dict[str, str] = {}
    for app in applications:
        parts = [app.application, app.assessment]
        parts += [place.detail for place in app.presence if place.found]
        missing = [place for place in app.presence if place.examined and not place.found]
        if missing:
            parts.append(f"Not found: {', '.join(place.artifact_type for place in missing)}")
            not_found |= {place.artifact_type: place.detail for place in missing}
        unread = [place.artifact_type for place in app.presence if not place.examined]
        if unread:
            parts.append(f"Not examined: {', '.join(unread)}")
        logger.info("Application: %s", " | ".join(parts))
    if applications:
        logger.info("Applications: %d program name(s).", len(applications))
    else:
        logger.info("Applications: no program names in the Prefetch and $MFT data read.")
    for artifact_type, detail in not_found.items():
        logger.info("'Not found' for %s means: %s", artifact_type, detail)
    logger.info("%s", MATCHING_NOTE)
    logger.info("%s", DISCLAIMER)


# --------------------------------------------------------------------------
# Command-line entry point
# --------------------------------------------------------------------------


def _main() -> None:
    """Run the correlation engine as a script.

    Usage:
        python correlation_engine.py --evtx FILE [FILE ...]
            --registry FILE [FILE ...] --prefetch PATH [PATH ...]
            --mft FILE [FILE ...] --zip FILE [FILE ...]

    Any of ``--evtx``, ``--registry``, ``--prefetch``, or ``--mft``
    may be omitted if that artifact type isn't available; rules that
    depend on missing artifact types simply won't find anything to
    flag. Exits with 3 if a file could not be (fully) read or a rule
    failed.
    """
    parser = argparse.ArgumentParser(
        prog="correlation_engine.py",
        description="Cross-reference EVTX, Registry, Prefetch, and MFT artifacts "
        "and list differences for examiner review.",
    )
    parser.add_argument("--evtx", nargs="*", default=[], metavar="FILE", help=".evtx file(s).")
    parser.add_argument(
        "--registry", nargs="*", default=[], metavar="FILE", help="Registry hive file(s)."
    )
    parser.add_argument(
        "--prefetch",
        nargs="*",
        default=[],
        metavar="PATH",
        help=".pf file(s) and/or folder(s) of .pf files.",
    )
    parser.add_argument(
        "--mft", nargs="*", default=[], metavar="FILE", help="Raw $MFT file(s)."
    )
    parser.add_argument(
        "--zip",
        nargs="*",
        default=[],
        metavar="FILE",
        help="ZIP file(s) that may explain older creation times in --mft. Also give the "
        "SYSTEM hive with --registry, for the time zone.",
    )
    add_logging_options(parser)
    args = parser.parse_args()

    if not (args.evtx or args.registry or args.prefetch or args.mft):
        parser.error(
            "At least one of --evtx, --registry, --prefetch, or --mft is required."
        )
    if args.zip and not args.mft:
        parser.error("--zip requires --mft")

    with command_log(
        parser,
        args,
        evidence=[*args.evtx, *args.registry, *args.prefetch, *args.mft, *args.zip],
    ):
        _run_command(args)


def _run_command(args: argparse.Namespace) -> None:
    """Run the command with parsed arguments."""
    context = build_context(
        evtx_paths=args.evtx,
        registry_paths=args.registry,
        prefetch_paths=args.prefetch,
        mft_paths=args.mft,
        zip_paths=args.zip,
    )
    logger.info(
        "Loaded %d EVTX record(s), %d registry value(s), %d Prefetch record(s), "
        "%d MFT record(s).",
        len(context.evtx_entries),
        len(context.registry_value_entries),
        len(context.prefetch_entries),
        len(context.mft_entries),
    )

    engine = CorrelationEngine()
    findings = engine.run(context)
    coverage = RunCoverage(
        source_files=context.source_files,
        unread=(),
        rule_errors=tuple(engine.rule_errors),
        hash_note=HASH_NOTES["files"],
    )
    log_results(findings, coverage)
    if not coverage.complete:
        raise SystemExit(INCOMPLETE_EXIT_CODE)


if __name__ == "__main__":
    _main()
