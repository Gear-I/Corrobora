"""JSON rendering of the correlation rules' findings.

The findings ``corrobora-case --analyze`` logs as text, for other programs
to read (for example a crush-analyze module). This is a different report
from program-execution corroboration (:mod:`corrobora.correlation.json_report`),
so it says which report it is in ``report``.

Shape (``format_version`` 1)::

    {
      "format_version": 1,
      "report": "rule_findings",
      "case": "...",
      "artifacts": {"evtx": [...], "registry": [...], "prefetch": [...], "mft": [...]},
      "unclassified_files": 0,
      "source_files": [ {path, kind, status, sha256, reason} ],
      "unread_paths": [ {path, reason} ],
      "hash_note": "...",
      "rules": [ {rule, category} ],
      "rule_errors": [ {rule, error} ],
      "findings": [ {rule, category, severity, score, description, evidence, source_paths} ]
    }

``artifacts`` lists the files discovered in the case and passed to the
parsers, whether or not they could be read. ``source_files`` says what
happened to each, and to each ZIP file that was read because it could
explain an older creation time (kind ``zip``): ``status`` is ``read``,
``incomplete`` (parts could not be read, so evidence in them may be missing)
or ``failed``, with a ``reason`` unless it is ``read``. ``sha256`` is
``null`` if the file could not be hashed, and ``hash_note`` says what the
hashes are of. ``unread_paths`` lists files and folders that could not be
listed, or copied out of a disk image. ``rules`` lists every rule that was
run, and ``rule_errors`` any that raised and were skipped, so "no findings"
can be told apart from "the rule did not run".

Findings are ordered by severity, highest first (``high``, ``medium``,
``low``, ``info``), then in the order the rules ran. ``score`` is the
fixed 0-100 weight the rule gives that kind of finding, separate from
severity. It is not calculated from the evidence and is not a
probability. A
finding describes what was compared and what was found: a missing
artifact is never reported as proof of deletion or tampering.

The output is deterministic: keys and lists keep a fixed order, and no
run time or tool version is included. With relative paths, every path,
including paths inside ``description`` and ``evidence`` text, is relative
to the case with ``/`` separators, so the same case gives the same bytes
on any machine.

If the examiner left something out (``--rule``, ``--artifact`` or
``--profile``), there is one more entry after ``hash_note``::

      "skipped": {
        "artifacts": {"evtx": [...]},
        "rules": [ {rule, category} ],
        "note": "..."
      }

``artifacts`` then has only the files that were passed to the parsers, and
``skipped`` the files that were found but not read, for each artifact type
left out. ``skipped`` also lists the rules that were not run.

``--applications`` adds one more entry after ``findings``::

      "applications": {
        "programs": [
          {"application": "...", "found_in": 2, "examined": 3, "assessment": "...",
           "artifact_types": {"prefetch": {"status": "found", "detail": "..."}, ...}}
        ],
        "notes": ["...", "..."]
      }

It says for each program name in which artifact types it was found.
``found_in`` and ``examined`` count artifact types. ``status`` is ``found``,
``not_found`` or ``not_examined`` (no data of that type was loaded, which says
nothing about the program). ``detail`` names the first match, or says why there
is none, such as that the files were left out by choice. Programs with the
lowest share of artifact types come first, then they are sorted by name.

``--record-times`` adds one more entry at the end (see
:func:`write_document_with_times`)::

      "mft_times": [
        {"path": "...", "record_number": 584, "filename": "...",
         "standard_information": {"creation_time": {"utc": "...", "filetime": 0}, ...},
         "file_name": {...}}
      ]

``mft_times`` has every ``$MFT`` record with a ``$STANDARD_INFORMATION`` time more than
1 second older than its ``$FILE_NAME`` creation time. ``filetime`` is the
number stored in the ``$MFT``: steps of 100 nanoseconds since 1601-01-01 UTC.
``utc`` is the same time cut to microseconds, or ``null`` if the number is 0
or later than the year 9999.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from corrobora.parsers.source_files import (
    ReadStatus,
    RunCoverage,
    SourceFile,
    mark_partial_copies,
)
from corrobora.rules.app_corroboration import (
    DISCLAIMER,
    MATCHING_NOTE,
    AppCorroboration,
    build_app_corroboration,
    lowest_share_first,
)
from corrobora.rules.base import CorrelationFinding, CorrelationRule, MftEntry

if TYPE_CHECKING:
    from corrobora.correlation.paths import CasePathDisplay
    from corrobora.parsers.case_ingest import DiscoveredArtifacts
    from corrobora.parsers.mft import MftTimestamps
    from corrobora.rules.selection import Selection

FORMAT_VERSION = 1
REPORT = "rule_findings"

# The names of the artifact types in the document, by their display label.
_KINDS = {"Prefetch": "prefetch", "Registry": "registry", "Event Log": "evtx", "MFT": "mft"}


def sorted_for_display(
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
        zip_paths=tuple(sorted(artifacts.zip_paths, key=display)),
    )


class _PathText:
    """Rewrites paths, and paths inside free text, for display."""

    def __init__(self, display: CasePathDisplay | None, known_paths: Sequence[str]) -> None:
        self._display = display
        # Longest first, so a path is never rewritten through a shorter
        # path that is a prefix of it.
        self._known = sorted(set(known_paths), key=len, reverse=True)

    def path(self, value: str) -> str:
        """Return ``value``, a file path, as a display path."""
        return value if self._display is None else self._display(value)

    def text(self, value: str) -> str:
        """Return ``value``, free text, with every known path as a display path."""
        if self._display is None:
            return value
        for known in self._known:
            if known in value:
                value = value.replace(known, self._display(known))
        return self._display.scrub(value)


def _applications_entry(
    applications: Sequence[AppCorroboration],
    paths: _PathText,
    files_left_out: Mapping[str, Sequence[str]],
) -> dict[str, Any]:
    """Build the ``applications`` entry. It has the counts, but no percentage."""
    by_choice = {
        label: f"Not examined, by choice: {len(files_left_out[kind])} {label} file(s) in the case "
        "were left out (see 'skipped')."
        for label, kind in _KINDS.items()
        if files_left_out.get(kind)
    }
    return {
        "programs": [
            {
                "application": app.application,
                "found_in": app.found_count,
                "examined": app.examined_count,
                "assessment": app.assessment,
                "artifact_types": {
                    _KINDS[presence.artifact_type]: {
                        "status": (
                            "not_examined"
                            if not presence.examined
                            else "found" if presence.found else "not_found"
                        ),
                        "detail": by_choice.get(presence.artifact_type)
                        or paths.text(presence.detail),
                    }
                    for presence in app.presence
                },
            }
            for app in applications
        ],
        "notes": [DISCLAIMER, MATCHING_NOTE],
    }


def build_rules_document(  # pylint: disable=too-many-arguments,too-many-locals
    case_label: str,
    artifacts: DiscoveredArtifacts,
    *,
    rules: Sequence[CorrelationRule],
    findings: Sequence[CorrelationFinding],
    rule_errors: Sequence[tuple[str, str]] = (),
    source_files: Sequence[SourceFile] = (),
    display: CasePathDisplay | None = None,
    files_left_out: Mapping[str, Sequence[str]] | None = None,
    applications: Sequence[AppCorroboration] | None = None,
) -> dict[str, Any]:
    """Build the JSON document for a rules-engine run.

    Args:
        case_label: The case as shown in output.
        artifacts: The files discovered in the case and passed to the parsers.
        rules: The rules that were run, in order.
        findings: Their findings, as the engine returned them.
        rule_errors: ``(rule name, error message)`` for each rule that
            raised and was skipped.
        source_files: What happened to each file that was parsed.
        display: With relative paths, maps paths to case-relative
            display paths; ``None`` keeps them as they are.
        files_left_out: If the examiner left something out: the files that
            were not read, by artifact type (it can be empty, if only rules
            were left out). ``None`` if nothing was left out.
        applications: In which artifact types each program name was found, in
            output order. ``None`` leaves the entry out.

    Returns:
        The document, as Python data made only of JSON types.
    """
    discovered = {
        "evtx": list(artifacts.evtx_paths),
        "registry": list(artifacts.registry_paths),
        "prefetch": list(artifacts.prefetch_paths),
        "mft": list(artifacts.mft_paths),
    }
    known = [path for paths in discovered.values() for path in paths]
    known.extend(path for paths in (files_left_out or {}).values() for path in paths)
    known.extend(path for finding in findings for path in finding.source_paths)
    paths = _PathText(display, known)
    categories = {rule.rule_name: rule.category for rule in rules}

    document: dict[str, Any] = {
        "format_version": FORMAT_VERSION,
        "report": REPORT,
        "case": case_label,
        "artifacts": {
            kind: [paths.path(path) for path in found] for kind, found in discovered.items()
        },
        "unclassified_files": artifacts.unclassified_count,
        "source_files": [
            {
                "path": paths.path(file.path),
                "kind": file.kind,
                "status": file.status.value,
                "sha256": file.sha256,
                "reason": None if file.reason is None else paths.text(file.reason),
            }
            for file in source_files
        ],
        "unread_paths": [
            {
                "path": path if display is None else display.unread(path),
                "reason": paths.text(reason),
            }
            for path, reason in artifacts.unread
        ],
        "hash_note": artifacts.hash_note,
    }
    if files_left_out is not None:
        # pylint: disable-next=import-outside-toplevel
        from corrobora.rules.selection import CHOICE_NOTE, RULE_REGISTRY

        document["skipped"] = {
            "artifacts": {
                kind: [paths.path(path) for path in left] for kind, left in files_left_out.items()
            },
            "rules": [
                {"rule": name, "category": rule.category}
                for name, rule in RULE_REGISTRY.items()
                if name not in categories
            ],
            "note": CHOICE_NOTE,
        }
    document |= {
        "rules": [{"rule": rule.rule_name, "category": rule.category} for rule in rules],
        "rule_errors": [
            {"rule": name, "error": paths.text(error)} for name, error in rule_errors
        ],
        "findings": [
            {
                "rule": finding.rule_name,
                "category": categories.get(finding.rule_name),
                "severity": finding.severity.value,
                "score": finding.score,
                "description": paths.text(finding.description),
                "evidence": [paths.text(item) for item in finding.evidence],
                "source_paths": [paths.path(path) for path in finding.source_paths],
            }
            for finding in findings
        ],
    }
    if applications is not None:
        document["applications"] = _applications_entry(
            applications, paths, files_left_out or {}
        )
    return document


@dataclass(frozen=True, slots=True)
class CaseRun:  # pylint: disable=too-many-instance-attributes
    """The result of running the rules on a case.

    Attributes:
        label: The case as shown in output.
        artifacts: The files discovered in the case and passed to the parsers.
        rules: The rules that were run, in order.
        findings: Their findings, as the engine returned them.
        coverage: What could and could not be examined.
        older_times: The ``$MFT`` records with a time more than 1 second
            older than their ``$FILE_NAME`` creation time.
        display: With relative paths, maps paths to display paths.
        files_left_out: As for :func:`build_rules_document`.
        applications: As for :func:`build_rules_document`.
    """

    label: str
    artifacts: DiscoveredArtifacts
    rules: tuple[CorrelationRule, ...]
    findings: tuple[CorrelationFinding, ...]
    coverage: RunCoverage
    older_times: tuple[MftEntry, ...]
    display: CasePathDisplay | None = None
    files_left_out: Mapping[str, Sequence[str]] | None = None
    applications: tuple[AppCorroboration, ...] | None = None

    def document(self) -> dict[str, Any]:
        """Return the JSON document, as Python data."""
        return build_rules_document(
            self.label,
            self.artifacts,
            rules=self.rules,
            findings=self.findings,
            rule_errors=self.coverage.rule_errors,
            source_files=self.coverage.source_files,
            display=self.display,
            files_left_out=self.files_left_out,
            applications=self.applications,
        )


def run_case(  # pylint: disable=too-many-locals
    case: str,
    *,
    relative_paths: bool = False,
    selection: Selection | None = None,
    applications: bool = False,
) -> CaseRun:
    """Discover a case's artifacts and run the rules.

    Args:
        case: A case folder, a ``.zip`` of one, or a disk image.
        relative_paths: Give every path relative to the case with ``/``
            separators, and process files in that order.
        selection: The artifact types to read and the rules to run. All of
            them without it.
        applications: Also look up in which artifact types each program
            name was found.

    Returns:
        The findings, and what they are based on.

    Raises:
        InvalidCasePathError: If the case cannot be loaded.
    """
    # pylint: disable=import-outside-toplevel
    # Imported here so importing this module doesn't load the parsers.
    from corrobora.correlation.paths import CasePathDisplay
    from corrobora.parsers.case_ingest import load_case
    from corrobora.parsers.correlation_engine import CorrelationEngine, build_context
    from corrobora.rules.selection import Selection

    selection = selection or Selection()
    # ZIP files in a disk image are only looked for to explain $MFT times.
    artifacts = load_case(case, with_zips="mft" in selection.artifact_types)
    label = case
    display: CasePathDisplay | None = None
    if relative_paths:
        display = CasePathDisplay(case, artifacts)
        artifacts = sorted_for_display(artifacts, display)
        label = Path(case).name
    found, artifacts = artifacts, selection.chosen(artifacts)
    context = build_context(
        evtx_paths=list(artifacts.evtx_paths),
        registry_paths=list(artifacts.registry_paths),
        prefetch_paths=list(artifacts.prefetch_paths),
        mft_paths=list(artifacts.mft_paths),
        zip_paths=artifacts.zip_paths,
    )
    engine = CorrelationEngine(rules=selection.rules())
    findings = engine.run(context)
    return CaseRun(
        label=label,
        artifacts=artifacts,
        rules=tuple(engine.rules),
        findings=tuple(findings),
        coverage=selection.note_in(
            RunCoverage(
                source_files=mark_partial_copies(context.source_files, artifacts.partial_copies),
                unread=artifacts.unread,
                rule_errors=tuple(engine.rule_errors),
                hash_note=artifacts.hash_note,
            ),
            found,
        ),
        older_times=tuple(
            entry for entry in context.mft_entries if entry.record.timestamp_anomalies
        ),
        display=display,
        files_left_out=None if selection.everything else selection.files_left_out(found),
        applications=(
            tuple(lowest_share_first(build_app_corroboration(context))) if applications else None
        ),
    )


def analyze_case_document(
    case: str,
    *,
    relative_paths: bool = False,
    selection: Selection | None = None,
    applications: bool = False,
) -> dict[str, Any]:
    """Run the rules on a case, and build the document.

    Args:
        case: As for :func:`run_case`.
        relative_paths: As for :func:`run_case`.
        selection: As for :func:`run_case`.
        applications: As for :func:`run_case`.

    Returns:
        The JSON document, as Python data.

    Raises:
        InvalidCasePathError: If the case cannot be loaded.
    """
    return run_case(
        case, relative_paths=relative_paths, selection=selection, applications=applications
    ).document()


def _exact_times(times: MftTimestamps | None) -> dict[str, dict[str, Any]] | None:
    if times is None:
        return None
    exact = {}
    for name, filetime in times.filetimes.items():
        moment = getattr(times, name)
        exact[name] = {"utc": moment and moment.isoformat(), "filetime": filetime}
    return exact


def _times_of(entry: MftEntry, display: CasePathDisplay | None) -> dict[str, Any]:
    record = entry.record
    return {
        "path": entry.source_path if display is None else display(entry.source_path),
        "record_number": record.record_number,
        "filename": record.filename,
        "standard_information": _exact_times(record.standard_information),
        "file_name": _exact_times(record.file_name_information),
    }


def write_document_with_times(
    handle: TextIO,
    document: Mapping[str, Any],
    entries: Iterable[MftEntry],
    display: CasePathDisplay | None = None,
) -> int:
    """Write a document as JSON, with the exact times of ``$MFT`` records.

    The records are written one at a time, each on its own line, since a
    large ``$MFT`` can have hundreds of thousands. Everything else is
    written as without them.

    Args:
        handle: Where to write.
        document: From :func:`build_rules_document`.
        entries: The records.
        display: With relative paths, maps paths to display paths.

    Returns:
        The number of records written.
    """
    # All but the end of the document, where the new entry goes.
    end = ""
    for part in json.JSONEncoder(indent=2, ensure_ascii=False).iterencode(document):
        end += part
        handle.write(end[:-2])
        end = end[-2:]
    count = 0
    handle.write(',\n  "mft_times": [')
    for entry in entries:
        line = json.dumps(_times_of(entry, display), ensure_ascii=False)
        handle.write(f"{',' if count else ''}\n    {line}")
        count += 1
    handle.write(("\n  ]" if count else "]") + end + "\n")
    return count


def is_complete(document: Mapping[str, Any]) -> bool:
    """Whether every file in a document was fully read and no rule failed."""
    return (
        not document["unread_paths"]
        and not document["rule_errors"]
        and all(file["status"] == ReadStatus.READ.value for file in document["source_files"])
    )
