"""One case as a window works with it: load, analyze, show, save.

No window toolkit is needed here. The analysis itself is the same as for
``corrobora-gui``: :func:`corrobora.parsers.analysis.run_analysis`.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from ..correlation.paths import CasePathDisplay
from ..correlation.program_execution import CorroborationStatus, ProgramExecutionFinding
from ..correlation.report import render_evidence_list, render_program_execution_report
from ..models.evidence import EvidenceRecord
from ..parsers.analysis import run_analysis
from ..parsers.case_ingest import DiscoveredArtifacts, load_case
from ..parsers.extracted_files import folders_recorded, remove_folders
from ..parsers.output_file import open_output
from ..parsers.source_files import RunCoverage, evidence_problem, mark_partial_copies
from ..rules.app_corroboration import DISCLAIMER, AppCorroboration, ArtifactPresence
from ..rules.base import CorrelationFinding
from ..rules.html_report import REPORT_TITLE, findings_to_html, sort_for_review
from ..rules.selection import Selection

# What needs attention comes first.
_PROGRAM_ORDER = (
    CorroborationStatus.PARTIALLY_CORROBORATED,
    CorroborationStatus.NEEDS_REVIEW,
    CorroborationStatus.CORROBORATED,
)

# How the reason begins if a ZIP file in a disk image could not be read.
_UNREADABLE_ZIP = "could not be read as a ZIP file"


class SessionError(Exception):
    """Something the examiner asked for was not done. The text says why."""


@dataclass(frozen=True, slots=True)
class LoadedCase:
    """A case that was searched for artifacts.

    Attributes:
        source: The folder, ZIP or disk image, as chosen.
        artifacts: What was found in it.
        folders: The temporary folders with files extracted from it.
        display: Shows paths relative to the case.
    """

    source: Path
    artifacts: DiscoveredArtifacts
    folders: tuple[Path, ...]
    display: CasePathDisplay


@dataclass(frozen=True, slots=True)
class Results:
    """What one analysis found, in the order in which it is shown.

    Attributes:
        source: The case that was analyzed.
        findings: The rules' findings, by severity and then rule weight.
        applications: In which artifact types each program name was found,
            the smallest share first.
        programs: Whether the sources agree on each program's execution, or
            ``None`` if this was not compared, since no time window was given.
        program_evidence: The records behind ``programs``.
        time_window: The time window used.
        coverage: What could and could not be examined.
    """

    source: Path
    findings: tuple[CorrelationFinding, ...]
    applications: tuple[AppCorroboration, ...]
    programs: tuple[ProgramExecutionFinding, ...] | None
    program_evidence: tuple[EvidenceRecord, ...]
    time_window: timedelta | None
    coverage: RunCoverage

    def program_details(self, program: ProgramExecutionFinding) -> str:
        """Return the report on one program, and all records of its execution."""
        report = render_program_execution_report(program)
        return f"{report}\n{render_evidence_list(self.program_evidence, program)}"


class Session:
    """The loaded case and its extracted files.

    Loading and analyzing take long, so a window calls them on another
    thread. Only one runs at a time, and :meth:`close` waits for it, because
    extracted files can't be deleted while they are read.

    A report can be saved meanwhile. It is never written into a case that is
    loaded or being loaded: loading begins only after a save has finished, and
    a save that begins later knows the new case.
    """

    def __init__(self) -> None:
        self.case: LoadedCase | None = None
        self._working = threading.Lock()
        self._loading: Path | None = None
        self._saving = threading.Lock()

    def load(
        self, source: str | Path, before_deleting: Callable[[], object] | None = None
    ) -> LoadedCase:
        """Search a case for artifacts. It replaces the one loaded before.

        If this fails, the case loaded before stays.

        Args:
            source: A case folder, a ``.zip`` of one, or a disk image.
            before_deleting: Called before the files that were extracted for the
                earlier case are deleted, to wait for whoever still reads them.

        Raises:
            InvalidCasePathError: If the case can't be loaded.
        """
        with self._working:
            with self._saving:
                self._loading = Path(source)
            try:
                return self._load(Path(source), before_deleting)
            finally:
                self._loading = None

    def _load(
        self, source: Path, before_deleting: Callable[[], object] | None
    ) -> LoadedCase:
        with folders_recorded() as folders:
            try:
                artifacts = load_case(source)
                loaded = LoadedCase(
                    source, artifacts, tuple(folders), CasePathDisplay(source, artifacts)
                )
            except BaseException:
                remove_folders(folders)
                raise
        earlier, self.case = self.case, loaded
        if earlier:
            if before_deleting:
                before_deleting()
            remove_folders(earlier.folders)
        return loaded

    def analyze(self, selection: Selection, time_window: timedelta | None = None) -> Results:
        """Run the analysis on the loaded case.

        Args:
            selection: The artifact types to read and the rules to run.
            time_window: How far apart the sources' times of one execution
                may be. Without it, program execution is not compared: there
                is no validated default.

        Raises:
            SessionError: If there is nothing to examine, or the analysis fails.
        """
        with self._working:
            if self.case is None:
                raise SessionError("No case is loaded.")
            found = self.case.artifacts
            chosen = selection.chosen(found)
            if not chosen.total_count:
                raise SessionError("The case has no files of the selected artifact types.")
            outcome = run_analysis(
                list(chosen.evtx_paths),
                list(chosen.registry_paths),
                list(chosen.prefetch_paths),
                list(chosen.mft_paths),
                selection.rules(),
                execution_window=time_window,
                # They only explain times in an $MFT.
                zip_paths=chosen.zip_paths if chosen.mft_paths else (),
            )
            if outcome.error is not None or outcome.context is None:
                raise SessionError(f"The analysis failed: {outcome.error or 'unknown error'}")
            unread = found.unread
            if "mft" not in selection.artifact_types:
                # ZIP files only explain times in an $MFT, which was not asked for.
                unread = tuple(
                    entry for entry in unread if not entry[1].startswith(_UNREADABLE_ZIP)
                )
            coverage = RunCoverage(
                source_files=mark_partial_copies(
                    outcome.context.source_files, found.partial_copies
                ),
                unread=unread,
                rule_errors=outcome.rule_errors,
                hash_note=chosen.hash_note,
            )
            programs = sorted(
                outcome.execution_findings,
                key=lambda program: (_PROGRAM_ORDER.index(program.status), program.subject),
            )
            return Results(
                source=self.case.source,
                findings=tuple(sort_for_review(outcome.findings)),
                applications=tuple(sorted(outcome.app_corroboration, key=lambda app: app.score)),
                programs=None if time_window is None else tuple(programs),
                program_evidence=outcome.execution_evidence,
                time_window=time_window,
                coverage=selection.note_in(coverage, found),
            )

    def in_evidence(self, target: str | Path, results: Results | None = None) -> str | None:
        """Say why a file must not be written or replaced there, or return ``None``."""
        loading = self._loading  # Before the case: when loading ends, it is the case.
        case = self.case
        evidence = {source for source in (case and case.source, loading) if source}
        if results:
            evidence.add(results.source)
        return evidence_problem("Corrobora", target, evidence)

    def output_problem(self, target: str | Path, results: Results | None = None) -> str | None:
        """Say why a file must not be written, or return ``None``.

        Args:
            target: The file. It does not have to exist.
            results: Also protect the case that these are from.
        """
        problem = self.in_evidence(target, results)
        if problem is None and Path(target).exists():
            return f"'{target}' already exists. Nothing is overwritten."
        return problem

    def save_report(
        self, results: Results, target: str | Path, case_data: Mapping[str, str] | None = None
    ) -> None:
        """Save the HTML report as a new file, in a new folder if needed.

        Args:
            results: What to report.
            target: The file to write.
            case_data: Shown at the top: examiner, case number and so on.

        Raises:
            SessionError: If the file is in the evidence or already exists.
            OutputFileError: If it can't be written.
        """
        report = findings_to_html(
            list(results.findings), REPORT_TITLE, dict(case_data or {}), results.coverage
        )
        with self._saving:
            problem = self.output_problem(target, results)
            if problem:
                raise SessionError(problem)
            with open_output(target, replace=False, make_folder=True) as handle:
                handle.write(report)

    def close(self) -> None:
        """Forget the case and delete the files extracted from it."""
        with self._working:
            if self.case:
                remove_folders(self.case.folders)
                self.case = None


def finding_details(finding: CorrelationFinding) -> str:
    """Return everything a rule reported about one finding."""
    return "\n".join(
        [
            f"Rule: {finding.rule_name}",
            f"Severity: {finding.severity.value.upper()}",
            f"Rule weight: {finding.score} (0-100, fixed for this kind of finding; "
            "not a probability)",
            f"\n{finding.description}",
            "\nEvidence:",
            *(f"  - {line}" for line in finding.evidence),
            "\nSources:",
            *(f"  - {path}" for path in finding.source_paths),
        ]
    )


def presence_label(presence: ArtifactPresence) -> str:
    """Say whether an artifact type has the name. Not examined is not "not found"."""
    if not presence.examined:
        return "Not Examined"
    return "Found" if presence.found else "Not Found"


def application_details(app: AppCorroboration) -> str:
    """Return where the name of one application was found, and what that means."""
    return "\n".join(
        [
            f"Application: {app.application}",
            f"Artifact types with this name: {app.found_count} of {app.examined_count} examined",
            f"\n{app.assessment}\n",
            *(
                f"  - {presence.artifact_type}: {presence_label(presence)} ({presence.detail})"
                for presence in app.presence
            ),
            f"\n{DISCLAIMER}",
        ]
    )
