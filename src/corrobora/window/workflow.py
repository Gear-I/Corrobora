"""What the examiner chose, what is missing, and what will happen. Needs no window toolkit."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple

from ..parsers.analysis import parse_window
from ..parsers.case_ingest import ARTIFACT_TYPES
from ..parsers.output_file import open_output
from ..parsers.sample_mft import generate_sample_mft_bytes
from ..rules.rule_registry import RULE_REGISTRY
from ..rules.selection import RULE_DESCRIPTIONS, Selection, read_profile
from .checks import Checks
from .log_lines import LogLine
from .session import LoadedCase, Results, Session, SessionError

STEPS = (
    ("case", "Case"), ("evidence", "Evidence"), ("choice", "Artifacts and rules"),
    ("run", "Review and run"),
    ("results", "Results"), ("check", "Manual check"),
)
CASE_FIELDS = ("Examiner", "Case Number", "Evidence Number", "Notes")  # as in the report
_ORIGINS = {"folder": "Folder", "zip": "ZIP file", "disk_image": "Disk image"}
_NOT_IN_NAMES = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_SHOWN_PATHS = 20


class Notice(NamedTuple):
    """Something the examiner should know. The kind is ok, check, problem or quiet."""

    kind: str
    text: str


class Choice(NamedTuple):
    """An artifact type or a rule that can be switched on and off."""

    group: str
    key: str
    name: str
    found: str
    about: str


class Outcome(NamedTuple):
    """How a run ended. Without a report, ``report`` is ``None``."""

    results: Results
    report: Path | None
    report_problem: str


class Workflow:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """The steps before an analysis, and the analysis itself."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.case_data = dict.fromkeys(CASE_FIELDS, "")
        self.types = set(ARTIFACT_TYPES)
        self.rules = set(RULE_REGISTRY)
        self.time_window = ""
        self.relative_paths = False
        self.output_parent = ""
        self.output_name = new_folder_name()
        self.outcome: Outcome | None = None
        self.checks = Checks(self._check_new_file)

    @property
    def case(self) -> LoadedCase | None:
        """The loaded case."""
        return self.session.case

    @property
    def selection(self) -> Selection:
        """What is switched on."""
        return Selection(frozenset(self.types), frozenset(self.rules))

    @property
    def output_folder(self) -> Path | None:
        """The new folder for the report, or ``None`` if no report is saved."""
        parent = self.output_parent.strip()
        return Path(parent) / self.output_name.strip() if parent else None

    # -- what is missing --------------------------------------------------------------------

    def evidence_problem(self) -> str:
        """Why the evidence step is not complete, or an empty text."""
        if self.case is None:
            return "Choose an evidence source."
        if not self.case.artifacts.total_count:
            return "No supported files were found in this source."
        return self.output_problem()

    def output_problem(self) -> str:
        """Why the report can't be saved in the chosen place, or an empty text."""
        folder, name = self.output_folder, self.output_name.strip()
        if folder is None:
            return ""
        parent = Path(self.output_parent.strip())
        # Unlike those of Path, these functions don't fail if access is denied.
        if not parent.is_absolute() or not os.path.isdir(parent):
            return "Choose an existing folder to save in, with its full path."
        if not name.strip(". ") or name.endswith(".") or _NOT_IN_NAMES.search(name):
            return "Enter a valid name for the new folder."
        if os.path.exists(folder):
            return "The new folder already exists. Enter another name. Nothing is overwritten."
        try:
            problem = self.session.output_problem(folder / "report.html") or ""
        except OSError as error:
            problem = f"The folder to save in can't be used: {error}"
        return self._without_folder(problem)

    def _without_folder(self, text: str) -> str:
        """A text without the folder of the source, if paths are shown relative to the case."""
        source = self.case and self.case.source
        if not source or not self.relative_paths or not source.name:
            return text
        return text.replace(str(source), source.name)

    def window_problem(self) -> str:
        """Why the time window can't be used, or an empty text."""
        try:
            usable = parse_window(self.time_window) is not False
        except OverflowError:
            usable = False
        return "" if usable else (
            "The time window must be a whole number of seconds above zero, or empty."
        )

    def choice_problem(self) -> str:
        """Why the step with artifacts and rules is not complete, or an empty text."""
        if not self.types:
            return "Select at least one artifact type."
        if self.case and not self.selection.chosen(self.case.artifacts).total_count:
            return "None of the selected artifact types was found in this source."
        return self.window_problem()

    def problem_before(self, step: str) -> str:
        """Why a step can't be opened yet, or an empty text."""
        if step in ("case", "evidence"):
            return ""
        if step in ("results", "check"):  # They stay open, whatever is chosen for the next run.
            return "" if self.outcome else "Run the analysis first."
        return self.evidence_problem() or (self.choice_problem() if step == "run" else "")

    # -- what is shown ----------------------------------------------------------------------

    def source_text(self) -> str:
        """The evidence source, without its folder if paths are shown relative to the case."""
        if self.case is None:
            return ""
        source = self.case.source
        # The root of a drive has no name.
        return (self.relative_paths and source.name) or str(source)

    def shown(self, text: str) -> str:
        """A text about the results or from the log, as the examiner wants to see paths."""
        # A drive has no folder to hide. Without its name, other text would change too: paths in
        # the evidence often start with the same letter.
        if self.case is None or not self.relative_paths or not self.case.source.name:
            return text
        return self._without_folder(self.case.display.scrub(text))

    def choices(self) -> list[Choice]:
        """All artifact types and rules."""
        found = self.case and self.case.artifacts
        types = [
            Choice(
                "Artifact types", kind, name,
                str(len(getattr(found, field))) if found else "", "",
            )
            for kind, (field, name) in ARTIFACT_TYPES.items()
        ]
        return types + [
            Choice(
                f"Rules: {rule.category.replace('_', ' ')}", name, name, "",
                RULE_DESCRIPTIONS[name],
            )
            for name, rule in RULE_REGISTRY.items()
        ]

    def evidence_notices(self) -> list[Notice]:
        """What was found in the source, and what could not be read."""
        if self.case is None:
            return [Notice("quiet", "Evidence is only read, never changed.")]
        found = self.case.artifacts
        counts = ", ".join(
            f"{name}: {len(getattr(found, field))}" for field, name in ARTIFACT_TYPES.values()
        )
        notices = [Notice(
            "ok" if found.total_count else "problem",
            f"{_ORIGINS.get(found.origin, found.origin)} with {found.total_count:,} "
            f"supported file(s). {counts}",
        )]
        if found.unclassified_count:
            notices.append(Notice(
                "quiet", f"{found.unclassified_count:,} other file(s) are not supported."
            ))
        show: Callable[[str], str] = self.case.display.unread if self.relative_paths else str
        for path, reason in found.unread[:_SHOWN_PATHS]:
            if self.relative_paths:
                reason = self.shown(reason)
            notices.append(Notice("problem", f"Could not be read: {show(path)}: {reason}"))
        if len(found.unread) > _SHOWN_PATHS:
            notices.append(Notice(
                "problem",
                f"{len(found.unread) - _SHOWN_PATHS:,} more could not be read. "
                "A saved report lists all of them.",
            ))
        return notices

    def review(self) -> list[tuple[str, str]]:
        """The choices, as names and values."""
        found = self.case.artifacts if self.case else None
        types = ", ".join(
            f"{name} ({len(getattr(found, field)) if found else 0})"
            for kind, (field, name) in ARTIFACT_TYPES.items() if kind in self.types
        )
        seconds = self.time_window.strip()
        folder = self.output_folder
        return [
            ("Case", ", ".join(
                f"{name}: {value.strip()}" for name, value in self.case_data.items()
                if value.strip() and name != "Notes"
            ) or "No case data"),
            ("Evidence", self.source_text()),
            ("Artifact types", types or "None"),
            ("Rules", f"{len(self.rules)} of {len(RULE_REGISTRY)}"),
            ("Time window", f"{seconds} seconds" if seconds else "None"),
            ("Report", str(folder) if folder else "None"),
        ]

    def review_notices(self) -> list[Notice]:
        """What should be known before the run."""
        problem = self.problem_before("run")
        notices = [Notice("problem", problem)] if problem else []
        if self.case:
            found = self.case.artifacts
            left_out = [
                f"{ARTIFACT_TYPES[kind][1]} ({len(paths)})"
                for kind, paths in self.selection.files_left_out(found).items() if paths
            ]
            if left_out:
                notices.append(Notice(
                    "check", f"Found, but will not be read: {', '.join(left_out)}."
                ))
            if found.unread:
                notices.append(Notice(
                    "problem", f"{len(found.unread):,} path(s) could not be read."
                ))
        if not self.rules:
            notices.append(Notice("check", "No rule is selected, so there will be no findings."))
        elif len(self.rules) < len(RULE_REGISTRY):
            notices.append(Notice(
                "check", f"{len(RULE_REGISTRY) - len(self.rules)} rule(s) will not run."
            ))
        if not self.time_window.strip():
            notices.append(Notice(
                "quiet", "No time window: program execution is not compared between sources."
            ))
        if self.output_folder is None:
            notices.append(Notice("check", "No folder was chosen, so no report is saved."))
        return notices

    def outcome_notice(self) -> Notice:
        """How the last run ended. An incomplete run is never called finished alone."""
        if self.outcome is None:
            return Notice("quiet", "")
        results, report, problem = self.outcome
        text = f"{len(results.findings):,} finding(s). Findings are leads for review."
        if report:
            text += f" Report: {report}"
        if problem:
            text += f" The report was not saved: {self._without_folder(problem)}"
        if not results.coverage.complete:
            return Notice(
                "problem",
                f"Analysis finished, but not everything could be read, or a rule failed. {text}",
            )
        return Notice("problem" if problem else "ok", f"Analysis finished. {text}")

    # -- what is done -----------------------------------------------------------------------

    def prepare_run(self) -> Callable[[], Outcome]:
        """Return the analysis with the present choices, to be called on another thread.

        Later changes of the choices don't affect it.

        Raises:
            SessionError: If something is missing.
        """
        problem = self.problem_before("run")
        if problem:
            raise SessionError(problem)
        selection, folder = self.selection, self.output_folder
        window = parse_window(self.time_window)
        time_window = window if isinstance(window, timedelta) else None
        case_data = self._stripped_case_data()

        def run() -> Outcome:
            results = self.session.analyze(selection, time_window)
            if folder is None:
                return Outcome(results, None, "")
            now = datetime.now(timezone.utc)
            # An analysis takes long. Meanwhile, something else can have made the folder.
            target = _unused(folder) / f"corrobora_report_{now:%Y%m%dT%H%M%SZ}.html"
            try:
                self.session.save_report(results, target, case_data)
            except (SessionError, OSError) as error:  # The results must not be lost with it.
                return Outcome(results, None, str(error))
            return Outcome(results, target, "")

        return run

    def forget_run(self) -> None:
        """Forget the last outcome: it belongs to another source or to other choices."""
        self.outcome = None
        self.checks.forget()

    def finish_run(self, outcome: Outcome) -> None:
        """Keep the outcome, and take a new folder name for the next run."""
        self.outcome = outcome
        self.checks.start(outcome.results)
        parent = self.output_parent.strip()
        # A short run ends within the second that is in the name of its folder.
        self.output_name = _unused(Path(parent) / new_folder_name()).name

    def prepare_export(self, target: str | Path) -> Callable[[], Path]:
        """Return the saving of another report, to be called on another thread.

        Raises:
            SessionError: If there are no results, or the file is not called ``.html``.
        """
        if self.outcome is None:
            raise SessionError("Run the analysis first.")
        path, results = Path(target), self.outcome.results
        if path.suffix.lower() not in (".html", ".htm"):  # It is opened by its name later.
            raise SessionError("The name of the report must end with .html.")
        case_data = self._stripped_case_data()

        def save() -> Path:
            self.session.save_report(results, path, case_data)
            return path

        return save

    def finish_export(self, report: Path) -> None:
        """From now on, this is the report that is opened."""
        if self.outcome:
            self.outcome = self.outcome._replace(report=report, report_problem="")

    def save_log(self, path: str | Path, lines: Iterable[LogLine]) -> None:
        """Save the log as a new file, with full paths.

        Raises:
            SessionError: If the file is in the evidence or already exists.
            OSError: If it can't be written.
        """
        self._check_new_file(path)
        with open_output(path, replace=False) as handle:
            handle.writelines(
                f"{line.time} [{line.kind.upper()}] {line.message}\n" for line in lines
            )

    def save_sample(self, path: str | Path) -> None:
        """Save an invented ``$MFT`` to try the program with.

        Raises:
            SessionError: If the file is in the evidence or already exists.
            OSError: If it can't be written.
        """
        self._check_new_file(path)
        handle = open(path, "xb")  # pylint: disable=consider-using-with
        try:
            with handle:
                handle.write(generate_sample_mft_bytes())
        except OSError:  # A full disk can also be noticed by the closing.
            Path(path).unlink(missing_ok=True)  # It was made just now, and is incomplete.
            raise

    def _check_new_file(self, path: str | Path) -> None:
        problem = self.session.output_problem(path)
        if problem:
            raise SessionError(problem)

    def _stripped_case_data(self) -> dict[str, str]:
        return {name: value.strip() for name, value in self.case_data.items()}

    def load_profile(self, path: str | Path) -> None:
        """Take over a saved selection, also one of an earlier version.

        Raises:
            OSError: If the file can't be read.
            ValueError: If it is not a profile. Then nothing is changed.
        """
        selection = read_profile(path)
        self.types, self.rules = set(selection.artifact_types), set(selection.rule_names)

    def save_profile(self, path: str | Path) -> None:
        """Save the selection as a new file.

        Raises:
            SessionError: If the file is in the evidence or already exists, or if nothing is
                selected: such a profile can't be loaded.
            OutputFileError: If it can't be written.
        """
        if not self.types or not self.rules:
            raise SessionError("A profile needs at least one artifact type and one rule.")
        self._check_new_file(path)
        with open_output(path, replace=False) as handle:
            handle.write(json.dumps(self.selection.profile(), indent=2))


def new_folder_name() -> str:
    """A name for the report folder of the next run."""
    return f"Corrobora_Output_{datetime.now():%Y-%m-%d_%H%M%S}"


def _unused(folder: Path) -> Path:
    """The folder, or the first of ``name_2``, ``name_3`` and so on that does not exist."""
    number, unused = 1, folder
    while os.path.exists(unused):
        number += 1
        unused = folder.with_name(f"{folder.name}_{number}")
    return unused
