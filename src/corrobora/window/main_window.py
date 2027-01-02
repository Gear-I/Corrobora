"""The main window: steps, a page, and a bar that says what is missing.

``corrobora-gui`` opens it.
"""

from __future__ import annotations

import sys
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any

from ..parsers.case_ingest import InvalidCasePathError
from ..rules.base import CorrelationFinding
from .check_page import CheckPage
from .job import Job
from .layout import Scrolled, StepBar, after_theme, wrapped
from .log_lines import LogLines
from .new_file import SAMPLE, ask_for_new_file
from .opening import open_with_system
from .pages import CasePage, ChoicePage, EvidencePage, Page, RunPage
from .pictures import emblem, set_icon
from .result_pages import LogPage, ResultsPage, StatusPage
from .session import LoadedCase, Session, SessionError
from .settings_box import MODE_NAMES, SettingsBox
from .speech import Speech
from .theme import TEXT_SIZES, WORK, Theme
from .workflow import STEPS, Outcome, Workflow

_TITLE = "Corrobora"
_NEXT = {
    "case": "Next: evidence", "evidence": "Next: artifacts and rules", "choice": "Next: review",
    "run": "Run analysis", "results": "Next: manual check", "log": "Close log",
    "status": "Close",
}
_HINTS = {
    "case": "Case data is optional.", "evidence": "", "choice": "", "run": "Ready to run.",
    "results": "Findings are leads for review.", "log": "", "status": "",
    "check": "A check counts for one value. It changes no finding.",
}
_ASIDE = ("log", "status")  # can be opened from every step, and lead back to it
_ORDER = [key for key, _ in STEPS]
_POLL = 50  # milliseconds
_FOLLOW_SYSTEM = 2000
_NEW_LINES = 500


class MainWindow:  # pylint: disable=too-many-instance-attributes
    """The window for one :class:`~.session.Session`."""

    def __init__(
        self, root: tk.Tk, session: Session, mode: str = "system", log: LogLines | None = None
    ) -> None:
        # With Python's 5 ms, the window would stutter while the analysis calculates.
        # This is how often threads take turns. It doesn't change what they calculate.
        sys.setswitchinterval(0.0005)
        self.root = root
        self.theme = Theme(root, mode)
        self.mode = tk.StringVar(root, mode)
        self.settings: SettingsBox | None = None
        self.settings_note = lambda: "These settings end when Corrobora is closed."
        self.speech = Speech(root)
        self.workflow = Workflow(session)
        self.step = "case"
        self.working = ""  # what the program does at the moment
        self.closing = False
        self.log = log or LogLines()
        self._before_log = "case"  # where closing the log or the status leads
        self._analyzing = False
        self._ended = False
        self._job: Job | None = None
        self._visited: set[str] = set()
        root.title(_TITLE)
        set_icon(root)
        self._size()
        self._build_head()
        self._build_bar()
        self.steps = StepBar(root, self.theme, STEPS, self.go)
        self.steps.frame.pack(fill="x", padx=self.theme.px(14), pady=self.theme.px(8))
        self.scrolled = Scrolled(root, self.theme)
        self.scrolled.frame.pack(fill="both", expand=True, padx=self.theme.px(14))
        kinds: dict[str, type[Page]] = {
            "case": CasePage, "evidence": EvidencePage, "choice": ChoicePage, "run": RunPage,
            "results": ResultsPage, "check": CheckPage, "status": StatusPage,
        }
        self.pages = {key: kind(self.scrolled.canvas, self) for key, kind in kinds.items()}
        self.pages["log"] = LogPage(self.scrolled.canvas, self, self.log)
        self.pages["run"].first = self.next
        self._build_menus()
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(_FOLLOW_SYSTEM, self._follow_system)
        root.after(_NEW_LINES, self._follow_log)
        self._show("case")
        # Windows looks for a font with these signs at their first use, which takes up to half
        # a second. Better now than when a page is opened.
        for name in ("text", "strong"):
            self.theme.fonts[name].measure("✕▲✓○☑☐◪…“”")

    # -- the frame --------------------------------------------------------------------------

    def _size(self) -> None:
        px, root = self.theme.px, self.root
        # Room for the title bar and the taskbar, so that the lower bar is on screen.
        width = min(px(1100), root.winfo_screenwidth() - px(20))
        height = min(px(780), root.winfo_screenheight() - px(115))
        root.geometry(f"{width}x{height}")

        def smallest() -> None:
            # With large text, the bars need more room, and the page must keep some.
            part = (100 + self.theme.text_size) / 200
            root.minsize(min(px(640 * part), width), min(px(420 * part), height))

        after_theme(root, self.theme, smallest)
        smallest()

    def _build_head(self) -> None:
        px, root = self.theme.px, self.root
        self.head = ttk.Frame(root)
        place = ttk.Frame(root)  # keeps the place of the head while it is hidden
        place.pack(fill="x")
        band = ttk.Frame(self.head, style="Head.TFrame", padding=(px(14), px(8)))
        band.pack(fill="x")
        self._emblem = emblem(self.theme)
        if self._emblem:
            ttk.Label(band, image=self._emblem, style="Head.TLabel").pack(
                side="left", padx=(0, px(12))
            )
        words = ttk.Frame(band, style="Head.TFrame")
        words.pack(side="left")
        for text, style in (
            (_TITLE, "Title.Head.TLabel"), ("Digital forensics framework", "Head.TLabel")
        ):
            ttk.Label(words, text=text, style=style).pack(anchor="w")
        self.other_look = ttk.Button(band, command=self._change_look)
        to_settings = ttk.Button(band, text="Settings", command=self.open_settings)
        to_settings.pack(side="right")
        self.other_look.pack(side="right", padx=px(8))
        ttk.Frame(self.head, style="Gold.TFrame", height=px(3)).pack(fill="x")

        def refresh() -> None:
            self.other_look.configure(text="Light" if self.theme.dark else "Dark")
            # A contrast theme of Windows always wins.
            self.other_look.state(["disabled" if self.theme.contrast else "!disabled"])
            # In a low window or with large text, the page needs the room more.
            if root.winfo_height() >= px(2.8 * (100 + self.theme.text_size)):
                self.head.pack(fill="x", before=place)
            else:
                self.head.pack_forget()

        root.bind(
            "<Configure>", lambda event: refresh() if event.widget is root else None, add="+"
        )
        after_theme(root, self.theme, refresh)
        refresh()

    def open_settings(self) -> None:
        """Opens the small window for colours and text size."""
        self.settings = self.settings or SettingsBox(
            self.theme, self.mode, self.settings_note
        )
        self.settings.open()

    def _change_look(self) -> None:
        self.mode.set("light" if self.theme.dark else "dark")
        self.theme.apply(self.mode.get())

    def _build_bar(self) -> None:
        px = self.theme.px
        strip = ttk.Frame(self.root, style="Bar.TFrame", padding=(px(14), px(8)))
        strip.pack(side="bottom", fill="x")
        strip.columnconfigure(0, weight=1)
        self.hint = wrapped(strip, "", "Bar.TLabel")
        self.hint.grid(row=0, column=0, sticky="ew", padx=(0, px(12)))
        self.progress = ttk.Progressbar(strip, mode="indeterminate")
        self.to_log = ttk.Button(strip, text="Log", command=lambda: self.go("log"))
        self.to_log.grid(row=0, column=1, rowspan=2, padx=(0, px(8)))
        self.back = ttk.Button(strip, text="Back", command=lambda: self._move(-1))
        self.back.grid(row=0, column=2, rowspan=2, padx=(0, px(8)))
        self.next = ttk.Button(strip, style="Accent.TButton", command=self._next)
        self.next.grid(row=0, column=3, rowspan=2)

    def _build_menus(self) -> None:
        menus = self.theme.menu(self.root)
        file, view, colours = (self.theme.menu(menus) for _ in range(3))
        evidence, choice = self.pages["evidence"], self.pages["choice"]
        assert isinstance(evidence, EvidencePage) and isinstance(choice, ChoicePage)
        self._entry(file, "Evidence folder…", "Ctrl+O", self._on("evidence", evidence.pick_folder))
        self._entry(file, "ZIP file…", "", self._on("evidence", evidence.pick_zip))
        self._entry(file, "Disk image…", "", self._on("evidence", evidence.pick_image))
        file.add_separator()
        self._entry(file, "Load profile…", "", self._on("choice", choice.load_profile))
        self._entry(file, "Save profile…", "", self._on("choice", choice.save_profile))
        file.add_separator()
        self._entry(file, "Create a sample $MFT…", "", self.pick_sample)
        file.add_separator()
        self._entry(file, "Quit", "Ctrl+Q", self.close)
        for number, (key, title) in enumerate(STEPS, 1):
            self._entry(
                view, title, f"Ctrl+{number}", lambda key=key: self.go(key),
                f"<Control-Key-{number}>",
            )
        self._entry(view, "Log", "Ctrl+L", lambda: self.go("log"))
        view.add_separator()
        self._entry(view, "Run analysis", "F5", self._run_key, "<F5>")
        self._entry(
            view, "Larger text", "Ctrl+Plus", lambda: self._size_text(1), "<Control-plus>"
        )
        self._entry(
            view, "Smaller text", "Ctrl+Minus", lambda: self._size_text(-1), "<Control-minus>"
        )
        for keys, step in (
            ("<Control-equal>", 1), ("<Control-KP_Add>", 1), ("<Control-KP_Subtract>", -1)
        ):
            self.root.bind(keys, lambda _, step=step: self._size_text(step))
        for mode, label in MODE_NAMES.items():
            colours.add_radiobutton(
                label=label, value=mode, variable=self.mode,
                command=lambda: self.theme.apply(self.mode.get()),
            )
        view.add_cascade(label="Colours", menu=colours)
        self._entry(view, "Settings…", "Ctrl+Comma", self.open_settings, "<Control-comma>")
        menus.add_cascade(label="File", menu=file, underline=0)
        menus.add_cascade(label="View", menu=view, underline=0)
        about = self.theme.menu(menus)
        self._entry(about, "What is validated?", "", lambda: self.go("status"))
        menus.add_cascade(label="Help", menu=about, underline=0)
        self.root.configure(menu=menus)

    def _entry(
        self, menu: tk.Menu, text: str, keys: str, command: Callable[[], Any], event: str = ""
    ) -> None:  # pylint: disable=too-many-arguments,too-many-positional-arguments
        menu.add_command(label=text, accelerator=keys, command=command)
        if keys:
            event = event or f"<Control-{keys[-1].lower()}>"
            self.root.bind(event, lambda _: (command(), "break")[1])

    def _on(self, step: str, action: Callable[[], None]) -> Callable[[], None]:
        """Opens a page, and then does something there."""
        def run() -> None:
            if not self.working and self.go(step):
                action()
        return run

    def _size_text(self, step: int) -> str:
        place = TEXT_SIZES.index(self.theme.text_size) + step
        self.theme.set_text_size(TEXT_SIZES[max(0, min(place, len(TEXT_SIZES) - 1))])
        return "break"

    def _follow_system(self) -> None:
        self.theme.follow_system()
        self.root.after(_FOLLOW_SYSTEM, self._follow_system)

    # -- moving through the steps -----------------------------------------------------------

    def go(self, step: str) -> bool:
        """Opens a step, if nothing before it is missing. Returns whether it is open."""
        if step == self.step:
            return True
        if not self._usable(step):
            self._say(self.working or self.workflow.problem_before(step), problem=True)
            return False
        self._visited.add(self.step)
        if step in _ASIDE and self.step not in _ASIDE:
            self._before_log = self.step
        if step == "check" and not (self.step in _ASIDE and self._before_log == "check"):
            self._take_selected()
        self._show(step)
        self.pages[step].first.focus_set()
        return True

    def _usable(self, step: str) -> bool:
        if step in _ASIDE:
            return True
        if self.working:  # Only back to where the work was started.
            return self.step in _ASIDE and step == self._before_log
        return not self.workflow.problem_before(step)

    def _show(self, step: str) -> None:
        self.step = step
        self.pages[step].refresh()
        self.scrolled.show(self.pages[step].frame)
        self.refresh_bar()

    def _move(self, by: int) -> None:
        self.go(_ORDER[max(0, _ORDER.index(self.step) + by)])

    def _next(self) -> None:
        if self.step == "run":
            self.run()
        elif self.step in _ASIDE:
            if not self.go(self._before_log):  # Something before it is missing now.
                self.go("evidence")
        else:
            self._move(1)

    def refresh_bar(self) -> None:
        """Shows which steps are open, and what is missing for the next one."""
        for key, words in self.steps.show(self.step, self._usable).items():
            self.speech.name(self.steps.buttons[key], words)
        problem = {
            "case": "", "evidence": self.workflow.evidence_problem(),
            "choice": self.workflow.choice_problem(),
            "run": self.workflow.problem_before("run"), "results": "", "check": "", "log": "",
            "status": "",
        }[self.step]
        aside = self.step in _ASIDE
        if self.step in _NEXT:
            self.next.configure(text=_NEXT[self.step])
            self.next.grid()
        else:
            self.next.grid_remove()
        waits = bool(self.working) and not aside
        self.next.state(["disabled" if problem or waits else "!disabled"])
        no_way = aside or self.step == _ORDER[0]
        self.back.state(["disabled" if no_way or waits else "!disabled"])
        self.to_log.state(["disabled" if self.step == "log" else "!disabled"])
        if self.working:
            self._say(self.working)
        elif self.step == "results" and self.workflow.outcome_notice().kind == "problem":
            self._say("Something is missing or failed. See the top of this page.", True)
        else:
            # On a page that was just opened, nothing was done wrong yet.
            self._say(problem or _HINTS[self.step], bool(problem) and self.step in self._visited)

    def _say(self, text: str, problem: bool = False) -> None:
        if text and text != self.hint.cget("text"):
            self.speech.announce(text)
        self.hint.configure(text=text, style="Problem.Bar.TLabel" if problem else "Bar.TLabel")

    # -- files ------------------------------------------------------------------------------

    def open_report(self) -> None:
        """Opens the last report in the browser."""
        self._open(0)

    def open_folder(self) -> None:
        """Opens the folder of the last report."""
        self._open(1)

    def _open(self, upwards: int) -> None:
        report = self.workflow.outcome and self.workflow.outcome.report
        if not report:
            return
        try:
            open_with_system(report.parent if upwards else report)
        except OSError as error:
            self.problem("It could not be opened", str(error))

    def save_log(self, target: str) -> None:
        """Saves the whole log."""
        try:
            self.workflow.save_log(target, self.log.lines[:])
        except (SessionError, OSError) as error:
            self.problem("The log was not saved", str(error))
        else:
            self.saved("log", target)

    def saved(self, what: str, path: str) -> None:
        """Says where a new file is."""
        self._say(f"The {what} was saved: {path}")

    def pick_sample(self) -> None:
        """Asks where to save a small invented $MFT, to try the program without evidence."""
        target = ask_for_new_file(self.root, "Folder for the sample $MFT", SAMPLE)
        if not target:
            return
        try:
            self.workflow.save_sample(target)
        except (SessionError, OSError) as error:
            self.problem("The sample was not saved", str(error))
            return
        messagebox.showinfo(
            "The sample was saved",
            f"{target}\n\n"
            "It is an invented $MFT with one ordinary file, one folder, and one file with "
            "changed times. To try it, choose the folder it is in as the evidence source.",
            parent=self.root,
        )

    def _follow_log(self, again: bool = True) -> None:
        number = self.log.warnings
        self.to_log.configure(text=f"Log ({number:,} warnings)" if number else "Log")
        if self.step == "log":
            self.pages["log"].refresh()
        if again:
            self.root.after(_NEW_LINES, self._follow_log)

    def problem(self, title: str, text: str) -> None:
        """Shows a problem, and waits until it was read."""
        messagebox.showerror(title, text, parent=self.root)

    def ask(self, title: str, text: str) -> bool:
        """Asks before something is lost. Without a clear yes, nothing is."""
        return messagebox.askokcancel(
            title, text, icon="warning", default="cancel", parent=self.root
        )

    def check(self, finding: CorrelationFinding) -> None:
        """Opens the page for manual checks with a finding."""
        if not self.working and self._checking().choose(finding):
            self.go("check")

    def _take_selected(self) -> None:
        """The finding that is selected in the results, unless another check has begun."""
        results = self.pages["results"]
        assert isinstance(results, ResultsPage)
        finding = results.finding()
        if finding and not self._checking().unsaved():
            self._checking().choose(finding)

    def _checking(self) -> CheckPage:
        page = self.pages["check"]
        assert isinstance(page, CheckPage)
        return page

    # -- work that takes long ---------------------------------------------------------------

    def load(self, source: Path) -> None:
        """Searches a source for artifacts. If that fails, the one before stays."""
        if self.working or not self._checking().may_leave():
            return
        self._checking().stop_reading()
        session, earlier = self.workflow.session, self.workflow.case
        readers = self._readers()

        def loaded(_case: Any) -> None:
            self.workflow.forget_run()
            for step in ("results", "check"):
                self.pages[step].refresh()
            if self.step in _ASIDE and self.workflow.problem_before(self._before_log):
                self._before_log = "evidence"
            self._tell_left(earlier)

        self._begin(
            "Searching the source for artifacts…", 
            lambda: session.load(source, lambda: [job.wait() for job in readers]), loaded,
            "The source was not loaded",
        )

    def run(self) -> None:
        """Starts the analysis, if nothing is missing."""
        if self.working or self.step != "run":
            return
        try:
            analysis = self.workflow.prepare_run()
        except SessionError as error:
            self._say(str(error), problem=True)
            return
        if not self._checking().may_leave():
            return
        self.workflow.forget_run()
        for step in ("run", "results", "check"):
            self.pages[step].refresh()
        self._analyzing = True
        self._begin(
            "The analysis is running…", analysis, self._analyzed, "The analysis failed",
        )

    def _analyzed(self, outcome: Outcome) -> None:
        self.workflow.finish_run(outcome)
        if self.closing:
            return
        if self.step in _ASIDE:
            self._before_log = "results"
        elif self.step == "run":
            self._show("results")
            self.pages["results"].first.focus_set()

    def export(self, target: str) -> None:
        """Saves another copy of the report."""
        if self.working:
            return
        try:
            save = self.workflow.prepare_export(target)
        except SessionError as error:
            self.problem("The report was not saved", str(error))
            return
        self._begin(
            "The report is being saved…", save, self._exported, "The report was not saved",
        )

    def _exported(self, report: Path) -> None:
        self.workflow.finish_export(report)
        if not self.closing:
            self.root.after_idle(self.saved, "report", str(report))

    def _run_key(self) -> None:
        if self.step == "run":
            self.run()
        elif not self.working:  # Nowhere else is shown what would happen.
            self._say("F5 starts the analysis on the page “Review and run”.", problem=True)

    def _begin(
        self, text: str, work: Callable[[], Any], done: Callable[[Any], None], failed: str
    ) -> None:
        self.working = text
        self.progress.grid(row=1, column=0, sticky="ew", padx=(0, self.theme.px(12)))
        self.progress.start(15)
        for page in self.pages.values():
            page.lock(True)
        self.refresh_bar()
        self.root.event_generate(WORK)
        self._job = Job(work)
        self.root.after(_POLL, self._poll, done, failed)

    def _poll(self, done: Callable[[Any], None], failed: str) -> None:
        job = self._job
        assert job is not None
        if not job.ended:
            self.root.after(_POLL, self._poll, done, failed)
            return
        self._job, self.working = None, ""
        self.root.event_generate(WORK)
        analyzed, self._analyzing = self._analyzing, False
        if job.error is None:
            done(job.result)
        if self.closing:
            self._last_words(job, failed, analyzed)
            self.close()
            return
        self.progress.stop()
        self.progress.grid_remove()
        for page in self.pages.values():
            page.lock(False)
        if analyzed and job.error is None:
            self._follow_log(again=False)
        self.pages[self.step].refresh()
        self.refresh_bar()
        if job.error is not None:
            self._say(failed + ".", problem=True)
            self.problem(failed, _reason(job.error))
        elif analyzed:
            notice = self.workflow.outcome_notice()
            if self.step == "results":  # There, it stands at the top.
                self.speech.announce(notice.text)
            else:
                self._say(notice.text, notice.kind == "problem")

    def _last_words(self, job: Job, failed: str, analyzed: bool) -> None:
        """What went wrong in the work that the closing window waited for."""
        if job.error is not None:
            self.problem(failed, _reason(job.error))
        elif analyzed:
            notice = self.workflow.outcome_notice()
            if notice.kind == "problem":
                self.problem("The analysis has problems", notice.text)

    def close(self) -> None:
        """Closes the window, after the present work.

        Extracted files can't be deleted while they are read. Closing a second time does not
        wait, and then they can stay in the folder for temporary files.
        """
        if not self.closing and not self._checking().may_leave():
            return
        if self._job and not self.closing:
            self._closes_later()
            self.refresh_bar()
            return
        if not self._job:
            self._checking().stop_reading()
            readers = self._readers()
            if readers:
                self._closes_later()
                self._begin(
                    self.working, lambda: [job.wait() for job in readers], lambda _: None,
                    "A file could not be closed",
                )
                return
        self.end()
        self.root.destroy()

    def _closes_later(self) -> None:
        self.closing = True
        self.working = (
            "The window closes when this has ended, and deletes extracted files. Close it "
            "again to stop now; then extracted files can stay in your temporary folder."
        )
        self.root.title(f"{_TITLE} (closing)")

    def _readers(self) -> list[Job]:
        """What still reads files that were extracted, and have to be deleted."""
        case = self.workflow.case
        return self._checking().bytes.still_reading() if case and case.folders else []

    def end(self) -> None:
        """Deletes extracted files, if nothing reads them any more."""
        if self._job or self._ended:
            return
        self._ended = True
        self._checking().stop_reading()
        case = self.workflow.case
        self.workflow.session.close()
        self._tell_left(case)

    def _tell_left(self, case: LoadedCase | None) -> None:
        """Extracted files are copies of evidence, so it must be known if some are left."""
        left = [str(folder) for folder in (case.folders if case else ()) if folder.exists()]
        if left:
            self.problem(
                "Extracted files could not be deleted",
                "These folders still hold copies of evidence. Delete them yourself:\n"
                + "\n".join(left),
            )


def _reason(error: BaseException) -> str:
    """The text for the examiner. An unexpected error is named."""
    known = isinstance(error, (SessionError, InvalidCasePathError, OSError))
    return str(error) if known else f"{type(error).__name__}: {error}"
