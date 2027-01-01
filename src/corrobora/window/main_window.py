"""The coming main window: steps, a page, and a bar that says what is missing.

It ends with the analysis and its saved report. It does not show findings yet, so no command
starts it.
"""

from __future__ import annotations

import sys
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Any

from ..parsers.case_ingest import InvalidCasePathError
from .job import Job
from .layout import Scrolled, StepBar, wrapped
from .pages import CasePage, ChoicePage, EvidencePage, Page, RunPage
from .session import LoadedCase, Session, SessionError
from .speech import Speech
from .theme import MODES, TEXT_SIZES, Theme
from .workflow import STEPS, Workflow

_TITLE = "Corrobora"
_NEXT = {
    "case": "Next: evidence", "evidence": "Next: artifacts and rules", "choice": "Next: review",
    "run": "Run analysis",
}
_HINTS = {
    "case": "Case data is optional.", "evidence": "", "choice": "", "run": "Ready to run.",
}
_ORDER = [key for key, _ in STEPS]
_POLL = 50  # milliseconds
_FOLLOW_SYSTEM = 2000


class MainWindow:  # pylint: disable=too-many-instance-attributes
    """The window for one :class:`~.session.Session`."""

    def __init__(self, root: tk.Tk, session: Session, mode: str = "system") -> None:
        # With Python's 5 ms, the window would stutter while the analysis calculates.
        # This is how often threads take turns. It doesn't change what they calculate.
        sys.setswitchinterval(0.0005)
        self.root = root
        self.theme = Theme(root, mode)
        self.speech = Speech(root)
        self.workflow = Workflow(session)
        self.step = "case"
        self.working = ""  # what the program does at the moment
        self.closing = False
        self._job: Job | None = None
        self._visited: set[str] = set()
        root.title(_TITLE)
        self._size()
        self._build_bar()
        self.steps = StepBar(root, self.theme, STEPS, self.go)
        self.steps.frame.pack(fill="x", padx=self.theme.px(14), pady=self.theme.px(8))
        self.scrolled = Scrolled(root, self.theme)
        self.scrolled.frame.pack(fill="both", expand=True, padx=self.theme.px(14))
        kinds: dict[str, type[Page]] = {
            "case": CasePage, "evidence": EvidencePage, "choice": ChoicePage, "run": RunPage,
        }
        self.pages = {key: kind(self.scrolled.canvas, self) for key, kind in kinds.items()}
        self.pages["run"].first = self.next
        self._build_menus()
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(_FOLLOW_SYSTEM, self._follow_system)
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
        root.minsize(min(px(640), width), min(px(420), height))

    def _build_bar(self) -> None:
        px = self.theme.px
        strip = ttk.Frame(self.root, style="Bar.TFrame", padding=(px(14), px(8)))
        strip.pack(side="bottom", fill="x")
        strip.columnconfigure(0, weight=1)
        self.hint = wrapped(strip, "", "Bar.TLabel")
        self.hint.grid(row=0, column=0, sticky="ew", padx=(0, px(12)))
        self.progress = ttk.Progressbar(strip, mode="indeterminate")
        self.back = ttk.Button(strip, text="Back", command=lambda: self._move(-1))
        self.back.grid(row=0, column=1, rowspan=2, padx=(0, px(8)))
        self.next = ttk.Button(strip, style="Accent.TButton", command=self._next)
        self.next.grid(row=0, column=2, rowspan=2)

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
        self._entry(file, "Quit", "Ctrl+Q", self.close)
        for number, (key, title) in enumerate(STEPS, 1):
            self._entry(
                view, title, f"Ctrl+{number}", lambda key=key: self.go(key),
                f"<Control-Key-{number}>",
            )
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
        self.mode = tk.StringVar(self.root, self.theme.mode)
        for mode, label in zip(MODES, ("As in Windows", "Light", "Dark")):
            colours.add_radiobutton(
                label=label, value=mode, variable=self.mode,
                command=lambda: self.theme.apply(self.mode.get()),
            )
        view.add_cascade(label="Colours", menu=colours)
        menus.add_cascade(label="File", menu=file, underline=0)
        menus.add_cascade(label="View", menu=view, underline=0)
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
        self._show(step)
        self.pages[step].first.focus_set()
        return True

    def _usable(self, step: str) -> bool:
        return not self.working and not self.workflow.problem_before(step)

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
        else:
            self._move(1)

    def refresh_bar(self) -> None:
        """Shows which steps are open, and what is missing for the next one."""
        for key, words in self.steps.show(self.step, self._usable).items():
            self.speech.name(self.steps.buttons[key], words)
        problem = {
            "case": "", "evidence": self.workflow.evidence_problem(),
            "choice": self.workflow.choice_problem(),
            "run": self.workflow.problem_before("run"),
        }[self.step]
        self.next.configure(text=_NEXT[self.step])
        self.next.state(["disabled" if problem or self.working else "!disabled"])
        first = self.step == _ORDER[0]
        self.back.state(["disabled" if first or self.working else "!disabled"])
        if self.working:
            self._say(self.working)
        else:
            # On a page that was just opened, nothing was done wrong yet.
            self._say(problem or _HINTS[self.step], bool(problem) and self.step in self._visited)

    def _say(self, text: str, problem: bool = False) -> None:
        if text and text != self.hint.cget("text"):
            self.speech.announce(text)
        self.hint.configure(text=text, style="Problem.Bar.TLabel" if problem else "Bar.TLabel")

    def problem(self, title: str, text: str) -> None:
        """Shows a problem, and waits until it was read."""
        messagebox.showerror(title, text, parent=self.root)

    # -- work that takes long ---------------------------------------------------------------

    def load(self, source: Path) -> None:
        """Searches a source for artifacts. If that fails, the one before stays."""
        if self.working:
            return
        session, earlier = self.workflow.session, self.workflow.case

        def loaded(_case: Any) -> None:
            self.workflow.forget_run()
            self._tell_left(earlier)

        self._begin(
            "Searching the source for artifacts…", lambda: session.load(source), loaded,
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
        self.workflow.forget_run()
        self.pages["run"].refresh()
        self._begin(
            "The analysis is running…", analysis, self.workflow.finish_run,
            "The analysis failed",
        )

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
        self._job = Job(work)
        self.root.after(_POLL, self._poll, done, failed)

    def _poll(self, done: Callable[[Any], None], failed: str) -> None:
        job = self._job
        assert job is not None
        if not job.ended:
            self.root.after(_POLL, self._poll, done, failed)
            return
        self._job, self.working = None, ""
        if job.error is None:
            done(job.result)
        if self.closing:
            self._last_words(job, failed)
            self.close()
            return
        self.progress.stop()
        self.progress.grid_remove()
        for page in self.pages.values():
            page.lock(False)
        self.pages[self.step].refresh()
        self.refresh_bar()
        if job.error is not None:
            self._say(failed + ".", problem=True)
            self.problem(failed, _reason(job.error))
        elif self.step == "run" and self.workflow.outcome:
            notice = self.workflow.outcome_notice()
            self._say(notice.text, notice.kind == "problem")

    def _last_words(self, job: Job, failed: str) -> None:
        """What went wrong in the work that the closing window waited for."""
        if job.error is not None:
            self.problem(failed, _reason(job.error))
        elif self.step == "run":
            notice = self.workflow.outcome_notice()
            if notice.kind == "problem":
                self.problem("The analysis has problems", notice.text)

    def close(self) -> None:
        """Closes the window, after the present work.

        Extracted files can't be deleted while they are read. Closing a second time does not
        wait, and then they can stay in the folder for temporary files.
        """
        if self._job and not self.closing:
            self.closing = True
            self.working = (
                "The window closes when this has ended, and deletes extracted files. Close it "
                "again to stop now; then extracted files can stay in your temporary folder."
            )
            self.root.title(f"{_TITLE} (closing)")
            self.refresh_bar()
            return
        if not self._job:
            case = self.workflow.case
            self.workflow.session.close()
            self._tell_left(case)
        self.root.destroy()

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
    known = isinstance(error, (SessionError, InvalidCasePathError))
    return str(error) if known else f"{type(error).__name__}: {error}"
