"""The pages before an analysis. They show the workflow and pass on what the examiner does."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, ttk
from typing import Protocol

from ..rules.base import CorrelationFinding
from .check_list import CheckList
from .layout import Facts, Notices, Row, after_theme, wrapped
from .pictures import logo
from .session import SessionError
from .speech import Speech
from .theme import Theme
from .workflow import CASE_FIELDS, Workflow

_PROFILES = [("Profiles", "*.json"), ("All files", "*.*")]
_IMAGES = "*.E01 *.Ex01 *.vhd *.vhdx *.vmdk *.raw *.img *.dd"


class Window(Protocol):
    """What a page needs from the window."""

    theme: Theme
    speech: Speech
    workflow: Workflow

    def refresh_bar(self) -> None:
        """Shows again what is missing."""

    def go(self, step: str) -> bool:
        """Opens a step, if nothing before it is missing. Returns whether it is open."""

    def load(self, source: Path) -> None:
        """Searches a source for artifacts."""

    def export(self, target: str) -> None:
        """Saves another copy of the report."""

    def save_log(self, target: str) -> None:
        """Saves the whole log."""

    def open_report(self) -> None:
        """Opens the last report."""

    def open_folder(self) -> None:
        """Opens the folder of the last report."""

    def problem(self, title: str, text: str) -> None:
        """Shows a problem, and waits until it was read."""

    def ask(self, title: str, text: str) -> bool:
        """Asks before something is lost. Without a clear yes, nothing is."""

    def check(self, finding: CorrelationFinding) -> None:
        """Opens the page for manual checks with a finding."""


class Page:
    """One step. ``first`` gets the focus when the page opens."""

    first: tk.Widget

    def __init__(self, parent: tk.Misc, window: Window) -> None:
        self.frame = ttk.Frame(parent)
        self.window, self.workflow, self.px = window, window.workflow, window.theme.px
        self.controls: list[ttk.Widget] = []

    def refresh(self) -> None:
        """Shows the present state of the workflow."""

    def lock(self, locked: bool) -> None:
        """While the program works, nothing can be changed."""
        for control in self.controls:
            control.state(["disabled" if locked else "!disabled"])

    def _card(self, title: str) -> ttk.Labelframe:
        return ttk.Labelframe(self.frame, text=title, padding=self.px(12))

    def _button(self, parent: tk.Misc, text: str, command: Callable[[], None]) -> ttk.Button:
        button = ttk.Button(parent, text=text, command=command)
        self.controls.append(button)
        return button

    def _field(
        self, parent: tk.Misc, name: str, changed: Callable[[], None], width: int = 20
    ) -> tuple[ttk.Entry, tk.StringVar]:
        """A field with the name that a screen reader says."""
        variable = tk.StringVar(parent)
        field = ttk.Entry(parent, textvariable=variable, width=width)
        variable.trace_add("write", lambda *_: changed())
        self.window.speech.name(field, name)
        self.controls.append(field)
        return field, variable


class CoverBox:  # pylint: disable=too-few-public-methods
    """The choice to cover the values of findings. It is on two pages."""

    def __init__(self, page: Page, parent: tk.Misc) -> None:
        self._page = page
        self._on = tk.BooleanVar(parent)
        self.box = ttk.Checkbutton(
            parent, text="Cover the values of findings", variable=self._on, command=self._changed
        )
        page.controls.append(self.box)

    def refresh(self) -> None:
        """Shows the present choice."""
        self._on.set(self._page.workflow.checks.cover)

    def _changed(self) -> None:
        self._page.workflow.checks.cover = self._on.get()
        self._page.refresh()


class CasePage(Page):
    """Texts for the top of the report."""

    def __init__(self, parent: tk.Misc, window: Window) -> None:
        super().__init__(parent, window)
        card = self._card("Case data (optional)")
        card.grid(row=0, column=0, sticky="nsew")
        self.frame.columnconfigure(0, weight=1)
        self.frame.rowconfigure(0, weight=1)
        self._picture = logo(window.theme)
        # The logo is made for a white background.
        self.logo = tk.Label(
            self.frame, image=self._picture or "", background="white", padx=self.px(8),
            pady=self.px(8),
        )
        self.frame.bind("<Configure>", lambda _: self._place_logo())
        after_theme(self.frame, window.theme, self._place_logo)
        card.columnconfigure(1, weight=1)
        self.fields: dict[str, tk.StringVar] = {}
        for row, name in enumerate(CASE_FIELDS):
            ttk.Label(card, text=name).grid(
                row=row, column=0, sticky="nw", padx=(0, self.px(12)), pady=self.px(6)
            )
            if name == "Notes":
                self.notes = window.theme.text(card, height=6, wrap="word")
                self.notes.grid(row=row, column=1, sticky="nsew", pady=self.px(6))
                self.notes.bind("<<Modified>>", self._notes_changed)
                for keys, way in (
                    ("<Tab>", self.notes.tk_focusNext), ("<Shift-Tab>", self.notes.tk_focusPrev)
                ):
                    self.notes.bind(keys, lambda _, way=way: (way().focus_set(), "break")[1])
                # Tk would insert a line break at Ctrl+O, which is a key of the window here.
                # So the window comes first, and it ends the event.
                own, kind, *rest = self.notes.bindtags()
                self.notes.bindtags((own, *rest, kind))
                window.speech.name(self.notes, name)
                card.rowconfigure(row, weight=1)
                continue
            field, self.fields[name] = self._field(card, name, self._changed)
            field.grid(row=row, column=1, sticky="ew", pady=self.px(6))
            if not row:
                self.first = field
        wrapped(
            card, "These texts appear at the top of the report. They don't change the analysis.",
            "Quiet.TLabel",
        ).grid(row=len(CASE_FIELDS), column=0, columnspan=2, sticky="ew")

    def _place_logo(self) -> None:
        """Beside the fields, if they keep enough room."""
        needed = self.px(7.2 * self.window.theme.text_size)
        if self._picture and self.frame.winfo_width() >= needed:
            self.logo.grid(row=0, column=1, sticky="n", padx=(self.px(14), 0), pady=self.px(8))
        else:
            self.logo.grid_remove()

    def lock(self, locked: bool) -> None:
        super().lock(locked)
        self.notes.configure(state="disabled" if locked else "normal")

    def _changed(self) -> None:
        for name, variable in self.fields.items():
            self.workflow.case_data[name] = variable.get()

    def _notes_changed(self, _event: tk.Event) -> None:
        self.workflow.case_data["Notes"] = self.notes.get("1.0", "end-1c")
        self.notes.edit_modified(False)


class EvidencePage(Page):
    """The source, and where the report is saved."""

    def __init__(self, parent: tk.Misc, window: Window) -> None:
        super().__init__(parent, window)
        card = self._card("Evidence source")
        card.pack(fill="x")
        card.columnconfigure(0, weight=1)
        self.source = tk.StringVar(card)
        shown = ttk.Entry(card, textvariable=self.source, state="readonly")
        shown.grid(row=0, column=0, sticky="ew")
        window.speech.name(shown, "Evidence source")
        row = Row(card, window.theme)
        row.frame.grid(row=1, column=0, sticky="ew", pady=self.px(8))
        self.first = self._button(row.frame, "Folder…", self.pick_folder)
        row.add(self.first)
        row.add(self._button(row.frame, "ZIP file…", self.pick_zip))
        row.add(self._button(row.frame, "Disk image…", self.pick_image))
        self.relative = tk.BooleanVar(card)
        box = ttk.Checkbutton(
            row.frame, text="Relative paths", variable=self.relative, command=self._relative
        )
        self.controls.append(box)
        row.add(box)
        wrapped(
            card, "Relative paths hide the folder of the source in this window only. "
            "A saved report contains the full paths.", "Quiet.TLabel",
        ).grid(row=2, column=0, sticky="ew", pady=(0, self.px(6)))
        self.notices = Notices(card, window.theme)
        self.notices.frame.grid(row=3, column=0, sticky="ew")
        self._build_output()

    def _build_output(self) -> None:
        card = self._card("Report (optional)")
        card.pack(fill="x", pady=(self.px(12), 0))
        card.columnconfigure(1, weight=1)
        for row, name in enumerate(("Save in", "New folder")):
            ttk.Label(card, text=name).grid(
                row=row, column=0, sticky="w", padx=(0, self.px(12))
            )
        field, self.parent = self._field(card, "Save the report in", self._output_changed)
        field.grid(row=0, column=1, sticky="ew", pady=self.px(4))
        field, self.name = self._field(card, "New folder for the report", self._output_changed)
        field.grid(row=1, column=1, sticky="ew", pady=self.px(4))
        browse = self._button(card, "Browse…", self.pick_output)
        browse.grid(row=0, column=2, padx=(self.px(8), 0))
        self.window.speech.name(browse, "Browse for the folder to save in")
        wrapped(
            card, "The HTML report is saved after the analysis, in a new folder for each run. "
            "Nothing is overwritten. If “Save in” is empty, no report is saved.",
            "Quiet.TLabel",
        ).grid(row=2, column=0, columnspan=3, sticky="ew", pady=(self.px(6), 0))

    def refresh(self) -> None:
        flow = self.workflow
        self.source.set(flow.source_text())
        self.relative.set(flow.relative_paths)
        # Setting the first one reads both fields again.
        parent, name = flow.output_parent, flow.output_name
        self.parent.set(parent)
        self.name.set(name)
        self.notices.show(flow.evidence_notices())

    def pick_folder(self) -> None:
        """Asks for a case folder."""
        self._load(filedialog.askdirectory(
            parent=self.frame, title="Evidence folder", mustexist=True
        ))

    def pick_zip(self) -> None:
        """Asks for a ZIP file."""
        self._load(filedialog.askopenfilename(
            parent=self.frame, title="ZIP file with a case folder",
            filetypes=[("ZIP files", "*.zip"), ("All files", "*.*")],
        ))

    def pick_image(self) -> None:
        """Asks for a disk image."""
        self._load(filedialog.askopenfilename(
            parent=self.frame, title="Disk image",
            filetypes=[("Disk images", _IMAGES), ("All files", "*.*")],
        ))

    def pick_output(self) -> None:
        """Asks where the folder for the report is made."""
        chosen = filedialog.askdirectory(parent=self.frame, title="Where to save the report")
        if chosen:
            self.parent.set(str(Path(chosen)))

    def _load(self, chosen: str) -> None:
        if chosen:
            self.window.load(Path(chosen))

    def _relative(self) -> None:
        self.workflow.relative_paths = self.relative.get()
        self.refresh()

    def _output_changed(self) -> None:
        self.workflow.output_parent = self.parent.get()
        self.workflow.output_name = self.name.get()
        self.window.refresh_bar()


class ChoicePage(Page):  # pylint: disable=too-many-instance-attributes
    """What is read, and which rules run."""

    def __init__(self, parent: tk.Misc, window: Window) -> None:
        super().__init__(parent, window)
        card = self._card("What to examine")
        card.pack(fill="both", expand=True)
        row = Row(card, window.theme)
        row.frame.pack(fill="x", pady=(0, self.px(8)))
        self.first, self.wanted = self._field(
            row.frame, "Search artifact types and rules", self._search, 24
        )
        row.add(ttk.Label(row.frame, text="Search"), self.first)
        self.all_on = self._button(row.frame, "Select all", lambda: self._switch_shown(True))
        self.all_off = self._button(row.frame, "Deselect all", lambda: self._switch_shown(False))
        for button in (
            self.all_on, self.all_off,
            self._button(row.frame, "Load profile…", self.load_profile),
            self._button(row.frame, "Save profile…", self.save_profile),
        ):
            row.add(button)
        self.count = ttk.Label(card, style="Quiet.TLabel")
        self.count.pack(side="bottom", anchor="w")
        self.about = wrapped(card, "", "Quiet.TLabel")
        self.about.pack(side="bottom", fill="x", pady=(self.px(6), 0))
        self.list = CheckList(card, window.theme, self._changed)
        self.list.frame.pack(fill="both", expand=True)
        self.list.tree.bind("<<TreeviewSelect>>", lambda _: self._explain(), add="+")
        window.speech.name(self.list.tree, "What to examine", self.list.spoken)
        self._build_time_window()

    def _build_time_window(self) -> None:
        card = self._card("Program execution")
        card.pack(fill="x", pady=(self.px(12), 0))
        row = Row(card, self.window.theme)
        row.frame.pack(fill="x")
        name = "Time window in seconds"
        field, self.seconds = self._field(row.frame, name, self._window_changed, 12)
        row.add(ttk.Label(row.frame, text=name), field)
        wrapped(
            card, "How far apart the start times from different sources may be. There is no "
            "validated value, so the field is empty. If it stays empty, program execution is "
            "not compared. Exit times are not limited by it.", "Quiet.TLabel",
        ).pack(fill="x", pady=(self.px(6), 0))

    def refresh(self) -> None:
        self.list.on = self.workflow.types | self.workflow.rules
        self.seconds.set(self.workflow.time_window)
        self._search()
        self._count()

    def lock(self, locked: bool) -> None:
        super().lock(locked)
        self.list.locked = locked

    def load_profile(self) -> None:
        """Asks for a profile, and takes it over as a whole or not at all."""
        chosen = filedialog.askopenfilename(
            parent=self.frame, title="Load profile", filetypes=_PROFILES
        )
        if not chosen:
            return
        try:
            self.workflow.load_profile(chosen)
        except (OSError, ValueError) as error:
            self.window.problem("The profile was not loaded", str(error))
        self.refresh()
        self.window.refresh_bar()

    def save_profile(self) -> None:
        """Asks where to save the present selection."""
        chosen = filedialog.asksaveasfilename(
            parent=self.frame, title="Save profile", initialfile="corrobora_profile.json",
            defaultextension=".json", filetypes=_PROFILES, confirmoverwrite=False,
        )
        if not chosen:
            return
        try:
            self.workflow.save_profile(chosen)
        except (SessionError, OSError) as error:
            self.window.problem("The profile was not saved", str(error))

    def _search(self) -> None:
        self.list.show(self.workflow.choices(), self.wanted.get())
        shown = f"{len(self.list.shown())} shown" if self.wanted.get().strip() else "all"
        self.all_on.configure(text=f"Select {shown}")
        self.all_off.configure(text=f"Deselect {shown}")
        self._explain()

    def _switch_shown(self, on: bool) -> None:
        self.list.switch(self.list.shown(), on)

    def _explain(self) -> None:
        row = self.list.tree.focus()
        about = [choice.about for choice in self.workflow.choices() if choice.key == row]
        self.about.configure(text="".join(about))

    def _changed(self) -> None:
        for chosen, group in (
            (self.workflow.types, "Artifact types"), (self.workflow.rules, "Rules")
        ):
            keys = {c.key for c in self.workflow.choices() if c.group.startswith(group)}
            chosen.clear()
            chosen.update(keys & self.list.on)
        self._count()
        self.window.refresh_bar()

    def _count(self) -> None:
        total = len(self.workflow.choices())
        self.count.configure(
            text=f"{len(self.list.on)} of {total} selected. Space switches the present line."
        )

    def _window_changed(self) -> None:
        self.workflow.time_window = self.seconds.get()
        self.window.refresh_bar()


class RunPage(Page):
    """All choices on one page, before the analysis starts."""

    def __init__(self, parent: tk.Misc, window: Window) -> None:
        super().__init__(parent, window)
        card = self._card("This run")
        card.pack(fill="x")
        self.facts = Facts(card, window.theme)
        self.facts.frame.pack(fill="x")
        card = self._card("Before you start")
        card.pack(fill="x", pady=(self.px(12), 0))
        self.notices = Notices(card, window.theme)
        self.notices.frame.pack(fill="x")
        self.cover = CoverBox(self, card)
        self.cover.box.pack(anchor="w", pady=(self.px(8), 0))
        wrapped(
            card, "For manual checks: the page “Results” then shows what a finding is about, but "
            "not its values, until you uncover them. The report always contains them.",
            "Quiet.TLabel",
        ).pack(fill="x")
        self.outcome = Notices(self.frame, window.theme)
        self.outcome.frame.pack(fill="x", pady=(self.px(12), 0))

    def refresh(self) -> None:
        self.cover.refresh()
        self.facts.show(self.workflow.review())
        self.notices.show(self.workflow.review_notices())
        last = self.workflow.outcome_notice()
        self.outcome.show([last] if last.text else [])
