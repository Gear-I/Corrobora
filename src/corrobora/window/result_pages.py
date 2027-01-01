"""The pages for the results and for the log."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable, Iterable, Sequence
from tkinter import filedialog, ttk
from typing import Any, NamedTuple

from ..rules.base import CorrelationFinding
from ..rules.html_report import RULE_WEIGHT_NOTE
from . import result_rows
from .checks import places
from .layout import Notices, Row, wrapped
from .log_lines import LogLines
from .pages import Page, Window, CoverBox
from .session import Results, application_details, finding_details
from .table import Column, Table
from .text import visible
from .validation_status import status_text
from .workflow import Outcome

_ALL = "All"
_PAUSE = 300  # milliseconds without a key before a list is searched

_MARKS = {
    "HIGH": "problem", "MEDIUM": "check", "PARTIALLY CORROBORATED": "check",
    "NEEDS REVIEW": "check", "CORROBORATED": "ok",
}


class _Kind(NamedTuple):
    """What a list shows, and how."""

    title: str
    columns: tuple[Column, ...]
    details: Callable[[Sequence[Any]], str]
    search: Callable[[Sequence[Any]], Iterable[object]]  # the texts that are searched
    choices: tuple[tuple[str, int], ...] = ()  # names and columns to choose from
    marked: int | None = None  # the column that gives the colour


class _List:  # pylint: disable=too-many-instance-attributes
    """A table with a field to search it, and boxes to choose from."""

    def __init__(self, page: ResultsPage, parent: tk.Misc, kind: _Kind) -> None:
        self.page, self.kind = page, kind
        self.frame = ttk.Frame(parent, padding=page.px(8))
        self.rows: list[Sequence[Any]] = []
        self._waiting = ""
        row = Row(self.frame, page.window.theme)
        row.frame.pack(fill="x", pady=(0, page.px(6)))
        self.needle = tk.StringVar(self.frame)
        field = ttk.Entry(row.frame, textvariable=self.needle, width=26)
        page.window.speech.name(field, f"Search {kind.title}")
        self.needle.trace_add("write", lambda *_: self._search_soon())
        row.add(ttk.Label(row.frame, text="Search"), field)
        self.boxes: list[tuple[int, ttk.Combobox, dict[str, object]]] = []
        for name, column in kind.choices:
            box = ttk.Combobox(row.frame, state="readonly", width=24)
            box.bind("<<ComboboxSelected>>", lambda _: self.search(), add="+")
            page.window.speech.name(box, name)
            row.add(ttk.Label(row.frame, text=name), box)
            self.boxes.append((column, box, {}))
        self.count = ttk.Label(row.frame, style="Quiet.TLabel")
        row.add(self.count)
        self.note = wrapped(self.frame, "", "Quiet.TLabel")
        self.note.pack(side="bottom", fill="x", pady=(page.px(6), 0))
        self.table = self._table(kind.columns)

    def _table(self, columns: tuple[Column, ...]) -> Table:
        marked = self.kind.marked
        table = Table(
            self.frame, self.page.window.theme, columns, on_select=lambda _: self.page.explain(),
            mark=None if marked is None else lambda row: _MARKS.get(row[marked], ""),
        )
        table.frame.pack(fill="both", expand=True)
        self.page.window.speech.name(table.tree, self.kind.title, table.spoken)
        return table

    def fill(
        self, rows: list[Sequence[Any]], note: str, columns: tuple[Column, ...] = ()
    ) -> None:
        """Shows other results. Nothing stays chosen or searched for."""
        if columns and columns != self.table.columns:
            self.table.frame.destroy()
            self.table = self._table(columns)
        self.rows = rows
        self.note.configure(text=note)
        for column, box, values in self.boxes:
            counts: dict[object, int] = {}
            for row in rows:
                counts[row[column]] = counts.get(row[column], 0) + 1
            values.clear()
            values.update({f"{value} ({number:,})": value for value, number in counts.items()})
            box.configure(values=[_ALL, *values])
            box.set(_ALL)
        self.needle.set("")
        self.search()

    def replace_chosen(self, column: int, value: object) -> None:
        """Another value in the chosen row, also for the next search."""
        old = self.table.chosen
        if old is not None:
            new = (*old[:column], value, *old[column + 1:])
            self.rows = [new if row is old else row for row in self.rows]
            self.table.replace_chosen(new)

    def details(self) -> str:
        """The chosen row in full."""
        chosen = self.table.chosen
        return "" if chosen is None else self.kind.details(chosen)

    def _search_soon(self) -> None:
        if self._waiting:
            self.frame.after_cancel(self._waiting)
        self._waiting = self.frame.after(_PAUSE, self.search)

    def search(self) -> None:
        """Shows only the rows that were asked for."""
        if self._waiting:
            self.frame.after_cancel(self._waiting)
            self._waiting = ""
        rows, wanted = self.rows, self.needle.get().strip().casefold()
        for column, box, values in self.boxes:
            if box.get() in values:
                value = values[box.get()]
                rows = [row for row in rows if row[column] == value]
        if wanted:
            rows = [
                row for row in rows
                if wanted in "\0".join(map(str, self.kind.search(row))).casefold()
            ]
        self.table.set_rows(rows)
        self.count.configure(text=f"{len(rows):,} of {len(self.rows):,}")
        self.page.explain()


def details_field(page: Page, parent: tk.Misc, name: str, height: int) -> tk.Text:
    """A text that can be read and copied, but not changed. Lines up columns."""
    text = page.window.theme.text(
        parent, same_width=True, height=height, wrap="word", state="disabled", takefocus=True
    )
    scroll_bar = ttk.Scrollbar(parent, command=text.yview)
    text.configure(yscrollcommand=scroll_bar.set)
    scroll_bar.pack(side="right", fill="y")
    text.pack(side="left", fill="both", expand=True)
    page.window.speech.name(text, name)
    for keys, way in (("<Tab>", text.tk_focusNext), ("<Shift-Tab>", text.tk_focusPrev)):
        text.bind(keys, lambda _, way=way: (way().focus_set(), "break")[1])
    return text


def show_text(field: tk.Text, text: str) -> None:
    """Replaces the text of such a field."""
    field.configure(state="normal")
    field.delete("1.0", "end")
    # Line breaks are kept. All other invisible characters are written out.
    field.insert("1.0", "\n".join(map(visible, text.split("\n"))))
    field.mark_set("insert", "1.0")
    field.configure(state="disabled")


class ResultsPage(Page):  # pylint: disable=too-many-instance-attributes
    """What the analysis found. The report holds the findings and the files."""

    def __init__(self, parent: tk.Misc, window: Window) -> None:
        super().__init__(parent, window)
        self._loaded: tuple[Results, bool, bool] | None = None
        self._locked = False
        self.notices = Notices(self.frame, window.theme)
        self.notices.frame.pack(fill="x")
        row = Row(self.frame, window.theme)
        row.frame.pack(fill="x", pady=self.px(8))
        self.open_report = self._button(row.frame, "Open report", window.open_report)
        self.open_folder = self._button(row.frame, "Open report folder", window.open_folder)
        self.export = self._button(row.frame, "Export a copy…", self.pick_export)
        for button in (self.open_report, self.open_folder, self.export):
            row.add(button)
        self._build_checking()
        below = ttk.Labelframe(self.frame, text="Details", padding=self.px(8))
        below.pack(side="bottom", fill="x", pady=(self.px(8), 0))
        self.detail = details_field(self, below, "Details", 9)
        self.tabs = ttk.Notebook(self.frame)
        self.tabs.pack(fill="both", expand=True)
        self.tabs.enable_traversal()
        window.speech.name(self.tabs, "Results")
        self.lists = {key: _List(self, self.tabs, kind) for key, kind in self._kinds().items()}
        for shown in self.lists.values():
            self.tabs.add(shown.frame, text=shown.kind.title)
        self.tabs.bind("<<NotebookTabChanged>>", lambda _: self.explain(), add="+")
        self.first = self.tabs

    def _build_checking(self) -> None:
        row = Row(self.frame, self.window.theme)
        row.frame.pack(fill="x", pady=(0, self.px(8)))
        self.cover = CoverBox(self, row.frame)
        self.uncover = ttk.Button(
            row.frame, text="Uncover this finding", command=self.uncover_finding
        )
        self.check = ttk.Button(
            row.frame, text="Check this finding", command=self.check_finding
        )
        for control in (self.cover.box, self.uncover, self.check):
            row.add(control)

    def finding(self) -> CorrelationFinding | None:
        """The chosen finding, if the tab with the findings is open."""
        chosen = self.lists["findings"].table.chosen
        return chosen[-1] if chosen and not self.tabs.index("current") else None

    def uncover_finding(self) -> None:
        """Shows the values of the chosen finding. This is remembered."""
        finding = self.finding()
        if finding:
            self.workflow.checks.uncover(finding)
            self.lists["findings"].replace_chosen(4, self.workflow.shown(finding.description))
            self.explain()

    def check_finding(self) -> None:
        """Opens the page for manual checks with the chosen finding."""
        finding = self.finding()
        if finding:
            self.window.check(finding)

    def _details(self, row: Sequence[Any]) -> str:
        finding, checks = row[-1], self.workflow.checks
        if checks.covered(finding):
            text = "\n".join([
                f"Rule: {finding.rule_name}", "", *places(finding), "",
                "The description and the evidence are covered. Check the source first, or "
                "use “Uncover this finding”.",
                "\nSources:", *(f"  - {path}" for path in finding.source_paths),
            ])
        else:
            text = finding_details(finding)
        saved = checks.of(finding)
        if saved:
            text += "\n\nYour manual checks:"
        for entry in saved:
            text += f"\n  - {entry['number']}. {entry['value_name']}: {entry['outcome']}"
            if entry["replaces"]:
                text += f" (replaces {entry['replaces']})"
        return self.workflow.shown(text)

    def _searched(self, row: Sequence[Any]) -> Iterable[object]:
        finding = row[-1]
        if self.workflow.checks.covered(finding):  # A search could tell a value too.
            return (row[3], row[4], *finding.source_paths)
        return (row[3], finding.description, *finding.evidence, *finding.source_paths)

    def _kinds(self) -> dict[str, _Kind]:
        shown = self.workflow.shown
        return {
            "findings": _Kind(
                "Findings",
                (
                    Column("Severity", 90), Column("Rule weight", 100), Column("Group", 130),
                    Column("Rule", 230), Column("Description", 420),
                ),
                self._details, self._searched,
                (("Severity", 0), ("Rule", 3)), marked=0,
            ),
            "programs": _Kind(
                "Program execution",
                (Column("Program", 300), Column("Result", 220), Column("Sources agreeing", 360)),
                self._program_details, lambda row: row[:3], (("Result", 1),), marked=1,
            ),
            "applications": _Kind(
                "Applications", (Column("Application", 260), Column("Artifact types", 120)),
                lambda row: shown(application_details(row[-1])), lambda row: row[:1],
            ),
            "files": _Kind(
                "Files",
                (
                    Column("File", 400), Column("Artifact type", 130), Column("Read", 110),
                    Column("SHA-256", 200), Column("Reason", 300),
                ),
                result_rows.file_details, lambda row: row[:5], (("Read", 2),),
            ),
        }

    def _program_details(self, row: Sequence[Any]) -> str:
        assert self._loaded is not None
        if self.workflow.checks.cover:
            return (
                f"Program: {row[0]}\nResult: {row[1]}\n\nThe records are covered: they can hold "
                "the same times as a finding. Switch off “Cover the values of findings” to see "
                "them. All values then count as seen."
            )
        return self.workflow.shown(self._loaded[0].program_details(row[-1]))

    def refresh(self) -> None:
        outcome: Outcome | None = self.workflow.outcome
        if outcome is None:
            self._loaded = None  # Tens of thousands of rows need not stay in memory.
            for shown in self.lists.values():
                shown.fill([], "")
            return
        results, show = outcome.results, self.workflow.shown
        self.notices.show([
            self.workflow.outcome_notice(), *result_rows.coverage_notices(results, show)
        ])
        for button in (self.open_report, self.open_folder):
            button.state(["!disabled" if outcome.report else "disabled"])
        checks = self.workflow.checks
        checks.shown()
        self.cover.refresh()
        now = (results, self.workflow.relative_paths, checks.cover)
        if self._loaded and self._loaded[0] is now[0] and self._loaded[1:] == now[1:]:
            self.explain()  # A check could have been saved.
            return  # What was chosen and searched for stays.
        self._loaded = now
        self.lists["findings"].fill(
            result_rows.finding_rows(results, show, checks.covered), RULE_WEIGHT_NOTE
        )
        self.lists["programs"].fill(
            result_rows.program_rows(results), result_rows.program_note(results)
        )
        types = tuple(Column(name, 110) for name in result_rows.application_types(results))
        kind = self.lists["applications"].kind
        self.lists["applications"].fill(
            result_rows.application_rows(results),
            "In how many of the examined artifact types the name was found. This is a count, "
            "not a measure of certainty.", (*kind.columns, *types),
        )
        self.lists["files"].fill(
            result_rows.file_rows(results, show), results.coverage.hash_note
        )
        self.tabs.select(0)

    def lock(self, locked: bool) -> None:
        super().lock(locked)
        self._locked = locked
        self._switch()
        if not locked:
            outcome = self.workflow.outcome
            for button in (self.open_report, self.open_folder):
                button.state(["!disabled" if outcome and outcome.report else "disabled"])

    def explain(self) -> None:
        """Shows the chosen row of the open tab in full."""
        if not hasattr(self, "lists") or not self.tabs.select():
            return
        opened = list(self.lists.values())[self.tabs.index("current")]
        show_text(self.detail, opened.details())
        self._switch()

    def _switch(self) -> None:
        finding = None if self._locked else self.finding()
        covered = finding is not None and self.workflow.checks.covered(finding)
        self.uncover.state(["!disabled" if covered else "disabled"])
        self.check.state(["!disabled" if finding else "disabled"])

    def pick_export(self) -> None:
        """Asks where to save another copy of the report."""
        chosen = filedialog.asksaveasfilename(
            parent=self.frame, title="Export a copy of the report",
            initialfile="corrobora_report.html", defaultextension=".html",
            filetypes=[("HTML files", "*.html")], confirmoverwrite=False,
        )
        if chosen:
            self.window.export(chosen)


class StatusPage(Page):
    """What was checked about Corrobora itself."""

    def __init__(self, parent: tk.Misc, window: Window) -> None:
        super().__init__(parent, window)
        card = self._card("What is validated?")
        card.pack(fill="both", expand=True)
        self.text = details_field(self, card, "What is validated?", 20)
        show_text(self.text, status_text())
        self.first = self.text


class LogPage(Page):
    """What the program did, and what it could not read. Is also open during the analysis."""

    def __init__(self, parent: tk.Misc, window: Window, log: LogLines) -> None:
        super().__init__(parent, window)
        self.log = log
        self._seen: tuple[Any, ...] = ()
        card = self._card("Log")
        card.pack(fill="both", expand=True)
        row = Row(card, window.theme)
        row.frame.pack(fill="x", pady=(0, self.px(6)))
        self.only_warnings = tk.BooleanVar(card)
        box = ttk.Checkbutton(
            row.frame, text="Only warnings and errors", variable=self.only_warnings,
            command=self.refresh,
        )
        row.add(box)
        row.add(self._button(row.frame, "Save log…", self.pick_target))
        self.count = ttk.Label(row.frame, style="Quiet.TLabel")
        row.add(self.count)
        below = ttk.Frame(card)
        below.pack(side="bottom", fill="x", pady=(self.px(8), 0))
        self.detail = details_field(self, below, "Message", 5)
        self.table = Table(
            card, window.theme,
            (Column("Time", 160), Column("Kind", 90), Column("Message", 800)),
            on_select=lambda line: show_text(self.detail, line[2]),
            mark=lambda line: {"Info": "", "Warning": "check"}.get(line[1], "problem"),
        )
        self.table.frame.pack(fill="both", expand=True)
        window.speech.name(self.table.tree, "Log", self.table.spoken)
        self.first = self.table.tree

    def refresh(self) -> None:
        """Shows new lines. The chosen line stays, if the same lines are shown before it."""
        number, only = len(self.log.lines), self.only_warnings.get()
        look = (only, self.workflow.relative_paths, self.workflow.case)
        if self._seen == (number, look):
            return
        same = bool(self._seen) and self._seen[1] == look
        new = [
            (line.time, line.kind, self.workflow.shown(line.message))
            for line in self.log.lines[self._seen[0] if same else 0:number]
            if not only or line.kind != "Info"
        ]
        self._seen = (number, look)
        if same:
            self.table.grow(new)
        else:
            self.table.set_rows(new)
            self.table.to_end()
            show_text(self.detail, "")
        self.count.configure(text=f"{len(self.table.rows):,} of {number:,} lines")

    def lock(self, locked: bool) -> None:
        """Nothing here changes what the analysis uses."""

    def pick_target(self) -> None:
        """Asks where to save the whole log."""
        chosen = filedialog.asksaveasfilename(
            parent=self.frame, title="Save the log", initialfile="corrobora_log.txt",
            defaultextension=".txt", filetypes=[("Text files", "*.txt")], confirmoverwrite=False,
        )
        if chosen:
            self.window.save_log(chosen)
