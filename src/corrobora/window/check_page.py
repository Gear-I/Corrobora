"""The page for manual checks: the examiner's observation first, then Corrobora's value."""

from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, ttk
from typing import Any

from ..rules.base import CorrelationFinding
from .byte_view import ByteView
from .checks import (
    DISCREPANCY, OUTCOMES, VALIDATED, Observation, Point, describe, places, points, same_time,
)
from .layout import Facts, Row, wrapped
from .pages import Page, Window
from .result_pages import details_field, show_text
from .session import Results, SessionError
from .source_bytes import SourceBytes
from .text import visible

_NONE = "No finding chosen."
_TOOLS = ["This byte view", "HxD"]


class CheckPage(Page):  # pylint: disable=too-many-instance-attributes
    """One value at a time. Corrobora's value appears when the observation is locked."""

    def __init__(self, parent: tk.Misc, window: Window) -> None:
        super().__init__(parent, window)
        self.checks = self.workflow.checks
        self.finding: CorrelationFinding | None = None
        self.points: list[Point] = []
        self.point: Point | None = None
        self.locked = False
        self._was_visible = False
        self._working = False
        self._opened: tuple[int, str] | None = None
        self._listed: tuple[Results | None, bool] = (None, False)  # what can be chosen
        self._bytes_shown: dict[str, Any] | None = None
        self._build_source()
        self._build_observation()
        self._build_result()
        card = self._card("Saved checks of this analysis")
        card.pack(fill="x", pady=(self.px(12), 0))
        self.saved_in = wrapped(card, "", "Quiet.TLabel")
        self.saved_in.pack(fill="x", pady=(0, self.px(6)))
        self.saved = details_field(self, card, "Saved checks", 8)
        self.first = self.box
        self._clear()

    def _build_source(self) -> None:
        card = self._card("1. Look at the source")
        card.pack(fill="x")
        row = Row(card, self.window.theme)
        row.frame.pack(fill="x", pady=(0, self.px(8)))
        self.findings = ttk.Combobox(row.frame, state="readonly", width=70)
        self.findings.bind("<<ComboboxSelected>>", lambda _: self._other_finding(), add="+")
        self.window.speech.name(self.findings, "Finding")
        row.add(ttk.Label(row.frame, text="Finding"), self.findings)
        self.facts = Facts(card, self.window.theme)
        self.facts.frame.pack(fill="x")
        self.to_results = ttk.Button(
            card, text="Choose a finding", command=lambda: self.window.go("results")
        )
        row = Row(card, self.window.theme)
        row.frame.pack(fill="x", pady=(self.px(8), 0))
        self.box = ttk.Combobox(row.frame, state="readonly", width=44)
        self.box.bind("<<ComboboxSelected>>", lambda _: self._other_point(), add="+")
        self.window.speech.name(self.box, "Value to check")
        row.add(ttk.Label(row.frame, text="Value to check"), self.box)
        self.position = wrapped(card, "", "Quiet.TLabel")
        self.position.pack(fill="x", pady=(self.px(6), 0))
        row = Row(card, self.window.theme)
        self.file_row = row.frame
        self.files = ttk.Combobox(row.frame, state="readonly", width=70)
        self.files.bind("<<ComboboxSelected>>", lambda _: self._show_bytes(), add="+")
        self.window.speech.name(self.files, "Show the bytes of")
        row.add(ttk.Label(row.frame, text="Show the bytes of"), self.files)
        self.bytes = ByteView(card, self.window)
        self.bytes.frame.pack(fill="x", pady=(self.px(10), 0))

    def _build_observation(self) -> None:
        card = self._card("2. Write down what you see")
        card.pack(fill="x", pady=(self.px(12), 0))
        self._before: list[ttk.Widget] = []
        self.observed = self._line(card, 0, "Your observation", self._before)
        self.checked_with = self._line(card, 1, "Checked with", self._before, _TOOLS)
        wrapped(
            card, "This byte view is part of Corrobora. For a validation, use another tool.",
            "Quiet.TLabel",
        ).grid(row=2, column=1, sticky="ew")
        ttk.Label(card, text="Did you know Corrobora's value before?").grid(
            row=3, column=0, sticky="w", padx=(0, self.px(12))
        )
        answers = ttk.Frame(card)
        answers.grid(row=3, column=1, sticky="w", pady=self.px(4))
        self.seen = tk.StringVar(card)
        for text in ("Yes", "No"):
            button = ttk.Radiobutton(answers, text=text, value=text, variable=self.seen)
            button.pack(side="left", padx=(0, self.px(12)))
            self.window.speech.name(button, f"Did you know Corrobora's value before? {text}")
            self._before.append(button)
        self.compare_button = ttk.Button(
            card, text="Lock it and show Corrobora's value", command=self.compare
        )
        self.compare_button.grid(row=4, column=1, sticky="w", pady=self.px(4))
        self._before.append(self.compare_button)
        self.compared = wrapped(card)
        self.compared.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(self.px(6), 0))

    def _build_result(self) -> None:
        card = self._card("3. Compare them, and save your result")
        card.pack(fill="x", pady=(self.px(12), 0))
        self._after: list[ttk.Widget] = []
        ttk.Label(card, text="Your result").grid(row=0, column=0, sticky="w")
        self.outcome = ttk.Combobox(card, values=list(OUTCOMES), state="readonly", width=32)
        self.outcome.grid(row=0, column=1, sticky="w", pady=self.px(4))
        self.outcome.bind("<<ComboboxSelected>>", lambda _: self._switch(), add="+")
        self.window.speech.name(self.outcome, "Your result")
        self.meaning = wrapped(card, "", "Quiet.TLabel")
        self.meaning.grid(row=1, column=1, sticky="ew")
        self.reason = self._line(card, 2, "Reason", self._after)
        self.how_to_repeat = self._line(card, 3, "How to repeat a discrepancy", [])
        self.examiner = self._line(card, 4, "Your name", self._after)
        row = Row(card, self.window.theme)
        row.frame.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(self.px(6), 0))
        self.save_button = ttk.Button(row.frame, text="Save this check", command=self.save)
        self._after += [self.outcome, self.save_button]
        self.again = ttk.Button(row.frame, text="Start this value again", command=self._again)
        row.add(self.save_button)
        row.add(self.again)
        self.message = wrapped(card, "", "Problem.TLabel")
        self.message.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(self.px(6), 0))

    def _line(
        self, card: ttk.Labelframe, row: int, name: str, group: list[ttk.Widget],
        choices: list[str] | None = None,
    ) -> tuple[ttk.Entry, tk.StringVar]:
        card.columnconfigure(1, weight=1)
        ttk.Label(card, text=name).grid(row=row, column=0, sticky="w", padx=(0, self.px(12)))
        variable = tk.StringVar(card)
        field = (
            ttk.Combobox(card, textvariable=variable, values=choices) if choices else
            ttk.Entry(card, textvariable=variable)
        )
        field.grid(row=row, column=1, sticky="ew", pady=self.px(4))
        self.window.speech.name(field, name)
        group.append(field)
        return field, variable

    # -- what is checked --------------------------------------------------------------------

    def refresh(self) -> None:
        if self.finding and self.workflow.outcome is None:
            self.finding, self.points, self.point = None, [], None
            self._clear()
        self._list_findings()
        self._show_finding()
        self._show_saved()

    def choose(self, finding: CorrelationFinding) -> bool:
        """Begins with a finding. Returns whether it is the chosen one afterwards."""
        if finding is self.finding:
            return True
        if not self.may_leave():
            return False
        self._list_findings()
        self.finding, self.points = finding, points(finding)
        self.point = self.points[0]
        self._clear()
        self._show_finding()
        return True

    def unsaved(self) -> bool:
        """Whether something was entered that is not saved."""
        fields = (self.observed, self.checked_with, self.reason, self.how_to_repeat)
        return bool(self.seen.get() or self.outcome.get()) or any(
            variable.get().strip() for _, variable in fields
        )

    def may_leave(self) -> bool:
        """Asks before an observation is lost."""
        return not self.unsaved() or self.window.ask(
            "Your observation is not saved",
            "Going on deletes what you entered for this value. Delete it and go on?",
        )

    def stop_reading(self) -> None:
        """Closes the evidence file, such as before an extracted one is deleted."""
        self._opened = None
        self.bytes.close("")
        self.bytes.wait()

    def _list_findings(self) -> None:
        """A name for each finding. It tells none of its values."""
        results = self.checks.results
        listed = (results, self.workflow.relative_paths)
        if results is self._listed[0] and listed[1] == self._listed[1]:
            return
        self._listed = listed
        self.findings.configure(values=[
            visible(self.workflow.shown(", ".join(
                (f"{number}  {finding.rule_name}", *places(finding)[:1])
            ))) for number, finding in enumerate(results.findings if results else (), 1)
        ])

    def _other_finding(self) -> None:
        assert self.checks.results is not None
        self.choose(self.checks.results.findings[self.findings.current()])
        self._show_finding()  # Who stays must see the earlier one again.

    def _other_point(self) -> None:
        chosen = self.points[self.box.current()]
        if chosen is not self.point and self.may_leave():
            self.point = chosen
            self._clear()
        self._show_finding()

    def _again(self) -> None:
        if self.may_leave():
            self._clear()
            self.observed[0].focus_set()

    def _show_finding(self) -> None:
        finding, shown = self.finding, self.workflow.shown
        if finding is None or self.point is None:
            self.facts.show([("Finding", _NONE)])
            self.to_results.pack(anchor="w", pady=(self.px(8), 0), after=self.facts.frame)
            self.findings.set("")
            self.files.configure(values=[])
            self.file_row.pack_forget()
            self._opened = None
            self.bytes.close("")
            self.box.configure(values=[])
            self.box.set("")
            self.position.configure(text="")
            return
        self.to_results.pack_forget()
        assert self.checks.results is not None
        hashes = {file.path: file.sha256 for file in self.checks.results.coverage.source_files}
        self.findings.current(self.checks.number(finding) - 1)
        self.facts.show([
            *(("About", shown(place)) for place in places(finding)),
            *(
                fact for path in finding.source_paths for fact in (
                    ("File", shown(path)), ("SHA-256", hashes.get(path) or "not available"),
                )
            ),
        ])
        self.box.configure(values=[visible(shown(point.name)) for point in self.points])
        self.box.current(self.points.index(self.point))
        self.position.configure(
            text=self.point.position or "Corrobora does not record where in the file this is."
        )
        paths = [visible(shown(path)) for path in finding.source_paths]
        if list(self.files["values"]) != paths:
            self.files.configure(values=paths)
        if len(paths) > 1:
            self.file_row.pack(fill="x", pady=(self.px(10), 0), before=self.bytes.frame)
        else:
            self.file_row.pack_forget()
        opened = (id(finding), self.point.name)
        if opened != self._opened:
            self._opened = opened
            if paths:
                self.files.current(self._file_of_record(finding, self.point))
            self._show_bytes()

    @staticmethod
    def _file_of_record(finding: CorrelationFinding, point: Point) -> int:
        """Records are in the $MFT. A finding can also name other files, or several of these."""
        for number, path in enumerate(finding.source_paths):
            if point.value.endswith(f"(in {path})"):
                return number
        names = [path.replace("\\", "/").rpartition("/")[2] for path in finding.source_paths]
        return next((n for n, name in enumerate(names) if "MFT" in name.upper()), 0)

    def _show_bytes(self) -> None:
        if self.finding is None or self.point is None or self.checks.results is None:
            return
        if not self.finding.source_paths:
            self.bytes.close("The finding names no file.")
            return
        path = self.finding.source_paths[self.files.current()]
        hashes = {file.path: file.sha256 for file in self.checks.results.coverage.source_files}
        in_this = self.files.current() == self._file_of_record(self.finding, self.point)
        self.bytes.open(
            SourceBytes(path, hashes.get(path)), self.point.record if in_this else None,
            self.point.name,
        )

    def _show_saved(self) -> None:
        path, entries = self.checks.path, self.checks.entries
        self.saved_in.configure(text=(
            f"{len(entries):,} saved in {visible(str(path))}" if path else
            "None yet. With the first one, you choose a new file for them."
        ))
        show_text(self.saved, "\n\n".join(self.workflow.shown(describe(e)) for e in entries))

    # -- what the examiner does -------------------------------------------------------------

    def _clear(self) -> None:
        """Forgets what was entered. The name stays, as it is the same person."""
        self.locked = False
        for _, variable in (
            self.observed, self.checked_with, self.reason, self.how_to_repeat
        ):
            variable.set("")
        self.seen.set("")
        self.outcome.set("")
        self._bytes_shown = None
        self.compared.configure(text="")
        self.message.configure(text="")
        self._switch()

    def lock(self, locked: bool) -> None:
        super().lock(locked)
        self._working = locked
        self._switch()

    def _switch(self) -> None:
        """Switches on what can be done now."""
        ready = self.point is not None and not self._working
        now = {True: "!disabled", False: "disabled"}
        self.box.state([now[ready]])
        self.files.state([now[ready]])
        self.findings.state([now[bool(self.findings["values"]) and not self._working]])
        self.bytes.switch(not self._working)
        self.again.state([now[ready]])
        self.to_results.state([now[not self._working]])
        for control in self._before:
            control.state([now[ready and not self.locked]])
        for control in self._after:
            control.state([now[ready and self.locked]])
        repeat = self.outcome.get() == DISCREPANCY
        self.how_to_repeat[0].state([now[ready and self.locked and repeat]])
        self.meaning.configure(text=OUTCOMES.get(self.outcome.get(), ""))

    def _entered(self) -> Observation:
        repeat = self.outcome.get() == DISCREPANCY
        return Observation(
            self.observed[1].get(), self.checked_with[1].get(),
            {"Yes": True, "No": False}.get(self.seen.get()), self.outcome.get(),
            self.reason[1].get(), self.examiner[1].get(),
            self.how_to_repeat[1].get() if repeat else "", self._bytes_shown,
        )

    def compare(self) -> None:
        """Locks the observation and shows both values, one below the other."""
        if self.finding is None or self.point is None:
            return
        seen = self._entered()
        missing = seen.missing_to_compare()
        if missing:
            self._tell(self.compared, " ".join(missing), problem=True)
            return
        self._was_visible = self.checks.was_visible(self.finding, self.point.name)
        self.checks.uncover(self.finding, self.point)
        self.locked = True
        self._bytes_shown = self.bytes.shown()
        words = {True: "the same", False: "different"}
        text = words[seen.observed.strip() == self.point.value]
        times = same_time(seen.observed, self.point.value)
        also = "" if times is None else f"Compared as times, in UTC: {words[times]}. "
        self._tell(
            self.compared,
            f"You: {visible(seen.observed.strip())}\n"
            f"Corrobora: {visible(self.workflow.shown(self.point.value))}\n"
            f"Compared as text, sign by sign: {text}. {also}You decide what that means.",
        )
        self._switch()
        self.outcome.focus_set()

    def save(self) -> None:
        """Adds the check to the file. For the first one, asks for a new file."""
        if self.finding is None or self.point is None or not self.locked:
            return
        seen, target = self._entered(), ""
        missing = seen.missing()
        if missing:
            self._tell(self.message, " ".join(missing), problem=True)
            return
        if (
            seen.outcome == VALIDATED and same_time(seen.observed, self.point.value) is False
            and not self.window.ask(
                "The two times are different",
                f"You: {visible(seen.observed.strip())}\nCorrobora: {visible(self.point.value)}"
                f"\n\nSave “{VALIDATED}” all the same?",
            )
        ):
            return
        report = self.workflow.outcome.report if self.workflow.outcome else None
        if self.checks.path is None:
            target = filedialog.asksaveasfilename(
                parent=self.frame, title="New file for your checks",
                initialfile="corrobora_checks.jsonl", defaultextension=".jsonl",
                initialdir=str(report.parent) if report else None,
                filetypes=[("JSON Lines", "*.jsonl")], confirmoverwrite=False,
            )
            if not target:
                return
        try:
            entry = self.checks.save(
                self.finding, self.point, seen, visible=self._was_visible, report=report,
                new_file=target or None,
            )
        except (SessionError, OSError) as error:
            self._tell(self.message, f"Not saved. {error}", problem=True)
            return
        self._clear()
        self._show_saved()
        found = entry.get("discrepancy")
        more = f" Discrepancy {found['number']} is open." if found else ""
        self._tell(self.message, f"Check {entry['number']} was saved.{more}")
        self.box.focus_set()

    def _tell(self, label: ttk.Label, text: str, problem: bool = False) -> None:
        label.configure(text=text, style="Problem.TLabel" if problem else "TLabel")
        self.window.speech.announce(text)
