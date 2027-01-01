"""A list in groups, in which each entry can be switched on and off."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable, Iterable, Sequence
from tkinter import ttk

from .styles import STRONG
from .text import visible
from .theme import CHANGED, Theme
from .workflow import Choice

_BOXES = {True: "☑", False: "☐", None: "◪"}
# A screen reader says "selected" for the line, so the boxes need another word.
_WORDS = {True: "ticked", False: "not ticked", None: "partly ticked"}
_GROUP = "group:"


class CheckList:  # pylint: disable=too-many-instance-attributes
    """Space or a click on a box switches an entry, or a whole group."""

    def __init__(self, parent: tk.Misc, theme: Theme, changed: Callable[[], None]) -> None:
        self.frame = ttk.Frame(parent)
        self.on: set[str] = set()
        self.locked = False
        self._theme, self._changed = theme, changed
        self._choices: Sequence[Choice] = ()
        self._wanted = ""
        self.tree = ttk.Treeview(
            self.frame, columns=("found", "about"), selectmode="browse", height=9
        )
        for name, title in (
            ("#0", "Artifact type or rule"), ("found", "Found"), ("about", "What it reports"),
        ):
            self.tree.heading(name, text=title, anchor="w")
        scroll_bar = ttk.Scrollbar(self.frame, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll_bar.set)
        scroll_bar.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<space>", lambda _: self._switch(self.tree.focus()))
        self.tree.bind("<Button-1>", self._clicked)
        theme.root.bind(CHANGED, lambda _: self._new_look(), add="+")
        self._new_look()

    def show(self, choices: Sequence[Choice], wanted: str = "") -> None:
        """Shows the choices that contain the wanted text. What is switched on stays."""
        self._choices, self._wanted = choices, wanted.strip().casefold()
        focus = self.tree.focus()
        self.tree.delete(*self.tree.get_children())
        for choice in choices:
            if self._wanted not in " ".join((choice.group, choice.name, choice.about)).casefold():
                continue
            parent = _GROUP + choice.group
            if not self.tree.exists(parent):
                self.tree.insert("", "end", iid=parent, open=True, tags=("group",))
            self.tree.insert(
                parent, "end", iid=choice.key,
                values=(choice.found, visible(choice.about)),
            )
        self._name_rows()
        rows = self.tree.get_children()
        if rows:
            self.tree.focus(focus if focus and self.tree.exists(focus) else rows[0])
            self.tree.selection_set(self.tree.focus())

    def shown(self) -> list[str]:
        """The keys of the entries on screen."""
        return [
            key for group in self.tree.get_children() for key in self.tree.get_children(group)
        ]

    def switch(self, keys: Iterable[str], on: bool) -> None:
        """Switches entries on or off."""
        if self.locked:
            return
        if on:
            self.on.update(keys)
        else:
            self.on.difference_update(keys)
        self._name_rows()
        self._changed()

    def spoken(self) -> str:
        """The present line for a screen reader."""
        row = self.tree.focus()
        if not row:
            return "empty"
        state = _WORDS[self._state_of(row)]
        if row.startswith(_GROUP):
            return f"{row[len(_GROUP):]}, {state}"
        choice = next(choice for choice in self._choices if choice.key == row)
        found = f"{choice.found} found" if choice.found else ""
        return ", ".join(filter(None, (choice.name, state, found, choice.about)))

    def _state_of(self, row: str) -> bool | None:
        if not row.startswith(_GROUP):
            return row in self.on
        states = {key in self.on for key in self.tree.get_children(row)}
        return states.pop() if len(states) == 1 else None

    def _name_rows(self) -> None:
        names = {choice.key: choice.name for choice in self._choices}
        for group in self.tree.get_children():
            self.tree.item(
                group, text=f"{_BOXES[self._state_of(group)]}  {group[len(_GROUP):]}"
            )
            for key in self.tree.get_children(group):
                self.tree.item(key, text=f"{_BOXES[key in self.on]}  {names[key]}")

    def _switch(self, row: str) -> str:
        if row:
            keys = self.tree.get_children(row) if row.startswith(_GROUP) else (row,)
            self.switch(keys, self._state_of(row) is not True)
        return "break"

    def _clicked(self, event: tk.Event) -> str | None:
        row = self.tree.identify_row(event.y)
        # The sign that opens and closes a group is not its box.
        if not row or self.tree.identify_column(event.x) != "#0" or (
            self.tree.identify_element(event.x, event.y) == "Treeitem.indicator"
        ):
            return None
        self.tree.focus_set()
        self.tree.focus(row)
        self.tree.selection_set(row)
        return self._switch(row)

    def _new_look(self) -> None:
        if not self.tree.winfo_exists():
            return
        self.tree.tag_configure("group", font=STRONG)
        size = self._theme.text_size / 100
        for name, width in (("#0", 330), ("found", 70), ("about", 420)):
            self.tree.column(
                name, width=self._theme.px(width * size), stretch=name == "about",
                minwidth=self._theme.px(40),
            )
