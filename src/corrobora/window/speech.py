"""Lets screen readers follow the window.

Tk 8.6 has no support for them. On Windows, this gives every control its name, kind, state
and content through :mod:`.annotation`, and reports focus and changes. On other systems, and
where Windows refuses, the window works as before and :attr:`Speech.works` is false.
"""

from __future__ import annotations

import re
import sys
import tkinter as tk
from collections.abc import Callable
from typing import Any

from . import annotation as facts

_FIELDS = ("TEntry", "TCombobox", "TSpinbox", "Entry", "Spinbox")
# Roles of oleacc.h
_ROLES = {
    "TButton": 43, "TCheckbutton": 44, "TRadiobutton": 45, "TEntry": 42, "TCombobox": 46,
    "TSpinbox": 52, "Text": 42, "Treeview": 33, "TProgressbar": 48, "TNotebook": 60,
}
_LIST, _TREE = 33, 35
_SILENT = ("Tk", "Toplevel", "TFrame", "Frame", "Menu")
_MOVING = ("Delete", "Up", "Down", "Left", "Right")
_SAID = {"": "end", "\n": "end of line", " ": "space"}


class _ListOfChoices:  # pylint: disable=too-few-public-methods
    """The open list of a combo box, which tkinter knows only by its path."""

    def __init__(self, root: tk.Misc, path: str) -> None:
        self.entry = str(root.tk.call(path, "get", "active"))
        self.window = int(str(root.tk.call("winfo", "id", path)), 0)


class Speech:  # pylint: disable=too-many-instance-attributes
    """One for each window. Controls without text of their own need :meth:`name`."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.works = False
        self.problem = ""  # why it does not work
        self._names: dict[tk.Misc, str] = {}
        self._contents: dict[tk.Misc, Callable[[], str]] = {}
        self._last: dict[tk.Misc, tuple[str, str | None, int]] = {}
        self._message = ""
        root.bind_all("<Destroy>", self._forget, add="+")
        if sys.platform != "win32":
            self.problem = "only on Windows"
            return
        try:
            self._notes = facts.Annotator()
        except OSError as error:
            self.problem = str(error)
            return
        self.works = True
        root.bind_all("<FocusIn>", lambda event: self._later(event, True), add="+")
        root.bind_all("<FocusOut>", lambda event: self._later(event, False), add="+")
        root.bind_all("<Map>", lambda event: self._later(event, False), add="+")
        root.bind_all("<KeyRelease>", self._moved_in_text, add="+")
        for event in (
            "<KeyRelease>", "<ButtonRelease>", "<<TreeviewSelect>>", "<<TreeviewOpen>>",
            "<<TreeviewClose>>", "<<ComboboxSelected>>", "<<NotebookTabChanged>>",
        ):
            root.bind_all(event, lambda event: self._later(event, False), add="+")

    # -- what the window uses ---------------------------------------------------------------

    def name(
        self, control: tk.Misc, name: str, content: Callable[[], str] | None = None
    ) -> None:
        """The name that is spoken, and if needed a function for the current content."""
        self._names[control] = name
        if content:
            self._contents[control] = content
        if self.works:  # Screen readers can also read controls that never had the focus.
            self.root.after_idle(self._tell, control, False)

    def name_of(self, control: tk.Misc) -> str:
        """The name that is spoken, or nothing if the control was given none."""
        if control in self._names:
            return self._names[control]
        return str(control.cget("text")) if "text" in control.keys() else ""

    def announce(self, text: str) -> None:
        """Says a message that appears away from the focus, if it stays for a moment."""
        self._message = text
        if self.works:
            self.root.after(700, self._announce, text)

    def changed(self, control: tk.Misc) -> None:
        """To be called after the program itself changed a control, such as its state.

        ttk reports only what the user does.
        """
        if self.works:
            self._tell(control, False)

    # -- inside -----------------------------------------------------------------------------

    def content_of(self, control: tk.Misc) -> str | None:
        """The content that is spoken after the name."""
        if control in self._contents:
            return self._contents[control]()
        kind = control.winfo_class()
        if kind in _FIELDS:
            return control.get()
        if kind == "TNotebook":
            return control.tab("current", "text") if control.tabs() else ""
        if kind == "Text":
            return control.get("insert linestart", "insert lineend")
        return None

    def _forget(self, event: tk.Event) -> None:
        for known in (self._names, self._contents, self._last):
            known.pop(event.widget, None)

    def _later(self, event: tk.Event, focus: bool) -> None:
        """Tk changes the control only after this event."""
        control = event.widget
        if isinstance(control, str):
            if control.endswith(".popdown.f.l"):
                self.root.after_idle(self._tell_choice, control, focus)
            return
        moving = not focus and event.keysym in _MOVING
        if not (moving and control.winfo_class() in ("Text", "TEntry", "Entry")):
            self.root.after_idle(self._tell, control, focus)

    def _write(self, action: Callable[..., None], *values: Any) -> None:
        if not self.works:
            return
        try:
            action(*values)
        except OSError as error:  # Without a screen reader the window must still work.
            self.works, self.problem = False, str(error)

    def _tell_choice(self, path: str, focus: bool) -> None:
        try:
            if str(self.root.tk.call("focus")) != path:  # Tk hides a closed list and keeps it.
                return
            choice = _ListOfChoices(self.root, path)
        except tk.TclError:  # closed again
            return
        state = facts.STATE_FOCUSABLE | facts.STATE_FOCUSED
        self._write(self._notes.number, choice.window, facts.ROLE, _LIST)
        self._write(self._notes.number, choice.window, facts.STATE, state)
        self._write(self._notes.text, choice.window, facts.VALUE, choice.entry)
        event = facts.EVENT_FOCUS if focus else facts.EVENT_VALUE
        self._write(self._notes.report, event, choice.window)

    def _tell(self, control: tk.Misc, focus: bool) -> None:
        try:
            kind = control.winfo_class()
            if kind in _SILENT:
                return
            now = (self.name_of(control), self.content_of(control), _state_of(control, kind))
            tree = kind == "Treeview" and "tree" in str(control["show"])
            window = control.winfo_id()
        except tk.TclError:  # gone in the meantime
            return
        before = self._last.get(control)
        self._last[control] = now
        if not focus and before == now:
            return
        self._describe(window, kind, now, tree)
        if focus:
            self._write(self._notes.report, facts.EVENT_FOCUS, window)
            return
        if before is None:  # It only appeared.
            return
        if before[2] != now[2]:
            self._write(self._notes.report, facts.EVENT_STATE, window)
        if before[1] != now[1]:
            self._write(self._notes.report, facts.EVENT_VALUE, window)

    def _describe(
        self, window: int, kind: str, now: tuple[str, str | None, int], tree: bool
    ) -> None:
        name, content, state = now
        if kind in _ROLES:
            self._write(self._notes.number, window, facts.ROLE, _TREE if tree else _ROLES[kind])
        self._write(self._notes.text, window, facts.NAME, name)
        if content is not None:
            self._write(self._notes.text, window, facts.VALUE, content)
        self._write(self._notes.number, window, facts.STATE, state)

    def _announce(self, text: str) -> None:
        try:
            control = self.root.focus_get()
        except KeyError:  # the open list of a combo box
            return
        if text == self._message and control and control.winfo_class() not in _SILENT:
            self._say(control, text)

    def _say(self, control: tk.Misc, text: str) -> None:
        """Reports the text as a changed value, and then quietly puts the real value back."""
        window = control.winfo_id()
        self._write(self._notes.text, window, facts.VALUE, text)
        self._write(self._notes.report, facts.EVENT_VALUE, window)

        def put_back() -> None:
            if control.winfo_exists():
                value = self.content_of(control) or ""
                self._write(self._notes.text, window, facts.VALUE, value)

        self.root.after(400, put_back)

    def _moved_in_text(self, event: tk.Event) -> None:
        """Tk tells nobody where the text cursor is, so what it reached is said."""
        control = event.widget
        if isinstance(control, str) or event.keysym not in (*_MOVING, "Home", "End"):
            return
        control_key, shift = bool(event.state & 4), bool(event.state & 1)
        try:
            kind = control.winfo_class()
            if kind == "Text":
                said = _reached_in_text(control, event.keysym, control_key, shift)
            elif kind in _FIELDS and event.keysym not in ("Up", "Down"):
                said = _reached_in_field(control, control_key)
            else:
                return
        except tk.TclError:
            return
        self.root.after(30, self._say_if_there, control, _SAID.get(said, said))

    def _say_if_there(self, control: tk.Misc, text: str) -> None:
        if control.winfo_exists():
            self._say(control, text)


def _state_of(control: tk.Misc, kind: str) -> int:
    themed = hasattr(control, "instate")
    usable = not themed or control.instate(["!disabled"])
    state = facts.STATE_FOCUSABLE if usable else facts.STATE_UNAVAILABLE
    if str(control.tk.call("focus")) == str(control):
        state |= facts.STATE_FOCUSED
    if kind in ("TCheckbutton", "TRadiobutton") and control.instate(["selected"]):
        state |= facts.STATE_CHECKED
    if kind == "TCombobox":
        state |= facts.STATE_COLLAPSED
    return state


def _reached_in_text(text: tk.Text, key: str, by_word: bool, selecting: bool) -> str:
    if selecting and text.tag_ranges("sel"):
        return "selected " + text.get("sel.first", "sel.last")
    if key in ("Up", "Down") or by_word and key in ("Home", "End"):
        return text.get("insert linestart", "insert lineend") or "empty line"
    return text.get("insert", "insert wordend") if by_word else text.get("insert")


def _reached_in_field(field: tk.Entry, by_word: bool) -> str:
    text, place = field.get(), field.index("insert")
    if field.selection_present():
        return "selected " + text[field.index("sel.first"):field.index("sel.last")]
    if by_word:
        return re.match(r"\W*\w*", text[place:])[0]
    return text[place:place + 1]
