"""What Windows tells a screen reader about the new window.

The tests ask Windows through the same interface (MSAA) that screen readers use. They do not
show that Narrator or NVDA speak well: only a person who listens can tell.
"""

from __future__ import annotations

import ctypes
import sys
import time
from ctypes import wintypes

import pytest

tk = pytest.importorskip("tkinter")
speech_module = pytest.importorskip("corrobora.window.speech")
theme_module = pytest.importorskip("corrobora.window.theme")
table_module = pytest.importorskip("corrobora.window.table")
ttk = theme_module.ttk

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own interface")
_CHECKED, _UNAVAILABLE, _FOCUSED = 0x10, 0x01, 0x04


class _Listener:
    """Reads name, value, role and state of a control, and collects reported events."""

    def __init__(self):
        from corrobora.window import annotation  # pylint: disable=import-outside-toplevel
        self.facts = annotation
        self.oleacc = ctypes.WinDLL("oleacc")
        self.oleaut32 = ctypes.WinDLL("oleaut32")
        self.oleaut32.SysFreeString.argtypes = [ctypes.c_void_p]
        self.user32 = ctypes.WinDLL("user32")
        self.events = []
        kind = ctypes.WINFUNCTYPE(
            None, wintypes.HANDLE, wintypes.DWORD, wintypes.HWND, wintypes.LONG,
            wintypes.LONG, wintypes.DWORD, wintypes.DWORD,
        )
        self._callback = kind(
            lambda _hook, event, window, *_: self.events.append((event, window))
        )
        set_hook = self.user32.SetWinEventHook
        set_hook.restype = wintypes.HANDLE
        set_hook.argtypes = [
            wintypes.DWORD, wintypes.DWORD, wintypes.HMODULE, kind, wintypes.DWORD,
            wintypes.DWORD, wintypes.DWORD,
        ]
        kernel32 = ctypes.WinDLL("kernel32")
        self._hook = set_hook(
            0x8005, 0x800E, None, self._callback, kernel32.GetCurrentProcessId(), 0, 0
        )
        self.user32.UnhookWinEvent.argtypes = [wintypes.HANDLE]

    def stop(self):
        """Ends the collection of events."""
        self.user32.UnhookWinEvent(self._hook)

    def read(self, control):
        """Name, value, role and state."""
        return self.read_window(control.winfo_id())

    def read_window(self, window):
        """The same by window handle."""
        guid, variant = self.facts.Guid, self.facts.Variant
        found = ctypes.c_void_p()
        assert not self.oleacc.AccessibleObjectFromWindow(
            wintypes.HWND(window), 0xFFFFFFFC,
            ctypes.byref(guid.of("618736e0-3c3d-11cf-810c-00aa00389b71")), ctypes.byref(found),
        )
        functions = ctypes.cast(found, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        itself = variant(3, (0, 0, 0), 0, 0)

        def text(place):
            kind = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, variant, ctypes.c_void_p)
            result = ctypes.c_void_p()
            kind(functions[place])(found, itself, ctypes.byref(result))
            said = ctypes.wstring_at(result) if result else None
            self.oleaut32.SysFreeString(result)
            return said

        def number(place):
            kind = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, variant, ctypes.c_void_p)
            result = variant()
            kind(functions[place])(found, itself, ctypes.byref(result))
            return result.value & 0xFFFFFFFF

        answer = text(10), text(11), number(13), number(14)
        ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(functions[2])(found)  # Release
        return answer


@pytest.fixture(name="listener")
def _listener():
    listener = _Listener()
    yield listener
    listener.stop()


@pytest.fixture(name="theme")
def _theme(root):
    return theme_module.Theme(root, "light")


@pytest.fixture(name="speech")
def _speech(root, theme):  # pylint: disable=unused-argument
    speech = speech_module.Speech(root)
    assert speech.works, speech.problem
    return speech


def _focus(control):
    control.focus_force()
    _wait(control, 0.05)


def _wait(control, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        control.update()
        time.sleep(0.005)
    control.update()


@windows_only
def test_controls_have_name_kind_and_state(root, speech, listener):
    """A button, a tick box and a field."""
    ticked = tk.BooleanVar(root, True)
    button = ttk.Button(root, text="Run analysis")
    box = ttk.Checkbutton(root, text="Relative paths", variable=ticked)
    field = ttk.Entry(root)
    field.insert(0, "abc")
    for control in (button, box, field):
        control.pack()
    speech.name(field, "Find in findings")
    root.update()

    # Before any of them had the focus
    assert listener.read(button)[:3:2] == ("Run analysis", 43)
    assert listener.read(field)[:3] == ("Find in findings", "abc", 42)

    for control in (button, box, field):
        _focus(control)
        assert (0x8005, control.winfo_id()) in listener.events
        assert [other for other in (button, box, field)
                if listener.read(other)[3] & _FOCUSED] == [control]
    assert listener.read(button)[0::2] == ("Run analysis", 43)
    assert listener.read(box)[0::2] == ("Relative paths", 44)
    assert listener.read(box)[3] & _CHECKED
    assert listener.read(field)[:3] == ("Find in findings", "abc", 42)

    _focus(box)
    for event in ("<KeyPress-space>", "<KeyRelease-space>"):
        box.event_generate(event)
    _wait(box, 0.05)
    assert not listener.read(box)[3] & _CHECKED
    assert (0x800A, box.winfo_id()) in listener.events


@windows_only
def test_typing_and_deleting_change_the_content(root, speech, listener):
    """With each key, the field tells its new content."""
    field = ttk.Entry(root)
    field.insert(0, "abc")
    field.pack()
    speech.name(field, "Find")
    root.update()
    _focus(field)
    for key, content in (("BackSpace", "ab"), ("x", "abx"), ("Home", "abx"), ("Delete", "bx")):
        listener.events.clear()
        for event in ("KeyPress", "KeyRelease"):
            field.event_generate(f"<{event}-{key}>")
        _wait(field, 0.5)
        assert listener.read(field)[1] == field.get() == content
        assert (0x800E, field.winfo_id()) in listener.events


@windows_only
def test_moving_in_a_table_says_the_row(root, theme, speech, listener):
    """Also if the table scrolls and Tk's own choice stays at the last line."""
    table = table_module.Table(root, theme, [table_module.Column("Number", 90)])
    table.frame.pack(fill="both", expand=True)
    speech.name(table.tree, "Findings", table.spoken)
    table.set_rows([(number,) for number in range(40)])
    root.update()
    _focus(table.tree)
    assert listener.read(table.tree)[:3] == ("Findings", "40 rows, none chosen", 33)

    for number in range(20):
        listener.events.clear()
        table.tree.event_generate("<KeyPress-Down>")  # also while the key is held
        _wait(table.tree, 0.02)
        assert listener.read(table.tree)[1] == f"Number {number}; row {number + 1} of 40"
        assert (0x800E, table.tree.winfo_id()) in listener.events


@windows_only
def test_message_is_said_and_the_real_value_comes_back(root, speech, listener):
    """A result that appears away from the focus."""
    field = ttk.Entry(root)
    field.insert(0, "abc")
    field.pack()
    speech.name(field, "Find")
    root.update()
    _focus(field)
    speech.announce("first")
    speech.announce("Analysis finished")
    heard = set()
    end = time.monotonic() + 1.6
    while time.monotonic() < end:
        root.update()
        heard.add(listener.read(field)[1])
        time.sleep(0.02)
    assert heard == {"abc", "Analysis finished"}
    assert listener.read(field)[1] == "abc"


@windows_only
def test_keys_in_a_text_say_what_they_reach(root, speech, monkeypatch):
    """Tk does not tell Windows where the text cursor is."""
    said = []
    monkeypatch.setattr(speech, "_say", lambda _control, text: said.append(text))
    text = tk.Text(root)
    text.insert("1.0", "one two\n\nend")
    text.pack()
    speech.name(text, "Details")
    root.update()
    text.mark_set("insert", "1.0")
    _focus(text)
    for key, state in (("Right", 0), ("Down", 0), ("Down", 0), ("End", 0), ("Right", 1)):
        if (key, state) == ("Right", 1):
            text.tag_add("sel", "1.0", "1.3")
        else:
            text.event_generate(f"<KeyPress-{key}>")
        text.event_generate(f"<KeyRelease-{key}>", state=state)
        _wait(text, 0.05)
    assert said == ["n", "empty line", "end", "end of line", "selected one"]


@windows_only
def test_open_list_of_a_combo_box_says_its_entry(root, speech, listener):
    """tkinter does not know this list, which Tk makes by itself."""
    box = ttk.Combobox(root, values=["All", "High"], state="readonly")
    box.current(0)
    box.pack()
    speech.name(box, "Severity")
    root.update()
    _focus(box)
    assert listener.read(box)[:3] == ("Severity", "All", 46)

    listed = str(root.tk.call("ttk::combobox::PopdownWindow", box)) + ".f.l"
    root.tk.call("ttk::combobox::Post", box)
    _wait(root, 0.3)
    root.tk.call("focus", "-force", listed)
    _wait(root, 0.05)
    for event in ("<KeyPress-Down>", "<KeyRelease-Down>"):
        root.tk.call("event", "generate", listed, event)
    _wait(root, 0.1)
    window = int(str(root.tk.call("winfo", "id", listed)), 0)
    assert listener.read_window(window)[1:3] == ("High", 33)
    assert (0x800E, window) in listener.events

    listener.events.clear()
    root.tk.call("event", "generate", listed, "<Escape>")
    _wait(root, 0.1)
    assert window not in [changed for _, changed in listener.events]


@windows_only
def test_disabled_controls_are_said_to_be_unavailable(root, speech, listener):
    """They can still be read with the keys of the screen reader."""
    button = ttk.Button(root, text="Save report")
    button.pack()
    root.update()
    _focus(button)
    for state, unavailable in (("disabled", _UNAVAILABLE), ("!disabled", 0)):
        listener.events.clear()
        button.state([state])
        speech.changed(button)
        root.update()
        assert listener.read(button)[3] & _UNAVAILABLE == unavailable
        assert (0x800A, button.winfo_id()) in listener.events
    assert speech.name_of(button) == "Save report"


def test_window_works_if_windows_refuses(root, monkeypatch):
    """Without screen reader support the window is still usable, and says why."""
    if sys.platform == "win32":
        def refuse():
            raise OSError("refused")
        monkeypatch.setattr(speech_module.facts, "Annotator", refuse)
    speech = speech_module.Speech(root)
    button = ttk.Button(root, text="Open")
    button.pack()
    speech.announce("message")
    root.update()
    _focus(button)
    assert not speech.works and speech.problem
    assert speech.name_of(button) == "Open"


def test_names_of_closed_controls_are_forgotten(root):
    """Dialogs are opened and closed many times."""
    speech = speech_module.Speech(root)
    field = ttk.Entry(root)
    speech.name(field, "Find", lambda: "")
    field.pack()
    root.update()
    field.destroy()
    root.update()
    assert not speech._names and not speech._contents  # pylint: disable=protected-access
