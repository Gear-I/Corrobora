"""What the tests of the new window share."""

from __future__ import annotations

import sys
import time

import pytest


def _new_window(tkinter):
    """On Windows, Tk was seen to fail to read one of its own files for a moment."""
    for _ in range(4 if sys.platform == "win32" else 0):
        try:
            return tkinter.Tk()
        except tkinter.TclError:
            time.sleep(0.5)
    return tkinter.Tk()


@pytest.fixture(name="root")
def _root(monkeypatch):
    """A window that does not depend on the settings of this computer."""
    tkinter = pytest.importorskip("tkinter")
    theme = pytest.importorskip("corrobora.window.theme")
    monkeypatch.setattr(theme, "contrast_colours", lambda: None)
    monkeypatch.setattr(theme, "system_is_dark", lambda: False)
    try:
        root = _new_window(tkinter)
    except tkinter.TclError as error:
        pytest.skip(f"no window possible: {error}")
    root.geometry("500x200+50+50")
    problems = []
    root.report_callback_exception = lambda *problem: problems.append(problem)
    yield root
    root.destroy()
    assert not problems
