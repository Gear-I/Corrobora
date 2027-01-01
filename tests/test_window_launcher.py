"""``corrobora-gui-tk`` opens the new window, or says why it can't."""

from __future__ import annotations

import logging
import sys
import tomllib
from pathlib import Path

import pytest

from corrobora.window import launcher, opening
from corrobora.window.log_lines import LogLines


def test_command_is_installed():
    """Next to the PyQt5 window, which stays as it is."""
    setup = Path(__file__).parent.parent / "pyproject.toml"
    commands = tomllib.loads(setup.read_text(encoding="utf-8"))["project"]["scripts"]
    assert commands["corrobora-gui-tk"] == "corrobora.window.launcher:main"
    assert commands["corrobora-gui"] == "corrobora.gui_launcher:main"


def test_missing_tkinter_is_explained(monkeypatch, capsys):
    """Some Linux systems have it as a package of its own."""
    monkeypatch.setitem(sys.modules, "tkinter", None)
    assert launcher.main() == 1
    assert "python3-tk" in capsys.readouterr().err


def test_missing_screen_is_explained(monkeypatch, capsys):
    """As on a server."""
    tkinter = pytest.importorskip("tkinter")

    def fail():
        raise tkinter.TclError("no display name")

    monkeypatch.setattr(tkinter, "Tk", fail)
    assert launcher.main() == 1
    assert "no display name" in capsys.readouterr().err


@pytest.mark.usefixtures("tidy")
def test_window_opens_logs_and_closes(root, monkeypatch):
    """An unexpected error is shown and logged, and the window goes on."""
    main_window = pytest.importorskip("corrobora.window.main_window")
    made, problems = [], []

    class Window(main_window.MainWindow):
        """Does something wrong, and closes."""

        def __init__(self, *values, **options):
            super().__init__(*values, **options)
            made.append(self)
            self.root.after(50, lambda: 1 / 0)
            self.root.after(300, self.root.quit)

        def problem(self, title, text):
            """Opens no message."""
            problems.append((title, text))

    monkeypatch.setattr(main_window, "MainWindow", Window)
    monkeypatch.setattr(sys.modules["tkinter"], "Tk", lambda: root)
    before = logging.getLogger().handlers[:]
    level = logging.getLogger().level
    callback = root.report_callback_exception
    try:
        assert launcher.main() == 0
    finally:
        root.report_callback_exception = callback
        logging.getLogger().setLevel(level)
    assert logging.getLogger().handlers == before
    assert len(problems) == 1
    title, text = problems[0]
    assert title == "Unexpected error" and "ZeroDivisionError" in text
    assert "ZeroDivisionError" in made[0].log.lines[-1].message


def test_log_survives_a_faulty_message(monkeypatch):
    """The analysis must not stop because of it."""
    monkeypatch.setattr(logging, "raiseExceptions", False)
    log = LogLines()
    for values in (("%d files", ("no number",)), ("%d files", (2,))):
        log.handle(logging.LogRecord("x", logging.INFO, "", 0, values[0], values[1], None))
    assert [line.message for line in log.lines] == ["2 files"]


def test_opening_a_report_that_is_gone(tmp_path):
    """It can be deleted or moved meanwhile."""
    with pytest.raises(OSError, match="does not exist any more"):
        opening.open_with_system(tmp_path / "report.html")
