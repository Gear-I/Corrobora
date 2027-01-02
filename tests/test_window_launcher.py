"""``corrobora-gui`` opens the window, or says why it can't."""

from __future__ import annotations

import logging
import subprocess
import sys
import tomllib
from pathlib import Path
from unittest import mock

import pytest

from corrobora.window import launcher, opening
from corrobora.window.log_lines import LogLines


def test_command_is_installed():
    """Without any extra package."""
    setup = Path(__file__).parent.parent / "pyproject.toml"
    commands = tomllib.loads(setup.read_text(encoding="utf-8"))["project"]
    assert commands["scripts"]["corrobora-gui"] == "corrobora.window.launcher:main"
    assert "qt" not in str(commands).casefold()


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


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows has this name")
def test_the_taskbar_knows_corrobora_before_the_window(monkeypatch):
    """Otherwise it shows the icon of Python. A new process, as the name stays."""
    pytest.importorskip("tkinter")
    code = """
import ctypes, tkinter
from corrobora.window import launcher

def look():
    name = ctypes.c_wchar_p()
    ctypes.WinDLL("shell32").GetCurrentProcessExplicitAppUserModelID(ctypes.byref(name))
    print(name.value)
    raise tkinter.TclError("seen enough")

tkinter.Tk = look
launcher.main()
"""
    monkeypatch.setenv("PYTHONPATH", str(Path(launcher.__file__).parents[2]))
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, timeout=60
    )
    assert done.stdout.strip() == "Corrobora.Window"


@pytest.mark.usefixtures("tidy")
def test_window_opens_logs_and_closes(root, monkeypatch, tmp_path):
    """An unexpected error is shown and logged, and the window goes on."""
    main_window = pytest.importorskip("corrobora.window.main_window")
    saved_look = pytest.importorskip("corrobora.window.saved_look")
    look = tmp_path / "window.json"
    look.write_text('{"colours": "dark", "text_size": 125}', encoding="utf-8")
    monkeypatch.setattr(saved_look, "look_file", lambda: look)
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
    assert made[0].theme.dark and made[0].mode.get() == "dark"
    assert made[0].theme.text_size == 125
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


@pytest.mark.parametrize("code", [None, 0, 3])
def test_other_systems_open_it_without_waiting(monkeypatch, tmp_path, code):
    """The program that is started can run until the report is closed."""
    wait = mock.Mock(return_value=code)
    if code is None:
        wait.side_effect = subprocess.TimeoutExpired("xdg-open", 1)
    started = mock.Mock(return_value=mock.Mock(wait=wait))
    monkeypatch.setattr(opening.sys, "platform", "linux")
    monkeypatch.setattr(opening.subprocess, "Popen", started)
    if code:
        with pytest.raises(OSError, match="ended with code 3"):
            opening.open_with_system(tmp_path)
    else:
        opening.open_with_system(tmp_path)
    assert started.call_args[0][0] == ["xdg-open", str(tmp_path)]
    assert wait.call_args[0][0] <= 1


def test_opening_a_report_that_is_gone(tmp_path):
    """It can be deleted or moved meanwhile."""
    with pytest.raises(OSError, match="does not exist any more"):
        opening.open_with_system(tmp_path / "report.html")
