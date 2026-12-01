"""Tests for :mod:`corrobora.gui_launcher` (the ``corrobora-gui`` entry point)."""

# pylint: disable=missing-function-docstring

from __future__ import annotations

import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

from corrobora import gui_launcher

_SRC = Path(__file__).resolve().parent.parent / "src"


def test_missing_pyqt5_prints_install_hint():
    # Run in a fresh interpreter: other tests may already have imported
    # PyQt5 and the GUI. A None entry in sys.modules makes "import PyQt5"
    # fail as if it were not installed.
    code = (
        "import sys; sys.modules['PyQt5'] = None; "
        "from corrobora.gui_launcher import main; raise SystemExit(main())"
    )
    env = {**os.environ, "PYTHONPATH": str(_SRC) + os.pathsep + os.environ.get("PYTHONPATH", "")}
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=False
    )
    assert result.returncode == 1
    assert "needs PyQt5" in result.stderr
    assert 'pip install "corrobora[gui]"' in result.stderr
    assert "Traceback" not in result.stderr


def test_other_missing_module_is_not_hidden(monkeypatch):
    monkeypatch.setitem(sys.modules, "corrobora.parsers.corrobora_gui", None)
    import corrobora.parsers as parsers_package  # pylint: disable=import-outside-toplevel

    monkeypatch.delattr(parsers_package, "corrobora_gui", raising=False)

    with pytest.raises(ModuleNotFoundError):
        gui_launcher.main()


def test_runs_gui_when_available(monkeypatch):
    calls: list[str] = []
    fake = types.ModuleType("corrobora.parsers.corrobora_gui")
    fake.main = lambda: calls.append("main")  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "corrobora.parsers.corrobora_gui", fake)
    import corrobora.parsers as parsers_package  # pylint: disable=import-outside-toplevel

    monkeypatch.setattr(parsers_package, "corrobora_gui", fake, raising=False)

    assert gui_launcher.main() == 0
    assert calls == ["main"]
