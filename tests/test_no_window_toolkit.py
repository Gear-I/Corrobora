"""Only the GUI's own file needs a window toolkit."""

from __future__ import annotations

import subprocess
import sys

_SCRIPT = """
import importlib, pkgutil, sys

for toolkit in ("PyQt5", "PySide6", "tkinter", "_tkinter"):
    sys.modules[toolkit] = None  # Importing it now fails.

import corrobora

names = [
    module.name
    for module in pkgutil.walk_packages(corrobora.__path__, "corrobora.")
    if module.name != "corrobora.parsers.corrobora_gui"
]
for name in names:
    importlib.import_module(name)

from corrobora.parsers.analysis import run_analysis

assert "corrobora.parsers.analysis" in names
assert run_analysis([], [], [], []).error is None
"""


def test_everything_but_the_gui_file_works_without_a_window_toolkit():
    """Imports every other module, and runs an analysis without files."""
    done = subprocess.run(
        [sys.executable, "-c", _SCRIPT], capture_output=True, text=True, check=False
    )

    assert done.returncode == 0, done.stderr
