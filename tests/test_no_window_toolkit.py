"""Only the files of the windows need a window toolkit."""

from __future__ import annotations

import subprocess
import sys

_SCRIPT = """
import importlib, pkgutil, sys

TOOLKITS = ("PyQt5", "PySide6", "tkinter", "_tkinter")
WINDOW_FILES = (
    "corrobora.window.theme", "corrobora.window.styles",
    "corrobora.window.table", "corrobora.window.speech", "corrobora.window.layout",
    "corrobora.window.check_list", "corrobora.window.pages", "corrobora.window.main_window",
    "corrobora.window.result_pages", "corrobora.window.check_page",
    "corrobora.window.byte_view", "corrobora.window.pictures",
    "corrobora.window.settings_box", "corrobora.window.saved_look",
    "corrobora.window.new_file",
)
IMAGE_LIBRARIES = ("pytsk3", "pyewf", "pyvhdi", "pyvmdk")  # The "images" extra is optional.

for toolkit in TOOLKITS:
    sys.modules[toolkit] = None  # Importing it now fails.

import corrobora

names = [
    module.name
    for module in pkgutil.walk_packages(corrobora.__path__, "corrobora.")
    if module.name not in WINDOW_FILES
]
for name in names:
    try:
        importlib.import_module(name)
    except ModuleNotFoundError as error:
        if error.name not in IMAGE_LIBRARIES:
            raise

from corrobora.parsers.analysis import run_analysis

assert "corrobora.parsers.analysis" in names
assert "corrobora.window.session" in names
assert run_analysis([], [], [], []).error is None
"""


def test_everything_but_the_window_files_works_without_a_window_toolkit():
    """Imports every other module, and runs an analysis without files."""
    done = subprocess.run(
        [sys.executable, "-c", _SCRIPT], capture_output=True, text=True, check=False
    )

    assert done.returncode == 0, done.stderr
