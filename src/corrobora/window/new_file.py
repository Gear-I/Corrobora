"""Asks where to save a new file.

Only for the folder: when "Save" is clicked in the save dialog of Windows, Windows creates an
empty file in the chosen folder and deletes it again, before this program gets the name and can
refuse it. So that dialog writes into the evidence if its folder is chosen. The dialog for a
folder writes nothing.
"""

from __future__ import annotations

import os
import tkinter as tk
from pathlib import Path
from tkinter import filedialog

LOG = "corrobora_log{}.txt"
REPORT = "corrobora_report{}.html"
PROFILE = "corrobora_profile{}.json"
CHECKS = "corrobora_checks{}.jsonl"
SAMPLE = "sample{}_MFT"  # A case is searched for files with this ending.


def ask_for_new_file(
    parent: tk.Misc, title: str, name: str, start: str | Path | None = None
) -> str:
    """Ask for a folder, and return a file in it that does not exist, or "" if cancelled.

    Nothing is created. Whoever creates the file has to check first that it is not in the evidence.

    Args:
        parent: The dialog belongs to this window.
        title: What the folder is for.
        name: One of the names above. ``{}`` stays empty, or becomes ``_2``, ``_3`` and so on.
        start: The folder that is shown first. If there is none, the home folder: otherwise, Windows
            shows the last one that was used, which can be the evidence.
    """
    first = str(start or "").strip()
    chosen = filedialog.askdirectory(
        parent=parent, title=title, mustexist=True,
        initialdir=first if os.path.isdir(first) else str(Path.home()),
    )
    return str(unused_file(Path(chosen), name)) if chosen else ""


def unused_file(folder: Path, name: str) -> Path:
    """Return the first file with this name that does not exist in the folder."""
    number, unused = 1, folder / name.format("")
    while os.path.lexists(unused):
        number += 1
        unused = folder / name.format(f"_{number}")
    return unused
