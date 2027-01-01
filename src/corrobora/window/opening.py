"""Opens a file or folder with the program that this computer uses for it."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def open_with_system(path: Path) -> None:
    """Open a report in the browser, or a folder.

    Raises:
        OSError: If it can't be opened.
    """
    if not path.exists():
        raise FileNotFoundError(f"'{path}' does not exist any more.")
    if sys.platform == "win32":
        os.startfile(path)  # pylint: disable=no-member
        return
    opener = "open" if sys.platform == "darwin" else "xdg-open"
    try:
        subprocess.run([opener, str(path)], check=True, capture_output=True, timeout=20)
    except subprocess.SubprocessError as error:
        raise OSError(f"'{path}' could not be opened: {error}") from error
