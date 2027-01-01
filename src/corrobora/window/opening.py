"""Opens a file or folder with the program that this computer uses for it."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

_SOON = 1  # second. An error comes within it; a window must not stand still for longer.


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
    nothing = subprocess.DEVNULL
    # pylint: disable-next=consider-using-with
    started = subprocess.Popen([opener, str(path)], stdin=nothing, stdout=nothing, stderr=nothing)
    try:
        code = started.wait(_SOON)
    except subprocess.TimeoutExpired:  # It can run until the other program is closed.
        return
    if code:
        raise OSError(f"'{path}' could not be opened: {opener} ended with code {code}.")
