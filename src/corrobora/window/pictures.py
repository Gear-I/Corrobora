"""The icon and the emblem of the window. Without them, the window works all the same."""

from __future__ import annotations

import ctypes
import logging
import sys
import tkinter as tk
from pathlib import Path

from .theme import Theme

ICON_SIZES = (16, 20, 24, 32, 40, 48, 64, 256)
EMBLEM_SIZES = (48, 60, 72, 96)
_FOLDER = Path(__file__).with_name("pictures")

logger = logging.getLogger(__name__)


def own_taskbar_button() -> None:
    """Keeps the taskbar of Windows from showing the icon of Python, which runs the window.

    Must be called before the first window is made.
    """
    if sys.platform != "win32":
        return
    try:
        name_it = ctypes.WinDLL("shell32").SetCurrentProcessExplicitAppUserModelID
        name_it.argtypes, name_it.restype = [ctypes.c_wchar_p], ctypes.HRESULT
        name_it("Corrobora.Window")
    except (OSError, AttributeError) as error:
        logger.warning("The taskbar can't show the icon of Corrobora: %s", error)


def _read(root: tk.Tk, name: str) -> tk.PhotoImage:
    # Tk was seen to fail for a moment when it opens a file itself.
    return tk.PhotoImage(master=root, data=(_FOLDER / name).read_bytes())


def set_icon(root: tk.Tk) -> bool:
    """Shows the icon in the title bar and the taskbar. Returns whether it worked."""
    try:
        # The system takes the sizes that it needs.
        root.iconphoto(
            True, *(_read(root, f"icon_{size}.png") for size in ICON_SIZES)
        )
    except (OSError, tk.TclError) as error:
        logger.warning("The icon of the window can't be shown: %s", error)
        return False
    return True


def emblem(theme: Theme) -> tk.PhotoImage | None:
    """The emblem of the logo in the size for this screen. Whoever shows it must also keep it."""
    smallest = EMBLEM_SIZES[0]
    fitting = [size for size in EMBLEM_SIZES if size <= theme.px(smallest)]
    name = f"emblem_{max(fitting, default=smallest)}.png"
    try:
        return _read(theme.root, name)
    except (OSError, tk.TclError) as error:
        logger.warning("The emblem can't be shown: %s", error)
        return None
