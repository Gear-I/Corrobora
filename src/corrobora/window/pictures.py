"""The icon and the logo of the window. Without them, the window works all the same."""

from __future__ import annotations

import logging
import tkinter as tk
from pathlib import Path

from .theme import Theme

ICON_SIZES = (16, 20, 24, 32, 40, 48, 64, 256)
LOGO_WIDTHS = (200, 250, 300, 400)
_FOLDER = Path(__file__).with_name("pictures")

logger = logging.getLogger(__name__)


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


def logo(theme: Theme) -> tk.PhotoImage | None:
    """The logo in the size for this screen. Whoever shows it must also keep it."""
    fitting = [width for width in LOGO_WIDTHS if width <= theme.px(LOGO_WIDTHS[0])]
    name = f"logo_{max(fitting, default=LOGO_WIDTHS[0])}.png"
    try:
        return _read(theme.root, name)
    except (OSError, tk.TclError) as error:
        logger.warning("The logo can't be shown: %s", error)
        return None
