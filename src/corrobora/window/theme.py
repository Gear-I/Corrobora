"""Light and dark colours of the new window, its title bar and its menus."""

from __future__ import annotations

import ctypes
import sys
import time
import tkinter as tk
from types import MappingProxyType

from .menu_bar import MenuColours, paint_menu_bar

LIGHT = MappingProxyType({
    "bg": "#FFFFFF", "bg2": "#F4F6F8", "text": "#1B1F24", "quiet": "#57606A",
    "accent": "#1F5F99", "on": "#FFFFFF", "line": "#D5DAE0", "hover": "#E3E9EF",
})
DARK = MappingProxyType({
    "bg": "#14181D", "bg2": "#1F252C", "text": "#E6EDF3", "quiet": "#A3ADB8",
    "accent": "#7DB7EE", "on": "#14181D", "line": "#333B44", "hover": "#2C343D",
})
MODES = ("system", "light", "dark")
# Sent to the window after every change of colours.
CHANGED = "<<CorroboraTheme>>"

_MENU_OPTIONS = MappingProxyType({
    "background": "bg2", "foreground": "text", "activebackground": "accent",
    "activeforeground": "on", "disabledforeground": "quiet", "selectcolor": "text",
})


def system_is_dark() -> bool:
    """Whether programs should be dark, as set in Windows. False on other systems."""
    if sys.platform != "win32":
        return False
    import winreg  # pylint: disable=import-outside-toplevel,import-error

    place = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, place) as key:
            return winreg.QueryValueEx(key, "AppsUseLightTheme")[0] == 0
    except OSError:  # never changed on this computer
        return False


class _HighContrast(ctypes.Structure):
    """HIGHCONTRASTW"""

    _fields_ = [("size", ctypes.c_uint), ("flags", ctypes.c_uint), ("scheme", ctypes.c_wchar_p)]


def contrast_colours() -> dict[str, str] | None:
    """The colours of the contrast theme that is switched on in Windows, or None."""
    if sys.platform != "win32":
        return None
    user32 = ctypes.WinDLL("user32")
    state = _HighContrast(ctypes.sizeof(_HighContrast))
    get_high_contrast = 0x0042
    if not user32.SystemParametersInfoW(get_high_contrast, state.size, ctypes.byref(state), 0):
        return None
    if not state.flags & 1:
        return None

    def colour(number: int) -> str:
        red, green, blue, _ = user32.GetSysColor(number).to_bytes(4, "little")
        return f"#{red:02X}{green:02X}{blue:02X}"

    back, text, chosen = colour(5), colour(8), colour(13)
    return {
        "bg": back, "bg2": back, "text": text, "quiet": colour(17),
        "accent": chosen, "on": colour(14), "line": text, "hover": back,
    }


def load_menu_command(root: tk.Misc) -> None:
    """Makes sure that Tk can show a menu bar.

    Tk reads the command for this from a file when the first menu bar is set. On Windows,
    opening that file was seen to fail for a moment. Tk does not try again and reports
    nothing, and the window has no menu bar.
    """
    for _ in range(20):
        try:
            if not root.tk.eval("info commands ::tk::MenuDup"):
                root.tk.eval("source [file join $::tk_library tearoff.tcl]")
            return
        except tk.TclError:
            time.sleep(0.05)
    raise tk.TclError("Tk could not load its command for menu bars, tearoff.tcl")


class Theme:
    """The colours of one window. A contrast theme of Windows always wins."""

    def __init__(self, root: tk.Tk, mode: str = "system") -> None:
        self.root = root
        self.mode = mode
        self.dark = False
        self.contrast: dict[str, str] | None = None
        self.colours = dict(LIGHT)
        self._menus: list[tk.Menu] = []
        load_menu_command(root)
        self.apply(mode)
        # Tk makes the outer window, which has the title and the menu bar, when it is shown.
        root.bind("<Map>", self._shown, add="+")

    def apply(self, mode: str) -> None:
        """Changes the colours now. ``mode`` is one of :data:`MODES`."""
        if mode not in MODES:
            raise ValueError(f"unknown mode: {mode}")
        self.mode = mode
        self.contrast = contrast_colours()
        self.dark = not self.contrast and self._wants_dark()
        self.colours = self.contrast or dict(DARK if self.dark else LIGHT)
        self.root.configure(background=self.colours["bg"])
        self._menus = [menu for menu in self._menus if menu.winfo_exists()]
        for menu in self._menus:
            self._paint_menu(menu)
        self._paint_frame()
        self.root.event_generate(CHANGED)

    def follow_system(self) -> bool:
        """Takes over a change of the settings in Windows. Meant to be called regularly."""
        if contrast_colours() == self.contrast and (
            self.contrast or self._wants_dark() == self.dark
        ):
            return False
        self.apply(self.mode)
        return True

    def menu(self, parent: tk.Misc) -> tk.Menu:
        """A menu, or a menu bar, whose colours follow the theme."""
        menu = tk.Menu(parent, tearoff=False)
        self._menus.append(menu)
        self._paint_menu(menu)
        return menu

    def _wants_dark(self) -> bool:
        return self.mode == "dark" or self.mode == "system" and system_is_dark()

    def _paint_menu(self, menu: tk.Menu) -> None:
        for option, name in _MENU_OPTIONS.items():
            # Light menus and contrast themes keep the colours of the system.
            usual = menu.configure(option)[3]
            menu.configure({option: self.colours[name] if self.dark else usual})

    def _shown(self, event: tk.Event) -> None:
        if event.widget is self.root:
            self._paint_frame()

    def _paint_frame(self) -> None:
        """The title bar and the menu bar, which belong to Windows."""
        if sys.platform != "win32":
            return
        window = int(self.root.wm_frame(), 16)
        if window == self.root.winfo_id():
            return  # Not shown yet. _shown follows.
        dark = ctypes.c_int(self.dark)
        use_dark_title = 20  # DWMWA_USE_IMMERSIVE_DARK_MODE. Older Windows refuses it.
        ctypes.WinDLL("dwmapi").DwmSetWindowAttribute(
            ctypes.c_void_p(window), use_dark_title, ctypes.byref(dark), ctypes.sizeof(dark)
        )
        names = ("bg2", "text", "quiet", "hover", "line")
        paint_menu_bar(
            window, MenuColours(*(self.colours[n] for n in names)) if self.dark else None
        )
