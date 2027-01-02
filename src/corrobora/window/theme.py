"""Colours and text size of the new window, its title bar, its menus and its controls."""

from __future__ import annotations

import ctypes
import sys
import time
import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk
from types import MappingProxyType
from typing import Any

from .menu_bar import MenuColours, paint_menu_bar
from .styles import BASE, STRONG, TITLE, style_controls

LIGHT = MappingProxyType({
    "bg": "#FFFFFF", "bg2": "#F4F6F8", "text": "#1B1F24", "quiet": "#57606A",
    "accent": "#1F5F99", "on": "#FFFFFF", "line": "#D5DAE0", "hover": "#E3E9EF",
    "border": "#6E7781", "ok": "#1E6B34", "check": "#8A4B00", "problem": "#A32020",
    "head": "#0B2343", "onhead": "#FFFFFF", "gold": "#F2B632",
})
DARK = MappingProxyType({
    "bg": "#14181D", "bg2": "#1F252C", "text": "#E6EDF3", "quiet": "#A3ADB8",
    "accent": "#7DB7EE", "on": "#14181D", "line": "#333B44", "hover": "#2C343D",
    "border": "#8B949E", "ok": "#7CCB8D", "check": "#F0B55A", "problem": "#FF9C94",
    "head": "#0B2343", "onhead": "#FFFFFF", "gold": "#F2B632",
})
MODES = ("system", "light", "dark")
TEXT_SIZES = (100, 125, 150, 175, 200)  # percent
# Sent to the window after every change of colours or of the text size.
CHANGED = "<<CorroboraTheme>>"
# Sent to the window when it has begun or ended a work in the background.
WORK = "<<CorroboraWork>>"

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
        "border": text, "ok": text, "check": text, "problem": text,
        "head": back, "onhead": text, "gold": text,
    }


def sharp_text() -> None:
    """Lets Windows show the program in the real pixels of the screen, not enlarged.

    Must be called before the first window is made.
    """
    if sys.platform == "win32":
        try:
            ctypes.WinDLL("shcore").SetProcessDpiAwareness(1)
        except (OSError, AttributeError):  # Then the text is only less sharp.
            pass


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


class Theme:  # pylint: disable=too-many-instance-attributes
    """The look of one window, so only one for each. A contrast theme of Windows always wins."""

    def __init__(self, root: tk.Tk, mode: str = "system") -> None:
        self.root = root
        self.mode = mode
        self.dark = False
        self.contrast: dict[str, str] | None = None
        self.colours = dict(LIGHT)
        self._menus: list[tk.Menu] = []
        load_menu_command(root)
        self.style = ttk.Style(root)
        self.style.theme_use(BASE)
        self.fonts = self._make_fonts()
        self.text_size = 100
        self._texts: list[tk.Text] = []
        self._size_text()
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
        style_controls(self.style, self.colours, self.px)
        self._paint_lists()
        self._texts = [text for text in self._texts if text.winfo_exists()]
        for text in self._texts:
            self._paint_text(text)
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

    def text(self, parent: tk.Misc, *, same_width: bool = False, **options: Any) -> tk.Text:
        """A text field whose colours follow the theme. ttk has none of its own."""
        text = tk.Text(parent, font="TkFixedFont" if same_width else "TkTextFont", **options)
        self._texts.append(text)
        self._paint_text(text)
        return text

    def px(self, size: float) -> int:
        """Pixels at 96 dpi as pixels of this screen."""
        return round(size * self.root.winfo_fpixels("1i") / 96)

    @property
    def row_height(self) -> int:
        """The height of a row in a table."""
        return self.fonts["text"].metrics("linespace") + self.px(7)

    def set_text_size(self, percent: int) -> None:
        """Changes the text size of the whole window. ``percent`` is one of TEXT_SIZES."""
        if percent not in TEXT_SIZES:
            raise ValueError(f"unknown text size: {percent}")
        self.text_size = percent
        self._size_text()
        self.root.event_generate(CHANGED)

    def _make_fonts(self) -> dict[str, tkfont.Font]:
        """Changing one of these named fonts changes every control that uses it."""
        fonts = {
            name: tkfont.nametofont(font, self.root) for name, font in (
                ("text", "TkDefaultFont"), ("field", "TkTextFont"), ("menu", "TkMenuFont"),
                ("heading", "TkHeadingFont"), ("same width", "TkFixedFont"),
            )
        }
        family = fonts["text"].actual("family")
        for name, font in (("strong", STRONG), ("title", TITLE)):
            fonts[name] = tkfont.Font(self.root, name=font, family=family, weight="bold")
        if "Consolas" in tkfont.families(self.root):
            fonts["same width"].configure(family="Consolas")
        return fonts

    def _size_text(self) -> None:
        points = 9 * self.text_size / 100
        for name, font in self.fonts.items():
            font.configure(size=round(points * 1.45 if name == "title" else points))
        self.style.configure("Treeview", rowheight=self.row_height)
        for name in ("TCheckbutton", "TRadiobutton"):
            self.style.configure(name, indicatorsize=self.px(14 * self.text_size / 100))

    def _paint_lists(self) -> None:
        """The lists of combo boxes. Tk makes each one when it is opened first, and keeps it."""
        colours = {
            "background": "bg", "foreground": "text",
            "selectBackground": "accent", "selectForeground": "on",
        }
        for option, name in colours.items():
            self.root.option_add(f"*TCombobox*Listbox.{option}", self.colours[name])
        call, split = self.root.tk.call, self.root.tk.splitlist
        paths = ["."]
        for path in paths:
            paths.extend(split(call("winfo", "children", path)))
            if str(path).endswith(".popdown.f.l"):
                for option, name in colours.items():
                    call(path, "configure", f"-{option.lower()}", self.colours[name])

    def _paint_text(self, text: tk.Text) -> None:
        c = self.colours
        text.configure(
            background=c["bg"], foreground=c["text"], insertbackground=c["text"],
            selectbackground=c["accent"], selectforeground=c["on"], relief="flat",
            borderwidth=0, highlightthickness=1, highlightbackground=c["border"],
            highlightcolor=c["accent"],
        )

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

    def paint_title(self, window: tk.Tk | tk.Toplevel) -> None:
        """Makes the title bar dark or light, which belongs to Windows."""
        if sys.platform != "win32":
            return
        dark = ctypes.c_int(self.dark)
        use_dark_title = 20  # DWMWA_USE_IMMERSIVE_DARK_MODE. Older Windows refuses it.
        ctypes.WinDLL("dwmapi").DwmSetWindowAttribute(
            ctypes.c_void_p(int(window.wm_frame(), 16)), use_dark_title, ctypes.byref(dark),
            ctypes.sizeof(dark),
        )

    def _paint_frame(self) -> None:
        """The title bar and the menu bar, which belong to Windows."""
        if sys.platform != "win32":
            return
        window = int(self.root.wm_frame(), 16)
        if window == self.root.winfo_id():
            return  # Not shown yet. _shown follows.
        self.paint_title(self.root)
        names = ("bg2", "text", "quiet", "hover", "line")
        paint_menu_bar(
            window, MenuColours(*(self.colours[n] for n in names)) if self.dark else None
        )
