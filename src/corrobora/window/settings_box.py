"""The small window with the settings: colours and text size. They work at once."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from .layout import after_theme
from .text import visible
from .theme import MODES, TEXT_SIZES, WORK, Theme

MODE_NAMES = dict(zip(MODES, ("As in Windows", "Light", "Dark")))
_CONTRAST = "A contrast theme of Windows is on. It sets the colours."


class SettingsBox:  # pylint: disable=too-many-instance-attributes
    """Made once, and hidden while it is closed. ``mode`` is shared with the menu."""

    def __init__(self, theme: Theme, mode: tk.StringVar, note: Callable[[], str]) -> None:
        """``note`` says whether the settings are saved."""
        self.theme = theme
        self.box = tk.Toplevel(theme.root)
        self.box.withdraw()
        self.box.title("Settings")
        self.box.resizable(False, False)
        self.box.transient(theme.root)
        self.size = tk.IntVar(self.box, theme.text_size)
        self._back: tk.Misc | None = None  # where the focus was
        px = theme.px
        frame = ttk.Frame(self.box, padding=px(14))
        frame.pack(fill="both", expand=True)
        card = self._card(frame, "Colours")
        self.modes = [
            ttk.Radiobutton(
                card, text=name, value=key, variable=mode, command=lambda: theme.apply(mode.get())
            ) for key, name in MODE_NAMES.items()
        ]
        self.contrast = ttk.Label(card, text=_CONTRAST)
        card = self._card(frame, "Text size")
        self.sizes = [
            ttk.Radiobutton(
                card, text=f"{size} %", value=size, variable=self.size,
                command=lambda: theme.set_text_size(self.size.get()),
            ) for size in TEXT_SIZES
        ]
        for button in (*self.modes, *self.sizes):
            button.pack(anchor="w")
        self._note = note
        self.note = ttk.Label(frame, style="Quiet.TLabel", justify="left", wraplength=px(380))
        self.note.pack(anchor="w", pady=(0, px(12)))
        self.close_button = ttk.Button(frame, text="Close", command=self.close)
        self.close_button.pack(anchor="e")
        self.box.protocol("WM_DELETE_WINDOW", self.close)
        self.box.bind("<Escape>", lambda _: self.close())
        after_theme(self.box, theme, self._refresh)
        theme.root.bind(WORK, lambda _: self._tell(), add="+")
        self._refresh()

    def open(self) -> None:
        """Shows it in front, over the upper part of the main window."""
        root, px = self.theme.root, self.theme.px
        if self.box.state() == "withdrawn":
            self._back = root.focus_get()
            self._refresh()
            self.box.geometry(f"+{root.winfo_rootx() + px(60)}+{root.winfo_rooty() + px(60)}")
            self.box.deiconify()
        self.box.lift()
        self.box.update_idletasks()
        self.theme.paint_title(self.box)
        self._keep_on_screen()
        buttons = self.sizes if self.theme.contrast else self.modes
        next(button for button in buttons if button.instate(["selected"])).focus_force()

    def close(self) -> None:
        """Hides it, and gives the focus back."""
        self.box.withdraw()
        back = self._back
        if back and back.winfo_exists():
            # With large text, the button that opened this window is hidden.
            (back if back.winfo_viewable() else back.tk_focusNext()).focus_set()

    def _card(self, frame: ttk.Frame, title: str) -> ttk.Labelframe:
        card = ttk.Labelframe(frame, text=title, padding=self.theme.px(12))
        card.pack(fill="x", pady=(0, self.theme.px(12)))
        return card

    def _tell(self) -> None:
        self.note.configure(text=visible(self._note()))

    def _refresh(self) -> None:
        """The look can also be changed in the menu, by a key, or in Windows."""
        self.size.set(self.theme.text_size)
        self._tell()
        self.box.configure(background=self.theme.colours["bg"])
        for button in self.modes:
            button.state(["disabled" if self.theme.contrast else "!disabled"])
        if self.theme.contrast:
            self.contrast.pack(anchor="w")
        else:
            self.contrast.pack_forget()
        if self.box.state() != "withdrawn":
            self.theme.paint_title(self.box)
            self._keep_on_screen()

    def _keep_on_screen(self) -> None:
        """Large text makes it taller. Its lower edge, with the button, must stay visible."""
        box = self.box
        box.update_idletasks()
        end = box.winfo_vrooty() + (box.winfo_vrootheight() or box.winfo_screenheight())
        # Room for the title bar of this window and for the taskbar
        highest = end - box.winfo_reqheight() - self.theme.px(90)
        if box.winfo_y() > highest:
            box.geometry(f"+{box.winfo_x()}+{max(0, highest)}")
