"""Parts that arrange other parts. They adapt to narrow windows and large text."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable, Iterable, Sequence
from tkinter import ttk

from .text import visible
from .theme import CHANGED, Theme
from .workflow import Notice

# A sign and a word, so that nothing depends on a colour alone
_SIGNS = {"problem": "✕ Problem", "check": "▲ Check", "ok": "✓ Fine", "quiet": "○ Note"}


def after_theme(control: tk.Misc, theme: Theme, action: Callable[[], None]) -> None:
    """Runs the action after each change of the look, as long as the control exists."""
    def run() -> None:
        if control.winfo_exists():
            action()

    theme.root.bind(CHANGED, lambda _: theme.root.after_idle(run), add="+")


def wrapped(parent: tk.Misc, text: str = "", style: str = "TLabel") -> ttk.Label:
    """A label that breaks its lines at its own width."""
    # Before it is shown, it would otherwise ask for the width of the whole text.
    label = ttk.Label(
        parent, text=text, style=style, justify="left", wraplength=parent.winfo_fpixels("6i")
    )

    def fit(event: tk.Event) -> None:
        if event.width >= 80 and abs(float(str(label.cget("wraplength"))) - event.width) > 2:
            label.configure(wraplength=event.width)

    label.bind("<Configure>", fit)
    return label


class Row:  # pylint: disable=too-few-public-methods
    """A row that breaks into more rows if the window is narrow or the text is large."""

    def __init__(self, parent: tk.Misc, theme: Theme) -> None:
        self.frame = ttk.Frame(parent)
        self._gap = theme.px(6)
        self._groups: list[tuple[tk.Widget, ...]] = []
        self.frame.bind("<Configure>", lambda _: self._arrange())

    def add(self, *controls: tk.Widget) -> None:
        """Controls added together stay together, such as a label and its field."""
        self._groups.append(controls)
        for control in controls:
            control.bind("<Configure>", lambda _: self.frame.after_idle(self._arrange), add="+")
        self._arrange()

    def _arrange(self) -> None:
        if not self.frame.winfo_exists():
            return
        width = self.frame.winfo_width()
        if width < 80:  # not shown yet
            width = self.frame.winfo_toplevel().winfo_width()
        x = y = tall = 0
        for group in self._groups:
            needed = sum(c.winfo_reqwidth() + self._gap for c in group) - self._gap
            if x and x + needed > width:
                x, y, tall = 0, y + tall + self._gap, 0
            height = max(c.winfo_reqheight() for c in group)
            for control in group:
                control.place(x=x, y=y + (height - control.winfo_reqheight()) // 2)
                x += control.winfo_reqwidth() + self._gap
            x += self._gap
            tall = max(tall, height)
        if self.frame.winfo_reqheight() != y + tall:
            self.frame.configure(height=y + tall)


class Notices:  # pylint: disable=too-few-public-methods
    """What the examiner should know, one line for each."""

    def __init__(self, parent: tk.Misc, theme: Theme) -> None:
        self.frame = ttk.Frame(parent)
        self.frame.columnconfigure(1, weight=1)
        self._theme = theme
        self.shown: tuple[Notice, ...] = ()

    def show(self, notices: Iterable[Notice]) -> None:
        """Replaces the lines."""
        notices = tuple(notices)
        if notices == self.shown:
            return
        self.shown = notices
        for child in self.frame.winfo_children():
            child.destroy()
        for row, (kind, text) in enumerate(notices):
            ttk.Label(
                self.frame, text=_SIGNS[kind], style=f"{kind.capitalize()}.TLabel"
            ).grid(row=row, column=0, sticky="nw", padx=(0, self._theme.px(12)))
            wrapped(self.frame, visible(text)).grid(
                row=row, column=1, sticky="ew", pady=self._theme.px(2)
            )


class Facts:  # pylint: disable=too-few-public-methods
    """Names with their values."""

    def __init__(self, parent: tk.Misc, theme: Theme) -> None:
        self.frame = ttk.Frame(parent)
        self.frame.columnconfigure(1, weight=1)
        self._theme = theme
        self.shown: tuple[tuple[str, str], ...] = ()

    def show(self, facts: Iterable[tuple[str, str]]) -> None:
        """Replaces the values."""
        facts = tuple(facts)
        if facts == self.shown:
            return
        self.shown = facts
        for child in self.frame.winfo_children():
            child.destroy()
        for row, (name, value) in enumerate(facts):
            ttk.Label(self.frame, text=name, style="Quiet.TLabel").grid(
                row=row, column=0, sticky="nw", padx=(0, self._theme.px(12))
            )
            wrapped(self.frame, visible(value)).grid(
                row=row, column=1, sticky="ew", pady=self._theme.px(2)
            )


class Scrolled:  # pylint: disable=too-few-public-methods,too-many-instance-attributes
    """Shows one page at a time. It scrolls only if the page needs more room than there is."""

    def __init__(self, parent: tk.Misc, theme: Theme) -> None:
        self.frame = ttk.Frame(parent)
        self.canvas = tk.Canvas(self.frame, borderwidth=0, highlightthickness=0, takefocus=False)
        self._bar = ttk.Scrollbar(self.frame, command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self._bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self._theme, self._page, self._item = theme, None, 0
        self._waiting = False
        self._last_fit = (0, 0)
        self.canvas.bind("<Configure>", lambda _: self._fit())
        window = self.frame.winfo_toplevel()
        window.bind("<Configure>", self._changed, add="+")
        window.bind("<FocusIn>", self._reveal, add="+")
        window.bind("<MouseWheel>", self._wheel, add="+")
        after_theme(self.frame, theme, self._new_look)
        self._new_look()

    def show(self, page: tk.Widget) -> None:
        """Shows a page, which must be a child of :attr:`canvas`, from its top."""
        self._page = page
        self.canvas.delete("all")
        self._item = self.canvas.create_window(0, 0, anchor="nw", window=page)
        self.canvas.yview_moveto(0)
        self._fit()

    def _new_look(self) -> None:
        self.canvas.configure(background=self._theme.colours["bg"])
        self._fit()

    def _changed(self, event: tk.Event) -> None:
        if not self._waiting and self._inside(event.widget):
            self._waiting = True
            self.canvas.after_idle(self._fit)

    def _fit(self) -> None:
        self._waiting = False
        if self._page is None or not self.canvas.winfo_exists():
            return
        room, needed = self.canvas.winfo_height(), self._page.winfo_reqheight()
        changed, self._last_fit = self._last_fit != (room, needed), (room, needed)
        height = max(needed, room)
        self.canvas.itemconfigure(self._item, width=self.canvas.winfo_width(), height=height)
        self.canvas.configure(scrollregion=(0, 0, self.canvas.winfo_width(), height))
        if needed > room + 1 and not self._bar.winfo_manager():
            self._bar.pack(side="right", fill="y", before=self.canvas)
        elif needed <= room + 1 and self._bar.winfo_manager():
            self._bar.pack_forget()
        if changed:  # Who scrolled away from the focus is not taken back without a reason.
            self._reveal()

    def _inside(self, control: object) -> bool:
        return self._page is not None and str(control).startswith(f"{self._page}.")

    def _wheel(self, event: tk.Event) -> None:
        if self._bar.winfo_manager() and self._inside(event.widget) and (
            event.widget.winfo_class() not in ("Treeview", "Text")
        ):
            self.canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")

    def _reveal(self, _event: object = None) -> None:
        """Who uses the keyboard must always see where the focus is."""
        try:
            control = self.canvas.focus_get()
        except KeyError:  # the open list of a combo box
            return
        if control is None or not self._bar.winfo_manager() or not self._inside(control):
            return
        top = control.winfo_rooty() - self._page.winfo_rooty()
        height = self._page.winfo_height()
        first, last = (part * height for part in self.canvas.yview())
        if top < first or top + control.winfo_height() > last:
            self.canvas.yview_moveto(max(0, top - self._theme.px(30)) / height)


class StepBar:  # pylint: disable=too-few-public-methods
    """The steps as buttons. A step that can't be opened yet is switched off."""

    def __init__(
        self, parent: tk.Misc, theme: Theme, steps: Sequence[tuple[str, str]],
        go: Callable[[str], None],
    ) -> None:
        self.frame = ttk.Frame(parent)
        self._steps, self._across, self._gap = steps, 0, theme.px(3)
        self.buttons = {
            key: ttk.Button(self.frame, command=lambda key=key: go(key)) for key, _ in steps
        }
        self.frame.bind("<Configure>", lambda _: self._place())
        after_theme(self.frame, theme, self._place)

    def show(self, now: str, usable: Callable[[str], bool]) -> dict[str, str]:
        """Marks the present step. Returns what a screen reader should say for each."""
        spoken = {}
        for number, (key, title) in enumerate(self._steps, 1):
            opens = key == now or usable(key)
            self.buttons[key].configure(
                text=f"{number}  {title}", style="Accent.TButton" if key == now else "TButton"
            )
            self.buttons[key].state(["!disabled" if opens else "disabled"])
            state = "present step" if key == now else "" if opens else "not open yet"
            spoken[key] = ", ".join(
                filter(None, (f"Step {number} of {len(self._steps)}", title, state))
            )
        return spoken

    def _place(self) -> None:
        """One row, or as many as the text needs."""
        count = len(self._steps)
        # The present step is bold, and so a little wider.
        widest = 1.1 * max(b.winfo_reqwidth() for b in self.buttons.values()) + self._gap
        room = self.frame.winfo_width()
        across = next((n for n in (count, -(-count // 2)) if n * widest <= room), 1)
        if across == self._across:
            return
        self._across = across
        for column in range(count):
            inside = column < across
            self.frame.columnconfigure(
                column, weight=int(inside), uniform="step" if inside else ""
            )
        for place, button in enumerate(self.buttons.values()):
            button.grid(
                row=place // across, column=place % across, sticky="ew",
                padx=(0, self._gap), pady=(0, self._gap),
            )
