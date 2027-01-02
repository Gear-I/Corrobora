"""How the standard ttk controls look in the colours of the theme.

Built on ttk's own ``clam``, the only one of its themes whose colours can all be set on
every system. So no theme package and no images are needed.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from tkinter import ttk

BASE = "clam"
STRONG, TITLE = "CorroboraStrong", "CorroboraTitle"  # names of fonts


def style_controls(
    style: ttk.Style, colours: Mapping[str, str], px: Callable[[float], int]
) -> None:
    """Applies the colours to all controls. Does not change sizes that follow the text size."""
    c = colours
    style.configure(
        ".", background=c["bg"], foreground=c["text"], fieldbackground=c["bg"],
        bordercolor=c["border"], lightcolor=c["bg"], darkcolor=c["bg"], troughcolor=c["bg2"],
        focuscolor=c["accent"], selectbackground=c["accent"], selectforeground=c["on"],
        insertcolor=c["text"], font="TkDefaultFont",
    )
    style.map(".", foreground=[("disabled", c["quiet"])])
    for name in ("quiet", "ok", "check", "problem"):
        style.configure(f"{name.capitalize()}.TLabel", foreground=c[name])
    style.configure("Strong.TLabel", font=STRONG)
    style.configure("Title.TLabel", font=TITLE)
    style.configure("Head.TFrame", background=c["head"])
    style.configure("Head.TLabel", background=c["head"], foreground=c["onhead"])
    style.configure("Title.Head.TLabel", font=TITLE)
    style.configure("Gold.TFrame", background=c["gold"])
    style.configure("Bar.TFrame", background=c["bg2"])
    for name in ("", "Problem."):
        style.configure(f"{name}Bar.TLabel", background=c["bg2"])
    style.configure("Problem.Bar.TLabel", foreground=c["problem"])
    _style_buttons(style, c, px)
    _style_fields(style, c, px)
    _style_tables(style, c, px)
    style.configure("TNotebook", background=c["bg"], borderwidth=0)
    style.configure("TNotebook.Tab", background=c["bg2"], padding=(px(12), px(5)))
    style.map(
        "TNotebook.Tab", background=[("selected", c["bg"])],
        foreground=[("selected", c["accent"])],
    )
    style.configure(
        "Horizontal.TProgressbar", background=c["accent"], troughcolor=c["bg2"],
        bordercolor=c["border"],
    )
    style.configure("TPanedwindow", background=c["line"])
    style.configure("TLabelframe", bordercolor=c["line"], relief="solid", borderwidth=1)
    style.configure("TLabelframe.Label", font=STRONG)


def _focus(colour: str) -> dict[str, list[tuple[str, str]]]:
    """A border of two pixels shows where the keyboard is."""
    return {"lightcolor": [("focus", colour)], "darkcolor": [("focus", colour)]}


def _style_buttons(
    style: ttk.Style, c: Mapping[str, str], px: Callable[[float], int]
) -> None:
    style.configure(
        "TButton", background=c["bg"], padding=(px(10), px(4)), relief="solid", borderwidth=1,
        anchor="center",
    )
    style.map(
        "TButton", background=[("pressed", c["line"]), ("active", c["hover"])],
        bordercolor=[("focus", c["accent"]), ("disabled", c["line"])], **_focus(c["accent"]),
    )
    style.configure(  # the one main action of a page
        "Accent.TButton", background=c["accent"], foreground=c["on"], bordercolor=c["accent"],
        focuscolor=c["on"], font=STRONG,
    )
    style.map(
        "Accent.TButton", background=[("disabled", c["bg2"]), ("active", c["accent"])],
        foreground=[("disabled", c["quiet"])], bordercolor=[("focus", c["text"])],
        **_focus(c["on"]),
    )
    for name in ("TCheckbutton", "TRadiobutton"):
        style.configure(
            name, indicatorbackground=c["bg"], indicatorforeground=c["accent"],
            indicatormargin=(px(2), px(2), px(6), px(2)), padding=px(3),
        )
        style.map(
            name, background=[("active", c["hover"])],
            indicatorbackground=[("active", c["bg"])],
        )


def _style_fields(
    style: ttk.Style, c: Mapping[str, str], px: Callable[[float], int]
) -> None:
    for name in ("TEntry", "TCombobox", "TSpinbox"):
        style.configure(
            name, padding=px(4), arrowcolor=c["text"], background=c["bg"], arrowsize=px(14)
        )
        style.map(
            name, bordercolor=[("focus", c["accent"])], lightcolor=[("focus", c["accent"])],
            fieldbackground=[("readonly", c["bg"]), ("disabled", c["bg2"])],
            selectbackground=[("readonly", c["bg"])],
            selectforeground=[("readonly", c["text"])],
            # The base theme has white here for a box to choose from that has the focus.
            foreground=[("disabled", c["quiet"])],
        )


def _style_tables(
    style: ttk.Style, c: Mapping[str, str], px: Callable[[float], int]
) -> None:
    style.configure(
        "Treeview", background=c["bg"], fieldbackground=c["bg"], foreground=c["text"],
        borderwidth=0,
    )
    style.map(
        "Treeview", background=[("selected", c["accent"])], foreground=[("selected", c["on"])]
    )
    style.configure(
        "Treeview.Heading", background=c["bg2"], foreground=c["text"], relief="flat",
        padding=(px(6), px(4)), font=STRONG,
    )
    style.map("Treeview.Heading", background=[("active", c["hover"])])
    for name in ("Horizontal.TScrollbar", "Vertical.TScrollbar"):
        style.configure(
            name, background=c["hover"], arrowcolor=c["text"], bordercolor=c["line"],
            troughcolor=c["bg2"],
        )
        style.map(name, background=[("disabled", c["bg2"]), ("active", c["border"])])
