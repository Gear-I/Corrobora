"""The colours of the new window. No evidence is needed here.

The tests with a real window read the colours back from a picture that Windows makes of it.
"""

from __future__ import annotations

import ctypes
import sys
import time
from ctypes import wintypes

import pytest

from corrobora.window import menu_bar
from corrobora.window.menu_bar import colour_number, edges

tk = pytest.importorskip("tkinter")
theme_module = pytest.importorskip("corrobora.window.theme")

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows' own menu bar")


def _brightness(colour: str) -> float:
    parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(first: str, second: str) -> float:
    low, high = sorted((_brightness(first), _brightness(second)))
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("colours", [theme_module.LIGHT, theme_module.DARK])
def test_all_text_has_enough_contrast(colours):
    """4.5 to 1 is the lowest contrast for text in WCAG 2.2, level AA."""
    pairs = [(text, back) for text in ("text", "quiet") for back in ("bg", "bg2", "hover")]
    pairs += [(text, back) for text in ("ok", "check", "problem") for back in ("bg", "bg2")]
    pairs.append(("on", "accent"))

    assert not [pair for pair in pairs if _contrast(*(colours[n] for n in pair)) < 4.5]


def test_windows_colour_numbers_have_blue_first():
    """The order differs from the usual notation."""
    assert colour_number("#1F252C") == 0x2C251F


def test_edges_cover_everything_around_the_content_once():
    """A window of 10 x 8 whose content starts at 2, 1 and ends at 9, 5."""
    points = [
        (x, y) for left, top, right, bottom in edges((10, 8), (2, 1, 9, 5))
        for x in range(left, right) for y in range(top, bottom)
    ]
    content = {(x, y) for x in range(2, 9) for y in range(1, 5)}

    assert len(points) == len(set(points))
    assert set(points) == {(x, y) for x in range(10) for y in range(8)} - content


def _with_menu(root, mode):
    theme = theme_module.Theme(root, mode)
    main = theme.menu(root)
    file = theme.menu(main)
    file.add_command(label="Quit")
    main.add_cascade(label="File", menu=file, underline=0)
    root.configure(menu=main)
    root.update()
    return theme, file


class _Seen:
    """Reads the colours of the menu bar and of the line below it."""

    def __init__(self, root):
        self.root = root
        self.user32, self.gdi32 = ctypes.WinDLL("user32"), ctypes.WinDLL("gdi32")
        handle, number = ctypes.c_void_p, ctypes.c_int
        for function, result, arguments in (
            (self.user32.GetDC, handle, [handle]),
            (self.user32.ReleaseDC, number, [handle, handle]),
            (self.user32.GetMenu, handle, [handle]),
            (self.user32.ClientToScreen, number, [handle, ctypes.POINTER(wintypes.POINT)]),
            (self.user32.PrintWindow, number, [handle, handle, ctypes.c_uint]),
            (self.gdi32.CreateCompatibleDC, handle, [handle]),
            (self.gdi32.CreateCompatibleBitmap, handle, [handle, number, number]),
            (self.gdi32.SelectObject, handle, [handle, handle]),
            (self.gdi32.DeleteObject, number, [handle]),
            (self.gdi32.DeleteDC, number, [handle]),
            (self.gdi32.GetPixel, wintypes.COLORREF, [handle, number, number]),
        ):
            function.restype, function.argtypes = result, arguments

    def column(self):
        """The colours from the title bar down to the content, where the bar has no entry.

        Windows gives a picture of this window alone, so other windows do not matter.
        """
        window, frame = int(self.root.wm_frame(), 16), wintypes.RECT()
        self.user32.GetWindowRect(wintypes.HWND(window), ctypes.byref(frame))
        content = wintypes.POINT()  # Tk may not know yet that the menu bar moved it.
        self.user32.ClientToScreen(window, ctypes.byref(content))
        screen = self.user32.GetDC(None)
        memory = self.gdi32.CreateCompatibleDC(screen)
        picture = self.gdi32.CreateCompatibleBitmap(
            screen, frame.right - frame.left, frame.bottom - frame.top
        )
        before = self.gdi32.SelectObject(memory, picture)
        whole_window = 2  # PW_RENDERFULLCONTENT
        self.user32.PrintWindow(window, memory, whole_window)
        across = content.x + self.root.winfo_width() - 40 - frame.left
        colours = [
            "#" + self.gdi32.GetPixel(memory, across, y).to_bytes(4, "little")[:3].hex().upper()
            for y in range(content.y - frame.top)
        ]
        self.gdi32.SelectObject(memory, before)
        self.gdi32.DeleteObject(picture)
        self.gdi32.DeleteDC(memory)
        self.user32.ReleaseDC(None, screen)
        return colours

    def wait_until(self, right):
        """Waits up to three seconds, because Windows paints when it has time."""
        end = time.monotonic() + 3
        while not right(self.column()) and time.monotonic() < end:
            self.root.update()
            time.sleep(0.02)
        colours = self.column()
        menu = self.user32.GetMenu(int(self.root.wm_frame(), 16))
        assert right(colours), (
            f"from the title bar down to the content: {colours}, menu {menu},"
            f" state {self.root.state()}, place {self.root.geometry()}"
        )


def _dark(column):
    """The bar has its colour, and no light row is left above or below it."""
    height = ctypes.WinDLL("user32").GetSystemMetrics(15)  # SM_CYMENU, without the title bar
    rows = column[-height:]
    return rows[-8] == theme_module.DARK["bg2"] and max(map(_brightness, rows)) < 0.1


def _light(column):
    return _brightness(column[-8]) > 0.6


@windows_only
def test_menu_bar_is_dark_and_changes_with_the_theme(root):
    """The bar and the light line below it, in both directions."""
    theme, _ = _with_menu(root, "dark")
    seen = _Seen(root)
    seen.wait_until(_dark)
    theme.apply("light")
    seen.wait_until(_light)
    theme.apply("dark")
    seen.wait_until(_dark)


@windows_only
def test_menu_bar_is_dark_after_the_window_was_hidden(root):
    """A window is made first and shown later."""
    root.withdraw()
    _with_menu(root, "dark")
    root.deiconify()
    _Seen(root).wait_until(_dark)
    root.withdraw()
    root.update()
    root.deiconify()
    _Seen(root).wait_until(_dark)


@windows_only
@pytest.mark.parametrize("from_title, painted", [(0, 1), (1, 0)])
def test_menu_of_the_title_bar_is_left_to_windows(root, monkeypatch, from_title, painted):
    """Windows paints that menu light, so a dark edge would not fit."""
    _with_menu(root, "dark")
    edges_of = []
    monkeypatch.setattr(
        menu_bar._PAINTERS[0], "_paint_edge",  # pylint: disable=protected-access
        lambda window, colours: edges_of.append(window),
    )
    send = ctypes.WinDLL("user32").SendMessageW
    send.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    frame = int(root.wm_frame(), 16)
    send(frame, 0x0117, 0, from_title << 16)  # WM_INITMENUPOPUP
    send(frame, 0x0121, 2, frame)  # WM_ENTERIDLE, a menu is open

    assert len(edges_of) == painted


def test_menu_bar_exists_even_if_tk_did_not_find_its_command(root):
    """Tk looks it up in a list. This is the state after the list could not be read."""
    root.tk.eval("auto_load_index; array unset ::auto_index *MenuDup*")
    _with_menu(root, "dark")

    assert "#" in root.tk.eval("winfo children ."), "Tk made no menu bar"


def test_menu_command_may_load_at_the_last_try(root, monkeypatch):
    """The file can be opened again only after the 19th pause."""
    library, pauses = root.tk.eval("set ::tk_library"), []

    def pause(_):
        pauses.append(1)
        if len(pauses) == 19:
            root.tk.setvar("::tk_library", library)

    monkeypatch.setattr(theme_module.time, "sleep", pause)
    root.tk.eval("set ::tk_library nowhere")
    theme_module.load_menu_command(root)

    assert len(pauses) == 19 and root.tk.eval("info commands ::tk::MenuDup")


def test_missing_menu_command_is_reported(root, monkeypatch):
    """A window without its menu bar must not open silently."""
    monkeypatch.setattr(theme_module.time, "sleep", lambda _: None)
    root.tk.eval("set ::tk_library nowhere")
    with pytest.raises(tk.TclError, match="could not load its command"):
        theme_module.Theme(root, "dark")


def test_opened_menus_are_dark_and_get_the_usual_colours_back(root):
    """Tk paints these menus itself."""
    usual = str(tk.Menu(root).cget("background"))
    theme, file = _with_menu(root, "dark")
    assert str(file.cget("background")) == theme_module.DARK["bg2"]
    assert str(file.cget("foreground")) == theme_module.DARK["text"]

    theme.apply("light")
    assert str(file.cget("background")) == usual


@pytest.mark.parametrize("mode", ["light", "dark"])
def test_fields_can_be_read_in_every_state(root, mode):
    """A box to choose from looked empty in the light mode when it had the focus."""
    look = theme_module.Theme(root, mode).style.lookup
    for name in ("TEntry", "TCombobox"):
        for state in ((), ("focus",), ("readonly",), ("readonly", "focus"), ("disabled",)):
            for text, ground in (
                ("foreground", "fieldbackground"), ("selectforeground", "selectbackground")
            ):
                colours = [str(look(name, option, state)) for option in (text, ground)]
                assert _contrast(*colours) >= 4.5, (name, state, colours)


def test_contrast_theme_of_windows_wins(root, monkeypatch):
    """Also if it is switched on while the window is open."""
    theme, file = _with_menu(root, "dark")
    usual = str(tk.Menu(root).cget("background"))
    assert not theme.follow_system()

    contrast = dict.fromkeys(theme_module.DARK, "#FFFF00")
    monkeypatch.setattr(theme_module, "contrast_colours", lambda: contrast)
    assert theme.follow_system()
    assert theme.colours == contrast and not theme.dark
    assert str(file.cget("background")) == usual

    monkeypatch.setattr(theme_module, "contrast_colours", lambda: None)
    assert theme.follow_system() and theme.dark


def test_system_setting_is_followed_only_if_asked(root, monkeypatch):
    """A choice made in the window stays."""
    theme, _ = _with_menu(root, "system")
    told = []
    root.bind(theme_module.CHANGED, lambda _: told.append(theme.dark))
    assert not theme.dark

    monkeypatch.setattr(theme_module, "system_is_dark", lambda: True)
    assert theme.follow_system() and theme.dark and told == [True]

    theme.apply("light")
    assert not theme.follow_system() and not theme.dark


def test_unknown_mode_is_refused(root):
    """A wrong word in a settings file must not give a half painted window."""
    with pytest.raises(ValueError, match="unknown mode"):
        theme_module.Theme(root, "blue")


def test_text_size_changes_every_control_and_the_rows(root):
    """One size for the whole window."""
    theme = theme_module.Theme(root, "light")
    before = theme.fonts["text"].metrics("linespace")
    button = theme_module.ttk.Button(root, text="Open")
    button.pack()
    root.update()
    width = button.winfo_reqwidth()

    theme.set_text_size(200)
    root.update()
    assert theme.fonts["text"].metrics("linespace") > 1.7 * before
    assert button.winfo_reqwidth() > 1.4 * width
    assert int(theme.style.lookup("Treeview", "rowheight")) == theme.row_height
    assert theme.row_height > theme.fonts["text"].metrics("linespace")

    with pytest.raises(ValueError, match="unknown text size"):
        theme.set_text_size(90)


def test_text_fields_follow_the_theme(root):
    """ttk has no text field, so the theme paints Tk's own."""
    theme = theme_module.Theme(root, "light")
    text, gone = theme.text(root), theme.text(root)
    gone.destroy()
    theme.apply("dark")

    assert str(text.cget("background")) == theme_module.DARK["bg"]
    assert str(text.cget("foreground")) == theme_module.DARK["text"]


def test_list_of_a_combo_box_follows_the_theme(root):
    """Also if it was opened before the change."""
    theme = theme_module.Theme(root, "light")
    lists = []
    for mode in ("light", "dark"):
        theme.apply(mode)
        box = theme_module.ttk.Combobox(root, values=["a"])
        box.pack()
        lists.append(str(root.tk.call("ttk::combobox::PopdownWindow", box)) + ".f.l")
    for path in lists:
        for option, name in (("-background", "bg"), ("-selectbackground", "accent")):
            assert str(root.tk.call(path, "cget", option)) == theme_module.DARK[name]
