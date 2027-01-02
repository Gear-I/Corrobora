"""The icon and the head of the window."""

from __future__ import annotations

import pytest

pytest.importorskip("tkinter")
main_window = pytest.importorskip("corrobora.window.main_window")
pictures = pytest.importorskip("corrobora.window.pictures")
theme = pytest.importorskip("corrobora.window.theme")


def test_every_picture_has_the_size_in_its_name(root):
    """Otherwise the system or the window would have to scale it."""
    assert pictures.set_icon(root)
    for name, sizes in (("icon", pictures.ICON_SIZES), ("emblem", pictures.EMBLEM_SIZES)):
        for size in sizes:
            # pylint: disable-next=protected-access
            picture = pictures._read(root, f"{name}_{size}.png")
            assert picture.width() == size


@pytest.mark.parametrize("zoom, size", [(0.75, 48), (1, 48), (1.3, 60), (2, 96), (3, 96)])
def test_the_emblem_fits_the_screen(root, monkeypatch, zoom, size):
    """The next smaller size, as an enlarged one would be blurred."""
    look = theme.Theme(root, "light")
    monkeypatch.setattr(look, "px", lambda pixels: round(pixels * zoom))
    assert pictures.emblem(look).width() == size


def test_the_head_gives_way_to_the_page(root, session, monkeypatch):
    """In a low window, and with large text."""
    window = main_window.MainWindow(root, session, "light")
    for height, size, shown in ((700, 100, True), (500, 100, False), (700, 200, False),
                                (700, 100, True)):
        pixels = window.theme.px(height)
        monkeypatch.setattr(root, "winfo_height", lambda pixels=pixels: pixels)
        window.theme.set_text_size(size)
        root.update()
        assert bool(window.head.winfo_manager()) is shown, (height, size)
    assert root.pack_slaves()[0] is window.head


def test_light_and_dark_with_one_button(root, session):
    """The button names the look that it leads to, and the menu follows."""
    window = main_window.MainWindow(root, session, "light")
    for now, other in (("light", "Dark"), ("dark", "Light"), ("light", "Dark")):
        root.update()
        assert (window.mode.get(), window.theme.mode) == (now, now)
        assert window.other_look.cget("text") == other
        window.other_look.invoke()


def test_a_contrast_theme_switches_the_button_off(root, session, monkeypatch):
    """It always wins."""
    colours = dict.fromkeys(theme.LIGHT, "#000000")
    monkeypatch.setattr(theme, "contrast_colours", lambda: colours)
    window = main_window.MainWindow(root, session, "light")
    root.update()
    assert window.other_look.instate(["disabled"])


def test_the_window_opens_without_its_pictures(root, session, monkeypatch, tmp_path, caplog):
    """They are never a reason not to work."""
    monkeypatch.setattr(pictures, "_FOLDER", tmp_path)
    window = main_window.MainWindow(root, session, "light")
    root.update()
    assert window.step == "case"
    assert "icon" in caplog.text and "emblem" in caplog.text
