"""The icon and the logo of the window."""

from __future__ import annotations

import pytest

pytest.importorskip("tkinter")
main_window = pytest.importorskip("corrobora.window.main_window")
pictures = pytest.importorskip("corrobora.window.pictures")
theme = pytest.importorskip("corrobora.window.theme")


def test_every_picture_has_the_size_in_its_name(root):
    """Otherwise the system or the window would have to scale it."""
    assert pictures.set_icon(root)
    for name, sizes in (("icon", pictures.ICON_SIZES), ("logo", pictures.LOGO_WIDTHS)):
        for size in sizes:
            # pylint: disable-next=protected-access
            picture = pictures._read(root, f"{name}_{size}.png")
            assert picture.width() == size


@pytest.mark.parametrize("zoom, width", [(0.75, 200), (1, 200), (1.3, 250), (2, 400), (3, 400)])
def test_the_logo_fits_the_screen(root, monkeypatch, zoom, width):
    """The next smaller size, as an enlarged one would be blurred."""
    look = theme.Theme(root, "light")
    monkeypatch.setattr(look, "px", lambda size: round(size * zoom))
    assert pictures.logo(look).width() == width


def test_the_logo_gives_way_to_the_fields(root, session):
    """In a narrow window, and with large text."""
    window = main_window.MainWindow(root, session, "light")
    root.update()
    page = window.pages["case"]
    page.frame.winfo_width = lambda: window.theme.px(1000)
    page._place_logo()  # pylint: disable=protected-access
    assert page.logo.winfo_manager()
    window.theme.set_text_size(200)
    root.update()
    assert not page.logo.winfo_manager()


def test_the_window_opens_without_its_pictures(root, session, monkeypatch, tmp_path, caplog):
    """They are never a reason not to work."""
    monkeypatch.setattr(pictures, "_FOLDER", tmp_path)
    window = main_window.MainWindow(root, session, "light")
    root.update()
    assert window.step == "case" and not window.pages["case"].logo.winfo_manager()
    assert "icon" in caplog.text and "logo" in caplog.text
