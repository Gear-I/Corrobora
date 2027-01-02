"""The small window for colours and text size."""

from __future__ import annotations

import pytest

pytest.importorskip("tkinter")
main_window = pytest.importorskip("corrobora.window.main_window")
theme = pytest.importorskip("corrobora.window.theme")


@pytest.fixture(name="window")
def _window(root, session):
    window = main_window.MainWindow(root, session, "light")
    root.update()
    window.open_settings()
    root.update()
    return window


def test_every_choice_works_at_once(window):
    """And the menu shows the same. The focus begins at the present choice."""
    box = window.settings
    assert window.root.focus_get() is box.modes[1]
    for button, mode in zip(box.modes, theme.MODES):
        button.invoke()
        assert window.theme.mode == window.mode.get() == mode
    for button, size in zip(box.sizes, theme.TEXT_SIZES):
        button.invoke()
        assert window.theme.text_size == size


def test_it_follows_changes_made_elsewhere(window):
    """By the button at the top, and by the keys."""
    window.other_look.invoke()
    window._size_text(1)  # pylint: disable=protected-access
    window.root.update()
    box = window.settings
    assert box.modes[2].instate(["selected"]) and box.sizes[1].instate(["selected"])
    assert box.box.cget("background") == theme.DARK["bg"]


def test_opened_again_it_is_the_same_window(window):
    """Closed by its button, or by Esc."""
    first = window.settings
    first.close_button.invoke()
    assert first.box.state() == "withdrawn"
    window.open_settings()
    window.root.update()
    assert window.settings is first and first.box.state() == "normal"
    first.close_button.focus_force()
    window.root.update()
    first.close_button.event_generate("<Escape>")
    window.root.update()
    assert first.box.state() == "withdrawn"


def test_the_focus_goes_to_something_visible(window):
    """The head, with the button that opened the settings, is hidden with large text."""
    box, root = window.settings, window.root
    box.close()
    window.other_look.focus_force()
    root.update()
    for size, same in ((0, True), (4, False)):
        window.open_settings()
        box.sizes[size].invoke()
        root.update()
        if not same:
            window.head.pack_forget()
            root.update()
        box.close()
        root.update()
        assert root.focus_get().winfo_viewable()
        assert (root.focus_get() is window.other_look) is same


def test_it_stays_on_the_screen(window):
    """The button to close it is at the lower edge."""
    box = window.settings.box
    box.geometry(f"+40+{box.winfo_screenheight() - 200}")
    window.root.update()
    window.settings.sizes[2].invoke()
    window.root.update()
    button = window.settings.close_button
    assert button.winfo_rooty() + button.winfo_height() <= max(
        box.winfo_screenheight(), box.winfo_vrooty() + box.winfo_vrootheight()
    )


def test_a_contrast_theme_sets_the_colours(window, monkeypatch):
    """The text size can still be changed."""
    box = window.settings
    assert not box.contrast.winfo_manager()
    monkeypatch.setattr(
        theme, "contrast_colours", lambda: dict.fromkeys(theme.LIGHT, "#000000")
    )
    window.theme.apply("light")
    window.root.update()
    assert all(button.instate(["disabled"]) for button in box.modes)
    assert all(button.instate(["!disabled"]) for button in box.sizes)
    assert box.contrast.winfo_manager()
