"""Colours and text size for the next time."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("tkinter")
main_window = pytest.importorskip("corrobora.window.main_window")
saved_look = pytest.importorskip("corrobora.window.saved_look")


def _open(root, session, file):
    """As the launcher does."""
    look = saved_look.SavedLook(file, session.in_evidence)
    window = main_window.MainWindow(root, session, look.mode)
    window.settings_note = look.note
    look.follow(window.theme, lambda: window.working)
    window.open_settings()
    root.update()
    return window


def test_the_next_window_looks_the_same(root, session, tmp_path):
    """The folder is made at the first change, and not before."""
    file = tmp_path / "new" / "window.json"
    window = _open(root, session, file)
    assert not file.parent.exists()
    window.settings.modes[2].invoke()
    window.settings.sizes[3].invoke()
    root.update()
    assert json.loads(file.read_text(encoding="utf-8")) == {"colours": "dark", "text_size": 175}
    assert [path.name for path in file.parent.iterdir()] == ["window.json"]
    assert str(file) in window.settings.note.cget("text")
    look = saved_look.SavedLook(file, session.in_evidence)
    assert (look.mode, look.text_size) == ("dark", 175)


@pytest.mark.parametrize("text", [
    "", "{", "[]", '{"colours": "dark"}', '{"colours": "pink", "text_size": 100}',
    '{"colours": "dark", "text_size": 9000}', '{"colours": [], "text_size": {}}',
])
def test_a_damaged_file_is_reported(session, tmp_path, caplog, text):
    """The usual settings apply, and the file stays as it is."""
    file = tmp_path / "window.json"
    file.write_text(text, encoding="utf-8")
    look = saved_look.SavedLook(file, session.in_evidence)
    assert (look.mode, look.text_size) == ("system", 100)
    assert str(file) in caplog.text and file.read_text(encoding="utf-8") == text


def test_nothing_is_written_into_the_evidence(root, session, case):
    """Such as the user folder of this computer, when it is examined itself."""
    window = _open(root, session, case / "Corrobora" / "window.json")
    before = sorted(case.rglob("*"))
    session.load(case)
    window.settings._refresh()  # pylint: disable=protected-access
    assert "are not saved" in window.settings.note.cget("text")  # also before a change
    window.settings.modes[2].invoke()
    root.update()
    assert sorted(case.rglob("*")) == before
    assert window.theme.dark and "are not saved" in window.settings.note.cget("text")


@pytest.mark.parametrize("inside", [True, False])
def test_a_change_waits_while_a_case_is_loaded(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    root, session, case, tmp_path, monkeypatch, inside
):
    """Until then, nobody knows whether the file is evidence."""
    file = (case if inside else tmp_path / "user") / "window.json"
    window = _open(root, session, file)
    goes_on, load = threading.Event(), session.load

    def slow(*values):
        goes_on.wait()  # before the session knows the new evidence, however slow the computer is
        return load(*values)

    monkeypatch.setattr(session, "load", slow)
    window.load(case)
    try:
        window.settings.modes[2].invoke()
        root.update()
        assert window.theme.dark and not file.exists()
        assert "when this has ended" in window.settings.note.cget("text")
    finally:
        goes_on.set()
    end = time.monotonic() + 30
    while window.working and time.monotonic() < end:
        root.update()
        time.sleep(0.002)
    assert not window.working and file.exists() is not inside
    assert ("are not saved" in window.settings.note.cget("text")) is inside


def test_a_user_without_a_folder(root, session, monkeypatch):
    """Such as in a container. The window opens all the same."""
    def fail():
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "home", fail)
    assert [saved_look.look_file(name, {}) for name in ("win32", "linux", "darwin")] == [None] * 3
    window = _open(root, session, None)
    window.settings.modes[2].invoke()
    root.update()
    assert window.theme.dark and "no folder" in window.settings.note.cget("text")
    window.working = "Something is done"  # It can't be saved after that either.
    root.event_generate(saved_look.WORK)
    root.update()
    assert "no folder" in window.settings.note.cget("text")
    window.working = ""


def test_a_folder_that_cannot_be_made_is_no_reason_to_stop(root, session, tmp_path, caplog):
    """It is said in the settings and in the log."""
    (tmp_path / "taken").write_text("", encoding="utf-8")
    window = _open(root, session, tmp_path / "taken" / "window.json")
    window.settings.modes[2].invoke()
    root.update()
    assert window.theme.dark and "are not saved" in window.settings.note.cget("text")
    assert "were not saved" in caplog.text


def test_where_each_system_keeps_it():
    """In the settings of the user, never in the folder of the program."""
    place = saved_look.look_file
    assert place("win32", {"APPDATA": "up"}) == Path("up", "Corrobora", "window.json")
    assert place("linux", {"XDG_CONFIG_HOME": "up"}) == Path("up", "Corrobora", "window.json")
    assert place("linux", {}) == Path.home() / ".config" / "Corrobora" / "window.json"
    assert "Application Support" in place("darwin", {}).parts
