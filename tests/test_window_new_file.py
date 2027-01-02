"""Where a new file is saved. The dialogs themselves are not opened here."""

from __future__ import annotations

from pathlib import Path

import pytest


pytest.importorskip("tkinter")

# pylint: disable=wrong-import-position
from corrobora import window  # noqa: E402
from corrobora.window import new_file  # noqa: E402


def test_the_save_dialog_of_windows_is_not_used():
    """It creates a file in the chosen folder and deletes it, before the evidence is protected."""
    sources = sorted(Path(window.__file__).parent.rglob("*.py"))
    assert len(sources) > 20
    for name in ("asksaveas", "SaveAs", "getSaveFile"):
        assert not [path.name for path in sources if name in path.read_text(encoding="utf-8")]


def test_only_the_folder_is_asked_for(tmp_path, monkeypatch):
    """And nothing is created by asking."""
    asked = []

    def answer(**options):
        asked.append(options)
        return str(tmp_path)

    monkeypatch.setattr(new_file.filedialog, "askdirectory", answer)
    target = new_file.ask_for_new_file(None, "Folder for the log", new_file.LOG, f" {tmp_path} ")
    assert target == str(tmp_path / "corrobora_log.txt") and not list(tmp_path.iterdir())
    assert asked[0]["mustexist"] and asked[0]["initialdir"] == str(tmp_path)
    for start in ("", None, tmp_path / "missing"):
        new_file.ask_for_new_file(None, "", new_file.LOG, start)
        assert asked[-1]["initialdir"] == str(Path.home())
    monkeypatch.setattr(new_file.filedialog, "askdirectory", lambda **_: "")
    assert new_file.ask_for_new_file(None, "", new_file.LOG) == ""


@pytest.mark.parametrize("name, second", [
    (new_file.LOG, "corrobora_log_2.txt"), (new_file.REPORT, "corrobora_report_2.html"),
    (new_file.PROFILE, "corrobora_profile_2.json"), (new_file.CHECKS, "corrobora_checks_2.jsonl"),
    (new_file.SAMPLE, "sample_2_MFT"),
])
def test_a_name_that_exists_gets_a_number(tmp_path, name, second):
    """So nothing is replaced."""
    first = new_file.unused_file(tmp_path, name)
    first.touch()
    assert new_file.unused_file(tmp_path, name) == tmp_path / second
    (tmp_path / second).mkdir()
    assert new_file.unused_file(tmp_path, name).name == second.replace("_2", "_3")


def test_every_sample_is_found_as_an_mft():
    """Also the second one."""
    assert new_file.SAMPLE.format("_2").lower().endswith("_mft")
