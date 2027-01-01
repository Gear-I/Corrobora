"""The coming main window, from the choice of the evidence to the saved report."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from corrobora.parsers.extracted_files import remove_folders

pytest.importorskip("tkinter")
main_window = pytest.importorskip("corrobora.window.main_window")
pages = pytest.importorskip("corrobora.window.pages")


@pytest.fixture(name="window")
def _window(root, session):
    window = main_window.MainWindow(root, session, "light")
    window.problems = []
    window.problem = lambda title, text: window.problems.append((title, text))
    root.update()
    yield window
    _until(window, lambda: not window.working)


def _until(window, condition):
    """Lets the window work, as its main loop would."""
    end = time.monotonic() + 30
    while not condition():
        assert time.monotonic() < end
        window.root.update()
        time.sleep(0.002)


def _load(window, source):
    window.go("evidence")
    window.load(source)
    _until(window, lambda: not window.working)


def _below(widget):
    yield widget
    for child in widget.winfo_children():
        yield from _below(child)


def test_from_the_evidence_to_the_report(window, case, tmp_path):
    """Only with the buttons of the lower bar."""
    (tmp_path / "reports").mkdir()
    window.pages["case"].fields["Case Number"].set("2027-1")
    window.pages["case"].notes.insert("1.0", "First line\nSecond line")
    window.root.update()
    window.next.invoke()
    assert window.step == "evidence" and window.next.instate(["disabled"])

    window.load(case)
    _until(window, lambda: not window.working)
    window.pages["evidence"].parent.set(str(tmp_path / "reports"))
    window.next.invoke()
    window.next.invoke()
    assert window.step == "run" and window.next.cget("text") == "Run analysis"
    window.next.invoke()
    _until(window, lambda: not window.working)

    [report] = (tmp_path / "reports").rglob("*.html")
    text = report.read_text(encoding="utf-8")
    assert "2027-1" in text and "Second line" in text and "MFT record #92" in text
    assert str(report) in window.hint.cget("text")
    assert not window.problems and not window.next.instate(["disabled"])


def test_source_that_cannot_be_loaded_leaves_the_one_before(window, case, tmp_path):
    """The reason is shown."""
    _load(window, case)
    _load(window, tmp_path / "missing")
    [(title, text)] = window.problems
    assert title == "The source was not loaded" and "missing" in text
    assert window.pages["evidence"].source.get() == str(case)
    assert not window.next.instate(["disabled"])


def test_unexpected_errors_reach_the_examiner(window, monkeypatch, tmp_path):
    """And the window can be used again."""
    def fail(_source):
        raise RuntimeError("broken")

    monkeypatch.setattr(window.workflow.session, "load", fail)
    _load(window, tmp_path)
    assert window.problems == [("The source was not loaded", "RuntimeError: broken")]
    assert not window.pages["evidence"].first.instate(["disabled"])


@pytest.fixture(name="held")
def _held(window, case, monkeypatch):
    """An analysis that waits until it is told to go on."""
    _load(window, case)
    window.go("run")
    go_on, started = threading.Event(), []
    analyze = window.workflow.session.analyze

    def wait(*choices):
        started.append(choices)
        go_on.wait(30)
        return analyze(*choices)

    monkeypatch.setattr(window.workflow.session, "analyze", wait)
    yield go_on, started
    go_on.set()


def test_nothing_can_be_changed_while_the_analysis_runs(window, held):
    """And it runs only once."""
    go_on, started = held
    window.root.focus_force()
    for _ in range(3):
        window.root.event_generate("<F5>")
    _until(window, lambda: started)
    window.run()
    assert not window.go("evidence") and window.step == "run"
    assert window.next.instate(["disabled"]) and window.back.instate(["disabled"])
    for page in window.pages.values():
        for control in _below(page.frame):
            if control.winfo_class() in ("TButton", "TCheckbutton", "TEntry"):
                assert control.instate(["disabled"]) or control.instate(["readonly"])
    window.pages["choice"].list.switch(["mft"], False)
    assert "mft" in window.workflow.types

    go_on.set()
    _until(window, lambda: not window.working)
    assert len(started) == 1 and window.pages["choice"].list.locked is False


def test_closing_waits_for_the_analysis(window, held):
    """So that extracted files can be deleted. The session fixture checks that none is left."""
    go_on, started = held
    window.run()
    _until(window, lambda: started)
    destroyed = []
    window.root.bind("<Destroy>", destroyed.append)
    window.close()
    window.root.update()
    assert not destroyed and "closes when this has ended" in window.hint.cget("text")

    window.root.destroy = lambda: destroyed.append("closed")  # The fixture closes it.
    go_on.set()
    _until(window, lambda: destroyed)
    assert window.workflow.case is None


def test_closing_twice_does_not_wait(window, held):
    """An analysis can take hours."""
    go_on, started = held
    window.run()
    _until(window, lambda: started)
    closed = []
    window.root.destroy = lambda: closed.append(True)
    window.close()
    assert not closed
    window.close()
    assert closed and window.working
    window.closing = False
    go_on.set()


def test_problems_are_shown_before_a_closing_window_goes(window, held, monkeypatch):
    """This public $MFT has damaged records, so the analysis is not complete."""
    go_on, started = held
    window.run()
    _until(window, lambda: started)
    closed = []
    monkeypatch.setattr(
        window.root, "destroy", lambda: closed.append(list(window.problems)), raising=False
    )
    window.close()
    go_on.set()
    _until(window, lambda: closed)
    assert len(closed) == 1 and "not everything could be read" in str(closed[0])


def test_old_result_is_not_shown_for_another_source(window, case, tmp_path):
    """Or while the next analysis runs."""
    _load(window, case)
    window.go("run")
    window.run()
    _until(window, lambda: not window.working)
    assert window.workflow.outcome
    window.run()
    assert window.workflow.outcome is None
    _until(window, lambda: not window.working)
    _load(window, tmp_path / "missing")
    assert window.workflow.outcome  # The source before is still loaded.
    (tmp_path / "other").mkdir()
    _load(window, tmp_path / "other")
    assert window.workflow.outcome is None


def test_ctrl_o_in_the_notes_only_asks_for_the_evidence(window, monkeypatch):
    """Tk's own Ctrl+O adds a line."""
    asked = []
    monkeypatch.setattr(pages.filedialog, "askdirectory", lambda **_: asked.append(1) or "")
    notes = window.pages["case"].notes
    notes.focus_force()
    window.root.update()
    notes.event_generate("<Control-o>")
    window.root.update()
    assert asked == [1] and window.step == "evidence"
    assert notes.get("1.0", "end-1c") == ""


def test_extracted_files_that_stay_are_reported(window, zipped, case, monkeypatch):
    """They are copies of evidence. Here, something else holds them."""
    _load(window, zipped)
    [folder] = window.workflow.case.folders
    with monkeypatch.context() as held_files:
        held_files.setattr("corrobora.parsers.extracted_files._remove", lambda _: None)
        _load(window, case)
    [(title, text)] = window.problems
    assert title == "Extracted files could not be deleted" and str(folder) in text
    remove_folders([folder])


def test_f5_only_runs_on_the_review_page(window, case):
    """Nowhere else is shown what would happen."""
    _load(window, case)
    window.root.focus_force()
    window.root.event_generate("<F5>")
    window.root.update()
    assert not window.working and "Review and run" in window.hint.cget("text")


def test_choices_are_switched_with_the_keyboard_and_the_mouse(window, case):
    """One entry, a group, and only what a search shows."""
    _load(window, case)
    window.go("choice")
    window.root.update()
    flow, page = window.workflow, window.pages["choice"]
    tree = page.list.tree
    tree.focus_force()
    tree.focus("evtx")
    tree.event_generate("<space>")
    assert "evtx" not in flow.types and "Event Logs (EVTX), not ticked" in page.list.spoken()
    tree.focus("group:Artifact types")
    assert "partly ticked" in page.list.spoken()
    tree.event_generate("<space>")
    assert len(flow.types) == 4

    left, top, _, high = tree.bbox("mft", "#0")
    tree.event_generate("<Button-1>", x=left + 60, y=top + high // 2)
    assert flow.types == {"evtx", "registry", "prefetch"} and window.next.instate(["disabled"])

    page.wanted.set("mismatch")
    assert page.list.shown() == ["prefetch_filename_hash_mismatch"]
    page.all_off.invoke()
    assert len(flow.rules) == 4 and len(flow.types) == 3
    page.wanted.set("")
    page.all_on.invoke()
    assert len(flow.rules) == 5 and len(flow.types) == 4


def test_dialogs_pass_on_what_was_chosen(window, case, tmp_path, monkeypatch):
    """Or nothing, if the examiner cancels."""
    answers = ["", str(case), str(tmp_path)]
    monkeypatch.setattr(pages.filedialog, "askdirectory", lambda **_: answers.pop(0))
    evidence = window.pages["evidence"]
    evidence.pick_folder()
    assert not window.working
    evidence.pick_folder()
    _until(window, lambda: not window.working)
    evidence.pick_output()
    assert window.workflow.case.source == Path(case)
    assert window.workflow.output_parent == str(tmp_path)

    choice, target = window.pages["choice"], tmp_path / "p.json"
    monkeypatch.setattr(pages.filedialog, "asksaveasfilename", lambda **_: str(target))
    choice.save_profile()
    assert target.is_file() and not window.problems
    choice.save_profile()
    assert "already exists" in window.problems[0][1]
    target.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(pages.filedialog, "askopenfilename", lambda **_: str(target))
    choice.load_profile()
    assert window.problems[1][0] == "The profile was not loaded"


def test_every_control_has_a_name_for_screen_readers(window, case):
    """On all pages."""
    _load(window, case)
    for step in window.pages:
        assert window.go(step)
        window.root.update()
        for control in _below(window.root):
            kind = control.winfo_class()
            if control.winfo_ismapped() and kind in (
                "TButton", "TEntry", "TCheckbutton", "Text", "Treeview"
            ):
                assert window.speech.name_of(control), (step, control)


def _press_tab(root, control):
    """Windows drops a key if another program has just taken the focus, so it is repeated."""
    for _ in range(20):
        control.event_generate("<Tab>")
        root.update()
        if root.focus_get() not in (None, control):
            return
        control.focus_force()
        root.update()


@pytest.mark.parametrize("size", [100, 200])
def test_everything_can_be_reached_in_a_small_window(window, case, size):
    """With the Tab key, and always in sight."""
    _load(window, case)
    window.theme.set_text_size(size)
    window.root.geometry(f"{window.theme.px(640)}x{window.theme.px(420)}")
    root = window.root
    for step, page in window.pages.items():
        window.go(step)
        root.update()
        root.update()
        bottom = root.winfo_rooty() + root.winfo_height()
        assert window.next.winfo_rooty() + window.next.winfo_height() <= bottom
        page.first.focus_force()
        seen = []
        while (control := root.focus_get()) not in seen:
            seen.append(control)
            root.update()
            if str(control).startswith(str(page.frame)):
                top = control.winfo_rooty()
                canvas = window.scrolled.canvas
                room = range(canvas.winfo_rooty() - 1, bottom)
                assert top in room and top < canvas.winfo_rooty() + canvas.winfo_height()
            _press_tab(root, control)
        assert window.next in seen or window.next.instate(["disabled"])
