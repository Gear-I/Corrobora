"""The coming main window, from the choice of the evidence to the saved report."""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path

import pytest

from corrobora.parsers.extracted_files import remove_folders
from corrobora.parsers.sample_mft import generate_sample_mft_bytes
from corrobora.window.session import finding_details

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
    assert window.step == "results" and not window.problems
    results = window.pages["results"]
    assert str(report) in results.notices.shown[0].text
    assert results.lists["findings"].count.cget("text") == "32 of 32"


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
    def fail(_source, _before_deleting):
        raise RuntimeError("broken")

    monkeypatch.setattr(window.workflow.session, "load", fail)
    _load(window, tmp_path)
    assert window.problems == [("The source was not loaded", "RuntimeError: broken")]
    assert not window.pages["evidence"].first.instate(["disabled"])


@pytest.fixture(name="finished")
def _finished(window, case, tmp_path):
    """A window with results and a saved report."""
    _load(window, case)
    (tmp_path / "reports").mkdir()
    window.workflow.output_parent = str(tmp_path / "reports")
    window.go("run")
    window.run()
    _until(window, lambda: not window.working)
    window.root.update()
    return window


def test_findings_are_searched_and_shown_in_full(finished):
    """The details are those of the record made with the earlier window."""
    page = finished.pages["results"]
    findings = page.lists["findings"]
    findings.table.select(0)
    first = finished.workflow.outcome.results.findings[0]
    assert findings.table.chosen[-1] is first
    shown = page.detail.get("1.0", "end-1c")
    assert shown == finding_details(first) and "MFT record #92" in shown

    findings.needle.set("RECORD #92 ")
    _until(finished, lambda: len(findings.table.rows) == 1)
    assert findings.count.cget("text") == "1 of 32" and not page.detail.get("1.0", "end-1c")
    findings.needle.set("")
    _until(finished, lambda: len(findings.table.rows) == 32)
    severity = findings.boxes[0][1]
    for name, value in findings.boxes[0][2].items():
        severity.set(name)
        findings.search()
        assert {row[0] for row in findings.table.rows} == {value}
        assert name == f"{value} ({len(findings.table.rows)})"


def test_what_was_not_read_stands_above_the_results(finished):
    """This public $MFT has damaged records."""
    page = finished.pages["results"]
    assert "not everything could be read" in page.notices.shown[0].text
    assert "listed under “Files”" in page.notices.shown[1].text
    page.tabs.select(3)
    finished.root.update()
    page.lists["files"].table.select(0)
    [file] = finished.workflow.outcome.results.coverage.source_files
    shown = page.detail.get("1.0", "end-1c")
    assert file.sha256 in shown and file.path in shown and file.reason in shown


def test_programs_and_applications(finished):
    """Without a time window, it is said that programs were not compared."""
    page = finished.pages["results"]
    assert "Not run" in page.lists["programs"].note.cget("text")
    applications = page.lists["applications"]
    assert len(applications.rows) == 10
    assert [column.name for column in applications.table.columns[2:]] == [
        "Prefetch", "Registry", "Event Log", "MFT"
    ]
    assert applications.rows[0][1:-1] == (
        "1 of 1", "Not Examined", "Not Examined", "Not Examined", "Found"
    )


def test_relative_paths_reach_results_and_log(finished, case):
    """And the chosen row stays if only the page was left."""
    page = finished.pages["results"]
    page.lists["findings"].table.select(3)
    finished.go("evidence")
    finished.go("results")
    assert page.lists["findings"].table.chosen is page.lists["findings"].rows[3]

    finished.log.handle(logging.makeLogRecord(
        {"msg": f"Read '{case / '$MFT'}'", "levelno": logging.WARNING, "levelname": "WARNING"}
    ))
    for relative in (False, True):
        finished.workflow.relative_paths = relative
        finished.go("log")
        finished.go("results")
        page.lists["findings"].table.select(0)
        texts = (
            page.detail.get("1.0", "end-1c") + str(page.lists["files"].rows[0][0])
            + str(finished.pages["log"].table.rows)
        )
        assert ("$MFT" in texts) and (str(case.parent) in texts) is not relative


def test_report_buttons(finished, case, tmp_path, monkeypatch):
    """A copy can be saved, also over and over, but replaces nothing."""
    opened = []
    monkeypatch.setattr(main_window, "open_with_system", opened.append)
    page, report = finished.pages["results"], finished.workflow.outcome.report
    page.open_report.invoke()
    page.open_folder.invoke()
    assert opened == [report, report.parent]

    before = report.read_bytes()
    monkeypatch.setattr(pages.filedialog, "askdirectory", lambda **_: str(case))
    for export in (
        page.export.invoke, lambda: finished.export(str(report)),
        lambda: finished.export(str(tmp_path / "copy.exe")),
    ):
        export()
        _until(finished, lambda: not finished.working)
        assert finished.problems.pop()[0] == "The report was not saved"
    assert report.read_bytes() == before and not finished.problems
    assert [path.name for path in case.iterdir()] == ["$MFT"]
    assert not (tmp_path / "copy.exe").exists()

    finished.workflow.case_data["Examiner"] = "entered later"
    monkeypatch.setattr(pages.filedialog, "askdirectory", lambda **_: str(tmp_path))
    page.export.invoke()
    _until(finished, lambda: not finished.working)
    assert "entered later" in (tmp_path / "corrobora_report.html").read_text(encoding="utf-8")
    finished.root.update()
    assert finished.hint.cget("text").endswith("corrobora_report.html")
    page.open_report.invoke()
    assert opened[-1] == tmp_path / "corrobora_report.html"


def test_without_a_saved_report_only_the_export_works(window, case):
    """Nothing can be opened yet."""
    _load(window, case)
    window.go("run")
    window.run()
    _until(window, lambda: not window.working)
    page = window.pages["results"]
    assert page.open_report.instate(["disabled"]) and page.open_folder.instate(["disabled"])
    assert not page.export.instate(["disabled"])


def test_sample_is_saved_outside_the_evidence(window, case, tmp_path, monkeypatch):
    """It overwrites nothing either."""
    _load(window, case)
    told = []
    monkeypatch.setattr(main_window.messagebox, "showinfo", lambda *text, **_: told.append(text))
    for folder in (case, tmp_path, tmp_path):
        monkeypatch.setattr(
            pages.filedialog, "askdirectory", lambda folder=folder, **_: str(folder)
        )
        window.pick_sample()
    for name, (_, text) in zip(("sample_MFT", "sample_2_MFT"), told, strict=True):
        assert (tmp_path / name).read_bytes() == generate_sample_mft_bytes()
        assert str(tmp_path / name) in text and "invented" in text
    assert [title for title, _ in window.problems] == ["The sample was not saved"]
    assert not (case / "sample_MFT").exists()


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
            if page is window.pages["log"] or page is window.pages["results"]:
                continue  # They change nothing that the analysis uses.
            if control.winfo_class() in ("TButton", "TCheckbutton", "TEntry"):
                assert control.instate(["disabled"]) or control.instate(["readonly"])
    window.pages["choice"].list.switch(["mft"], False)
    assert "mft" in window.workflow.types

    go_on.set()
    _until(window, lambda: not window.working)
    assert len(started) == 1 and window.pages["choice"].list.locked is False


def test_log_can_be_read_during_the_analysis(window, held):
    """Afterwards, it leads to the results."""
    go_on, started = held
    window.run()
    _until(window, lambda: started)
    assert window.go("log") and not window.go("evidence")
    assert window.go("log")  # Twice must not lead back to the log.
    window.next.invoke()
    assert window.step == "run"
    window.go("log")
    go_on.set()
    _until(window, lambda: not window.working)
    assert window.step == "log"
    window.next.invoke()
    assert window.step == "results"


def test_log_page(window, tmp_path, monkeypatch):
    """New lines appear by themselves, and the chosen one stays."""
    def write(level, text):
        window.log.handle(logging.makeLogRecord(
            {"msg": text, "levelno": level, "levelname": logging.getLevelName(level)}
        ))

    write(logging.INFO, "first")
    write(logging.WARNING, "second\nwith two lines")
    window.go("log")
    page = window.pages["log"]
    page.table.select(1)
    assert page.detail.get("1.0", "end-1c") == "second\nwith two lines"
    write(logging.ERROR, "third")
    _until(window, lambda: len(page.table.rows) == 3)
    assert page.table.chosen[2].startswith("second")
    assert window.to_log.cget("text") == "Log (2 warnings)"
    page.only_warnings.set(True)
    page.refresh()
    assert [row[1] for row in page.table.rows] == ["Warning", "Error"]

    target = tmp_path / "corrobora_log.txt"
    monkeypatch.setattr(pages.filedialog, "askdirectory", lambda **_: str(tmp_path))
    page.pick_target()
    assert [line.split("] ")[-1] for line in target.read_text("utf-8").splitlines()] == [
        "first", "second", "with two lines", "third"
    ]
    page.pick_target()
    assert (tmp_path / "corrobora_log_2.txt").is_file() and not window.problems
    window.save_log(str(target))
    assert window.problems[-1][0] == "The log was not saved"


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
    window.go("run")
    window.run()
    assert window.workflow.outcome is None and not window.pages["results"].lists["findings"].rows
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

    choice, target = window.pages["choice"], tmp_path / "corrobora_profile.json"
    answers += ["", str(tmp_path), str(case)]
    choice.save_profile()
    assert not target.exists()
    choice.save_profile()
    assert target.is_file() and not window.problems
    assert window.hint.cget("text") == f"The profile was saved: {target}"
    choice.save_profile()
    assert "must not write into the evidence" in window.problems[0][1]
    target.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(pages.filedialog, "askopenfilename", lambda **_: str(target))
    choice.load_profile()
    assert window.problems[1][0] == "The profile was not loaded"


def test_every_control_has_a_name_for_screen_readers(window, case):
    """On all pages."""
    _load(window, case)
    window.go("run")
    window.run()
    _until(window, lambda: not window.working)
    for step in window.pages:
        assert window.go(step)
        window.root.update()
        for control in _below(window.root):
            kind = control.winfo_class()
            if control.winfo_ismapped() and kind in (
                "TButton", "TEntry", "TCheckbutton", "Text", "Treeview", "TCombobox",
                "TNotebook",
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
    window.go("run")
    window.run()
    _until(window, lambda: not window.working)
    window.theme.set_text_size(size)
    window.root.geometry(f"{window.theme.px(640)}x{window.theme.px(420)}")
    root = window.root
    for step, page in window.pages.items():
        window.go(step)
        root.update()
        root.update()
        bottom = root.winfo_rooty() + root.winfo_height()
        assert window.back.winfo_rooty() + window.back.winfo_height() <= bottom
        assert window.scrolled.canvas.winfo_height() > window.theme.px(100)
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
        assert window.back in seen or window.next in seen
