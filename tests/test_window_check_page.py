"""The page for manual checks: first the observation, then Corrobora's value."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from unittest import mock

import pytest

from corrobora.window.checks import DISCREPANCY, points
from corrobora.window.source_bytes import SourceBytes

pytest.importorskip("tkinter")
main_window = pytest.importorskip("corrobora.window.main_window")
check_page = pytest.importorskip("corrobora.window.check_page")

_HELD = 30  # seconds for which a file does not answer. Less than half: nobody waited for it.


def _until(window, condition):
    end = time.monotonic() + 30
    while not condition():
        assert time.monotonic() < end
        window.root.update()
        time.sleep(0.002)


@pytest.fixture(name="window")
def _window(root, session, case, request):
    """After an analysis with covered values."""
    window = main_window.MainWindow(root, session, "light")
    window.questions, window.answer = [], True

    def ask(title, text):
        window.questions.append((title, text))
        return window.answer

    window.ask = ask
    window.workflow.checks.cover = getattr(request, "param", True)
    window.go("evidence")
    window.load(case)
    _until(window, lambda: not window.working)
    window.go("run")
    window.run()
    _until(window, lambda: not window.working)
    yield window
    _until(window, lambda: not window.working)


def _shown(field):
    return field.get("1.0", "end")


def _choose(window, place=0):
    """A finding on the page with the results."""
    results = window.pages["results"]
    window.go("results")
    results.lists["findings"].table.select(place)
    window.root.update()
    results.check.invoke()
    window.root.update()
    return window.pages["check"]


def _observe(page, text="2001"):
    page.observed[1].set(text)
    page.checked_with[1].set("HxD")
    page.seen.set("No")


def _result(page, outcome="Validated"):
    page.outcome.set(outcome)
    page.outcome.event_generate("<<ComboboxSelected>>")
    page.reason[1].set("Read from the bytes")
    page.examiner[1].set("A. Examiner")


def _everything(widget):
    """All texts on a page."""
    text = ""
    for child in widget.winfo_children():
        if "text" in child.keys():
            text += f"{child.cget('text')}\n"
        if child.winfo_class() == "Text":
            text += _shown(child)
        text += _everything(child)
    return text


def test_covered_values_are_nowhere_in_the_window(window):
    """Not in the list, the details, or a search, until they are uncovered."""
    results = window.pages["results"]
    shown = results.lists["findings"]
    finding = shown.rows[0][-1]
    value = finding.evidence[0].partition(": ")[2]
    assert all(row[4].startswith("(covered)") for row in shown.rows)
    shown.table.select(0)
    window.root.update()
    assert "MFT record #" in _shown(results.detail) and value not in _shown(results.detail)
    shown.needle.set(value)
    shown.search()
    assert not shown.table.rows
    shown.needle.set("")
    shown.search()

    shown.table.select(0)
    window.root.update()
    results.uncover.invoke()
    assert value in _shown(results.detail) and results.uncover.instate(["disabled"])
    assert shown.table.chosen[4] == finding.description
    shown.needle.set(value)  # Also found, and still uncovered, in a new search.
    shown.search()
    assert [row[4] for row in shown.table.rows] == [finding.description]
    shown.needle.set("")
    shown.search()
    shown.table.select(1)
    window.root.update()
    assert "covered" in _shown(results.detail) and results.uncover.instate(["!disabled"])


def test_records_of_programs_are_covered_too(window):
    """They can hold the run time that a finding is about."""
    page = window.pages["results"]
    results = mock.Mock()
    results.program_details.return_value = "ran at 12:30"
    page._loaded = (results, False, True)  # pylint: disable=protected-access
    details, row = page.lists["programs"].kind.details, ("a.exe", "CORROBORATED", "-", None)
    assert "12:30" not in details(row) and "a.exe" in details(row)
    window.workflow.checks.cover = False
    assert "12:30" in details(row)


def test_value_appears_only_after_the_observation(window, tmp_path, monkeypatch):
    """Then it can't be changed, and the check is saved with what was seen."""
    page = _choose(window)
    point = page.point
    assert window.step == "check" and point.value not in _everything(page.frame)
    assert "<U+" not in _everything(page.frame)
    page.compare_button.invoke()
    assert "Enter your observation" in page.compared.cget("text") and not page.locked
    assert page.save_button.instate(["disabled"])

    _observe(page)
    page.compare_button.invoke()
    assert f"Corrobora: {point.value}" in page.compared.cget("text")
    assert "different" in page.compared.cget("text")
    assert page.observed[0].instate(["disabled"]) and page.how_to_repeat[0].instate(["disabled"])
    page.save_button.invoke()
    assert "Choose your result" in page.message.cget("text")

    target = tmp_path / "checks.jsonl"
    monkeypatch.setattr(
        check_page.filedialog, "asksaveasfilename", lambda **_: str(target)
    )
    _result(page, DISCREPANCY)
    assert page.how_to_repeat[0].instate(["!disabled"])
    page.how_to_repeat[1].set("Open the file")
    page.save_button.invoke()
    [saved] = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]
    assert saved["observed"] == "2001" and saved["reported"] == point.value
    assert saved["corrobora_value_shown_before"] is False
    assert "D-1 is open" in page.message.cget("text") and "D-1, open" in _shown(page.saved)
    assert not page.unsaved() and page.examiner[1].get() == "A. Examiner"

    _observe(page)  # The same value once more. Now it is known.
    page.compare_button.invoke()
    _result(page)
    page.save_button.invoke()
    saved = json.loads(target.read_text(encoding="utf-8").splitlines()[1])
    assert saved["replaces"] == 1 and saved["corrobora_value_shown_before"] is True
    window.go("results")
    assert "2. $FILE_NAME creation_time: Validated (replaces 1)" in _shown(
        window.pages["results"].detail
    )


@pytest.mark.parametrize("window", [False], indirect=True)
def test_values_that_were_on_screen_count_as_seen(window):
    """Whatever the examiner answers."""
    page = _choose(window)
    _observe(page)
    page.compare_button.invoke()
    assert page._was_visible  # pylint: disable=protected-access


def test_an_observation_is_not_lost_without_a_question(window, case):
    """Not by another value, finding, source or analysis, and not by closing the window."""
    page = _choose(window)
    finding, point = page.finding, page.point
    _observe(page, "mine")
    window.answer = False
    page.box.current(1)
    page.box.event_generate("<<ComboboxSelected>>")
    assert page.point is point and page.box.current() == 0
    _choose(window, 1)
    assert page.finding is finding and window.step == "results"
    window.load(case)
    window.go("run")
    window.run()
    assert not window.working
    window.close()
    assert window.root.winfo_exists() and page.observed[1].get() == "mine"
    assert len(window.questions) == 5

    window.answer = True
    window.run()
    _until(window, lambda: not window.working)
    assert page.finding is None and not page.unsaved()
    assert page.compare_button.instate(["disabled"])


def _opened(window, page):
    _until(window, lambda: page.bytes.shown() is not None)
    return page.bytes


def _go(view, position):
    view.wanted.set(position)
    view.go_button.invoke()


def test_bytes_lead_to_the_value_and_are_saved_with_the_check(window, tmp_path, monkeypatch):
    """The window shows the bytes, but never enters anything."""
    target = tmp_path / "checks.jsonl"
    monkeypatch.setattr(check_page.filedialog, "asksaveasfilename", lambda **_: str(target))
    page = _choose(window)
    view = _opened(window, page)
    start = page.point.record * 1024
    assert view.at == start and "46 49 4C 45" in _shown(view.text)
    assert view.shown()["moved"] is False

    view.to_value.invoke()
    value = page.point.value.replace("T", " ").replace("+00:00", "0 UTC")
    assert value in view.meaning.cget("text") and value in view.spoken()
    assert "The analysis uses the long name." in view.meaning.cget("text")
    long_name = view.at
    view.other_name.invoke()
    assert view.at != long_name and "short DOS name" in view.meaning.cget("text")
    view.other_name.invoke()
    assert view.at == long_name
    assert page.observed[1].get() == "" == page.checked_with[1].get()

    _observe(page, view.meaning.cget("text").rpartition("time: ")[2].splitlines()[0])
    shown = view.shown()
    page.compare_button.invoke()
    assert "Compared as times, in UTC: the same" in page.compared.cget("text")
    _go(view, "0")  # What counts is what was there when it was locked.
    _result(page)
    page.save_button.invoke()
    saved = json.loads(target.read_text(encoding="utf-8"))["bytes_shown"]
    assert saved == shown and saved["went_to_value"] and saved["moved"]
    assert saved["position"] == long_name == int(saved["position_hex"], 16)
    assert saved["bytes"] in _shown(page.saved)


def test_moving_through_the_bytes(window):
    """With fields, keys, mouse and scroll bar. Nothing leaves the file."""
    page = _choose(window)
    view = _opened(window, page)
    size = view.source.size
    for entered, position in (
        ("17130", 0x17130), ("0x10", 16), ("0", 0), (f"{size - 1:x}", size - 1)
    ):
        _go(view, entered)
        assert view.at == position
    assert "Fewer than 8 bytes" in view.meaning.cget("text")
    for wrong in ("", "xyz", "-1", f"{size:x}"):
        _go(view, wrong)
        assert view.at == size - 1 and "Enter a position" in view.message.cget("text")

    _go(view, "100")
    view.text.focus_force()
    window.root.update()
    for key, position in (
        ("Right", 0x101), ("Down", 0x111), ("Left", 0x110), ("Up", 0x100), ("End", 0x10F),
        ("Home", 0x100), ("Next", 0x180), ("Prior", 0x100), ("Control-End", size - 1),
        ("Control-Home", 0), ("Left", 0),
    ):
        view.text.event_generate(f"<{key}>")
        assert view.at == position, key
    for column, byte in ((12, 0), (33, 7), (37, 8), (58, 15), (62, 0), (77, 15), (0, 0)):
        x, y, *_ = view.text.bbox(f"3.{column}")
        view.text.event_generate("<Button-1>", x=x + 1, y=y + 1)
        assert view.at == 32 + byte
    view.text.event_generate("<<Copy>>")
    assert window.root.clipboard_get() == view.shown()["bytes"]
    before = view.at
    view.scroll_bar.tk.call(view.scroll_bar.cget("command"), "scroll", "1", "pages")
    assert _shown(view.text).startswith("0000000080") and view.at == before


def test_bytes_can_be_reached_with_large_text(window):
    """The lines are then wider than a small window."""
    page = _choose(window)
    view = _opened(window, page)
    assert not view.across.winfo_manager()
    window.root.geometry("700x600")
    window.theme.set_text_size(200)
    window.root.update()
    assert view.across.winfo_manager()
    for position in (0x1713F, 0x17130):
        _go(view, f"{position:X}")
        window.root.update()
        column = 12 + position % 16 * 3 + (position % 16 > 7)
        row = (position >> 4) - int(_shown(view.text)[:9], 16) + 1
        assert view.text.bbox(f"{row}.{column}") and view.text.bbox(f"{row}.{column + 1}")


def test_a_finding_can_be_chosen_without_one_from_the_results(window):
    """The page is opened with nothing selected there."""
    assert window.pages["results"].finding() is None
    window.go("check")
    page = window.pages["check"]
    _until(window, page.findings.winfo_ismapped)  # Nobody can choose before.
    assert page.finding is None and page.findings.instate(["!disabled"])
    page.findings.current(2)
    page.findings.event_generate("<<ComboboxSelected>>")
    assert page.finding is window.workflow.outcome.results.findings[2]


def test_a_finding_can_be_chosen_on_the_page(window):
    """Its name tells no value. An observation is not lost without a question."""
    page = _choose(window)
    first, findings = page.finding, window.workflow.outcome.results.findings
    assert len(page.findings["values"]) == len(findings)
    for name, finding in zip(page.findings["values"], findings):
        assert not any(point.value in name for point in points(finding))
    page.findings.current(1)
    page.findings.event_generate("<<ComboboxSelected>>")
    assert page.finding is findings[1]
    view = _opened(window, page)
    assert view.at == page.point.record * 1024

    _observe(page)
    window.answer = False
    page.findings.current(0)
    page.findings.event_generate("<<ComboboxSelected>>")
    assert page.finding is findings[1] is not first and page.findings.current() == 1
    page.seen.set("")
    for field in (page.observed, page.checked_with):
        field[1].set("")
    window.go("log")
    window.go("check")  # Not the one that is selected in the results.
    assert page.finding is findings[1]


def test_bytes_of_a_changed_file_are_not_shown(window, case):
    """Neither at the beginning, nor if it changes later."""
    page = _choose(window)
    view = _opened(window, page)
    path = case / "$MFT"
    original, times = path.read_bytes(), path.stat()
    path.write_bytes(original + b"\0")
    said = []
    window.speech.announce = said.append
    view.to_value.invoke()
    assert len(said) == 1 and "not the same" in said[0]
    # Looked at first: asking for the bytes would read the file again.
    assert _shown(view.text).strip() == "" and view.meaning.cget("text") == ""
    assert view.shown() is None and "not the same" in view.message.cget("text")
    assert view.go_button.instate(["disabled"])
    assert view.spoken() == "no bytes shown"

    page.findings.current(1)
    page.findings.event_generate("<<ComboboxSelected>>")
    _until(window, lambda: "not the same" in view.message.cget("text"))
    assert view.shown() is None
    path.write_bytes(original)
    os.utime(path, ns=(times.st_atime_ns, times.st_mtime_ns))
    page.findings.current(0)
    page.findings.event_generate("<<ComboboxSelected>>")
    assert _opened(window, page).source.size == len(original)


def test_only_the_file_with_the_record_has_its_position(window, tmp_path):
    """A finding can name other files too, such as a ZIP with the same time."""
    page = _choose(window)
    finding = page.finding
    other = tmp_path / "other.zip"
    other.write_bytes(b"PK" + bytes(200_000))
    with mock.patch.object(check_page, "SourceBytes", lambda path, _hash: SourceBytes(
        path, hashlib.sha256(Path(path).read_bytes()).hexdigest()
    )):
        object.__setattr__(finding, "source_paths", (*finding.source_paths, str(other)))
        page.refresh()
        view = _opened(window, page)
        _until(window, page.files.winfo_ismapped)  # Nobody can choose before.
        assert view.at == 92 * 1024 and view.to_value.instate(["!disabled"])
        for number, name, state in ((1, other.name, "disabled"), (0, "$MFT", "!disabled")):
            page.files.current(number)
            page.files.event_generate("<<ComboboxSelected>>")
            _opened(window, page)
            assert view.source.path.name == name
            assert view.to_value.instate([state]) and view.to_record.instate([state])
            assert view.at == (0 if number else 92 * 1024)


def test_the_right_one_of_several_mft_files(window, tmp_path):
    """A summary can list records of several volumes. Each line says in which file it is."""
    page = _choose(window)
    finding, files = page.finding, [tmp_path / "C_MFT", tmp_path / "D_MFT"]
    for file in files:
        file.write_bytes(bytes(95 * 1024))
    with mock.patch.object(check_page, "SourceBytes", lambda path, _hash: SourceBytes(
        path, hashlib.sha256(Path(path).read_bytes()).hexdigest()
    )):
        object.__setattr__(finding, "source_paths", tuple(map(str, files)))
        page.stop_reading()
        for number, file in reversed(list(enumerate(files))):
            page.point = page.point._replace(name=file.name, value=f"older times (in {file})")
            page.points = [page.point]
            page.refresh()
            view = _opened(window, page)
            assert view.source.path == file and page.files.current() == number
            assert view.at == 92 * 1024 and view.to_record.instate(["!disabled"])


def test_a_slow_file_does_not_stop_the_window(window, monkeypatch):
    """Reading can't be stopped while the system waits for a drive."""
    goes_on = threading.Event()
    monkeypatch.setattr(SourceBytes, "verify", lambda self: goes_on.wait(_HELD))
    page = _choose(window)
    begin = time.monotonic()
    page.findings.current(1)
    page.findings.event_generate("<<ComboboxSelected>>")
    assert time.monotonic() - begin < _HELD / 2
    page.stop_reading()
    assert time.monotonic() - begin < _HELD / 2 and page.bytes.still_reading()
    goes_on.set()
    _until(window, lambda: not page.bytes.still_reading())


def test_the_record_can_have_another_number(window):
    """It is shown, and does not prevent the check."""
    page = _choose(window)
    view = _opened(window, page)
    view.to_value.invoke()
    assert "by its place" not in view.meaning.cget("text")
    monkey = mock.patch("corrobora.window.byte_view.own_number", return_value=7)
    with monkey:
        view.to_value.invoke()
    assert "says that it is number 7." in view.meaning.cget("text")
    with mock.patch("corrobora.window.byte_view.own_number", return_value=0):
        view.to_value.invoke()
    assert "says that" not in view.meaning.cget("text")
    assert "own number empty" in view.meaning.cget("text")


def test_list_of_findings_follows_the_choice_of_paths(window):
    """Some of its names have a path."""
    page = _choose(window)
    with mock.patch.object(window.workflow, "shown", lambda text: f"short {text}"):
        window.workflow.relative_paths = True
        page.refresh()
    assert all(name.startswith("short ") for name in page.findings["values"])
    window.workflow.relative_paths = False
    page.refresh()
    assert not any(name.startswith("short ") for name in page.findings["values"])


def test_extracted_files_can_be_shown_and_are_still_deleted(window, zipped):
    """The fixture checks that no extracted file is left."""
    window.load(zipped)
    _until(window, lambda: not window.working)
    window.go("run")
    window.run()
    _until(window, lambda: not window.working)
    page = _choose(window)
    view = _opened(window, page)
    view.to_value.invoke()
    assert view.shown()["went_to_value"]
    window.load(zipped)  # While the file may still be read
    _until(window, lambda: not window.working)
    assert page.finding is None and view.shown() is None and not page.findings["values"]


@pytest.mark.parametrize("leave", ["load", "close"])
def test_a_stuck_file_is_deleted_as_soon_as_it_is_closed(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    window, case, zipped, monkeypatch, leave
):
    """The window goes on meanwhile. The file is held open, as by a drive that is slow."""
    window.load(zipped)
    _until(window, lambda: not window.working)
    window.go("run")
    window.run()
    _until(window, lambda: not window.working)
    folders, goes_on = window.workflow.case.folders, threading.Event()
    assert folders

    def stuck(self):
        with open(self.path, "rb"):
            goes_on.wait(_HELD)

    monkeypatch.setattr(SourceBytes, "verify", stuck)
    gone = []
    monkeypatch.setattr(window.root, "destroy", lambda: gone.append(True))
    page = _choose(window)
    begin = time.monotonic()
    if leave == "load":
        window.load(case)
    else:
        window.close()
    for _ in range(5):
        window.root.update()
    assert time.monotonic() - begin < _HELD / 2
    if leave == "load":  # The new evidence is protected while the old file is still held.
        _until(window, lambda: window.workflow.session.output_problem(case / "new.txt"))
    assert window.working and all(folder.exists() for folder in folders) and not gone
    goes_on.set()
    _until(window, lambda: gone or leave == "load" and not window.working)
    assert not any(folder.exists() for folder in folders) and not page.bytes.still_reading()


def test_the_selected_finding_is_taken_along(window):
    """Also with the button of the lower bar and the one of the step."""
    page, results = window.pages["check"], window.pages["results"]
    window.next.invoke()
    assert window.step == "check" and page.finding is None
    assert page.to_results.winfo_manager()
    page.to_results.invoke()
    assert window.step == "results"

    table = results.lists["findings"].table
    for place, button in ((0, window.next), (1, window.steps.buttons["check"])):
        table.select(place)
        window.root.update()
        button.invoke()
        assert window.step == "check" and page.finding is table.chosen[-1]
        assert not page.to_results.winfo_manager()
        window.go("results")

    _observe(page)  # A check that has begun is not replaced, and nothing is asked.
    table.select(2)
    window.root.update()
    begun = page.finding
    window.next.invoke()
    assert page.finding is begun and page.observed[1].get() == "2001" and not window.questions


def test_different_times_are_not_validated_by_mistake(window, tmp_path, monkeypatch):
    """The examiner is asked, and still decides."""
    target = tmp_path / "checks.jsonl"
    monkeypatch.setattr(
        check_page.filedialog, "asksaveasfilename", lambda **_: str(target)
    )
    page = _choose(window)
    _observe(page, "1604-07-27T02:59:50.6843067")
    page.compare_button.invoke()
    assert "as times, in UTC: different" in page.compared.cget("text")
    _result(page)
    window.answer = False
    page.save_button.invoke()
    assert not target.exists() and page.locked and len(window.questions) == 1
    window.answer = True
    page.save_button.invoke()
    assert json.loads(target.read_text(encoding="utf-8"))["same_time"] is False

    _observe(page, page.point.value.replace("+00:00", "Z"))
    page.compare_button.invoke()
    assert "as text, sign by sign: different. Compared as times, in UTC: the same" in (
        page.compared.cget("text")
    )
    _result(page)
    page.save_button.invoke()
    assert len(window.questions) == 2 and len(target.read_bytes().splitlines()) == 2


@pytest.mark.parametrize("enter", [
    lambda page: page.checked_with[1].set("HxD"), lambda page: page.seen.set("No"),
])
def test_every_answer_counts_as_entered(window, enter):
    """Not only the observation."""
    page = _choose(window)
    assert page.may_leave() and not window.questions
    enter(page)
    assert page.may_leave() and len(window.questions) == 1


def test_a_check_that_cannot_be_saved_stays(window, case, monkeypatch):
    """The examiner can choose another place."""
    page = _choose(window)
    _observe(page)
    page.compare_button.invoke()
    _result(page)
    for target in ("", str(case / "checks.jsonl")):
        monkeypatch.setattr(
            check_page.filedialog, "asksaveasfilename", lambda target=target, **_: target
        )
        page.save_button.invoke()
        assert page.locked and page.observed[1].get() == "2001"
    assert "Not saved" in page.message.cget("text")
    assert not (case / "checks.jsonl").exists()


def test_status_page_leads_back(window):
    """Also from the log, and without a loop."""
    window.go("results")
    window.go("log")
    window.go("status")
    text = window.pages["status"].text
    assert "not validated" in _shown(text) and text.cget("state") == "disabled"
    window.next.invoke()
    assert window.step == "results"
