"""The page for manual checks: first the observation, then Corrobora's value."""

from __future__ import annotations

import json
import time
from unittest import mock

import pytest

from corrobora.window.checks import DISCREPANCY

pytest.importorskip("tkinter")
main_window = pytest.importorskip("corrobora.window.main_window")
check_page = pytest.importorskip("corrobora.window.check_page")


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
    assert saved["value_visible_in_window_before"] is False
    assert "D-1 is open" in page.message.cget("text") and "D-1, open" in _shown(page.saved)
    assert not page.unsaved() and page.examiner[1].get() == "A. Examiner"

    _observe(page)  # The same value once more. Now it is known.
    page.compare_button.invoke()
    _result(page)
    page.save_button.invoke()
    saved = json.loads(target.read_text(encoding="utf-8").splitlines()[1])
    assert saved["replaces"] == 1 and saved["value_visible_in_window_before"] is True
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
