"""What is missing before an analysis, what will happen, and how it ended. No window is needed."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from unittest import mock

import pytest

from corrobora.rules.rule_registry import RULE_REGISTRY
from corrobora.window.session import SessionError
from corrobora.window.workflow import STEPS, Workflow


@pytest.fixture(name="flow")
def _flow(session):
    return Workflow(session)


@pytest.fixture(name="ready")
def _ready(flow, case, tmp_path):
    """A loaded case, and a place for the report."""
    flow.session.load(case)
    (tmp_path / "reports").mkdir()
    flow.output_parent = str(tmp_path / "reports")
    return flow


def _texts(notices, kind):
    return " ".join(notice.text for notice in notices if notice.kind == kind)


def test_steps_open_only_when_nothing_before_them_is_missing(flow, case):
    """The first two can always be opened."""
    def open_steps():
        return [key for key, _ in STEPS if not flow.problem_before(key)]

    assert open_steps() == ["case", "evidence"]
    with pytest.raises(SessionError, match="Choose an evidence source"):
        flow.prepare_run()
    flow.session.load(case)
    assert open_steps() == ["case", "evidence", "choice", "run"]
    flow.types = {"evtx"}
    assert open_steps() == ["case", "evidence", "choice"]
    assert "was found in this source" in flow.choice_problem()
    flow.types = set()
    assert "at least one" in flow.choice_problem()


def test_a_source_without_supported_files_goes_no_further(flow, tmp_path):
    """It is said, and not treated as a case without findings."""
    (tmp_path / "empty").mkdir()
    flow.session.load(tmp_path / "empty")
    assert "No supported files" in flow.evidence_problem()
    assert flow.evidence_notices()[0].kind == "problem"


@pytest.mark.parametrize("text, usable", [
    ("", True), (" 300 ", True), ("0", False), ("-5", False), ("1.5", False), ("five", False),
    ("9" * 40, False),
])
def test_time_window_is_checked(flow, text, usable):
    """There is no default, and nothing is guessed."""
    flow.time_window = text
    assert bool(flow.window_problem()) is not usable


@pytest.mark.parametrize("name", ["", " ", ".", "..", "a/b", "a\\b", "a:b", "a?", "a.", "x\ty"])
def test_folder_names_that_windows_refuses(ready, name):
    """Checked before the run, not after it."""
    ready.output_name = name
    assert "valid name" in ready.output_problem()


def test_report_is_never_planned_in_a_wrong_place(ready, case, tmp_path):
    """Not in the evidence, not in an existing folder, and not relative to some folder."""
    (tmp_path / "reports" / "old").mkdir()
    ready.output_name = "old"
    assert "already exists" in ready.output_problem()
    ready.output_name = "new"
    for parent, problem in (
        (case, "evidence"), (tmp_path / "missing", "existing folder"),
        ("reports", "existing folder"), (tmp_path / "reports", ""),
    ):
        ready.output_parent = str(parent)
        assert problem in ready.output_problem()
        assert bool(ready.output_problem()) is bool(problem)
    assert not (case / "new").exists() and not (tmp_path / "reports" / "new").exists()


def test_run_uses_the_choices_of_its_start(ready, tmp_path):
    """What is typed while it runs belongs to the next run."""
    ready.case_data["Examiner"] = " A. Example "
    ready.output_name = "first"
    run = ready.prepare_run()
    ready.case_data["Examiner"], ready.output_name = "someone else", "second"
    ready.rules.clear()
    outcome = run()
    ready.finish_run(outcome)

    assert outcome.report.parent == tmp_path / "reports" / "first"
    text = outcome.report.read_text(encoding="utf-8")
    assert "A. Example" in text and "someone else" not in text
    assert len(outcome.results.findings) == 32
    assert ready.output_name not in ("first", "second")


def test_incomplete_run_is_never_called_finished_alone(ready):
    """This public $MFT has damaged records."""
    ready.finish_run(ready.prepare_run()())
    notice = ready.outcome_notice()
    assert notice.kind == "problem" and "not everything could be read" in notice.text
    assert str(ready.outcome.report) in notice.text


def test_report_that_cannot_be_saved_does_not_lose_the_results(ready, tmp_path):
    """The folder can disappear during the analysis."""
    run = ready.prepare_run()
    (tmp_path / "reports").rmdir()
    (tmp_path / "reports").write_text("now a file", encoding="utf-8")
    outcome = run()
    ready.finish_run(outcome)
    assert len(outcome.results.findings) == 32 and outcome.report is None
    notice = ready.outcome_notice()
    assert notice.kind == "problem" and "The report was not saved" in notice.text
    assert "not everything could be read" in notice.text and "32 finding(s)" in notice.text


def test_folder_without_access_does_not_lose_the_results(ready, tmp_path, monkeypatch):
    """Access can be taken away during the analysis. Before it, the folder is refused."""
    run, look = ready.prepare_run(), Path.stat

    def stat(path, **options):
        if tmp_path / "reports" in path.parents:
            raise PermissionError(13, "Access is denied", str(path))
        return look(path, **options)

    monkeypatch.setattr(Path, "stat", stat)
    monkeypatch.setattr(
        Path, "exists", lambda path, **options: bool(stat(path, **options))
    )
    outcome = run()
    ready.finish_run(outcome)
    assert len(outcome.results.findings) == 32 and outcome.report is None
    assert "Access is denied" in ready.outcome_notice().text
    assert "Access is denied" in ready.output_problem()


def test_each_report_gets_a_folder_of_its_own(ready, tmp_path, monkeypatch):
    """Also if one appears during the analysis, or if two runs end within a second."""
    monkeypatch.setattr("corrobora.window.workflow.new_folder_name", lambda: "now")
    ready.output_name = "now"
    for expected in ("now", "now_2"):
        outcome = ready.prepare_run()()
        ready.finish_run(outcome)
        assert outcome.report.parent == tmp_path / "reports" / expected
        assert not ready.output_problem()

    run = ready.prepare_run()
    (tmp_path / "reports" / "now_3").mkdir()
    assert run().report.parent.name == "now_3_2"
    assert not list((tmp_path / "reports" / "now_3").iterdir())


def test_without_a_folder_no_report_is_saved(ready, tmp_path):
    """And this is said before the run."""
    ready.output_parent = ""
    assert "no report is saved" in _texts(ready.review_notices(), "check")
    assert ready.prepare_run()().report is None
    assert not list((tmp_path / "reports").iterdir())


def test_review_says_what_is_left_out(flow, case_with_log):
    """Found files that are not read, and rules that don't run."""
    flow.session.load(case_with_log)
    assert "will not" not in _texts(flow.review_notices(), "check")
    flow.types.remove("evtx")
    flow.rules.remove("evtx_record_number_gap")
    said = _texts(flow.review_notices(), "check")
    assert "Event Logs (EVTX) (1)" in said and "1 rule(s) will not run" in said
    assert ("Rules", f"4 of {len(RULE_REGISTRY)}") in flow.review()
    flow.rules.clear()
    assert "No rule is selected" in _texts(flow.review_notices(), "check")


def test_relative_paths_hide_the_folder_of_the_case(flow, case):
    """It often holds the name of the user."""
    flow.session.load(case)
    assert flow.source_text() == str(case)
    flow.relative_paths = True
    assert flow.source_text() == "case"
    shown = str(flow.review()) + str(flow.evidence_notices())
    assert str(case.parent) not in shown
    flow.output_parent = str(case)
    assert "evidence" in flow.output_problem() and str(case) not in flow.output_problem()

    drive = Path(case.anchor)  # Its name is empty.
    flow.session.case = replace(flow.case, source=drive)
    assert flow.source_text() == str(drive)


def test_profiles_are_taken_over_as_a_whole_or_not_at_all(flow, tmp_path):
    """The format is that of the PyQt5 window and of corrobora-case."""
    flow.types.remove("mft")
    flow.rules.remove("mft_si_older_than_fn")
    chosen = (set(flow.types), set(flow.rules))
    flow.save_profile(tmp_path / "p.json")

    flow.types, flow.rules = {"mft"}, set(RULE_REGISTRY)
    (tmp_path / "bad.json").write_text(
        json.dumps({"artifact_categories": {"evtx_paths": False}, "rules": {"unknown": True}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unknown rule"):
        flow.load_profile(tmp_path / "bad.json")
    assert (flow.types, flow.rules) == ({"mft"}, set(RULE_REGISTRY))
    flow.load_profile(tmp_path / "p.json")
    assert (flow.types, flow.rules) == chosen


@pytest.mark.parametrize("name", ["Disk.E01", "Disk.E02", "Disk.E04"])
def test_nothing_is_saved_as_a_part_of_a_split_image(ready, tmp_path, monkeypatch, name):
    """The check goes by names and folders, so this needs no real image."""
    ready.outcome = ready.prepare_run()()
    image = tmp_path / "image" / "Disk.E01"
    image.parent.mkdir()
    image.write_bytes(b"")
    monkeypatch.setattr(
        ready.session, "case", replace(ready.session.case, source=image), raising=False
    )
    target = image.with_name(name)
    for save in (ready.save_profile, ready.save_sample, lambda path: ready.save_log(path, [])):
        with pytest.raises(SessionError, match="must not write into the evidence"):
            save(target)
    assert [path.name for path in image.parent.iterdir()] == ["Disk.E01"]
    ready.save_sample(image.with_name("other"))


def test_an_incomplete_sample_does_not_stay(flow, tmp_path, monkeypatch):
    """So the same name can be used again."""
    full = mock.MagicMock()
    full.__enter__.return_value.write.side_effect = OSError("disk full")

    def opened(path, mode):
        Path(path).touch()
        assert mode == "xb"
        return full

    monkeypatch.setattr("builtins.open", opened)
    with pytest.raises(OSError, match="disk full"):
        flow.save_sample(tmp_path / "sample_MFT")
    monkeypatch.undo()
    flow.save_sample(tmp_path / "sample_MFT")
    assert (tmp_path / "sample_MFT").stat().st_size


def test_profiles_overwrite_nothing_and_stay_out_of_the_evidence(flow, case, tmp_path):
    """The same protection as for reports."""
    flow.session.load(case)
    kept = tmp_path / "kept.json"
    kept.write_text("kept", encoding="utf-8")
    flow.rules, rules = set(), flow.rules
    with pytest.raises(SessionError, match="at least one"):  # It could not be loaded again.
        flow.save_profile(tmp_path / "none.json")
    assert not (tmp_path / "none.json").exists()
    flow.rules = rules
    for target in (kept, case / "p.json"):
        with pytest.raises(SessionError):
            flow.save_profile(target)
    assert kept.read_text(encoding="utf-8") == "kept" and not Path(case, "p.json").exists()
