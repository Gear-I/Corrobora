"""Manual checks: what is saved, and which values the examiner could already see."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from unittest import mock

import pytest

from corrobora.rules.base import CorrelationFinding, Severity
from corrobora.window import checks as checks_module
from corrobora.window.checks import (
    DISCREPANCY, OUTCOMES, WHOLE, Observation, describe, places, points,
)
from corrobora.window.session import SessionError
from corrobora.window.validation_status import status_text
from corrobora.window.workflow import Workflow

SEEN = Observation(
    "1.1.2001", "HxD", False, "Validated", "Read from the bytes", "A. Examiner"
)


@pytest.fixture(name="flow")
def _flow(session, case):
    flow = Workflow(session)
    session.load(case)
    flow.finish_run(flow.prepare_run()())
    return flow


@pytest.fixture(name="finding")
def _finding(flow):
    """One about a single record with an older creation time."""
    return next(
        finding for finding in flow.outcome.results.findings
        if finding.description.startswith("MFT record #")
    )


def _saved(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_values_lead_to_the_bytes_of_the_public_file(flow, finding, case):
    """The position is where the record with this number and name really is."""
    values = points(finding)
    assert values[0].name == "$FILE_NAME creation_time" and values[-1].name == WHOLE
    assert all(f"{point.name}: {point.value}" in finding.evidence
               for point in values[:-1] if not point.name.startswith("Statement"))

    [about] = places(finding)
    number, name = int(about.split("#")[1].split()[0]), about.split("'")[1]
    start = int(values[0].position.split("hexadecimal ")[1].split(")")[0], 16)
    record = (case / "$MFT").read_bytes()[start:start + 1024]
    assert record[:4] == b"FILE" and int.from_bytes(record[44:48], "little") == number
    assert name.encode("utf-16-le") in record
    assert flow.checks.number(finding) == flow.outcome.results.findings.index(finding) + 1


def test_names_and_places_tell_no_value():
    """Each kind of evidence that the rules write."""
    finding = CorrelationFinding("rule", Severity.LOW, "Text with 12:30", (
        "Prefetch source: C:\\case\\A.pf", "Key path: ROOT\\Run", "Run timestamp: 12:30",
        "Run timestamp: 12:40", "MFT record #7 ('a b.txt'): created: 12:50",
        "No colon at 12:55", "x" * 100 + ": 13:00",
    ), ("C:\\case\\A.pf",), 10)
    found = points(finding)
    assert [point.name for point in found] == [
        "Run timestamp", "Run timestamp (2)", "MFT record #7 ('a b.txt')", "Statement 6",
        "Statement 7", WHOLE,
    ]
    assert [point.value for point in found][:4] == [
        "12:30", "12:40", "created: 12:50", "No colon at 12:55",
    ]
    assert "byte 7,168 (hexadecimal 1C00)" in found[2].position
    assert not found[0].position and not found[3].position
    assert places(finding) == ["Prefetch source: C:\\case\\A.pf", "Key path: ROOT\\Run"]


def test_a_registry_finding_names_its_value():
    """Several values of one key can have findings."""
    finding = CorrelationFinding("rule", Severity.LOW, (
        "Registry value 'ROOT\\Run\\It's' is under a Run-type key, and the first .exe name "
        "read from it is 'secret.exe'."
    ), ("Registry source: SOFTWARE", "Key path: ROOT\\Run", "Value data: 'secret.exe'"), (), 10)
    assert places(finding) == [
        "Registry value 'ROOT\\Run\\It's'", "Registry source: SOFTWARE", "Key path: ROOT\\Run",
    ]


@pytest.mark.parametrize("change, asked", [
    ({"observed": " "}, "observation"), ({"checked_with": ""}, "tool"),
    ({"seen_before": None}, "knew"), ({"outcome": ""}, "result"),
    ({"outcome": "Certain"}, "result"), ({"reason": ""}, "reason"), ({"examiner": ""}, "name"),
    ({"outcome": DISCREPANCY}, "repeat"),
])
def test_nothing_is_filled_in_for_the_examiner(flow, finding, tmp_path, change, asked):
    """And nothing is saved until everything is there."""
    with pytest.raises(SessionError, match=asked):
        flow.checks.save(
            finding, points(finding)[0], replace(SEEN, **change), visible=False,
            new_file=tmp_path / "c.jsonl",
        )
    assert not (tmp_path / "c.jsonl").exists() and not flow.checks.entries


def test_checks_are_only_added(flow, finding, case, tmp_path):
    """A correction names the check it replaces. Both values and the source stay with it."""
    path, point = tmp_path / "c.jsonl", points(finding)[0]
    flow.checks.save(finding, point, SEEN, visible=True, new_file=path)
    first = path.read_bytes()
    flow.checks.save(finding, points(finding)[1], SEEN, visible=False)
    flow.checks.save(finding, point, replace(
        SEEN, observed=f" {point.value} ", outcome=DISCREPANCY, how_to_repeat="Open the file"
    ), visible=True, report=tmp_path / "r.html")
    assert path.read_bytes().startswith(first)

    one, two, three = _saved(path)
    assert [entry["number"] for entry in (one, two, three)] == [1, 2, 3]
    assert [entry["replaces"] for entry in (one, two, three)] == [None, None, 1]
    assert one["files"] == [{
        "path": str(case / "$MFT"),
        "sha256": hashlib.sha256((case / "$MFT").read_bytes()).hexdigest(),
    }, *one["files"][1:]]
    assert one["reported"] == point.value and one["observed"] == "1.1.2001"
    assert one["finding"]["description"] == finding.description
    assert not one["same_text"] and three["same_text"]
    assert one["same_time"] is None and three["same_time"] is True
    assert one["value_visible_in_window_before"] and not two["value_visible_in_window_before"]
    assert "discrepancy" not in one and three["report"] == str(tmp_path / "r.html")
    assert three["discrepancy"] == {
        "number": "D-1", "status": "open", "how_to_repeat": "Open the file",
    }
    assert "Replaces check 1" in describe(three) and "D-1, open" in describe(three)
    assert flow.checks.of(finding) == [one, two, three]


def test_checks_never_go_into_the_evidence_or_over_a_file(flow, finding, case, tmp_path):
    """As for every other file that the window saves."""
    (tmp_path / "old.jsonl").write_bytes(b"old")
    for target in (case / "c.jsonl", tmp_path / "old.jsonl"):
        with pytest.raises(SessionError):
            flow.checks.save(finding, points(finding)[0], SEEN, visible=False, new_file=target)
    assert not (case / "c.jsonl").exists() and not flow.checks.entries
    assert (tmp_path / "old.jsonl").read_bytes() == b"old"


def test_a_changed_or_missing_file_is_not_continued(flow, finding, tmp_path):
    """What somebody else wrote stays as it is, and the problem is told."""
    path, point = tmp_path / "c.jsonl", points(finding)[0]
    flow.checks.save(finding, point, SEEN, visible=False, new_file=path)
    saved = path.read_bytes()
    path.write_bytes(saved.replace(b"Validated", b"Validate."))
    with pytest.raises(SessionError, match="changed by something else"):
        flow.checks.save(finding, point, SEEN, visible=False)
    assert path.read_bytes() == saved.replace(b"Validated", b"Validate.")
    path.unlink()
    with pytest.raises(OSError):
        flow.checks.save(finding, point, SEEN, visible=False)
    assert not path.exists() and len(flow.checks.entries) == 1


def test_a_full_disk_leaves_no_part_of_a_check(flow, finding, tmp_path):
    """The file is as it was before, and the same check can be saved again."""
    path, point = tmp_path / "c.jsonl", points(finding)[0]

    def full(handle, line):
        handle.write(line[:20])
        raise OSError("disk full")

    with mock.patch.object(checks_module, "_write", full), pytest.raises(OSError):
        flow.checks.save(finding, point, SEEN, visible=False, new_file=path)
    assert not path.exists()
    flow.checks.save(finding, point, SEEN, visible=False, new_file=path)
    before = path.read_bytes()
    with mock.patch.object(checks_module, "_write", full), pytest.raises(OSError):
        flow.checks.save(finding, point, SEEN, visible=False)
    assert path.read_bytes() == before
    flow.checks.save(finding, point, SEEN, visible=False)
    assert [entry["number"] for entry in _saved(path)] == [1, 2]


def test_text_that_is_not_valid_unicode_can_be_saved(flow, finding, tmp_path):
    """File names in evidence can be like that."""
    flow.checks.save(
        finding, points(finding)[0], replace(SEEN, observed="a\udc80\n\u00e9"), visible=False,
        new_file=tmp_path / "c.jsonl",
    )
    [entry] = _saved(tmp_path / "c.jsonl")
    assert entry["observed"] == "a\udc80\n\u00e9"


def test_what_was_once_visible_stays_so(flow, finding):
    """Covering it afterwards does not make it unknown."""
    other = next(f for f in flow.outcome.results.findings if f is not finding)
    first, second = points(finding)[0].name, points(finding)[1].name
    checks = flow.checks
    checks.cover = True
    checks.shown()
    assert checks.covered(finding) and not checks.was_visible(finding, first)
    checks.uncover(finding, points(finding)[0])
    assert checks.covered(finding) and checks.was_visible(finding, first)
    assert not checks.was_visible(finding, second)
    checks.uncover(finding)
    assert not checks.covered(finding) and checks.was_visible(finding, second)
    assert checks.covered(other) and not checks.was_visible(other, WHOLE)

    checks.cover = False
    checks.shown()
    checks.cover = True
    assert checks.covered(other) and checks.was_visible(other, WHOLE)


def test_the_description_shows_only_what_it_says(flow):
    """It counts as seen for the values in it, and for no others."""
    finding = CorrelationFinding("rule", Severity.LOW, "It ran at 12:30.", (
        "Run timestamp: 12:30", "Run timestamp: 12:40",
    ), (), 10)
    checks = flow.checks
    checks.cover = True
    checks.uncover(finding, points(finding)[-1])
    assert checks.covered(finding) and checks.was_visible(finding, WHOLE)
    assert checks.was_visible(finding, "Run timestamp")
    assert not checks.was_visible(finding, "Run timestamp (2)")


def test_a_time_shown_with_another_finding_counts_as_seen(flow, finding):
    """Files that were copied together often have the same time."""
    other, checks = replace(finding), flow.checks
    checks.cover = True
    first, second = (point.name for point in points(finding)[:2])
    checks.uncover(finding, points(finding)[0])
    assert checks.was_visible(other, first) and not checks.was_visible(other, second)
    checks.uncover(finding)
    assert checks.was_visible(other, second) and checks.covered(other)

    # The remark about the fraction belongs to one kind of time only.
    value = points(finding)[1].value
    assert "(fractional seconds: " in value
    checks.forget()
    checks.uncover(replace(other, evidence=(f"Time: {value.split(' (')[0]}",)))
    assert checks.was_visible(other, second) and not checks.was_visible(other, first)


@pytest.mark.parametrize("observed, reported, same", [
    ("2004-05-03T16:17:40.3125000Z", "2004-05-03T16:17:40.312500+00:00 "
     "(fractional seconds: not zero)", True),
    ("2004-05-03 16:17:40", "2004-05-03T16:17:40.312500+00:00", True),  # fewer digits
    ("2004-05-03 16:17:40.3125 UTC", "2004-05-03T16:17:40.312500+00:00", True),
    ("2004-05-03T12:17:40-04:00", "2004-05-03T16:17:40+00:00", True),
    ("2004-05-03T18:17:40+0200", "2004-05-03T16:17:40+00:00", True),
    ("2004-05-03T16:17:40", "2004-05-03T16:17:40+00:00 (fractional seconds: zero)", True),
    ("2004-05-03T16:17:40.5", "2004-05-03T16:17:40+00:00 (fractional seconds: zero)", False),
    ("2004-05-03T12:17:40", "2004-05-03T16:17:40+00:00", False),
    ("1604-07-27T02:59:50.6843067", "2007-05-24T20:36:28.375000+00:00", False),
    ("3 May 2004", "2004-05-03T16:17:40+00:00", None),
    ("2004-13-03T16:17:40", "2004-05-03T16:17:40+00:00", None),
    ("2024-05-05T16:17:40+24:00", "2024-05-04T16:17:40+00:00", None),  # no such zone
    ("2024-05-04T17:17:40+00:60", "2024-05-04T16:17:40+00:00", None),
    ("0001-01-01T00:00:00+05:00", "2004-05-03T16:17:40+00:00", None),
    ("30-51", "30-51", None),
])
def test_times_are_compared_as_times(observed, reported, same):
    """Another way to write the same time is no difference."""
    assert checks_module.same_time(observed, reported) is same


@pytest.mark.parametrize("value, description, told", [
    ("12", "12 execution(s) from 2024-12-01T10:00:00 on", False),
    ("2024-12-01", "From 2024-12-01T10:00:00 on", False),
    ("2024-12-01T10:00:00+00:00", "Ran at 2024-12-01T10:00:00+00:00, but", True),
    ("2024-12-01T10:00:00+00:00", "Ran at 2024-12-01T10:00:00+00:00.", True),
    ("a to b", "the period (a to b). More", True),
    ("12345678", "its embedded hash (12345678), which", True),
    ("30-51", "22 record number(s) between #29 and #52 are not", True),
    ("30-51", "22 record number(s) between #29 and #521 are not", False),
    ("16-20 (5 not read)", "2 small gap(s) totaling 9 record number(s)", False),
    ("a.exe", "the file a.exe.bak", False),
])
def test_what_a_description_tells(flow, value, description, told):
    """Neither too much nor too little counts as seen."""
    finding = CorrelationFinding("rule", Severity.LOW, description, (f"Value: {value}",), (), 10)
    flow.checks.cover = True
    flow.checks.uncover(finding, points(finding)[-1])
    assert flow.checks.was_visible(finding, "Value") is told


def test_other_results_begin_with_no_checks(flow, finding, tmp_path):
    """A file belongs to one analysis."""
    flow.checks.cover = True
    flow.checks.save(
        finding, points(finding)[0], SEEN, visible=False, new_file=tmp_path / "c.jsonl"
    )
    flow.forget_run()
    flow.finish_run(flow.prepare_run()())
    assert flow.checks.cover and flow.checks.path is None and not flow.checks.entries
    with pytest.raises(SessionError, match="Choose a file"):
        flow.checks.save(
            flow.outcome.results.findings[0], points(finding)[0], SEEN, visible=False
        )


def test_the_status_claims_nothing():
    """It must say what is missing, and give no total."""
    text = status_text()
    assert "not validated" in text and "Independent review: none" in text
    assert "two values of one record by hand" in text and "Nothing else was checked" in text
    assert "nothing with a screen reader" in text and "%" not in text and "\\" not in text
    assert len(OUTCOMES) == 5
