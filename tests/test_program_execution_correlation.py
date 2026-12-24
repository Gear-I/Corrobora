"""Tests for :mod:`corrobora.correlation` (program-execution corroboration)."""

# pylint: disable=missing-function-docstring,too-few-public-methods

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from corrobora.correlation.program_execution import (
    CorroborationStatus,
    correlate_all_program_execution,
    correlate_program_execution,
)
from corrobora.correlation.report import render_evidence_list, render_program_execution_report
from corrobora.extractors.evtx import SECURITY_AUDITING_PROVIDER, extract_evtx_evidence
from corrobora.extractors.prefetch import extract_prefetch_evidence
from corrobora.extractors.registry import extract_registry_evidence
from corrobora.models.evidence import EvidenceRecord, EvidenceType, TimestampSemantics
from corrobora.parsers.Base import ArtifactType
from corrobora.parsers.evtx import EventRecord
from corrobora.parsers.prefetch import PrefetchRecord
from corrobora.parsers.registry import RegistryValue

PREFETCH, EVTX, REGISTRY = ArtifactType.PREFETCH, ArtifactType.EVTX, ArtifactType.REGISTRY
ALL_SOURCES = (PREFETCH, EVTX, REGISTRY)
WINDOW = timedelta(seconds=300)
_NO_BAM = "No BAM/DAM entry for this program was found in the registry hives examined."
_EXIT = "(read as process exit; measured for BAM on one machine)"
BASE = datetime(2026, 9, 27, 14, 31, 42, tzinfo=UTC)

_SEMANTICS = {
    PREFETCH: TimestampSemantics.PREFETCH_LAST_RUN,
    EVTX: TimestampSemantics.EVTX_TIME_CREATED,
    REGISTRY: TimestampSemantics.REGISTRY_BAM_LAST_EXECUTION,
    ArtifactType.USERASSIST: TimestampSemantics.USERASSIST_LAST_RUN,
}


def _ev(  # pylint: disable=too-many-arguments
    # A test factory: every argument but the first two is an optional
    # override, and the keyword-only ones keep call sites readable.
    source: ArtifactType,
    offset_seconds: float | None,
    subject: str = "powershell.exe",
    *,
    ref: str = "r0",
    evidence_type: EvidenceType = EvidenceType.PROGRAM_EXECUTION,
    semantics: TimestampSemantics | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        artifact_type=source,
        evidence_type=evidence_type,
        subject=subject,
        subject_raw=subject.upper(),
        timestamp=None if offset_seconds is None else BASE + timedelta(seconds=offset_seconds),
        timestamp_semantics=semantics or _SEMANTICS[source],
        source_path=f"{source.value}.bin",
        record_ref=ref,
    )


def _correlate(records, examined=ALL_SOURCES, window=WINDOW):
    return correlate_program_execution(records, "powershell.exe", examined, window)


def _in_window(finding) -> set[ArtifactType]:
    return {s.artifact_type for s in finding.sources if s.in_window}


class TestStatus:
    """Classification into the three corroboration outcomes."""

    def test_all_three_sources_within_window_corroborated(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5), _ev(REGISTRY, 9)])
        assert finding.status is CorroborationStatus.CORROBORATED
        assert _in_window(finding) == set(ALL_SOURCES)

    def test_registry_absent_partially_corroborated(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5)])
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        registry = next(s for s in finding.sources if s.artifact_type is REGISTRY)
        assert not registry.observed
        assert _NO_BAM in finding.explanation

    def test_evtx_outside_window_partially_corroborated(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 3600), _ev(REGISTRY, 10)])
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        assert _in_window(finding) == {PREFETCH, REGISTRY}
        assert any("not within the configured correlation window" in s for s in finding.explanation)

    def test_window_is_claimed_for_start_times_only(self):
        # The exit is five days after the starts, far outside the window.
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5), _ev(REGISTRY, 5 * 86_400)])
        assert finding.status is CorroborationStatus.CORROBORATED
        assert finding.explanation[0] == (
            "3 independent artifact sources hold records for a program named "
            "powershell.exe that are consistent with one run."
        )
        assert finding.explanation[1] == (
            "The times compared as process starts, from Prefetch and EVTX, are within the "
            "configured correlation window."
        )
        assert "The correlation window does not limit" in finding.explanation[2]

    def test_one_start_and_an_exit_says_nothing_was_compared_with_the_window(self):
        finding = _correlate(
            [_ev(PREFETCH, 0), _ev(REGISTRY, 5 * 86_400)], examined=(PREFETCH, REGISTRY)
        )
        assert finding.status is CorroborationStatus.CORROBORATED
        text = " ".join(finding.explanation)
        assert "The correlation window was not what grouped these sources" in text
        assert "only Prefetch gives a time that is compared as a process start" in text
        assert "within the configured correlation window" not in text

    def test_a_start_outside_the_group_is_not_denied(self):
        # EVTX has a start time too, but not one that agrees.
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 3600), _ev(REGISTRY, 10)])
        assert finding.explanation[0] == (
            "Prefetch and Registry hold records for a program named powershell.exe that are "
            "consistent with one run."
        )
        assert "of them, only Prefetch gives a time" in finding.explanation[1]
        # EVTX was compared with the window, so the text must not say that
        # nothing was.
        text = " ".join(finding.explanation)
        assert "not within the configured correlation window" in text
        assert "no times were compared" not in text

    @pytest.mark.parametrize("registry_offset", [9, None])
    def test_a_name_match_is_not_presented_as_the_same_file_or_user(self, registry_offset):
        records = [_ev(PREFETCH, 0), _ev(EVTX, 5)]
        if registry_offset is not None:
            records.append(_ev(REGISTRY, registry_offset))
        text = " ".join(_correlate(records).explanation)
        assert "matched by file name; their full paths and user accounts were not compared" in text

    def test_userassist_time_is_not_presented_as_a_measured_start(self):
        userassist = ArtifactType.USERASSIST
        finding = _correlate(
            [_ev(PREFETCH, 0), _ev(userassist, 3)], examined=(PREFETCH, userassist)
        )
        text = " ".join(finding.explanation)
        assert "The start times from" not in text
        assert "times compared as process starts, from Prefetch and UserAssist" in text
        assert "offset of UserAssist times from process start has not been measured" in text

    def test_measured_sources_get_no_unmeasured_note(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5)], examined=(PREFETCH, EVTX))
        assert "not been measured" not in " ".join(finding.explanation)

    def test_starts_only_group_states_the_window_without_an_exit(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5)], examined=(PREFETCH, EVTX))
        text = " ".join(finding.explanation)
        assert "from Prefetch and EVTX, are within the configured correlation window" in text
        assert "exit" not in text

    def test_exit_after_a_later_start_is_not_explained_as_still_running(self):
        # Three sources agree at 0; Prefetch also has a run an hour later,
        # and the exit follows that one.
        userassist = ArtifactType.USERASSIST
        records = [
            _ev(PREFETCH, 0),
            _ev(EVTX, 5),
            _ev(userassist, 3),
            _ev(PREFETCH, 3600, ref="r1"),
            _ev(REGISTRY, 3900),
        ]
        finding = _correlate(records, examined=(*ALL_SOURCES, userassist))
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        assert _in_window(finding) == {PREFETCH, EVTX, userassist}
        text = " ".join(finding.explanation)
        assert "still running" not in text
        assert "does not follow" not in text
        assert "the program has a later recorded start at or before that exit" in text
        report = render_program_execution_report(finding)
        assert f"{_EXIT} (follows a later start than the agreeing start times)" in report
        assert "does not follow" not in report

    def test_exit_before_the_starts_is_still_explained_as_still_running(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5), _ev(REGISTRY, -3600)])
        assert any("still running" in s for s in finding.explanation)

    def test_registry_untimed_partially_corroborated(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5), _ev(REGISTRY, None)])
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        assert "Registry evidence was identified but has no usable timestamp." in (
            finding.explanation
        )

    def test_single_source_needs_review(self):
        finding = _correlate([_ev(PREFETCH, 0)])
        assert finding.status is CorroborationStatus.NEEDS_REVIEW
        assert not _in_window(finding)
        assert finding.explanation[0].startswith("Only Prefetch holds a record for a program")

    def test_sources_disagree_in_time_needs_review(self):
        # BAM's exit time precedes every start, so it supports neither run.
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 3600), _ev(REGISTRY, -100)])
        assert finding.status is CorroborationStatus.NEEDS_REVIEW
        assert "no two sources are consistent with the same run" in finding.explanation[0]

    def test_only_one_source_examined_needs_review(self):
        finding = _correlate([_ev(PREFETCH, 0)], examined=[PREFETCH])
        assert finding.status is CorroborationStatus.NEEDS_REVIEW
        assert finding.explanation[0].startswith("Only Prefetch was examined")

    def test_unexamined_source_not_expected(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5)], examined=[PREFETCH, EVTX])
        assert finding.status is CorroborationStatus.CORROBORATED
        assert {s.artifact_type for s in finding.sources} == {PREFETCH, EVTX}

    def test_source_with_evidence_counts_as_examined(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5)], examined=[PREFETCH])
        assert finding.status is CorroborationStatus.CORROBORATED


class TestWindow:
    """How the window bounds agreement."""

    def test_spread_equal_to_window_is_inside(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 300)], examined=[PREFETCH, EVTX])
        assert finding.status is CorroborationStatus.CORROBORATED

    def test_spread_just_over_window_is_outside(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 300.001)], examined=[PREFETCH, EVTX])
        assert finding.status is CorroborationStatus.NEEDS_REVIEW

    def test_window_is_total_spread_not_distance_from_one_record(self):
        # Three start-anchored sources: EVTX is within 300 s of each of the
        # others, but the outer two are 400 s apart, so all three cannot
        # agree together. (MFT stands in for a third start-anchored source.)
        mft = _ev(ArtifactType.MFT, 400, semantics=TimestampSemantics.PREFETCH_LAST_RUN)
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 200), mft])
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        assert len(_in_window(finding)) == 2

    def test_window_does_not_bound_exit_times(self):
        # BAM records exit: a program open for an hour puts it an hour
        # after the start, which is consistent, not a discrepancy.
        finding = _correlate(
            [_ev(PREFETCH, 0), _ev(EVTX, 1), _ev(REGISTRY, 3600)], window=timedelta(seconds=5)
        )
        assert finding.status is CorroborationStatus.CORROBORATED
        assert any("records an exit after these times" in s for s in finding.explanation)

    @pytest.mark.parametrize("window", [timedelta(0), timedelta(seconds=-1)])
    def test_non_positive_window_rejected(self, window):
        with pytest.raises(ValueError, match="window"):
            _correlate([_ev(PREFETCH, 0)], window=window)

    def test_window_recorded_on_finding(self):
        assert _correlate([_ev(PREFETCH, 0)], window=timedelta(seconds=42)).window == timedelta(
            seconds=42
        )


class TestGroupSelection:
    """Choosing the best-agreeing group among many records."""

    def test_picks_the_prefetch_run_that_other_sources_agree_with(self):
        records = [
            _ev(PREFETCH, 0, ref="run[0]"),
            _ev(PREFETCH, -86_400, ref="run[1]"),
            _ev(PREFETCH, -172_800, ref="run[2]"),
            _ev(EVTX, -86_395),
            _ev(REGISTRY, -86_390),
        ]
        finding = _correlate(records)
        assert finding.status is CorroborationStatus.CORROBORATED
        prefetch = next(s for s in finding.sources if s.artifact_type is PREFETCH)
        assert prefetch.representative.record_ref == "run[1]"
        assert len(prefetch.evidence) == 3

    def test_duplicate_records_from_one_source_count_once(self):
        records = [_ev(REGISTRY, 10, ref="cs1"), _ev(REGISTRY, 10, ref="cs2"), _ev(PREFETCH, 5)]
        finding = _correlate(records)
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        assert _in_window(finding) == {PREFETCH, REGISTRY}


class TestExitTimes:
    """End-anchored evidence (BAM) joins the run whose exit it records."""

    def test_exit_attaches_to_most_recent_run_before_it(self):
        # Mirrors the measured test: three 60 s runs about 3 minutes apart,
        # Prefetch and 4688 at each start, BAM at the last run's exit.
        records = []
        for index, start in enumerate((0, 181, 362)):
            records.append(_ev(PREFETCH, start, ref=f"run[{2 - index}]"))
            records.append(_ev(EVTX, start + 0.5, ref=f"record[{index}]"))
        records.append(_ev(REGISTRY, 423))
        finding = _correlate(records, window=timedelta(seconds=30))
        assert finding.status is CorroborationStatus.CORROBORATED
        prefetch = next(s for s in finding.sources if s.artifact_type is PREFETCH)
        assert prefetch.representative.record_ref == "run[0]"

    def test_repeated_runs_closer_than_the_window_are_not_mixed(self):
        # The measured test on build 26300: the same three runs, but with
        # the 300 s window, which spans neighbouring runs. Every source in
        # the group must come from the last run, not Prefetch from run 2
        # paired with 4688 and BAM from run 3.
        records = []
        for index, start in enumerate((0, 181.277, 362.059)):
            records.append(_ev(PREFETCH, start + 0.054, ref=f"run[{2 - index}]"))
            records.append(_ev(EVTX, start, ref=f"record[{index}]"))
        records.append(_ev(REGISTRY, 422.711))
        finding = _correlate(records)
        assert finding.status is CorroborationStatus.CORROBORATED
        refs = {s.artifact_type: s.representative.record_ref for s in finding.sources}
        assert refs[PREFETCH] == "run[0]"
        assert refs[EVTX] == "record[2]"

    def test_exit_does_not_skip_over_a_later_start(self):
        # Run A (Prefetch + EVTX) at 0, run B (Prefetch only) at 600, BAM at
        # 700: BAM records run B's exit, not run A's.
        records = [_ev(PREFETCH, 0, ref="A"), _ev(EVTX, 1), _ev(PREFETCH, 600, ref="B")]
        finding = _correlate([*records, _ev(REGISTRY, 700)])
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        assert _in_window(finding) == {PREFETCH, REGISTRY}
        prefetch = next(s for s in finding.sources if s.artifact_type is PREFETCH)
        assert prefetch.representative.record_ref == "B"

    def test_exit_between_runs_supports_the_earlier_run(self):
        records = [_ev(PREFETCH, 0, ref="A"), _ev(EVTX, 1), _ev(PREFETCH, 600, ref="B")]
        finding = _correlate([*records, _ev(REGISTRY, 300)])
        assert finding.status is CorroborationStatus.CORROBORATED
        prefetch = next(s for s in finding.sources if s.artifact_type is PREFETCH)
        assert prefetch.representative.record_ref == "A"

    def test_exit_before_every_start_is_explained(self):
        finding = _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5), _ev(REGISTRY, -3600)])
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        assert _in_window(finding) == {PREFETCH, EVTX}
        assert any(
            "still running when the evidence was collected" in s for s in finding.explanation
        )

    def test_exit_only_evidence_needs_review(self):
        finding = _correlate([_ev(REGISTRY, 0)])
        assert finding.status is CorroborationStatus.NEEDS_REVIEW

    def test_start_tie_prefers_most_recent_run(self):
        records = [_ev(PREFETCH, 0, ref="old"), _ev(EVTX, 0.1), _ev(PREFETCH, 600, ref="new")]
        records.append(_ev(EVTX, 600.5))
        finding = _correlate(records, examined=[PREFETCH, EVTX])
        prefetch = next(s for s in finding.sources if s.artifact_type is PREFETCH)
        assert prefetch.representative.record_ref == "new"

    def test_other_subjects_and_evidence_types_ignored(self):
        records = [
            _ev(PREFETCH, 0),
            _ev(EVTX, 5, subject="cmd.exe"),
            _ev(REGISTRY, 5, evidence_type=EvidenceType.SCRIPT_EXECUTION),
        ]
        finding = _correlate(records)
        assert finding.status is CorroborationStatus.NEEDS_REVIEW

    def test_no_evidence_returns_none(self):
        assert _correlate([_ev(PREFETCH, 0, subject="cmd.exe")]) is None


class TestCorrelateAll:
    """Running correlation for every subject present."""

    def test_one_finding_per_subject_sorted(self):
        records = [_ev(PREFETCH, 0), _ev(EVTX, 5), _ev(PREFETCH, 0, subject="cmd.exe")]
        findings = correlate_all_program_execution(records, ALL_SOURCES, WINDOW)
        assert [f.subject for f in findings] == ["cmd.exe", "powershell.exe"]


class TestReport:
    """Plain-text report wording."""

    def test_corroborated_report(self):
        report = render_program_execution_report(
            _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5), _ev(REGISTRY, 9)])
        )
        assert "Subject: powershell.exe" in report
        assert "Correlation window: 300 seconds (configured; not a validated" in report
        assert "Timestamp: 2026-09-27 14:31:42 UTC" in report
        assert "Result: CORROBORATED" in report
        assert "3 independent artifact sources" in report
        assert "Examiner review is recommended." in report

    def test_partial_report_never_claims_anti_forensics(self):
        report = render_program_execution_report(_correlate([_ev(PREFETCH, 0), _ev(EVTX, 5)]))
        assert "Result: PARTIALLY CORROBORATED" in report
        assert "Prefetch and EVTX hold records for a program named" in report
        assert _NO_BAM in report
        assert "does not establish deletion or anti-forensic activity" in report
        assert "Examiner review is required." in report
        assert "DETECTED" not in report.upper()

    def test_outside_window_marked(self):
        report = render_program_execution_report(
            _correlate([_ev(PREFETCH, 0), _ev(EVTX, 3600), _ev(REGISTRY, 10)])
        )
        assert "(outside correlation window)" in report

    def test_exit_time_labelled(self):
        report = render_program_execution_report(
            _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5), _ev(REGISTRY, 9)])
        )
        assert f"Timestamp: 2026-09-27 14:31:51 UTC {_EXIT}" in report

    def test_exit_time_not_following_starts_marked(self):
        report = render_program_execution_report(
            _correlate([_ev(PREFETCH, 0), _ev(EVTX, 5), _ev(REGISTRY, -3600)])
        )
        assert f"{_EXIT} (does not follow the agreeing start times)" in report


class TestUserAssist:
    """UserAssist is its own, start-anchored source."""

    USERASSIST = ArtifactType.USERASSIST

    def test_userassist_and_bam_corroborate_each_other(self):
        # Different hives, written by different components: two sources.
        finding = _correlate(
            [_ev(self.USERASSIST, 0), _ev(REGISTRY, 61)], examined=(REGISTRY, self.USERASSIST)
        )
        assert finding.status is CorroborationStatus.CORROBORATED
        assert _in_window(finding) == {REGISTRY, self.USERASSIST}

    def test_compared_as_a_start_time(self):
        finding = _correlate(
            [_ev(PREFETCH, 0), _ev(self.USERASSIST, 400)],
            examined=(PREFETCH, self.USERASSIST),
        )
        assert finding.status is CorroborationStatus.NEEDS_REVIEW

    def test_listed_after_registry(self):
        finding = _correlate(
            [_ev(PREFETCH, 0), _ev(self.USERASSIST, 1)], examined=(*ALL_SOURCES, self.USERASSIST)
        )
        assert [s.label for s in finding.sources] == ["Prefetch", "EVTX", "Registry", "UserAssist"]

    def test_absence_explains_what_userassist_records(self):
        finding = _correlate(
            [_ev(PREFETCH, 0), _ev(EVTX, 1), _ev(REGISTRY, 9)],
            examined=(*ALL_SOURCES, self.USERASSIST),
        )
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        [sentence] = [s for s in finding.explanation if "UserAssist" in s]
        assert sentence.startswith("No corresponding UserAssist evidence was identified.")
        assert "started through the Windows shell (Explorer)" in sentence

    def test_report_says_time_is_unmeasured(self):
        finding = _correlate(
            [_ev(PREFETCH, 0), _ev(self.USERASSIST, 1)], examined=(PREFETCH, self.USERASSIST)
        )
        text = render_program_execution_report(finding)
        assert "(last run; offset from process start not yet measured)" in text

    def test_evidence_list_marks_time_as_unmeasured(self):
        records = [_ev(PREFETCH, 0), _ev(self.USERASSIST, 1)]
        finding = _correlate(records, examined=(PREFETCH, self.USERASSIST))
        text = render_evidence_list(records, finding)
        [row] = [line for line in text.splitlines() if "UserAssist" in line and ":" in line]
        assert "  start?  " in row
        assert "start? = compared as a process start, but its offset" in text

    def test_evidence_list_without_userassist_has_no_note(self):
        records = [_ev(PREFETCH, 0), _ev(EVTX, 1)]
        text = render_evidence_list(records, _correlate(records))
        assert "start?" not in text


class TestEvidenceList:
    """The full per-record listing shown with --list-evidence."""

    def _records(self):
        return [
            _ev(REGISTRY, None, ref="untimed"),
            _ev(PREFETCH, 600.25, ref="run[0]"),
            _ev(EVTX, 600.5, ref="record[2]"),
            _ev(PREFETCH, 0, ref="run[1]"),
            _ev(EVTX, 0.125, ref="record[1]"),
            _ev(REGISTRY, 661, ref="bam"),
            _ev(PREFETCH, 5, subject="cmd.exe", ref="other"),
        ]

    def _lines(self):
        records = self._records()
        finding = _correlate(records, window=timedelta(seconds=30))
        return render_evidence_list(records, finding).splitlines()

    def test_header_counts_subject_records_only(self):
        assert self._lines()[0] == (
            "All execution records for powershell.exe in the examined files "
            "(2 Prefetch, 2 EVTX, 2 Registry)"
        )

    def test_time_order_with_milliseconds_and_untimed_last(self):
        rows = [line for line in self._lines() if "2026-" in line or "no timestamp" in line]
        stamps = [row.split("  ")[1].strip() if row.startswith(" ") else row for row in rows]
        assert "2026-09-27 14:31:42.125" in rows[1]
        assert "no timestamp" in rows[-1]
        assert len(stamps) == 6

    def test_agreeing_group_marked(self):
        rows = self._lines()[3:-2]
        marked = [row for row in rows if row.startswith("*")]
        assert len(marked) == 3
        assert "run[0]" in marked[0]
        assert "record[2]" in marked[1]
        assert "14:42:43.000  Registry  exit" in marked[2]

    def test_untimed_record_has_no_mark(self):
        assert "no timestamp             Registry  -" in self._lines()[-3]

    def test_marks_and_legend(self):
        lines = self._lines()
        assert any(" start " in line and "run[1]" in line for line in lines)
        assert any(" exit " in line for line in lines)
        assert lines[-1].startswith("* = part of the agreeing group")

    def test_other_subjects_excluded(self):
        assert not any("other" in line for line in self._lines()[2:-2])


# --------------------------------------------------------------------------
# End to end: native parser records -> extractors -> correlation -> report
# --------------------------------------------------------------------------

_PS_PATH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"


def _prefetch_record() -> PrefetchRecord:
    return PrefetchRecord(
        source_path="POWERSHELL.EXE-12345678.pf",
        executable_name="POWERSHELL.EXE",
        prefetch_hash="12345678",
        filename_hash_matches=True,
        format_version=30,
        run_count=4,
        last_run_times=(BASE,),
        referenced_filenames=(),
        volumes=(),
    )


def _security_4688() -> EventRecord:
    return EventRecord(
        record_number=1234,
        event_id=4688,
        timestamp=BASE + timedelta(seconds=5),
        provider_name=SECURITY_AUDITING_PROVIDER,
        computer_name="WS01",
        channel="Security",
        level=0,
        message=None,
        raw_xml=(
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            f'<System/><EventData><Data Name="NewProcessName">{_PS_PATH}</Data>'
            "</EventData></Event>"
        ),
    )


def _bam_value() -> RegistryValue:
    delta = BASE + timedelta(seconds=9) - datetime(1601, 1, 1, tzinfo=UTC)
    ticks = (delta.days * 86_400 + delta.seconds) * 10_000_000
    raw = ticks.to_bytes(8, "little") + b"\x00" * 16
    return RegistryValue(
        key_path=rf"ROOT\ControlSet001\Services\bam\State\UserSettings\{_SID}",
        name=r"\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        value_type=3,
        value_type_str="RegBin",
        data=raw,
        raw_data=raw.hex(),
        raw_data_bytes=raw,
    )


class TestEndToEnd:
    """The PowerShell scenario from native records to report."""

    def _evidence(self, include_registry: bool) -> list[EvidenceRecord]:
        evidence = extract_prefetch_evidence(_prefetch_record())
        evidence += extract_evtx_evidence(_security_4688(), "Security.evtx")
        if include_registry:
            evidence += extract_registry_evidence(_bam_value(), "SYSTEM")
        return evidence

    def test_three_sources_corroborate(self):
        finding = _correlate(self._evidence(include_registry=True))
        assert finding.status is CorroborationStatus.CORROBORATED
        report = render_program_execution_report(finding)
        assert "Event ID: 4688" in report
        assert "Run count: 4" in report
        assert f"Location: BAM ({_SID})" in report
        assert "Source: SYSTEM\n" in report
        assert r"Value: \Device\HarddiskVolume3" in report
        assert "Timestamp: 2026-09-27 14:31:51 UTC" in report

    def test_missing_registry_partially_corroborates(self):
        finding = _correlate(self._evidence(include_registry=False))
        assert finding.status is CorroborationStatus.PARTIALLY_CORROBORATED
        report = render_program_execution_report(finding)
        assert _NO_BAM in report
