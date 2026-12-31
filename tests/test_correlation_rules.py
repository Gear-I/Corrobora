"""Unit tests for Corrobora's correlation rules and engine.

All tests build a :class:`CorrelationContext` directly from
hand-constructed model objects -- no real forensic artifact files are
needed, since :class:`CorrelationRule` implementations are pure
functions of in-memory data.
"""

# pylint: disable=missing-function-docstring
# Test function names are self-descriptive; per-test docstrings would
# just restate the name.
# pylint: disable=too-many-lines
# One module keeps every rule's tests side by side.

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest

from corrobora.parsers.correlation_engine import CorrelationEngine
from corrobora.parsers.evtx import EventRecord
from corrobora.parsers.mft import MftRecord, MftTimestamps
from corrobora.parsers.prefetch import PrefetchRecord
from corrobora.parsers.registry import RegistryValue
from corrobora.rules.base import (
    CorrelationContext,
    CorrelationFinding,
    CorrelationRule,
    EvtxEntry,
    MftEntry,
    PrefetchEntry,
    RegistryValueEntry,
    Severity,
)
from corrobora.rules.integrity.evtx_record_gap import EvtxRecordNumberGapRule
from corrobora.rules.integrity.mft_timestomping import MftTimestompingRule
from corrobora.rules.integrity.prefetch_hash_mismatch import PrefetchFilenameHashMismatchRule
from corrobora.rules.persistence.registry_vs_prefetch import (
    RegistryPersistenceWithoutExecutionRule,
)
from corrobora.rules.program_execution.prefetch_vs_evtx import (
    PrefetchExecutionWithoutEvtxRule,
)

UTC = timezone.utc


def _make_event(
    record_number: int = 1,
    event_id: int = 4688,
    timestamp: datetime | None = None,
    message: str = "",
    provider_name: str = "Microsoft-Windows-Security-Auditing",
) -> EventRecord:
    """Build a minimal EventRecord for testing."""
    return EventRecord(
        record_number=record_number,
        event_id=event_id,
        timestamp=timestamp or datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC),
        provider_name=provider_name,
        computer_name="HOST01",
        channel="Security",
        level=0,
        message=message,
        raw_xml="<Event/>",
    )


def _make_prefetch(
    executable_name: str = "MALWARE.EXE",
    run_count: int = 1,
    last_run_times: tuple[datetime, ...] = (),
    filename_hash_matches: bool | None = True,
) -> PrefetchRecord:
    """Build a minimal PrefetchRecord for testing."""
    return PrefetchRecord(
        source_path="MALWARE.EXE-3EA9C6F2.pf",
        executable_name=executable_name,
        prefetch_hash="3EA9C6F2",
        filename_hash_matches=filename_hash_matches,
        format_version=30,
        run_count=run_count,
        last_run_times=last_run_times,
        referenced_filenames=(),
        volumes=(),
    )


def _make_registry_value(
    key_path: str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    name: str = "Updater",
    data: object = "C:\\Users\\Public\\malware.exe",
) -> RegistryValue:
    """Build a minimal RegistryValue for testing."""
    return RegistryValue(
        key_path=key_path,
        name=name,
        value_type=1,
        value_type_str="RegSZ",
        data=data,
        raw_data="00",
        raw_data_bytes=b"\x00",
    )


def _make_mft_record(
    record_number: int = 0,
    filename: str = "evil.exe",
    likely_timestomped: bool = False,
    timestamp_anomalies: tuple[str, ...] = (),
) -> MftRecord:
    """Build a minimal MftRecord for testing."""
    return MftRecord(
        record_number=record_number,
        embedded_record_number=record_number,
        filename=filename,
        parent_record_number=5,
        is_directory=False,
        is_allocated=True,
        standard_information=None,
        file_name_information=None,
        timestamp_anomalies=timestamp_anomalies,
        likely_timestomped=likely_timestomped,
    )


class TestCorrelationFindingScoreValidation:
    """Tests for CorrelationFinding's score bounds check."""

    def test_score_within_bounds_is_accepted(self) -> None:
        finding = CorrelationFinding(
            rule_name="test_rule",
            severity=Severity.INFO,
            description="test",
            evidence=(),
            source_paths=(),
            score=0,
        )
        assert finding.score == 0

    def test_score_below_zero_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            CorrelationFinding(
                rule_name="test_rule",
                severity=Severity.INFO,
                description="test",
                evidence=(),
                source_paths=(),
                score=-1,
            )

    def test_score_above_100_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            CorrelationFinding(
                rule_name="test_rule",
                severity=Severity.INFO,
                description="test",
                evidence=(),
                source_paths=(),
                score=101,
            )


class TestPrefetchExecutionWithoutEvtxRule:
    """Tests for cross-referencing Prefetch execution against EVTX events."""

    def test_flags_execution_with_no_matching_evtx_event(self) -> None:
        run_time = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        # Decoy EVTX events for a different process either side of the run,
        # so the logs cover that time and were checked -- just didn't
        # contain a match.
        decoys = tuple(
            EvtxEntry(
                "Security.evtx",
                _make_event(event_id=4688, timestamp=run_time + offset, message="notepad.exe"),
            )
            for offset in (timedelta(minutes=-2), timedelta(minutes=2))
        )
        context = CorrelationContext(
            evtx_entries=decoys,
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].rule_name == "prefetch_execution_without_evtx"
        assert findings[0].severity == Severity.MEDIUM
        assert findings[0].score == 45
        assert "MALWARE.EXE" in findings[0].description
        assert "does not establish log clearing" in findings[0].description
        assert "Examiner review is required." in findings[0].description

    def test_returns_no_findings_when_no_evtx_data_provided_at_all(self) -> None:
        # Regression test: with zero EVTX entries in the context, the rule
        # previously flagged every single Prefetch-recorded execution
        # (since "no matching event" was trivially true for all of them).
        # The rule should recognize it has nothing to check against and
        # stay silent rather than flag every execution as suspicious.
        run_time = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert not findings

    def test_does_not_flag_when_matching_evtx_event_exists(self) -> None:
        run_time = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        event = _make_event(
            event_id=4688,
            timestamp=run_time + timedelta(seconds=30),
            message="C:\\Users\\Public\\malware.exe",
        )
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", event),),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert not findings

    def test_does_not_match_event_outside_time_window(self) -> None:
        run_time = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        event = _make_event(
            event_id=4688,
            timestamp=run_time + timedelta(hours=2),  # well outside default 5-min window
            message="malware.exe",
        )
        # An earlier unrelated event, so the logs cover the run's time.
        earlier = _make_event(event_id=4688, timestamp=run_time - timedelta(hours=1))
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", earlier), EvtxEntry("Security.evtx", event)),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM

    def test_runs_outside_covered_period_give_one_info_finding(self) -> None:
        # Regression test: with auditing on for only part of the time, every
        # Prefetch run from before the first 4688 event was flagged MEDIUM
        # (1,800+ findings on a real test case). Those runs could not have
        # had a matching event, so they are now reported together, at INFO.
        covered = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        old_runs = tuple(covered - timedelta(days=day) for day in (1, 2, 3))
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=old_runs)
        other = _make_prefetch(executable_name="CALC.EXE", last_run_times=old_runs[:1])
        event = _make_event(event_id=4688, timestamp=covered, message="notepad.exe")
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", event),),
            registry_value_entries=(),
            prefetch_entries=(
                PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),
                PrefetchEntry("CALC.EXE-11111111.pf", other),
            ),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO
        assert findings[0].score == 10
        assert findings[0].description.startswith(
            "4 Prefetch-recorded execution(s) have no matching EVTX event"
        )
        assert "does not by itself show tampering" in findings[0].description
        assert findings[0].source_paths == ("Security.evtx",)

    def test_run_just_before_first_event_is_not_covered(self) -> None:
        # Regression test: the covered period used to be widened by the
        # time window, so runs in the minutes before auditing was turned
        # on were flagged MEDIUM on a real test case.
        first_event = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        run_time = first_event - timedelta(minutes=2)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        event = _make_event(event_id=4688, timestamp=first_event, message="notepad.exe")
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", event),),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert [f.severity for f in findings] == [Severity.INFO]

    def test_unmatched_runs_are_grouped_per_prefetch_file(self) -> None:
        start = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        runs = (start + timedelta(minutes=20), start, start + timedelta(minutes=10))
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=runs)
        events = tuple(
            EvtxEntry(
                "Security.evtx",
                _make_event(event_id=4688, timestamp=start + timedelta(minutes=minutes)),
            )
            for minutes in (0, 20)
        )
        context = CorrelationContext(
            evtx_entries=events,
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert "executed 3 times between" in findings[0].description
        assert findings[0].evidence == (
            "Prefetch source: MALWARE.EXE-3EA9C6F2.pf",
            f"Run timestamp: {start.isoformat()}",
            f"Run timestamp: {(start + timedelta(minutes=10)).isoformat()}",
            f"Run timestamp: {(start + timedelta(minutes=20)).isoformat()}",
        )

    def test_covered_and_uncovered_runs_are_reported_separately(self) -> None:
        covered = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        runs = (covered, covered - timedelta(days=1))
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=runs)
        event = _make_event(event_id=4688, timestamp=covered, message="notepad.exe")
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", event),),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert [f.severity for f in findings] == [Severity.MEDIUM, Severity.INFO]
        assert covered.isoformat() in findings[0].description
        assert findings[1].description.startswith("1 Prefetch-recorded execution(s)")

    def test_does_not_match_wrong_event_id(self) -> None:
        run_time = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        event = _make_event(
            event_id=4624,  # logon event, not process creation
            timestamp=run_time,
            message="malware.exe",
        )
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", event),),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert len(findings) == 1

    def test_no_last_run_times_produces_no_findings(self) -> None:
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=())
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert not findings

    def test_custom_time_window_is_respected(self) -> None:
        run_time = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        event = _make_event(
            event_id=4688,
            timestamp=run_time + timedelta(minutes=20),
            message="malware.exe",
        )
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", event),),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        rule = PrefetchExecutionWithoutEvtxRule(time_window=timedelta(minutes=30))
        findings = rule.evaluate(context)

        assert not findings

    def test_evtx_without_process_creation_events_gives_one_info_finding(self) -> None:
        # Regression test: with a Security log loaded but process-creation
        # auditing off (the Windows default), there are no 4688 events and
        # the rule used to flag every Prefetch run as MEDIUM. It now reports
        # the coverage gap once, at INFO.
        runs = tuple(datetime(2024, 3, 15, hour, 0, 0, tzinfo=UTC) for hour in (8, 9, 10))
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=runs)
        other = _make_prefetch(executable_name="CALC.EXE", last_run_times=runs[:1])
        logon = _make_event(event_id=4624, message="malware.exe")
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", logon),),
            registry_value_entries=(),
            prefetch_entries=(
                PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),
                PrefetchEntry("CALC.EXE-11111111.pf", other),
            ),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO
        assert findings[0].score == 10
        assert findings[0].description.startswith("4 Prefetch-recorded execution(s)")
        assert "does not by itself show tampering" in findings[0].description
        assert findings[0].evidence == ("EVTX source checked: Security.evtx",)
        assert findings[0].source_paths == ("Security.evtx",)

    def test_event_id_1_from_other_provider_is_not_process_creation(self) -> None:
        run_time = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        kernel_event = _make_event(
            event_id=1,
            timestamp=run_time,
            message="malware.exe",
            provider_name="Microsoft-Windows-Kernel-General",
        )
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("System.evtx", kernel_event),),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO

    def test_sysmon_event_1_corroborates(self) -> None:
        run_time = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        sysmon_event = _make_event(
            event_id=1,
            timestamp=run_time,
            message=r"C:\Users\Public\malware.exe",
            provider_name="Microsoft-Windows-Sysmon",
        )
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Sysmon.evtx", sysmon_event),),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        assert not PrefetchExecutionWithoutEvtxRule().evaluate(context)

    def test_no_coverage_finding_when_no_runs_to_check(self) -> None:
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=())
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", _make_event(event_id=4624)),),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        assert not PrefetchExecutionWithoutEvtxRule().evaluate(context)

    def test_no_coverage_finding_caps_listed_sources(self) -> None:
        run_time = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=(run_time,))
        entries = tuple(
            EvtxEntry(f"log{index:02d}.evtx", _make_event(event_id=4624)) for index in range(12)
        )
        context = CorrelationContext(
            evtx_entries=entries,
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert len(findings[0].evidence) == 11
        assert findings[0].evidence[-1] == "... and 2 more EVTX source(s)"
        assert len(findings[0].source_paths) == 12

    def test_fallback_info_finding_names_first_and_last_event_method(self) -> None:
        covered = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)
        prefetch = _make_prefetch(
            executable_name="MALWARE.EXE", last_run_times=(covered - timedelta(days=1),)
        )
        event = _make_event(event_id=4688, timestamp=covered, message="notepad.exe")
        context = CorrelationContext(
            evtx_entries=(EvtxEntry("Security.evtx", event),),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)

        assert [f.severity for f in findings] == [Severity.INFO]
        assert "first and last loaded process-creation event" in findings[0].description
        assert findings[0].evidence[:2] == (
            "Covered period set from: first and last process-creation event",
            f"Covered period: {covered.isoformat()} to {covered.isoformat()}",
        )


def _make_audit_policy_change(
    timestamp: datetime,
    changes: str,
    subcategory_guid: str = "{0CCE922B-69AE-11D9-BED3-505054503030}",
    record_number: int = 100,
) -> EvtxEntry:
    """Build a Security Event ID 4719 entry with the given EventData."""
    raw_xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<EventData>"
        '<Data Name="SubjectUserName">examiner</Data>'
        f'<Data Name="SubcategoryGuid">{subcategory_guid}</Data>'
        f'<Data Name="AuditPolicyChanges">{changes}</Data>'
        "</EventData></Event>"
    )
    record = EventRecord(
        record_number=record_number,
        event_id=4719,
        timestamp=timestamp,
        provider_name="Microsoft-Windows-Security-Auditing",
        computer_name="HOST01",
        channel="Security",
        level=0,
        message=f"examiner {subcategory_guid} {changes}",
        raw_xml=raw_xml,
    )
    return EvtxEntry("Security.evtx", record)


class TestPrefetchVsEvtxAuditPolicyCoverage:
    """Tests for setting the covered periods from Security Event ID 4719."""

    START = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)

    def _context(
        self, evtx: tuple[EvtxEntry, ...], runs: tuple[datetime, ...]
    ) -> CorrelationContext:
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=runs)
        return CorrelationContext(
            evtx_entries=evtx,
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

    def _process_event(self, hours: float) -> EvtxEntry:
        return EvtxEntry(
            "Security.evtx",
            _make_event(
                event_id=4688,
                timestamp=self.START + timedelta(hours=hours),
                message="notepad.exe",
            ),
        )

    def test_on_off_on_intervals(self) -> None:
        # Auditing on at 0h, off at 2h, on again at 4h; 4688 events at 1h
        # and 6h. Before the change, the 1h-6h span covered the 3h run.
        evtx = (
            _make_audit_policy_change(self.START, "%%8449"),
            self._process_event(1),
            _make_audit_policy_change(self.START + timedelta(hours=2), "%%8448"),
            _make_audit_policy_change(self.START + timedelta(hours=4), "%%8449"),
            self._process_event(6),
        )
        hour = timedelta(hours=1)
        runs = (
            self.START - hour,  # before the first 4719: INFO
            self.START + 0.5 * hour,  # on: MEDIUM
            self.START + 3 * hour,  # off: INFO
            self.START + 5 * hour,  # on again: MEDIUM
            self.START + 7 * hour,  # after the last event: INFO
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(evtx, runs))

        assert [f.severity for f in findings] == [Severity.MEDIUM, Severity.INFO]
        assert findings[0].evidence[1:] == (
            f"Run timestamp: {(self.START + 0.5 * hour).isoformat()}",
            f"Run timestamp: {(self.START + 5 * hour).isoformat()}",
        )
        info = findings[1]
        assert info.description.startswith("3 Prefetch-recorded execution(s)")
        assert "Security Event ID 4719" in info.description
        assert "does not by itself show tampering" in info.description
        assert info.evidence[:3] == (
            "Covered periods set from: Security Event ID 4719",
            f"Covered period: {self.START.isoformat()} to {(self.START + 2 * hour).isoformat()}",
            f"Covered period: {(self.START + 4 * hour).isoformat()} to "
            f"{(self.START + 6 * hour).isoformat()}",
        )

    def test_4719_for_another_subcategory_is_ignored(self) -> None:
        # A Logon (0cce9215) change is not about process creation, so the
        # first-to-last span (1h to 6h) still sets the period.
        evtx = (
            _make_audit_policy_change(
                self.START + timedelta(hours=2),
                "%%8448",
                subcategory_guid="{0CCE9215-69AE-11D9-BED3-505054503030}",
            ),
            self._process_event(1),
            self._process_event(6),
        )
        runs = (self.START + timedelta(hours=3),)

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(evtx, runs))

        assert [f.severity for f in findings] == [Severity.MEDIUM]

    def test_multi_code_audit_policy_changes(self) -> None:
        # "%%8448, %%8451": Success removed, Failure added. A Failure-only
        # change ("%%8451") does not affect Success auditing at all.
        evtx = (
            _make_audit_policy_change(self.START, "%%8449, %%8451"),
            self._process_event(1),
            _make_audit_policy_change(self.START + timedelta(hours=2), "%%8451"),
            _make_audit_policy_change(self.START + timedelta(hours=3), "%%8448, %%8451"),
            self._process_event(4),
        )
        runs = (
            self.START + timedelta(hours=2.5),  # still on: MEDIUM
            self.START + timedelta(hours=3.5),  # off: INFO
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(evtx, runs))

        assert [f.severity for f in findings] == [Severity.MEDIUM, Severity.INFO]
        assert (self.START + timedelta(hours=2.5)).isoformat() in findings[0].description

    def test_failure_only_changes_fall_back_to_event_span(self) -> None:
        evtx = (
            _make_audit_policy_change(self.START + timedelta(hours=2), "%%8451"),
            self._process_event(1),
            self._process_event(6),
        )
        runs = (self.START + timedelta(hours=3),)

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(evtx, runs))

        assert [f.severity for f in findings] == [Severity.MEDIUM]

    def test_4688_before_first_removal_shows_auditing_was_on(self) -> None:
        # The log starts with auditing already on, and it is turned off at
        # 2h: the 4688 at 1h shows it was on from then.
        evtx = (
            self._process_event(1),
            _make_audit_policy_change(self.START + timedelta(hours=2), "%%8448"),
        )
        runs = (
            self.START + timedelta(hours=1.5),  # MEDIUM
            self.START + timedelta(hours=0.5),  # before the first 4688: INFO
            self.START + timedelta(hours=3),  # off: INFO
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(evtx, runs))

        assert [f.severity for f in findings] == [Severity.MEDIUM, Severity.INFO]
        assert findings[1].description.startswith("2 Prefetch-recorded execution(s)")

    def test_sysmon_span_is_covered_independently(self) -> None:
        # Security auditing is off from 0h, but Sysmon logged from 1h to
        # 3h, so a 2h run with no Sysmon match is still flagged.
        sysmon = tuple(
            EvtxEntry(
                "Sysmon.evtx",
                _make_event(
                    event_id=1,
                    timestamp=self.START + timedelta(hours=hours),
                    message="notepad.exe",
                    provider_name="Microsoft-Windows-Sysmon",
                ),
            )
            for hours in (1, 3)
        )
        evtx = (_make_audit_policy_change(self.START, "%%8448"),) + sysmon
        runs = (
            self.START + timedelta(hours=2),  # Sysmon span: MEDIUM
            self.START + timedelta(hours=4),  # neither: INFO
        )

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(evtx, runs))

        assert [f.severity for f in findings] == [Severity.MEDIUM, Severity.INFO]


def _make_log_cleared(
    timestamp: datetime,
    *,
    user: str = "Administrator",
    domain: str = "HOST01",
    sid: str = "S-1-5-21-100-500",
    provider: str = "Microsoft-Windows-Eventlog",
) -> EvtxEntry:
    """Build a Security Event ID 1102 entry with ``UserData/LogFileCleared``."""
    children = []
    if sid:
        children.append(f"<SubjectUserSid>{sid}</SubjectUserSid>")
    if user:
        children.append(f"<SubjectUserName>{user}</SubjectUserName>")
    if domain:
        children.append(f"<SubjectDomainName>{domain}</SubjectDomainName>")
    raw_xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<UserData>"
        '<LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">'
        + "".join(children)
        + "</LogFileCleared></UserData></Event>"
    )
    record = EventRecord(
        record_number=200,
        event_id=1102,
        timestamp=timestamp,
        provider_name=provider,
        computer_name="HOST01",
        channel="Security",
        level=0,
        message="The audit log was cleared.",
        raw_xml=raw_xml,
    )
    return EvtxEntry("Security.evtx", record)


class TestPrefetchVsEvtxLogClearing:
    """Tests for mentioning Security Event ID 1102 in coverage findings."""

    START = datetime(2024, 3, 15, 10, 0, 0, tzinfo=UTC)

    def _context(
        self, evtx: tuple[EvtxEntry, ...], runs: tuple[datetime, ...]
    ) -> CorrelationContext:
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", last_run_times=runs)
        return CorrelationContext(
            evtx_entries=evtx,
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

    def test_outside_coverage_finding_lists_1102_time_and_subject(self) -> None:
        cleared_at = self.START + timedelta(hours=1)
        evtx = (
            _make_log_cleared(cleared_at, user="alice", domain="CORP"),
            EvtxEntry(
                "Security.evtx",
                _make_event(
                    event_id=4688,
                    timestamp=self.START + timedelta(hours=2),
                    message="notepad.exe",
                ),
            ),
        )
        runs = (self.START,)

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(evtx, runs))

        assert [f.severity for f in findings] == [Severity.INFO]
        info = findings[0]
        assert "Event ID 1102" in info.description
        assert "does not by itself show tampering" in info.description
        assert (
            f"Security log cleared (Event ID 1102): {cleared_at.isoformat()} by CORP\\alice, "
            "record #200 (Security.evtx)" in info.evidence
        )

    def test_no_coverage_finding_lists_1102_when_only_clear_event_present(self) -> None:
        cleared_at = self.START + timedelta(hours=1)
        evtx = (_make_log_cleared(cleared_at, user="examiner", domain=""),)
        runs = (self.START,)

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(evtx, runs))

        assert [f.severity for f in findings] == [Severity.INFO]
        info = findings[0]
        assert "Event ID 1102" in info.description
        assert "does not by itself show tampering" in info.description
        assert (
            f"Security log cleared (Event ID 1102): {cleared_at.isoformat()} by examiner, "
            "record #200 (Security.evtx)" in info.evidence
        )

    def test_1102_from_other_provider_is_ignored(self) -> None:
        evtx = (
            _make_log_cleared(
                self.START + timedelta(hours=1),
                provider="Other-Provider",
            ),
            EvtxEntry(
                "Security.evtx",
                _make_event(
                    event_id=4688,
                    timestamp=self.START + timedelta(hours=2),
                    message="notepad.exe",
                ),
            ),
        )
        runs = (self.START,)

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(evtx, runs))

        assert [f.severity for f in findings] == [Severity.INFO]
        assert "1102" not in findings[0].description
        assert not any("1102" in line for line in findings[0].evidence)

    def test_1102_subject_falls_back_to_sid_or_unknown_and_caps_listing(self) -> None:
        clearings = tuple(
            _make_log_cleared(
                self.START + timedelta(minutes=i),
                user="" if i == 0 else ("bob" if i > 1 else ""),
                domain="",
                sid="S-1-5-18" if i == 0 else "",
            )
            for i in range(12)
        )
        runs = (self.START - timedelta(hours=1),)

        findings = PrefetchExecutionWithoutEvtxRule().evaluate(self._context(clearings, runs))

        assert [f.severity for f in findings] == [Severity.INFO]
        evidence = findings[0].evidence
        assert (
            f"Security log cleared (Event ID 1102): {self.START.isoformat()} by S-1-5-18, "
            "record #200 (Security.evtx)" in evidence
        )
        assert (
            f"Security log cleared (Event ID 1102): "
            f"{(self.START + timedelta(minutes=1)).isoformat()} by unknown, "
            "record #200 (Security.evtx)" in evidence
        )
        assert "... and 2 more Event ID 1102 clearing(s)" in evidence


class TestRegistryPersistenceWithoutExecutionRule:
    """Tests for cross-referencing registry persistence against Prefetch."""

    def test_flags_persistence_with_no_execution_evidence(self) -> None:
        value = _make_registry_value(
            key_path="Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            data="C:\\Users\\Public\\malware.exe",
        )
        # A decoy Prefetch entry for a *different* executable, so Prefetch
        # data genuinely was checked -- just didn't contain a match.
        decoy_prefetch = _make_prefetch(executable_name="NOTEPAD.EXE", run_count=1)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(RegistryValueEntry("NTUSER.DAT", value),),
            prefetch_entries=(PrefetchEntry("NOTEPAD.EXE-DEADBEEF.pf", decoy_prefetch),),
        )

        findings = RegistryPersistenceWithoutExecutionRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].rule_name == "persistence_without_execution"
        assert findings[0].score == 35
        assert "malware.exe" in findings[0].description
        assert "does not establish Prefetch deletion" in findings[0].description
        assert "Examiner review is required." in findings[0].description

    def test_does_not_flag_when_prefetch_shows_execution(self) -> None:
        value = _make_registry_value(data="C:\\Users\\Public\\malware.exe")
        prefetch = _make_prefetch(executable_name="MALWARE.EXE", run_count=3)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(RegistryValueEntry("NTUSER.DAT", value),),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = RegistryPersistenceWithoutExecutionRule().evaluate(context)

        assert not findings

    def test_ignores_non_persistence_keys(self) -> None:
        value = _make_registry_value(
            key_path="Software\\SomeApp\\Settings", data="C:\\App\\app.exe"
        )
        decoy_prefetch = _make_prefetch(executable_name="NOTEPAD.EXE", run_count=1)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(RegistryValueEntry("NTUSER.DAT", value),),
            prefetch_entries=(PrefetchEntry("NOTEPAD.EXE-DEADBEEF.pf", decoy_prefetch),),
        )

        findings = RegistryPersistenceWithoutExecutionRule().evaluate(context)

        assert not findings

    def test_does_not_misclassify_runas_shell_verb_as_persistence(self) -> None:
        # Regression test: "\RunAs\" contains "\Run" as a raw substring,
        # which previously caused every file type's standard "Run as..."
        # context-menu handler to be misclassified as startup persistence.
        # These keys are extremely common (batfile, cmdfile, cplfile,
        # CLSID handlers, etc.) and have nothing to do with auto-start.
        runas_value = _make_registry_value(
            key_path="ROOT\\Classes\\batfile\\shell\\runas\\command",
            name="(default)",
            data='%SystemRoot%\\System32\\cmd.exe /C "%1" %*',
        )
        decoy_prefetch = _make_prefetch(executable_name="NOTEPAD.EXE", run_count=1)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(RegistryValueEntry("SOFTWARE_copy", runas_value),),
            prefetch_entries=(PrefetchEntry("NOTEPAD.EXE-DEADBEEF.pf", decoy_prefetch),),
        )

        findings = RegistryPersistenceWithoutExecutionRule().evaluate(context)

        assert not findings

    def test_matches_run_key_as_exact_segment_not_substring(self) -> None:
        # Sanity check the fix in the other direction: a genuine "Run" key
        # segment must still match correctly.
        value = _make_registry_value(
            key_path="Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            name="Updater",
            data="C:\\Temp\\evil.exe",
        )
        decoy_prefetch = _make_prefetch(executable_name="NOTEPAD.EXE", run_count=1)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(RegistryValueEntry("NTUSER.DAT", value),),
            prefetch_entries=(PrefetchEntry("NOTEPAD.EXE-DEADBEEF.pf", decoy_prefetch),),
        )

        findings = RegistryPersistenceWithoutExecutionRule().evaluate(context)

        assert len(findings) == 1

    def test_returns_no_findings_when_no_prefetch_data_provided_at_all(self) -> None:
        # Regression test: with zero Prefetch entries in the context, the
        # rule previously flagged every single persistence entry (since
        # "no execution evidence" was trivially true for all of them),
        # even completely benign, well-known startup programs. The rule
        # should recognize it has nothing to check against and stay silent.
        value = _make_registry_value(
            key_path="Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            data="C:\\Program Files\\Legit\\legit.exe",
        )
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(RegistryValueEntry("SOFTWARE_copy", value),),
            prefetch_entries=(),
        )

        findings = RegistryPersistenceWithoutExecutionRule().evaluate(context)

        assert not findings

    def test_ignores_values_with_no_exe_reference(self) -> None:
        value = _make_registry_value(data="just some string, no exe")
        decoy_prefetch = _make_prefetch(executable_name="NOTEPAD.EXE", run_count=1)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(RegistryValueEntry("NTUSER.DAT", value),),
            prefetch_entries=(PrefetchEntry("NOTEPAD.EXE-DEADBEEF.pf", decoy_prefetch),),
        )

        findings = RegistryPersistenceWithoutExecutionRule().evaluate(context)

        assert not findings

    def test_ignores_non_string_value_data(self) -> None:
        value = _make_registry_value(data=42)
        decoy_prefetch = _make_prefetch(executable_name="NOTEPAD.EXE", run_count=1)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(RegistryValueEntry("NTUSER.DAT", value),),
            prefetch_entries=(PrefetchEntry("NOTEPAD.EXE-DEADBEEF.pf", decoy_prefetch),),
        )

        findings = RegistryPersistenceWithoutExecutionRule().evaluate(context)

        assert not findings


class TestPrefetchFilenameHashMismatchRule:
    """Tests for surfacing Prefetch filename/hash mismatches."""

    def test_flags_mismatch(self) -> None:
        prefetch = _make_prefetch(filename_hash_matches=False)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("renamed.pf", prefetch),),
        )

        findings = PrefetchFilenameHashMismatchRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert findings[0].score == 90

    def test_does_not_flag_match(self) -> None:
        prefetch = _make_prefetch(filename_hash_matches=True)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("MALWARE.EXE-3EA9C6F2.pf", prefetch),),
        )

        findings = PrefetchFilenameHashMismatchRule().evaluate(context)

        assert not findings

    def test_does_not_flag_when_unknown(self) -> None:
        prefetch = _make_prefetch(filename_hash_matches=None)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("renamed.pf", prefetch),),
        )

        findings = PrefetchFilenameHashMismatchRule().evaluate(context)

        assert not findings


class TestMftTimestompingRule:
    """Tests for surfacing MFT timestomping detections as findings."""

    def test_flags_timestomped_record(self) -> None:
        record = _make_mft_record(
            likely_timestomped=True, timestamp_anomalies=("creation_time", "access_time")
        )
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(),
            mft_entries=(MftEntry("C_MFT", record),),
        )

        findings = MftTimestompingRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert findings[0].rule_name == "mft_si_older_than_fn"
        assert findings[0].score == 60
        assert "creation_time" in findings[0].evidence[0]

    @pytest.mark.parametrize(
        ("whole_second_fields", "severity", "score", "ordinary_cause"),
        [
            (("creation_time",), Severity.HIGH, 90, "ZIP"),
            ((), Severity.MEDIUM, 60, "robocopy"),
            # Only the creation time's fraction counts.
            (("modification_time",), Severity.MEDIUM, 60, "robocopy"),
        ],
    )
    def test_zero_fractional_seconds_decide_the_severity(
        self,
        whole_second_fields: tuple[str, ...],
        severity: Severity,
        score: int,
        ordinary_cause: str,
    ) -> None:
        created = datetime(2026, 9, 20, 14, 0, tzinfo=UTC)
        older = datetime(2020, 1, 1, tzinfo=UTC)
        record = replace(
            _make_mft_record(
                likely_timestomped=True,
                timestamp_anomalies=("creation_time", "modification_time"),
            ),
            standard_information=MftTimestamps(
                older, older, created, created, whole_second_fields
            ),
            file_name_information=MftTimestamps(created, created, created, created),
        )
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(),
            mft_entries=(MftEntry("C_MFT", record),),
        )

        findings = MftTimestompingRule().evaluate(context)

        assert [(f.severity, f.score) for f in findings] == [(severity, score)]
        assert ordinary_cause in findings[0].description
        shown = {True: "zero", False: "not zero"}
        assert findings[0].evidence[1:3] == tuple(
            f"Older $STANDARD_INFORMATION {name}: 2020-01-01T00:00:00+00:00 "
            f"(fractional seconds: {shown[name in whole_second_fields]})"
            for name in ("creation_time", "modification_time")
        )
        # Only a time in whole seconds can come from a ZIP, so only then is
        # it said that none was found.
        notes = findings[0].evidence[3:]
        assert len(notes) == (severity is Severity.HIGH)
        assert all(note.startswith("No ZIP file that could be read") for note in notes)

    def test_does_not_flag_normal_record(self) -> None:
        record = _make_mft_record(likely_timestomped=False)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(),
            mft_entries=(MftEntry("C_MFT", record),),
        )

        findings = MftTimestompingRule().evaluate(context)

        assert not findings

    def test_older_modification_times_are_one_info_finding(self) -> None:
        # Copied files keep their modification time: reported, not flagged.
        copies = tuple(
            MftEntry(
                "C_MFT",
                _make_mft_record(
                    record_number=number,
                    filename=f"copy{number}.txt",
                    timestamp_anomalies=("modification_time",),
                ),
            )
            for number in range(7)
        )
        stomped = _make_mft_record(
            record_number=9, likely_timestomped=True, timestamp_anomalies=("creation_time",)
        )
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(),
            mft_entries=(*copies, MftEntry("C_MFT", stomped)),
        )

        findings = MftTimestompingRule().evaluate(context)

        assert [finding.severity for finding in findings] == [Severity.MEDIUM, Severity.INFO]
        assert "#9" in findings[0].description
        summary = findings[1]
        assert summary.description.startswith("7 MFT record(s)")
        assert summary.score == 0
        assert summary.source_paths == ("C_MFT",)
        assert "copy0.txt" in summary.evidence[0]
        assert summary.evidence[-1] == "... and 2 more record(s)"

    def test_evidence_gives_the_compared_times(self) -> None:
        created = datetime(2026, 9, 20, 14, 0, tzinfo=UTC)
        older = datetime(2020, 1, 1, tzinfo=UTC)
        record = replace(
            _make_mft_record(
                record_number=7,
                filename="evil.exe",
                timestamp_anomalies=("creation_time",),
            ),
            likely_timestomped=True,
            standard_information=MftTimestamps(older, created, created, created),
            file_name_information=MftTimestamps(created, created, created, created),
        )
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(),
            mft_entries=(MftEntry("MFT", record),),
        )

        findings = MftTimestompingRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].evidence == (
            "$FILE_NAME creation_time: 2026-09-20T14:00:00+00:00",
            "Older $STANDARD_INFORMATION creation_time: 2020-01-01T00:00:00+00:00 "
            "(fractional seconds: not zero)",
        )

    def test_older_times_summary_names_each_records_mft_file(self) -> None:
        # Record numbers repeat between volumes, so each line needs its file.
        record = _make_mft_record(
            record_number=43, filename="copy.txt", timestamp_anomalies=("modification_time",)
        )
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(),
            mft_entries=(MftEntry("D_MFT", record), MftEntry("C_MFT", record)),
        )

        findings = MftTimestompingRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].evidence == (
            "MFT record #43 ('copy.txt'): Older $STANDARD_INFORMATION "
            "modification_time: not available (in D_MFT)",
            "MFT record #43 ('copy.txt'): Older $STANDARD_INFORMATION "
            "modification_time: not available (in C_MFT)",
        )
        assert findings[0].source_paths == ("C_MFT", "D_MFT")

    def test_default_context_has_no_mft_entries(self) -> None:
        # Confirms mft_entries defaults to empty so existing callers that
        # don't pass it (e.g. the GUI before this feature) still work.
        context = CorrelationContext(
            evtx_entries=(), registry_value_entries=(), prefetch_entries=()
        )
        assert not context.mft_entries
        assert not MftTimestompingRule().evaluate(context)


class TestEvtxRecordNumberGapRule:
    """Tests for detecting record number gaps within an EVTX file."""

    def test_no_gap_produces_no_findings(self) -> None:
        events = [_make_event(record_number=n) for n in (1, 2, 3, 4)]
        context = CorrelationContext(
            evtx_entries=tuple(EvtxEntry("Security.evtx", e) for e in events),
            registry_value_entries=(),
            prefetch_entries=(),
        )

        findings = EvtxRecordNumberGapRule().evaluate(context)

        assert not findings

    def test_small_gaps_are_aggregated_into_one_info_finding(self) -> None:
        # Simulates the real-world pattern seen in Operational/Diagnostic
        # channels: many small (size-1) gaps scattered throughout a file.
        record_numbers = [1, 3, 5, 7, 9, 11]  # 5 gaps of size 1 each
        events = [_make_event(record_number=n) for n in record_numbers]
        context = CorrelationContext(
            evtx_entries=tuple(EvtxEntry("Ntfs.evtx", e) for e in events),
            registry_value_entries=(),
            prefetch_entries=(),
        )

        findings = EvtxRecordNumberGapRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO
        assert findings[0].score == 10
        assert "5 small gap(s)" in findings[0].description
        assert "totaling 5 record number(s) not among the records read" in findings[0].description

    def test_significant_gap_is_reported_individually_at_medium_severity(self) -> None:
        # A gap of 15 missing records, well above the default threshold of 10.
        events = [_make_event(record_number=n) for n in (1, 2, 18, 19)]
        context = CorrelationContext(
            evtx_entries=tuple(EvtxEntry("Security.evtx", e) for e in events),
            registry_value_entries=(),
            prefetch_entries=(),
        )

        findings = EvtxRecordNumberGapRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert findings[0].score == 55
        assert "15 consecutive record number(s)" in findings[0].description

    def test_mixed_small_and_significant_gaps_in_one_file(self) -> None:
        # One small gap (size 1) and one significant gap (size 15).
        events = [_make_event(record_number=n) for n in (1, 3, 4, 20)]
        context = CorrelationContext(
            evtx_entries=tuple(EvtxEntry("Mixed.evtx", e) for e in events),
            registry_value_entries=(),
            prefetch_entries=(),
        )

        findings = EvtxRecordNumberGapRule().evaluate(context)

        assert len(findings) == 2
        severities = {f.severity for f in findings}
        assert severities == {Severity.MEDIUM, Severity.INFO}

    def test_custom_significant_gap_size_threshold(self) -> None:
        # With a lowered threshold, a gap of 3 becomes individually significant.
        events = [_make_event(record_number=n) for n in (1, 2, 6, 7)]
        context = CorrelationContext(
            evtx_entries=tuple(EvtxEntry("Security.evtx", e) for e in events),
            registry_value_entries=(),
            prefetch_entries=(),
        )

        rule = EvtxRecordNumberGapRule(significant_gap_size=3)
        findings = rule.evaluate(context)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM

    def test_gaps_tracked_separately_per_source_file(self) -> None:
        events_a = [_make_event(record_number=n) for n in (1, 20)]  # significant gap
        events_b = [_make_event(record_number=n) for n in (1, 2)]  # no gap
        context = CorrelationContext(
            evtx_entries=(
                *(EvtxEntry("A.evtx", e) for e in events_a),
                *(EvtxEntry("B.evtx", e) for e in events_b),
            ),
            registry_value_entries=(),
            prefetch_entries=(),
        )

        findings = EvtxRecordNumberGapRule().evaluate(context)

        assert len(findings) == 1
        assert findings[0].source_paths == ("A.evtx",)


class TestCorrelationEngine:
    """Tests for the engine's rule orchestration and failure isolation."""

    def test_runs_default_rules_and_sorts_by_severity(self) -> None:
        mismatched_prefetch = _make_prefetch(filename_hash_matches=False)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("renamed.pf", mismatched_prefetch),),
        )

        engine = CorrelationEngine()
        findings = engine.run(context)

        assert len(findings) >= 1
        severities = [f.severity for f in findings]
        assert severities == sorted(
            severities, key=lambda s: {"info": 0, "low": 1, "medium": 2, "high": 3}[s.value],
            reverse=True,
        )

    def test_custom_rule_set(self) -> None:
        prefetch = _make_prefetch(filename_hash_matches=False)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("renamed.pf", prefetch),),
        )

        engine = CorrelationEngine(rules=[PrefetchFilenameHashMismatchRule()])
        findings = engine.run(context)

        assert len(findings) == 1
        assert findings[0].rule_name == "prefetch_filename_hash_mismatch"

    def test_one_broken_rule_does_not_stop_others(self) -> None:
        class BrokenRule(CorrelationRule):  # pylint: disable=too-few-public-methods,missing-class-docstring
            rule_name = "broken_rule"

            def evaluate(self, context: CorrelationContext) -> list[CorrelationFinding]:
                raise RuntimeError("simulated rule failure")

        prefetch = _make_prefetch(filename_hash_matches=False)
        context = CorrelationContext(
            evtx_entries=(),
            registry_value_entries=(),
            prefetch_entries=(PrefetchEntry("renamed.pf", prefetch),),
        )

        engine = CorrelationEngine(
            rules=[BrokenRule(), PrefetchFilenameHashMismatchRule()]
        )
        findings = engine.run(context)

        assert len(findings) == 1
        assert findings[0].rule_name == "prefetch_filename_hash_mismatch"

    def test_empty_context_produces_no_findings(self) -> None:
        context = CorrelationContext(
            evtx_entries=(), registry_value_entries=(), prefetch_entries=()
        )
        engine = CorrelationEngine()
        findings = engine.run(context)
        assert not findings
