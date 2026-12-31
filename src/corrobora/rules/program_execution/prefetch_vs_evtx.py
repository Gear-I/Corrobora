"""Prefetch-vs-EVTX program execution corroboration rule."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from corrobora.extractors.evtx import (
    EVENTLOG_PROVIDER,
    SECURITY_AUDITING_PROVIDER,
    SYSMON_PROVIDER,
    parse_event_data,
    parse_user_data,
)

from ..base import (
    CorrelationContext,
    CorrelationFinding,
    CorrelationRule,
    EvtxEntry,
    PrefetchEntry,
    Severity,
)

# (provider, Event ID) pairs that represent process creation, used to
# look for corroborating evidence of a Prefetch-recorded execution.
# Matched on both: Event IDs are only unique within a provider, and
# Event ID 1 in particular is logged by many unrelated providers (e.g.
# Kernel-General in the System log).
_DEFAULT_PROCESS_CREATION_EVENTS = frozenset(
    {(SECURITY_AUDITING_PROVIDER, 4688), (SYSMON_PROVIDER, 1)}
)

# Corroboration-strength score for this rule's findings: absence-based
# (no matching EVTX event found), which is a weaker signal than a
# positive tamper indicator -- see the rule's own docstring.
_SCORE = 45

# Score for the coverage findings (no process-creation events at all, or
# runs outside the period they cover): they record a limit of the
# evidence, not anything about any particular execution.
_NO_COVERAGE_SCORE = 10

# How many EVTX source paths to list as evidence on the coverage finding.
_MAX_LISTED_SOURCES = 10

# How many covered periods to list as evidence on the coverage finding.
_MAX_LISTED_PERIODS = 10

# How many Event ID 1102 log-clearing entries to list as evidence on
# the coverage finding.
_MAX_LISTED_CLEARINGS = 10

# Security Event ID 4719, "System audit policy was changed".
_AUDIT_POLICY_CHANGE_EVENT = (SECURITY_AUDITING_PROVIDER, 4719)

# Security Event ID 1102, "The audit log was cleared".
_AUDIT_LOG_CLEARED_EVENT = (EVENTLOG_PROVIDER, 1102)

# The Process Creation audit subcategory, which controls Event ID 4688.
_PROCESS_CREATION_SUBCATEGORY_GUID = "{0cce922b-69ae-11d9-bed3-505054503030}"

# Codes in a 4719 event's ``AuditPolicyChanges`` field. The field can
# hold several comma-separated codes (e.g. "%%8449, %%8451"); only the
# Success codes matter, since 4688 is a Success event.
_SUCCESS_ADDED = "%%8449"
_SUCCESS_REMOVED = "%%8448"


@dataclass(frozen=True)
class _Coverage:
    """The periods in which a missing process-creation event is meaningful.

    Attributes:
        periods: Closed ``(start, end)`` intervals.
        from_audit_policy: ``True`` if the Security log's periods were
            set from Event ID 4719 audit policy changes, ``False`` if
            the single period is the first-to-last span of the loaded
            process-creation events.
    """

    periods: tuple[tuple[datetime, datetime], ...]
    from_audit_policy: bool

    def contains(self, moment: datetime) -> bool:
        """Return whether ``moment`` falls inside any covered period."""
        return any(start <= moment <= end for start, end in self.periods)


class PrefetchExecutionWithoutEvtxRule(CorrelationRule):  # pylint: disable=too-few-public-methods
    """Flags Prefetch-recorded executions with no corresponding EVTX event.

    For each Prefetch run timestamp, this rule looks for an EVTX
    process-creation event (by default, Security Event ID 4688 or Sysmon
    Event ID 1, each from its own provider) within a configurable time window whose message text
    references the executable's name. If none is found, the
    execution is flagged for examiner review, with one finding per
    Prefetch file listing every unmatched run. The most common causes
    are benign: process-creation auditing is disabled by default on
    Windows, the Security log may have rolled over since the run, and
    the executable name may not appear in the event text this rule
    searches. Cleared or altered logs are one possible explanation, but
    this absence alone does not establish it.

    An unmatched run is only flagged if it falls inside a period in
    which process-creation events were being logged. Prefetch keeps run
    times from before the log's oldest event, and auditing may have been
    enabled only for part of the time, so an unmatched run outside those
    periods says nothing about the logs. Those runs are reported
    together in one ``INFO`` finding, which says how the periods were
    set:

    - From Security Event ID 4719 ("System audit policy was changed")
      for the Process Creation subcategory, when the loaded logs hold
      any that add or remove Success auditing. Auditing counts as on
      from each addition to the next removal; the last open period ends
      at the latest loaded 4688 or 4719 event. Runs before the first
      change are not covered, except that when the first change is a
      removal, the 4688 events logged before it show auditing was on
      from the first of them.
    - Otherwise, from the earliest to the latest process-creation event,
      as 4719 can roll out of the log and is only logged when Audit
      Policy Change auditing is on.

    Other process-creation sources, such as Sysmon Event ID 1, do not
    depend on the Security audit policy: with 4719 in use, their own
    first-to-last span is covered as well. No period is widened by the
    time window: before the first event there is no evidence that
    anything was being logged.

    If EVTX data was loaded but contains no process-creation events at
    all, there is nothing to compare against: every run would be
    flagged. The rule instead emits one ``INFO`` finding stating that
    the Prefetch executions could not be checked.

    Note:
        Matching relies on a substring search of the executable name
        within each EVTX record's concatenated ``message`` field,
        since Corrobora's EVTX parser does not structurally parse
        named EventData fields (see ``evtx.py``). This is a
        deliberate, documented limitation: it will not catch cases
        where the process name appears only in an unparsed/binary
        field, and can occasionally over-match on short executable
        names. Treat findings as investigative leads, not proof.
    """

    rule_name = "prefetch_execution_without_evtx"
    category = "program_execution"

    def __init__(
        self,
        time_window: timedelta = timedelta(minutes=5),
        process_creation_events: frozenset[tuple[str, int]] = _DEFAULT_PROCESS_CREATION_EVENTS,
    ) -> None:
        """Initialize the rule.

        Args:
            time_window: How far before/after a Prefetch run
                timestamp to search for a matching EVTX event.
            process_creation_events: The ``(provider name, Event ID)``
                pairs considered process-creation evidence.
        """
        self._time_window = time_window
        self._process_creation_events = process_creation_events

    def evaluate(self, context: CorrelationContext) -> list[CorrelationFinding]:
        if not context.evtx_entries:
            # No EVTX data was provided at all, so "no matching event
            # found" would be true of every single Prefetch execution --
            # this rule stays silent rather than flagging every recorded
            # execution just because nothing was loaded to check against.
            return []

        candidate_events = [
            entry
            for entry in context.evtx_entries
            if (entry.record.provider_name, entry.record.event_id)
            in self._process_creation_events
            and entry.record.timestamp is not None
        ]
        if not candidate_events:
            # EVTX data was loaded but holds no process-creation events
            # (typically because process-creation auditing is off, the
            # Windows default, and Sysmon isn't installed). Every run
            # would trivially lack a match, so report the coverage gap
            # once instead of flagging each execution.
            return self._no_coverage_finding(context)

        coverage = self._coverage(context.evtx_entries, candidate_events)

        findings: list[CorrelationFinding] = []
        uncovered_runs = 0
        for prefetch_entry in context.prefetch_entries:
            record = prefetch_entry.record
            if not record.executable_name:
                continue
            unmatched: list[datetime] = []
            for run_time in record.last_run_times:
                if self._has_matching_event(record.executable_name, run_time, candidate_events):
                    continue
                if coverage.contains(run_time):
                    unmatched.append(run_time)
                else:
                    uncovered_runs += 1
            if unmatched:
                findings.append(self._unmatched_finding(prefetch_entry, unmatched))

        if uncovered_runs:
            findings.append(
                self._outside_coverage_finding(
                    uncovered_runs, coverage, candidate_events, context.evtx_entries
                )
            )
        return findings

    @staticmethod
    def _coverage(
        evtx_entries: Iterable[EvtxEntry], candidate_events: Sequence[EvtxEntry]
    ) -> _Coverage:
        """Work out the periods in which process creation was being logged.

        Args:
            evtx_entries: Every loaded EVTX entry, searched for 4719
                audit policy changes.
            candidate_events: The process-creation events, all with a
                timestamp. Must not be empty.

        Returns:
            The covered periods and how they were set.
        """
        changes = _process_creation_policy_changes(evtx_entries)
        if not changes:
            timestamps = [entry.record.timestamp for entry in candidate_events]
            return _Coverage(((min(timestamps), max(timestamps)),), from_audit_policy=False)

        security_times = sorted(
            entry.record.timestamp
            for entry in candidate_events
            if entry.record.provider_name == SECURITY_AUDITING_PROVIDER
        )
        other_times = [
            entry.record.timestamp
            for entry in candidate_events
            if entry.record.provider_name != SECURITY_AUDITING_PROVIDER
        ]

        periods: list[tuple[datetime, datetime]] = []
        on_since: datetime | None = None
        first_change_time, first_change_on = changes[0]
        if not first_change_on and security_times and security_times[0] <= first_change_time:
            # Auditing was being removed, and the 4688 events before the
            # removal show it was on from at least the first of them.
            on_since = security_times[0]
        for change_time, turned_on in changes:
            if turned_on and on_since is None:
                on_since = change_time
            elif not turned_on and on_since is not None:
                periods.append((on_since, change_time))
                on_since = None
        if on_since is not None:
            periods.append((on_since, max([changes[-1][0], *security_times])))
        if other_times:
            periods.append((min(other_times), max(other_times)))
        return _Coverage(tuple(periods), from_audit_policy=True)

    def _unmatched_finding(
        self, prefetch_entry: PrefetchEntry, unmatched: list[datetime]
    ) -> CorrelationFinding:
        """Build the finding for one Prefetch file's unmatched runs.

        Args:
            prefetch_entry: The Prefetch file whose runs had no match.
            unmatched: Its run times with no matching EVTX event, all
                inside the period the process-creation events cover.

        Returns:
            One ``MEDIUM`` finding listing every unmatched run.
        """
        name = prefetch_entry.record.executable_name
        unmatched = sorted(unmatched)
        if len(unmatched) == 1:
            what = f"Prefetch shows '{name}' executed at {unmatched[0].isoformat()}"
        else:
            what = (
                f"Prefetch shows '{name}' executed {len(unmatched)} times between "
                f"{unmatched[0].isoformat()} and {unmatched[-1].isoformat()}"
            )
        return CorrelationFinding(
            rule_name=self.rule_name,
            severity=Severity.MEDIUM,
            description=(
                f"{what}, but no matching EVTX process-creation event was found "
                f"within {self._time_window} (a fixed setting, not a validated forensic "
                f"threshold), although the run falls in a period this rule treats as "
                f"logged. This absence alone does not establish log clearing: "
                f"process-creation auditing may have been off at the time, and the "
                f"executable name may not appear in the event text. Examiner review "
                f"is required."
            ),
            evidence=(f"Prefetch source: {prefetch_entry.source_path}",)
            + tuple(f"Run timestamp: {run.isoformat()}" for run in unmatched),
            source_paths=(prefetch_entry.source_path,),
            score=_SCORE,
        )

    def _outside_coverage_finding(
        self,
        run_count: int,
        coverage: _Coverage,
        candidate_events: list[EvtxEntry],
        evtx_entries: Iterable[EvtxEntry] = (),
    ) -> CorrelationFinding:
        """Build the single finding for runs outside the covered periods.

        Args:
            run_count: How many Prefetch runs fell outside the periods.
            coverage: The covered periods and how they were set.
            candidate_events: The process-creation events.
            evtx_entries: All loaded EVTX entries, checked for Security
                Event ID 1102 log-clearing records.

        Returns:
            One ``INFO`` finding.
        """
        clearings = _security_log_clearings(evtx_entries)
        sources = sorted(
            {entry.source_path for entry in candidate_events}
            | {clearing.source_path for clearing in clearings}
        )
        periods = [f"{start.isoformat()} to {end.isoformat()}" for start, end in coverage.periods]
        if coverage.from_audit_policy:
            when = (
                "fall outside the periods in which the loaded event logs show "
                "process creation was being logged"
            )
            method = (
                "The periods were set from Security Event ID 4719 (system audit policy "
                "changes) for the Process Creation subcategory, plus the span of any "
                "other process-creation events such as Sysmon Event ID 1. Executions "
                "before the first recorded change, or while auditing was off, may not "
                "have been logged. Review who changed the audit policy, and when."
            )
            method_evidence = "Covered periods set from: Security Event ID 4719"
        else:
            when = (
                f"fall outside the period covered by the loaded process-creation events "
                f"({periods[0]})"
            )
            method = (
                "The period was set from the first and last loaded process-creation "
                "event, as no Security Event ID 4719 audit policy change for Process "
                "Creation was found. Prefetch keeps run times from before the oldest "
                "logged event, and process-creation auditing is off by default on Windows."
            )
            method_evidence = "Covered period set from: first and last process-creation event"
        listed = periods[:_MAX_LISTED_PERIODS]
        evidence = (method_evidence,) + tuple(f"Covered period: {period}" for period in listed)
        if len(periods) > len(listed):
            evidence += (f"... and {len(periods) - len(listed)} more covered period(s)",)
        clearing_note = _clearing_note(clearings)
        return CorrelationFinding(
            rule_name=self.rule_name,
            severity=Severity.INFO,
            description=(
                f"{run_count} Prefetch-recorded execution(s) have no matching EVTX "
                f"event but {when}, so the logs cannot confirm or contradict them. "
                f"{method}{clearing_note} This is a limit of the available evidence and "
                f"does not by itself show tampering."
            ),
            evidence=evidence
            + _clearing_evidence(clearings)
            + (f"Process-creation events: {len(candidate_events)}",)
            + tuple(f"EVTX source: {path}" for path in sources[:_MAX_LISTED_SOURCES]),
            source_paths=tuple(sources),
            score=_NO_COVERAGE_SCORE,
        )

    def _has_matching_event(
        self,
        executable_name: str,
        run_time: datetime,
        candidate_events: list[EvtxEntry],
    ) -> bool:
        """Check whether any candidate EVTX event corroborates a run timestamp.

        Args:
            executable_name: The Prefetch executable name to search
                for.
            run_time: The Prefetch run timestamp to match against.
            candidate_events: EVTX entries already filtered to
                process-creation event IDs with a known timestamp.

        Returns:
            ``True`` if a matching event was found, ``False``
            otherwise.
        """
        name_lower = executable_name.lower()
        window_start = run_time - self._time_window
        window_end = run_time + self._time_window
        for entry in candidate_events:
            timestamp = entry.record.timestamp
            if timestamp is None or not window_start <= timestamp <= window_end:
                continue
            message = (entry.record.message or "").lower()
            if name_lower in message:
                return True
        return False

    def _no_coverage_finding(self, context: CorrelationContext) -> list[CorrelationFinding]:
        """Build the single coverage-gap finding for EVTX without process creation.

        Args:
            context: The correlation context being evaluated.

        Returns:
            One ``INFO`` finding, or an empty list if there are no
            Prefetch run times that would have been checked.
        """
        run_count = sum(
            len(entry.record.last_run_times)
            for entry in context.prefetch_entries
            if entry.record.executable_name
        )
        if not run_count:
            return []
        evtx_sources = sorted({entry.source_path for entry in context.evtx_entries})
        clearings = _security_log_clearings(context.evtx_entries)
        listed = evtx_sources[:_MAX_LISTED_SOURCES]
        evidence = _clearing_evidence(clearings) + tuple(
            f"EVTX source checked: {path}" for path in listed
        )
        if len(evtx_sources) > len(listed):
            evidence += (f"... and {len(evtx_sources) - len(listed)} more EVTX source(s)",)
        clearing_note = _clearing_note(clearings)
        return [
            CorrelationFinding(
                rule_name=self.rule_name,
                severity=Severity.INFO,
                description=(
                    f"{run_count} Prefetch-recorded execution(s) could not be checked "
                    f"against EVTX: the loaded event logs contain no process-creation "
                    f"events (Security 4688 or Sysmon 1). Process-creation auditing is "
                    f"off by default on Windows and Sysmon is not installed by default."
                    f"{clearing_note} This is a limit of the available evidence and does "
                    f"not by itself show tampering."
                ),
                evidence=evidence,
                source_paths=tuple(evtx_sources),
                score=_NO_COVERAGE_SCORE,
            )
        ]


def _process_creation_policy_changes(
    evtx_entries: Iterable[EvtxEntry],
) -> list[tuple[datetime, bool]]:
    """Find the Success auditing changes for the Process Creation subcategory.

    Args:
        evtx_entries: The loaded EVTX entries.

    Returns:
        ``(timestamp, turned_on)`` for each Security Event ID 4719 for
        the Process Creation subcategory that adds or removes Success
        auditing, in time order. Changes to Failure auditing alone are
        left out, as they do not affect Event ID 4688.
    """
    changes: list[tuple[datetime, bool]] = []
    for entry in evtx_entries:
        record = entry.record
        if (record.provider_name, record.event_id) != _AUDIT_POLICY_CHANGE_EVENT:
            continue
        if record.timestamp is None:
            continue
        event_data = parse_event_data(record)
        if event_data.get("SubcategoryGuid", "").lower() != _PROCESS_CREATION_SUBCATEGORY_GUID:
            continue
        codes = {code.strip() for code in event_data.get("AuditPolicyChanges", "").split(",")}
        if _SUCCESS_ADDED in codes:
            changes.append((record.timestamp, True))
        elif _SUCCESS_REMOVED in codes:
            changes.append((record.timestamp, False))
    changes.sort(key=lambda change: change[0])
    return changes


@dataclass(frozen=True)
class _LogClearing:
    """One Security Event ID 1102 record.

    Attributes:
        timestamp: When the log was cleared, or ``None`` if the record's
            time is missing or could not be read.
        subject: The account named in the record.
        record_number: The record's number in its log.
        source_path: The log file that holds the record.
    """

    timestamp: datetime | None
    subject: str
    record_number: int
    source_path: str


def _security_log_clearings(evtx_entries: Iterable[EvtxEntry]) -> list[_LogClearing]:
    """Find Security Event ID 1102 ("The audit log was cleared") entries.

    Args:
        evtx_entries: The loaded EVTX entries.

    Returns:
        Each Event ID 1102 from ``Microsoft-Windows-Eventlog``, in time
        order. Records without a readable time come last.
    """
    dated: list[tuple[datetime, _LogClearing]] = []
    undated: list[_LogClearing] = []
    for entry in evtx_entries:
        record = entry.record
        if (record.provider_name, record.event_id) != _AUDIT_LOG_CLEARED_EVENT:
            continue
        clearing = _LogClearing(
            timestamp=record.timestamp,
            subject=_format_subject(parse_user_data(record)),
            record_number=record.record_number,
            source_path=entry.source_path,
        )
        if record.timestamp is None:
            undated.append(clearing)
        else:
            dated.append((record.timestamp, clearing))
    dated.sort(key=lambda item: item[0])
    return [clearing for _, clearing in dated] + undated


def _format_subject(user_data: dict[str, str]) -> str:
    """Format the subject account recorded in a 1102 ``LogFileCleared`` block."""
    user = user_data.get("SubjectUserName", "")
    domain = user_data.get("SubjectDomainName", "")
    if domain and user:
        return f"{domain}\\{user}"
    if user:
        return user
    sid = user_data.get("SubjectUserSid", "")
    return sid or "unknown"


def _clearing_note(clearings: Sequence[_LogClearing]) -> str:
    """Build a neutral description sentence when Event ID 1102 is present."""
    if not clearings:
        return ""
    return (
        f" The loaded logs also record {len(clearings)} Security log clearing "
        f"event(s) (Event ID 1102); earlier Security log entries are not present "
        f"in the cleared log."
    )


def _clearing_evidence(clearings: Sequence[_LogClearing]) -> tuple[str, ...]:
    """Build capped evidence lines with each clearing's time, account and record."""
    if not clearings:
        return ()
    listed = clearings[:_MAX_LISTED_CLEARINGS]
    lines = tuple(
        f"Security log cleared (Event ID 1102): "
        f"{clearing.timestamp.isoformat() if clearing.timestamp else 'time not readable,'} "
        f"by {clearing.subject}, record #{clearing.record_number} ({clearing.source_path})"
        for clearing in listed
    )
    if len(clearings) > len(listed):
        lines += (f"... and {len(clearings) - len(listed)} more Event ID 1102 clearing(s)",)
    return lines
