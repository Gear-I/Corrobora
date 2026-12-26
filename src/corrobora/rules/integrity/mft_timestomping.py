"""MFT timestomping detection rule."""

from __future__ import annotations

from ...parsers.mft import MftRecord
from ..base import CorrelationContext, CorrelationFinding, CorrelationRule, MftEntry, Severity

# Fixed weights for this rule's findings, not probabilities of
# tampering. Both compare two recorded times (a $STANDARD_INFORMATION
# creation time that predates $FILE_NAME creation time) and do not rest
# on something being absent. The higher one also has a second sign: the
# older creation time has zero fractional seconds.
_WHOLE_SECOND_SCORE = 90
_FRACTION_SCORE = 60

# Weight for the summary of records with only another older time, which
# does not tell copying from backdating.
_OLDER_TIMES_SCORE = 0

# How many of those records the summary names.
_MAX_LISTED_RECORDS = 5


def _compared_times(record: MftRecord) -> tuple[str, ...]:
    """The times behind a finding: $FILE_NAME creation, then each older field."""
    si, fn = record.standard_information, record.file_name_information
    lines = []
    if fn is not None and fn.creation_time is not None:
        lines.append(f"$FILE_NAME creation_time: {fn.creation_time.isoformat()}")
    for name in record.timestamp_anomalies:
        moment = getattr(si, name, None)
        if si is None or moment is None:
            shown = "not available"
        else:
            whole = name in si.whole_second_fields
            shown = f"{moment.isoformat()} (fractional seconds: {'zero' if whole else 'not zero'})"
        lines.append(f"Older $STANDARD_INFORMATION {name}: {shown}")
    return tuple(lines)


def _creation_time_finding(rule_name: str, entry: MftEntry) -> CorrelationFinding:
    """One record's older creation time, rated by its fractional seconds."""
    record = entry.record
    si = record.standard_information
    start = (
        f"MFT record #{record.record_number} ('{record.filename}') has a "
        f"$STANDARD_INFORMATION creation time that predates its $FILE_NAME "
        f"creation time"
    )
    if si is not None and "creation_time" in si.whole_second_fields:
        severity, score = Severity.HIGH, _WHOLE_SECOND_SCORE
        description = (
            f"{start}. The older time has zero fractional seconds. Both are consistent "
            f"with timestomping, as some tools set whole seconds. Extracting a ZIP with "
            f"Windows Explorer can also cause this, and so can robocopy, a move from "
            f"another volume, or software that restores original creation times, if the "
            f"original time was a whole second."
        )
    else:
        severity, score = Severity.MEDIUM, _FRACTION_SCORE
        description = (
            f"{start}, which is consistent with timestomping. The older time's "
            f"fractional seconds are not zero, but a tool can set those too. A move from "
            f"another volume, robocopy, or software that restores original creation "
            f"times can also cause this."
        )
    return CorrelationFinding(
        rule_name=rule_name,
        severity=severity,
        description=description,
        evidence=_compared_times(record),
        source_paths=(entry.source_path,),
        score=score,
    )


class MftTimestompingRule(CorrelationRule):  # pylint: disable=too-few-public-methods
    """Flags MFT records with $STANDARD_INFORMATION/$FILE_NAME timestamp anomalies.

    Surfaces the single-artifact timestomping detection already
    performed by ``mft.py`` (see
    :attr:`mft.MftRecord.likely_timestomped`) as a correlation
    finding, so it appears alongside cross-artifact findings in one
    unified report rather than requiring a separate MFT-specific
    workflow.

    An older creation time with zero fractional seconds is ``HIGH``, and
    one without is ``MEDIUM``: a time taken from the system clock rarely
    falls on a whole second, and robocopy and Explorer moves from another
    NTFS volume kept the original fraction when measured (issue 81).

    Records in which only the modification, MFT-modification or access
    time is older than the $FILE_NAME creation time can come from copying
    or extracting files. They are counted in one ``INFO`` finding instead
    of being flagged one by one, so the report still says they exist:
    backdating only those fields can look the same.
    """

    rule_name = "mft_si_older_than_fn"
    category = "integrity"

    def evaluate(self, context: CorrelationContext) -> list[CorrelationFinding]:
        findings: list[CorrelationFinding] = []
        older_times_only: list[MftEntry] = []
        for entry in context.mft_entries:
            record = entry.record
            if not record.likely_timestomped:
                if record.timestamp_anomalies:
                    older_times_only.append(entry)
                continue
            findings.append(_creation_time_finding(self.rule_name, entry))
        if older_times_only:
            findings.append(self._older_times_finding(older_times_only))
        return findings

    def _older_times_finding(self, entries: list[MftEntry]) -> CorrelationFinding:
        """Summarize the records with an older time, but no flagged creation time."""
        listed = entries[:_MAX_LISTED_RECORDS]
        evidence = tuple(
            f"MFT record #{entry.record.record_number} ('{entry.record.filename}'): "
            f"{'; '.join(_compared_times(entry.record))} (in {entry.source_path})"
            for entry in listed
        )
        if len(entries) > len(listed):
            evidence += (f"... and {len(entries) - len(listed)} more record(s)",)
        return CorrelationFinding(
            rule_name=self.rule_name,
            severity=Severity.INFO,
            description=(
                f"{len(entries)} MFT record(s) have a modification, MFT-modification or "
                f"access time older than their $FILE_NAME creation time, but no creation "
                f"time more than 1 second older. Copying or extracting files can cause "
                f"this. Backdating only these fields can look the same."
            ),
            evidence=evidence,
            source_paths=tuple(sorted({entry.source_path for entry in entries})),
            score=_OLDER_TIMES_SCORE,
        )
