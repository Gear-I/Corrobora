"""MFT timestomping detection rule."""

from __future__ import annotations

from ...parsers.mft import MftRecord
from ..base import CorrelationContext, CorrelationFinding, CorrelationRule, MftEntry, Severity

# Fixed weight for this rule's findings: high, because it compares two
# recorded times (a $STANDARD_INFORMATION creation or MFT-modification
# time that predates $FILE_NAME creation time) and does not rest on
# something being absent. It is not a probability of tampering.
_SCORE = 90

# Weight for the summary of records with only an older modification or
# access time, which says nothing about tampering.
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
        shown = "not available" if moment is None else moment.isoformat()
        lines.append(f"Older $STANDARD_INFORMATION {name}: {shown}")
    return tuple(lines)


class MftTimestompingRule(CorrelationRule):  # pylint: disable=too-few-public-methods
    """Flags MFT records with $STANDARD_INFORMATION/$FILE_NAME timestamp anomalies.

    Surfaces the single-artifact timestomping detection already
    performed by ``mft.py`` (see
    :attr:`mft.MftRecord.likely_timestomped`) as a correlation
    finding, so it appears alongside cross-artifact findings in one
    unified report rather than requiring a separate MFT-specific
    workflow.

    Records in which only the modification or access time is older than
    the $FILE_NAME creation time can come from copying or extracting
    files. They are counted in one ``INFO`` finding instead of being
    flagged one by one, so the report still says they exist: backdating
    only those fields would look the same.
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
            findings.append(
                CorrelationFinding(
                    rule_name=self.rule_name,
                    severity=Severity.HIGH,
                    description=(
                        f"MFT record #{record.record_number} "
                        f"('{record.filename}') has $STANDARD_INFORMATION "
                        f"timestamp(s) that predate its $FILE_NAME creation "
                        f"time, which is consistent with timestomping. Software "
                        f"that restores original creation times, or a move from "
                        f"another volume, can also cause this."
                    ),
                    evidence=_compared_times(record),
                    source_paths=(entry.source_path,),
                    score=_SCORE,
                )
            )
        if older_times_only:
            findings.append(self._older_times_finding(older_times_only))
        return findings

    def _older_times_finding(self, entries: list[MftEntry]) -> CorrelationFinding:
        """Summarize the records with only an older modification or access time."""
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
                f"{len(entries)} MFT record(s) have a modification or access time "
                f"older than their $FILE_NAME creation time, but no older creation "
                f"or MFT-modification time. Copying or extracting files can cause this. "
                f"Backdating only these fields would look the same."
            ),
            evidence=evidence,
            source_paths=tuple(sorted({entry.source_path for entry in entries})),
            score=_OLDER_TIMES_SCORE,
        )
