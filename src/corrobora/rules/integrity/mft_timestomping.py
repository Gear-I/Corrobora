"""MFT timestomping detection rule."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, timedelta

from ...extractors.time_zone import offset_label, utc_offsets
from ...parsers.mft import MftRecord
from ...parsers.zip_times import fits_some_time_zone, is_whole_second_creation
from ..base import (
    CorrelationContext,
    CorrelationFinding,
    CorrelationRule,
    MftEntry,
    Severity,
    ZipEntry,
)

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

# Weight for the summary of records whose creation time a ZIP explains.
_ZIP_SCORE = 0

# How many of those records a summary names.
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


class _ZipMatcher:
    """Looks up creation times among the times stored in ZIP archives."""

    def __init__(self, context: CorrelationContext) -> None:
        self._offsets = utc_offsets(context.registry_value_entries)
        self._by_name: dict[str, list[ZipEntry]] = {}
        for entry in context.zip_entries:
            self._by_name.setdefault(entry.member.name.lower(), []).append(entry)

    def _candidates(self, record: MftRecord) -> list[ZipEntry]:
        if not is_whole_second_creation(record):
            return []
        return self._by_name.get((record.filename or "").lower(), [])

    def match(self, record: MftRecord) -> tuple[ZipEntry, timedelta, str] | None:
        """The ZIP entry with the record's name and creation time, the UTC
        offset at which the times are equal, and the hive it is from."""
        si = record.standard_information
        for zip_entry in self._candidates(record):
            stored = zip_entry.member.stored_time.replace(tzinfo=UTC)
            for offset, hive in self._offsets.items():
                if si is not None and stored - offset == si.creation_time:
                    return zip_entry, offset, hive
        return None

    def note(self, record: MftRecord) -> tuple[str, tuple[str, ...]]:
        """What to say about a record without a match, and the ZIPs it names."""
        si = record.standard_information
        if not self._offsets and si is not None and si.creation_time is not None:
            for zip_entry in self._candidates(record):
                if fits_some_time_zone(zip_entry.member, si.creation_time):
                    return (
                        f"ZIP file '{zip_entry.source_path}' holds '{zip_entry.member.path}' "
                        f"with the local time {zip_entry.member.stored_time.isoformat()}. "
                        f"Its minutes and seconds fit, but the computer's time zone is not "
                        f"known, as no SYSTEM hive with one was read. So it is not known "
                        f"whether the times are equal."
                    ), (zip_entry.source_path,)
        return (
            "No ZIP file that was read holds a file with this name and creation time. One "
            "could have been deleted or not collected."
        ), ()


def _zip_finding(
    rule_name: str, matches: Sequence[tuple[MftEntry, ZipEntry, timedelta, str]]
) -> CorrelationFinding:
    """Summarize the records of one ``$MFT`` whose times one ZIP explains."""
    evidence = []
    for entry, zip_entry, offset, hive in matches[:_MAX_LISTED_RECORDS]:
        record, member = entry.record, zip_entry.member
        evidence.append(
            f"MFT record #{record.record_number} ('{record.filename}'): "
            f"{'; '.join(_compared_times(record))}; time stored in the ZIP for "
            f"'{member.path}': {member.stored_time.isoformat()} local time, equal at "
            f"{offset_label(offset)} (time zone from {hive})"
        )
    if len(matches) > len(evidence):
        evidence.append(f"... and {len(matches) - len(evidence)} more record(s)")
    zip_path = matches[0][1].source_path
    return CorrelationFinding(
        rule_name=rule_name,
        severity=Severity.INFO,
        description=(
            f"{len(matches)} MFT record(s) have a $STANDARD_INFORMATION creation time that "
            f"predates their $FILE_NAME creation time and equals the time stored for a file "
            f"of the same name in the ZIP file '{zip_path}'. Extracting the ZIP with Windows "
            f"Explorer sets this time, which is an ordinary explanation. It is not proof: "
            f"only names and times were compared, not the files' contents, and a tool can "
            f"set the same time."
        ),
        evidence=tuple(evidence),
        source_paths=tuple(
            dict.fromkeys(
                path
                for entry, zip_entry, _offset, hive in matches
                for path in (entry.source_path, zip_entry.source_path, hive)
            )
        ),
        score=_ZIP_SCORE,
    )


def _creation_time_finding(
    rule_name: str, entry: MftEntry, zips: _ZipMatcher
) -> CorrelationFinding:
    """One record's older creation time, rated by its fractional seconds."""
    record = entry.record
    si = record.standard_information
    start = (
        f"MFT record #{record.record_number} ('{record.filename}') has a "
        f"$STANDARD_INFORMATION creation time that predates its $FILE_NAME "
        f"creation time"
    )
    evidence, source_paths = _compared_times(record), (entry.source_path,)
    if si is not None and "creation_time" in si.whole_second_fields:
        severity, score = Severity.HIGH, _WHOLE_SECOND_SCORE
        description = (
            f"{start}. The older time has zero fractional seconds. Both are consistent "
            f"with timestomping, as some tools set whole seconds. Extracting a ZIP with "
            f"Windows Explorer can also cause this, and so can robocopy, a move from "
            f"another volume, or software that restores original creation times, if the "
            f"original time was a whole second."
        )
        note, zip_paths = zips.note(record)
        evidence += (note,)
        source_paths += zip_paths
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
        evidence=evidence,
        source_paths=source_paths,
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

    If a ZIP archive in the case holds a file of the same name with the
    same time, the record goes into one ``INFO`` finding per archive
    instead: that is what extracting it with Windows Explorer leaves.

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
        zips = _ZipMatcher(context)
        by_zip: dict[tuple[str, str], list[tuple[MftEntry, ZipEntry, timedelta, str]]] = {}
        for entry in context.mft_entries:
            record = entry.record
            if not record.likely_timestomped:
                if record.timestamp_anomalies:
                    older_times_only.append(entry)
                continue
            match = zips.match(record)
            if match is not None:
                key = (entry.source_path, match[0].source_path)
                by_zip.setdefault(key, []).append((entry, *match))
                continue
            findings.append(_creation_time_finding(self.rule_name, entry, zips))
        findings += [_zip_finding(self.rule_name, matches) for matches in by_zip.values()]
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
