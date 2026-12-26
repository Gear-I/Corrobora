"""MFT timestomping detection rule."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, timedelta
from pathlib import Path

from ...extractors.time_zone import offset_label, utc_offsets
from ...parsers.mft import MftRecord
from ...parsers.registry import RegistryValue
from ...parsers.shellbags import ShellBag, read_shellbags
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

# How many of the records with only another older time the summary names.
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


@dataclass(frozen=True, slots=True)
class _ZipMatch:
    """A file in a ZIP with a record's name and creation time.

    Attributes:
        zip_entry: The file in the ZIP.
        offset: The UTC offset at which the times are equal.
        hive: The SYSTEM hive the offset is from.
    """

    zip_entry: ZipEntry
    offset: timedelta
    hive: str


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

    def matches(self, record: MftRecord) -> list[_ZipMatch]:
        """Every ZIP entry with the record's name and creation time."""
        si = record.standard_information
        return [
            _ZipMatch(zip_entry, offset, hive)
            for zip_entry in self._candidates(record)
            for offset, hive in self._offsets.items()
            if si is not None
            and zip_entry.member.stored_time.replace(tzinfo=UTC) - offset == si.creation_time
        ]

    def note(self, record: MftRecord) -> tuple[str, tuple[str, ...]]:
        """What to say about a record without a match, and the ZIPs it names."""
        si = record.standard_information
        near = [
            entry
            for entry in self._candidates(record)
            if si is not None
            and si.creation_time is not None
            and fits_some_time_zone(entry.member, si.creation_time)
        ]
        if not near:
            return (
                "No ZIP file that could be read holds a file with this name and creation "
                "time. A ZIP could have been deleted or not collected."
            ), ()
        held = "; ".join(
            f"ZIP file '{entry.source_path}' holds '{entry.member.path}' with the local time "
            f"{entry.member.stored_time.isoformat()}"
            for entry in near
        )
        if self._offsets:
            known = ", ".join(offset_label(offset) for offset in self._offsets)
            reason = (
                f"This equals the creation time at another UTC offset, but not at those in "
                f"the SYSTEM hive ({known}). The time zone setting could have been different "
                f"at the time."
            )
        else:
            reason = (
                "Its minutes and seconds fit, but the computer's time zone is not known, as "
                "no SYSTEM hive with one was read. So it is not known whether the times are "
                "equal."
            )
        return f"{held}. {reason}", tuple(dict.fromkeys(entry.source_path for entry in near))


def _all_shellbags(context: CorrelationContext) -> list[tuple[str, ShellBag]]:
    """The ShellBags of each hive, with the hive's path."""
    by_hive: dict[str, list[RegistryValue]] = {}
    for entry in context.registry_value_entries:
        by_hive.setdefault(entry.source_path, []).append(entry.value)
    return [
        (hive, bag)
        for hive, values in by_hive.items()
        for bag in read_shellbags(values)
    ]


def _shellbag_evidence(
    matched: Sequence[tuple[MftEntry, list[_ZipMatch]]],
    shellbags: Sequence[tuple[str, ShellBag]],
) -> tuple[list[str], list[str]]:
    """What ShellBags say about the matching ZIPs, and the hives that name one."""
    evidence = []
    names = {
        Path(match.zip_entry.source_path).name.lower()
        for _entry, matches in matched
        for match in matches
    }
    same_name = [
        (hive, bag) for hive, bag in shellbags if bag.is_zip_file and bag.item.name.lower() in names
    ]
    for hive, bag in same_name:
        number = bag.item.file_number
        file = "" if number is None else f", file number {number}, sequence {bag.item.sequence}"
        evidence.append(
            f"ShellBags in {hive} hold an entry for a ZIP file with the same name as one above: "
            f"'{bag.path}'{file}. This suggests that it was shown as a folder, not that files "
            f"were extracted from it. Only the name was compared, so it can be another file."
        )
    if shellbags and not same_name:
        unread = sum(bag.problem is not None for _hive, bag in shellbags)
        evidence.append(
            f"The {len(shellbags)} ShellBags read hold no ZIP file with this name ({unread} of "
            f"them could not be fully read). The ZIP can still have been extracted."
        )
    return evidence, [hive for hive, _bag in same_name]


def _zip_finding(
    rule_name: str,
    matched: Sequence[tuple[MftEntry, list[_ZipMatch]]],
    shellbags: Sequence[tuple[str, ShellBag]],
) -> CorrelationFinding:
    """Report the records of one ``$MFT`` whose times one ZIP could explain.

    Every record is listed, as each would be a finding of its own without
    the ZIP. Other ZIPs that match a record too are named with it, and so
    are ShellBags of a ZIP with the same name.
    """
    evidence = []
    source_paths = []
    for entry, matches in matched:
        record = entry.record
        zips = "; ".join(
            f"time stored for '{match.zip_entry.member.path}' in the ZIP file "
            f"'{match.zip_entry.source_path}': "
            f"{match.zip_entry.member.stored_time.isoformat()} local time, equal at "
            f"{offset_label(match.offset)} (time zone from {match.hive})"
            for match in matches
        )
        evidence.append(
            f"MFT record #{record.record_number} ('{record.filename}'): "
            f"{'; '.join(_compared_times(record))}; {zips}"
        )
        source_paths.append(entry.source_path)
        for match in matches:
            source_paths += [match.zip_entry.source_path, match.hive]
    shellbag_evidence, hives = _shellbag_evidence(matched, shellbags)
    evidence += shellbag_evidence
    source_paths += hives
    zip_path = matched[0][1][0].zip_entry.source_path
    return CorrelationFinding(
        rule_name=rule_name,
        severity=Severity.INFO,
        description=(
            f"{len(matched)} MFT record(s) have a $STANDARD_INFORMATION creation time that "
            f"predates their $FILE_NAME creation time and equals the time stored for a file "
            f"of the same name in the ZIP file '{zip_path}'. Extracting a ZIP with Windows "
            f"Explorer can cause this, so each is reported here instead of as a high "
            f"finding. It is not proof: only file names and times were compared, not folders "
            f"or contents. The ZIP could also have been made from a backdated file later, "
            f"and a tool can set the same time. Whether the UTC offset was in use when the "
            f"file was extracted was not checked."
        ),
        evidence=tuple(evidence),
        source_paths=tuple(dict.fromkeys(source_paths)),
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
    same time, the record goes into one ``INFO`` finding per ``$MFT`` and
    archive instead: extracting it with Windows Explorer can cause this.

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
        by_zip: dict[tuple[str, str], list[tuple[MftEntry, list[_ZipMatch]]]] = {}
        for entry in context.mft_entries:
            record = entry.record
            if not record.likely_timestomped:
                if record.timestamp_anomalies:
                    older_times_only.append(entry)
                continue
            matches = zips.matches(record)
            if matches:
                key = (entry.source_path, matches[0].zip_entry.source_path)
                by_zip.setdefault(key, []).append((entry, matches))
                continue
            findings.append(_creation_time_finding(self.rule_name, entry, zips))
        if by_zip:
            shellbags = _all_shellbags(context)
            findings += [
                _zip_finding(self.rule_name, matched, shellbags) for matched in by_zip.values()
            ]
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
