"""Link browser downloads to execution evidence for the same file.

For each download record (see :mod:`corrobora.extractors.hindsight`),
this module looks for program-execution evidence (Prefetch, EVTX,
BAM/DAM, UserAssist) for a program of the same file name, and asks
whether any of it is dated after the download started.

Method:

1. A download is assessed if its file name ends in ``.exe``, ``.com`` or
   ``.scr``, or if any execution evidence has the same file name. Other
   downloads (documents, archives and so on) are counted but not listed.
2. Matching is by file name, as in the rest of Corrobora. Each match also
   says whether the full path agrees: both paths are compared without
   their drive letter or ``\\Device\\HarddiskVolumeN`` prefix, since a
   download path names a drive and BAM names a volume. A source that
   records only a file name (Prefetch) or a known-folder GUID
   (UserAssist) cannot match by path. A name-only match may be a
   different file with the same name.
3. A match is *after* the download if its time is at or after the
   download's start time. Only execution times are compared: start
   times (Prefetch, 4688, UserAssist) and BAM's exit time, which is
   later than the run's start.
4. Classify:

   - ``RAN_AFTER_DOWNLOAD``: at least one match is dated after the
     download. The match is by file name, so this does not show that the
     downloaded file itself ran; the label shown to examiners says so.
   - ``EXECUTION_NOT_AFTER_DOWNLOAD``: there are matches, but none is
     shown to be after the download (each is earlier, has no time, or
     the download has no time).
   - ``NO_EXECUTION_EVIDENCE``: an executable was downloaded and no
     execution evidence has its name.

``NO_EXECUTION_EVIDENCE`` does not show that the file never ran, and is
never presented as deletion or anti-forensic activity.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from corrobora.correlation.program_execution import SOURCE_LABELS
from corrobora.extractors.hindsight import file_path_from_uri
from corrobora.extractors.prefetch import PREFETCH_MAX_EXECUTABLE_NAME_LENGTH
from corrobora.models.evidence import EvidenceRecord, EvidenceType, TimestampAnchor
from corrobora.parsers.Base import ArtifactType

EXECUTABLE_SUFFIXES = (".exe", ".com", ".scr")

_VOLUME_PREFIX = re.compile(r"^(?:\\\\\?\\|\\\?\?\\)?(?:[a-z]:|\\device\\harddiskvolume\d+)")

_NOT_PROOF = (
    "This does not show that the file never ran, and does not establish deletion "
    "or anti-forensic activity. Examiner review is required."
)


class DownloadLinkStatus(str, Enum):
    """How a download relates to execution evidence for the same file name."""

    RAN_AFTER_DOWNLOAD = "ran_after_download"
    EXECUTION_NOT_AFTER_DOWNLOAD = "execution_not_after_download"
    NO_EXECUTION_EVIDENCE = "no_execution_evidence"


DOWNLOAD_STATUS_LABELS = {
    DownloadLinkStatus.RAN_AFTER_DOWNLOAD: "SAME-NAME EXECUTION DATED AFTER DOWNLOAD",
    DownloadLinkStatus.EXECUTION_NOT_AFTER_DOWNLOAD: "EXECUTION NOT SHOWN AFTER DOWNLOAD",
    DownloadLinkStatus.NO_EXECUTION_EVIDENCE: "NO EXECUTION EVIDENCE",
}


@dataclass(frozen=True, slots=True)
class ExecutionMatch:
    """One execution record with the same file name as a download.

    Attributes:
        record: The execution record.
        path_match: Whether its full path equals the download's, ignoring
            the drive or volume. ``False`` also when either side records
            no full path.
        after_download: ``True`` if its time is at or after the download's
            start, ``False`` if before, ``None`` if either has no time or
            its time is not an execution time.
    """

    record: EvidenceRecord
    path_match: bool
    after_download: bool | None


@dataclass(frozen=True, slots=True)
class DownloadFinding:
    """The result for one download.

    Attributes:
        download: The download record.
        status: How it relates to execution evidence.
        matches: Execution records with the same file name, earliest
            first (records with no time last).
        explanation: Plain-language sentences explaining ``status``.
    """

    download: EvidenceRecord
    status: DownloadLinkStatus
    matches: tuple[ExecutionMatch, ...]
    explanation: tuple[str, ...]

    @property
    def first_after(self) -> ExecutionMatch | None:
        """The earliest match dated after the download, if any."""
        return next((m for m in self.matches if m.after_download), None)


def link_downloads(
    downloads: Iterable[EvidenceRecord],
    records: Iterable[EvidenceRecord],
    examined_sources: Iterable[ArtifactType],
    subjects: Iterable[str] | None = None,
) -> tuple[list[DownloadFinding], int]:
    """Link each download to execution evidence for the same file name.

    Args:
        downloads: Download records (``FILE_DOWNLOAD``); others are ignored.
        records: Evidence from the case; only ``PROGRAM_EXECUTION``
            records are used.
        examined_sources: The execution sources that were analyzed, named
            in explanations when nothing matched.
        subjects: Only assess downloads of these normalized file names;
            ``None`` assesses all.

    Returns:
        The findings, ordered by download time (downloads with no time
        last), and the number of downloads not listed because they are
        not executables and nothing executed under their name.
    """
    wanted = None if subjects is None else set(subjects)
    by_subject: dict[str, list[EvidenceRecord]] = {}
    for record in records:
        if record.evidence_type is EvidenceType.PROGRAM_EXECUTION:
            by_subject.setdefault(record.subject, []).append(record)
    examined_set = set(examined_sources)
    examined = [s for s in SOURCE_LABELS if s in examined_set]

    findings: list[DownloadFinding] = []
    not_listed = 0
    for download in downloads:
        if download.evidence_type is not EvidenceType.FILE_DOWNLOAD:
            continue
        if wanted is not None and download.subject not in wanted:
            continue
        executions = by_subject.get(download.subject, [])
        if not executions and not download.subject.endswith(EXECUTABLE_SUFFIXES):
            not_listed += 1
            continue
        findings.append(_assess(download, executions, examined))
    findings.sort(key=_finding_order)
    return findings, not_listed


def _assess(
    download: EvidenceRecord, executions: list[EvidenceRecord], examined: list[ArtifactType]
) -> DownloadFinding:
    download_path = comparable_path(download.subject_raw)
    matches = sorted(
        (
            ExecutionMatch(
                record=record,
                path_match=download_path is not None
                and comparable_path(record.subject_raw) == download_path,
                after_download=_after(record, download.timestamp),
            )
            for record in executions
        ),
        key=_match_order,
    )
    if any(m.after_download for m in matches):
        status = DownloadLinkStatus.RAN_AFTER_DOWNLOAD
    elif matches:
        status = DownloadLinkStatus.EXECUTION_NOT_AFTER_DOWNLOAD
    else:
        status = DownloadLinkStatus.NO_EXECUTION_EVIDENCE
    return DownloadFinding(
        download=download,
        status=status,
        matches=tuple(matches),
        explanation=_explain(download, status, matches, examined),
    )


def comparable_path(raw: str) -> str | None:
    """A full Windows path, lowercased, without its drive or volume.

    Returns ``None`` for anything that does not start with a drive letter
    or ``\\Device\\HarddiskVolumeN`` (a bare file name, a known-folder
    GUID path), since it cannot be compared by path.
    """
    try:
        text = file_path_from_uri(raw.strip().strip('"'))
    except ValueError:
        return None
    text = text.replace("/", "\\").lower()
    match = _VOLUME_PREFIX.match(text)
    if match is None:
        return None
    rest = text[match.end() :]
    return rest if rest.startswith("\\") and len(rest) > 1 else None


def _after(record: EvidenceRecord, download_time: datetime | None) -> bool | None:
    if download_time is None or record.timestamp is None:
        return None
    if record.timestamp_semantics.anchor is TimestampAnchor.NOT_EXECUTION_TIME:
        return None
    return record.timestamp >= download_time


def _match_order(match: ExecutionMatch) -> tuple[bool, datetime | str, str, str]:
    record = match.record
    stamp = record.timestamp
    return (stamp is None, stamp or "", record.source_path, record.record_ref)


def _finding_order(finding: DownloadFinding) -> tuple[bool, datetime | str, str, str]:
    download = finding.download
    stamp = download.timestamp
    return (stamp is None, stamp or "", download.subject, download.record_ref)


def _label(record: EvidenceRecord) -> str:
    return SOURCE_LABELS.get(record.artifact_type, record.artifact_type.value)


def _time(moment: datetime | None) -> str:
    return "an unknown time" if moment is None else moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def _explain(
    download: EvidenceRecord,
    status: DownloadLinkStatus,
    matches: list[ExecutionMatch],
    examined: list[ArtifactType],
) -> tuple[str, ...]:
    subject = download.subject
    started = f"{subject} was downloaded at {_time(download.timestamp)}"
    if status is DownloadLinkStatus.RAN_AFTER_DOWNLOAD:
        after = [m for m in matches if m.after_download]
        first = after[0]
        sources = sorted({_label(m.record) for m in after})
        sentences = [
            f"{started}, and execution evidence for a program of that name is dated "
            f"after it: first {_label(first.record)} at {_time(first.record.timestamp)}"
            f" (sources: {', '.join(sources)})."
        ]
        if first.record.timestamp_semantics.anchor is TimestampAnchor.PROCESS_END:
            sentences.append(
                f"{_label(first.record)} records when the program exited, so that run "
                "started earlier, possibly before the download."
            )
        if any(m.path_match for m in after):
            sentences.append(
                "At least one of these records has the same full path as the download "
                "(drive or volume not compared)."
            )
        else:
            sentences.append(
                "Only the file name matches: no full path was found to match the "
                "download's, so these records may concern a different file with the same name."
            )
        return tuple(sentences)

    if status is DownloadLinkStatus.EXECUTION_NOT_AFTER_DOWNLOAD:
        if download.timestamp is None:
            reason = (
                "the download has no readable start time, so it cannot be ordered "
                "against them"
            )
        else:
            reason = "each is dated before the download or has no time"
        return (
            f"{started}. Execution evidence for a program of that name exists, but none "
            f"is shown to be after the download: {reason}.",
            "An earlier run may have been of a different copy of the file.",
        )

    if examined:
        where = "the examined sources (" + ", ".join(SOURCE_LABELS[s] for s in examined) + ")"
    else:
        where = "any source, because no execution source was examined"
    sentences = [
        f"{started}. No execution evidence for a program of that name was found in {where}."
    ]
    if (
        ArtifactType.PREFETCH in examined
        and len(subject) > PREFETCH_MAX_EXECUTABLE_NAME_LENGTH
    ):
        sentences.append(
            f"Prefetch stores only the first {PREFETCH_MAX_EXECUTABLE_NAME_LENGTH} characters "
            "of a name, so a Prefetch record of this longer name would not be matched."
        )
    return (*sentences, _NOT_PROOF)
