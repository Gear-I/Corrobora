"""Tests for :mod:`corrobora.correlation.download_execution`."""

# pylint: disable=missing-function-docstring

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from corrobora.correlation.download_execution import (
    DOWNLOAD_STATUS_LABELS,
    DownloadLinkStatus,
    comparable_path,
    link_downloads,
)
from corrobora.correlation.report import render_download_report
from corrobora.models.evidence import (
    EvidenceRecord,
    EvidenceType,
    TimestampSemantics,
    normalize_executable_name,
)
from corrobora.parsers.Base import ArtifactType

T0 = datetime(2026, 9, 20, 14, 0, tzinfo=UTC)
DOWNLOADED = r"C:\Users\analyst\Downloads\tool.exe"
ALL_SOURCES = (
    ArtifactType.PREFETCH,
    ArtifactType.EVTX,
    ArtifactType.REGISTRY,
    ArtifactType.USERASSIST,
)


def download(path: str = DOWNLOADED, at: datetime | None = T0, ref: str = "line 1"):
    return EvidenceRecord(
        artifact_type=ArtifactType.BROWSER_DOWNLOAD,
        evidence_type=EvidenceType.FILE_DOWNLOAD,
        subject=normalize_executable_name(path),
        subject_raw=path,
        timestamp=at,
        timestamp_semantics=TimestampSemantics.BROWSER_DOWNLOAD_START,
        source_path="h.jsonl",
        record_ref=ref,
    )


_SEMANTICS = {
    ArtifactType.PREFETCH: TimestampSemantics.PREFETCH_LAST_RUN,
    ArtifactType.EVTX: TimestampSemantics.EVTX_TIME_CREATED,
    ArtifactType.REGISTRY: TimestampSemantics.REGISTRY_BAM_LAST_EXECUTION,
    ArtifactType.USERASSIST: TimestampSemantics.USERASSIST_LAST_RUN,
}


def execution(source: ArtifactType, raw: str, at: datetime | None, semantics=None):
    return EvidenceRecord(
        artifact_type=source,
        evidence_type=EvidenceType.PROGRAM_EXECUTION,
        subject=normalize_executable_name(raw),
        subject_raw=raw,
        timestamp=at,
        timestamp_semantics=semantics or _SEMANTICS[source],
        source_path=f"{source.value}-file",
        record_ref="r",
    )


def link(downloads, records, examined=ALL_SOURCES, subjects=None):
    return link_downloads(downloads, records, examined, subjects)


class TestStatus:
    """How a download is classified against execution evidence."""

    def test_ran_after_download_with_path_match(self):
        records = [
            execution(ArtifactType.PREFETCH, "TOOL.EXE", T0 + timedelta(minutes=2)),
            execution(ArtifactType.EVTX, DOWNLOADED, T0 + timedelta(minutes=2)),
            execution(
                ArtifactType.REGISTRY,
                r"\Device\HarddiskVolume3\Users\analyst\Downloads\tool.exe",
                T0 + timedelta(minutes=5),
            ),
        ]
        (finding,), not_listed = link([download()], records)
        assert not_listed == 0
        assert finding.status is DownloadLinkStatus.RAN_AFTER_DOWNLOAD
        # Earliest first; equal times in source-file order.
        assert [m.record.artifact_type for m in finding.matches] == [
            ArtifactType.EVTX,
            ArtifactType.PREFETCH,
            ArtifactType.REGISTRY,
        ]
        by_source = {m.record.artifact_type: m for m in finding.matches}
        assert by_source[ArtifactType.PREFETCH].path_match is False
        assert by_source[ArtifactType.EVTX].path_match is True
        assert by_source[ArtifactType.REGISTRY].path_match is True
        assert all(m.after_download for m in finding.matches)
        assert "first" in finding.explanation[0]
        assert "same full path" in finding.explanation[1]

    def test_name_only_match_is_said(self):
        records = [
            execution(ArtifactType.EVTX, r"C:\Temp\tool.exe", T0 + timedelta(minutes=1))
        ]
        (finding,), _ = link([download()], records)
        assert finding.status is DownloadLinkStatus.RAN_AFTER_DOWNLOAD
        assert finding.matches[0].path_match is False
        assert "Only the file name matches" in finding.explanation[-1]

    def test_exit_time_first_is_explained(self):
        records = [
            execution(ArtifactType.REGISTRY, DOWNLOADED, T0 + timedelta(minutes=1)),
            execution(ArtifactType.PREFETCH, "TOOL.EXE", T0 - timedelta(minutes=1)),
        ]
        (finding,), _ = link([download()], records)
        assert finding.status is DownloadLinkStatus.RAN_AFTER_DOWNLOAD
        assert finding.first_after.record.artifact_type is ArtifactType.REGISTRY
        assert "exited" in finding.explanation[1]
        assert "possibly before the download" in finding.explanation[1]

    def test_label_claims_only_a_same_name_execution(self):
        # A download in Downloads, and a run of a Windows program that has
        # the same name.
        records = [
            execution(ArtifactType.EVTX, r"C:\Windows\System32\tool.exe", T0 + timedelta(hours=2))
        ]
        (finding,), _ = link([download()], records)
        assert (
            DOWNLOAD_STATUS_LABELS[finding.status] == "SAME-NAME EXECUTION DATED AFTER DOWNLOAD"
        )
        assert "a different file with the same name" in finding.explanation[-1]

    def test_execution_only_before_download(self):
        records = [execution(ArtifactType.PREFETCH, "TOOL.EXE", T0 - timedelta(hours=1))]
        (finding,), _ = link([download()], records)
        assert finding.status is DownloadLinkStatus.EXECUTION_NOT_AFTER_DOWNLOAD
        assert finding.matches[0].after_download is False
        assert "dated before the download" in finding.explanation[0]

    def test_same_time_counts_as_after(self):
        records = [execution(ArtifactType.EVTX, DOWNLOADED, T0)]
        (finding,), _ = link([download()], records)
        assert finding.status is DownloadLinkStatus.RAN_AFTER_DOWNLOAD

    def test_download_without_time(self):
        records = [execution(ArtifactType.PREFETCH, "TOOL.EXE", T0)]
        (finding,), _ = link([download(at=None)], records)
        assert finding.status is DownloadLinkStatus.EXECUTION_NOT_AFTER_DOWNLOAD
        assert finding.matches[0].after_download is None
        assert "no readable start time" in finding.explanation[0]

    def test_untimed_execution_is_not_after(self):
        records = [execution(ArtifactType.USERASSIST, r"{GUID}\tool.exe", None)]
        (finding,), _ = link([download()], records)
        assert finding.status is DownloadLinkStatus.EXECUTION_NOT_AFTER_DOWNLOAD
        assert finding.matches[0].after_download is None

    def test_non_execution_time_is_not_compared(self):
        records = [
            execution(
                ArtifactType.PREFETCH,
                "TOOL.EXE",
                T0 + timedelta(minutes=1),
                semantics=TimestampSemantics.UNKNOWN,
            )
        ]
        (finding,), _ = link([download()], records)
        assert finding.matches[0].after_download is None

    def test_no_execution_evidence_names_examined_sources(self):
        (finding,), _ = link([download()], [], examined=(ArtifactType.PREFETCH,))
        assert finding.status is DownloadLinkStatus.NO_EXECUTION_EVIDENCE
        assert finding.matches == ()
        assert "examined sources (Prefetch)" in finding.explanation[0]
        assert "does not show that the file never ran" in finding.explanation[1]

    def test_examined_sources_may_be_a_generator(self):
        examined = (source for source in ALL_SOURCES)
        (finding,), _ = link([download()], [], examined=examined)
        assert "(Prefetch, EVTX, Registry, UserAssist)" in finding.explanation[0]

    def test_no_execution_source_examined(self):
        (finding,), _ = link([download()], [], examined=())
        assert "no execution source was examined" in finding.explanation[0]


class TestWording:
    """What the text report and the explanations claim."""

    @pytest.mark.parametrize(
        ("raw", "cell"),
        [(DOWNLOADED, "same"), (r"C:\Temp\tool.exe", "different"), ("TOOL.EXE", "not comparable")],
    )
    def test_path_cell_says_whether_paths_were_compared(self, raw, cell):
        record = execution(ArtifactType.EVTX, raw, T0 + timedelta(minutes=1))
        findings, not_listed = link([download()], [record])
        table = [
            line
            for line in render_download_report(findings, not_listed).splitlines()
            if line.startswith("    after")
        ]
        assert len(table) == 1
        assert f"  {cell}  " in table[0]

    def test_download_without_a_full_path_is_not_called_different(self):
        record = execution(ArtifactType.EVTX, DOWNLOADED, T0 + timedelta(minutes=1))
        findings, not_listed = link([download("tool.exe")], [record])
        assert "no full path was found to match" in findings[0].explanation[-1]
        report = render_download_report(findings, not_listed)
        assert "  not comparable  " in report
        assert "  different  " not in report

    def test_empty_section_does_not_deny_downloads_left_out_by_subject(self):
        report = render_download_report(*link([download()], [], subjects=["other.exe"]))
        assert "with --subject, only downloads of those programs are checked" in report

    def test_unmeasured_mark_is_explained(self):
        record = execution(ArtifactType.USERASSIST, "{GUID}\\tool.exe", T0 + timedelta(minutes=1))
        report = render_download_report(*link([download()], [record]))
        assert "start? = compared as a process start" in report

    def test_name_too_long_for_prefetch_is_said(self):
        long_name = "C:\\Downloads\\" + "a" * 30 + ".exe"
        (finding,), _ = link([download(long_name)], [])
        assert any("only the first 29 characters" in s for s in finding.explanation)
        (finding,), _ = link([download(long_name)], [], examined=(ArtifactType.EVTX,))
        assert not any("29 characters" in s for s in finding.explanation)
        (finding,), _ = link([download()], [])
        assert not any("29 characters" in s for s in finding.explanation)


class TestSelection:
    """Which downloads are listed, and in what order."""

    def test_non_executable_without_match_not_listed(self):
        findings, not_listed = link([download(r"C:\Users\a\Downloads\report.pdf")], [])
        assert not findings
        assert not_listed == 1

    def test_non_executable_with_match_listed(self):
        records = [execution(ArtifactType.PREFETCH, "REPORT.PDF", T0)]
        findings, not_listed = link([download(r"C:\Users\a\Downloads\report.pdf")], records)
        assert len(findings) == 1
        assert not_listed == 0

    @pytest.mark.parametrize("name", ["a.exe", "b.COM", "c.scr"])
    def test_executable_suffixes(self, name):
        findings, _ = link([download(rf"C:\Users\a\Downloads\{name}")], [])
        assert len(findings) == 1

    def test_subjects_filter(self):
        downloads = [download(), download(r"C:\Users\a\Downloads\other.exe", ref="line 2")]
        findings, _ = link(downloads, [], subjects=["other.exe"])
        assert [f.download.subject for f in findings] == ["other.exe"]

    def test_ordered_by_download_time_untimed_last(self):
        downloads = [
            download(r"C:\d\b.exe", at=None, ref="line 1"),
            download(r"C:\d\c.exe", at=T0 + timedelta(hours=1), ref="line 2"),
            download(r"C:\d\a.exe", at=T0, ref="line 3"),
        ]
        findings, _ = link(downloads, [])
        assert [f.download.subject for f in findings] == ["a.exe", "c.exe", "b.exe"]

    def test_other_evidence_types_ignored(self):
        script = EvidenceRecord(
            artifact_type=ArtifactType.EVTX,
            evidence_type=EvidenceType.SCRIPT_EXECUTION,
            subject="tool.exe",
            subject_raw="tool.exe",
            timestamp=T0,
            timestamp_semantics=TimestampSemantics.EVTX_TIME_CREATED,
            source_path="x",
            record_ref="r",
        )
        (finding,), _ = link([download(), script], [script])
        assert finding.status is DownloadLinkStatus.NO_EXECUTION_EVIDENCE


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (r"C:\Users\A\tool.exe", r"\users\a\tool.exe"),
        ("D:/Users/a/tool.exe", r"\users\a\tool.exe"),
        (r"\Device\HarddiskVolume3\Users\a\tool.exe", r"\users\a\tool.exe"),
        (r"\\?\C:\Users\a\tool.exe", r"\users\a\tool.exe"),
        ("file:///C:/Users/a/tool.exe", r"\users\a\tool.exe"),
        ("TOOL.EXE", None),
        (r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\tool.exe", None),
        ("C:", None),
    ],
)
def test_comparable_path(raw, expected):
    assert comparable_path(raw) == expected
