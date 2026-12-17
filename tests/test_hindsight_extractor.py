"""Tests for :mod:`corrobora.extractors.hindsight`.

The JSONL lines are synthetic, shaped like the records Hindsight 2026.11
writes (field names and time format taken from its JSONL encoder).
"""

# pylint: disable=missing-function-docstring

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from corrobora.extractors.hindsight import (
    HindsightFileError,
    file_path_from_uri,
    read_hindsight_downloads,
)
from corrobora.models.evidence import EvidenceType, TimestampSemantics
from corrobora.parsers.Base import ArtifactType

PARSER = "hindsight/2026.11"
SETUP = r"C:\Users\analyst\Downloads\setup.exe"


def download(**fields) -> dict:
    record = {
        "source_short": "WEBHIST",
        "source_long": "Chrome History",
        "parser": PARSER,
        "profile": r"C:\Users\analyst\AppData\Local\Google\Chrome\User Data\Default",
        "url": "https://example.test/setup.exe",
        "received_bytes": 2048,
        "total_bytes": 2048,
        "state": 1,
        "state_friendly": "Complete",
        "full_path": SETUP,
        "target_path": SETUP,
        "end_time": "2026-09-20T14:20:04+00:00",
        "opened": 1,
        "danger_type_friendly": "Not Dangerous",
        "hash": "ab" * 32,
        "datetime": "2026-09-20T14:20:00.250000+00:00",
        "timestamp_desc": "File Downloaded",
        "data_type": "chrome:history:file_downloaded",
    }
    record.update(fields)
    return {key: value for key, value in record.items() if value is not None}


def write_jsonl(path: Path, *lines) -> Path:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for line in lines:
            handle.write(line if isinstance(line, str) else json.dumps(line))
            handle.write("\n")
    return path


class TestDownloadRecord:
    """What one download record becomes."""

    def test_fields(self, tmp_path):
        path = write_jsonl(tmp_path / "h.jsonl", download())
        result = read_hindsight_downloads(path)
        assert not result.problems
        (record,) = result.downloads
        assert record.artifact_type is ArtifactType.BROWSER_DOWNLOAD
        assert record.evidence_type is EvidenceType.FILE_DOWNLOAD
        assert record.timestamp_semantics is TimestampSemantics.BROWSER_DOWNLOAD_START
        assert record.subject == "setup.exe"
        assert record.subject_raw == SETUP
        assert record.timestamp == datetime(2026, 9, 20, 14, 20, 0, 250000, tzinfo=UTC)
        assert record.record_ref == "line 1"
        assert record.source_path == str(path)
        meta = record.metadata
        assert meta["browser"] == "chrome"
        assert meta["url"] == "https://example.test/setup.exe"
        assert meta["end_time"] == "2026-09-20T14:20:04+00:00"
        assert meta["state"] == "Complete"
        assert meta["danger_type"] == "Not Dangerous"
        assert meta["opened"] == 1
        assert meta["sha256"] == "ab" * 32
        assert meta["hindsight_parser"] == PARSER
        assert meta["line"] == 1

    def test_offset_converted_to_utc(self, tmp_path):
        path = write_jsonl(
            tmp_path / "h.jsonl",
            download(datetime="2026-09-20T09:20:00-05:00", end_time="2026-09-20T09:20:04-05:00"),
        )
        (record,) = read_hindsight_downloads(path).downloads
        assert record.timestamp == datetime(2026, 9, 20, 14, 20, tzinfo=UTC)
        assert record.metadata["end_time"] == "2026-09-20T14:20:04+00:00"

    def test_target_path_used_when_no_full_path(self, tmp_path):
        path = write_jsonl(tmp_path / "h.jsonl", download(full_path=None))
        (record,) = read_hindsight_downloads(path).downloads
        assert record.subject_raw == SETUP

    def test_firefox_file_uri(self, tmp_path):
        path = write_jsonl(
            tmp_path / "h.jsonl",
            download(
                full_path=None,
                target_path="file:///C:/Users/analyst/Downloads/tool%20v2.exe",
                data_type="firefox:history:file_downloaded",
            ),
        )
        (record,) = read_hindsight_downloads(path).downloads
        assert record.subject_raw == r"C:\Users\analyst\Downloads\tool v2.exe"
        assert record.subject == "tool v2.exe"
        assert record.metadata["browser"] == "firefox"


class TestStandInTimes:
    """Hindsight's stand-in and unreadable times."""

    @pytest.mark.parametrize(
        "stamp",
        [
            "1970-01-01T00:00:00.000000+00:00",
            "1969-12-31T19:00:00-05:00",
            "9999-12-31T23:59:59.999999+00:00",
        ],
    )
    def test_treated_as_no_time(self, tmp_path, stamp):
        path = write_jsonl(tmp_path / "h.jsonl", download(datetime=stamp))
        result = read_hindsight_downloads(path)
        assert result.downloads[0].timestamp is None
        assert not result.problems

    def test_time_without_offset_is_a_problem(self, tmp_path):
        path = write_jsonl(tmp_path / "h.jsonl", download(datetime="2026-09-20T14:20:00"))
        result = read_hindsight_downloads(path)
        assert result.downloads[0].timestamp is None
        assert result.problems == [
            "line 1: datetime has no time zone offset: '2026-09-20T14:20:00'"
        ]

    def test_out_of_range_time_is_a_problem_not_a_failure(self, tmp_path):
        path = write_jsonl(
            tmp_path / "h.jsonl", download(datetime="0001-01-01T00:00:00+05:00"), download()
        )
        result = read_hindsight_downloads(path)
        assert [r.timestamp is None for r in result.downloads] == [True, False]
        assert result.problems == [
            "line 1: datetime is out of range in UTC: '0001-01-01T00:00:00+05:00'"
        ]

    def test_unreadable_end_time_is_a_problem(self, tmp_path):
        path = write_jsonl(tmp_path / "h.jsonl", download(end_time="soon"))
        result = read_hindsight_downloads(path)
        assert "end_time" not in result.downloads[0].metadata
        assert result.problems == ["line 1: end_time is not a readable time: 'soon'"]


class TestOtherLines:
    """Lines that are not download records."""

    def test_opened_row_merged_and_other_records_ignored(self, tmp_path):
        path = write_jsonl(
            tmp_path / "h.jsonl",
            {"parser": PARSER, "data_type": "chrome:history:page_visited", "url": "x"},
            download(),
            download(timestamp_desc="Last Access Time", datetime="2026-09-20T14:30:00+00:00"),
            {"parser": PARSER, "data_type": "chrome:cookie:entry"},
        )
        result = read_hindsight_downloads(path)
        assert len(result.downloads) == 1
        assert result.opened_rows == 1
        assert result.other_records == 2

    def test_unreadable_lines_listed_with_numbers(self, tmp_path):
        path = tmp_path / "h.jsonl"
        write_jsonl(
            path,
            download(),
            "{not json",
            "[1, 2]",
            "",
            download(full_path=None, target_path=None),
        )
        with open(path, "ab") as handle:
            handle.write(b'{"bad": "\xff"}\n')
        result = read_hindsight_downloads(path)
        assert len(result.downloads) == 1
        assert result.problems[0].startswith("line 2: not valid JSON")
        assert result.problems[1] == "line 3: not a JSON object"
        assert result.problems[2] == "line 5: download record has no file path"
        assert result.problems[3].startswith("line 6: not valid JSON")
        assert len(result.problems) == 4


class TestMalformedPath:
    """A download path that can't be read is one line's problem."""

    def test_unparsable_file_url_is_a_line_problem(self, tmp_path):
        path = write_jsonl(
            tmp_path / "h.jsonl",
            download(full_path=None, target_path="file://[server/share/x.exe"),
            download(),
        )
        result = read_hindsight_downloads(path)
        assert len(result.downloads) == 1
        assert len(result.problems) == 1
        assert result.problems[0].startswith(
            "line 1: download path is not a readable file URL"
        )

    def test_download_carries_its_file_hash(self, tmp_path):
        path = write_jsonl(tmp_path / "h.jsonl", download())
        result = read_hindsight_downloads(path)
        assert result.downloads[0].metadata["hindsight_file_sha256"] == result.sha256


class TestFile:
    """The file as a whole: hash, versions, wrong input."""

    def test_canceled_download_without_file_is_counted_not_a_problem(self, tmp_path):
        path = write_jsonl(
            tmp_path / "h.jsonl",
            download(
                full_path=None,
                target_path="",
                current_path="",
                state=2,
                state_friendly="Canceled",
                received_bytes=0,
            ),
        )
        result = read_hindsight_downloads(path)
        assert not result.downloads
        assert result.unfinished == [1]
        assert not result.problems

    @pytest.mark.parametrize("state", ["Canceled", "Interrupted"])
    def test_unfinished_download_with_target_is_not_linked(self, tmp_path, state):
        # Canceled after its location was chosen: the target path is kept,
        # but the in-progress file was deleted, so nothing could have run.
        path = write_jsonl(
            tmp_path / "h.jsonl",
            download(),
            download(state_friendly=state, current_path="", received_bytes=0),
        )
        result = read_hindsight_downloads(path)
        assert len(result.downloads) == 1
        assert result.unfinished == [2]

    def test_completed_download_without_path_is_a_problem(self, tmp_path):
        path = write_jsonl(tmp_path / "h.jsonl", download(full_path=None, target_path=""))
        result = read_hindsight_downloads(path)
        assert not result.unfinished
        assert result.problems == ["line 1: download record has no file path"]

    def test_hash_and_versions(self, tmp_path):
        path = write_jsonl(
            tmp_path / "h.jsonl", download(), download(parser="hindsight/2027.01")
        )
        result = read_hindsight_downloads(path)
        assert result.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
        assert result.versions == ("2026.11", "2027.01")
        assert result.untested_versions == ("2027.01",)

    def test_not_hindsight_output(self, tmp_path):
        path = write_jsonl(tmp_path / "other.jsonl", {"parser": "plaso", "data_type": "x"})
        with pytest.raises(HindsightFileError):
            read_hindsight_downloads(path)

    def test_empty_file(self, tmp_path):
        path = tmp_path / "empty.jsonl"
        path.write_bytes(b"")
        with pytest.raises(HindsightFileError):
            read_hindsight_downloads(path)

    def test_missing_file(self, tmp_path):
        with pytest.raises(OSError):
            read_hindsight_downloads(tmp_path / "missing.jsonl")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("file:///C:/Users/a/x.exe", r"C:\Users\a\x.exe"),
        ("file:///home/a/x.exe", "/home/a/x.exe"),
        ("file://server/share/tool%20v2.exe", r"\\server\share\tool v2.exe"),
        ("file://localhost/C:/Users/a/x.exe", r"C:\Users\a\x.exe"),
        (r"C:\Users\a\x.exe", r"C:\Users\a\x.exe"),
    ],
)
def test_file_path_from_uri(raw, expected):
    assert file_path_from_uri(raw) == expected
