"""Tests for :mod:`corrobora.correlation.cli`.

Parsers are replaced with fakes so the tests exercise case discovery,
file selection, failure handling, evidence collection, and output
without needing real artifact files.
"""

# pylint: disable=missing-function-docstring,too-few-public-methods,redefined-outer-name

from __future__ import annotations

import codecs
import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from corrobora.correlation import cli
from corrobora.correlation.api import InvalidCasePathError, corroborate_case
from corrobora.correlation.json_report import dump_json_document
from corrobora.extractors.evtx import SECURITY_AUDITING_PROVIDER
from corrobora.parsers.Base import ArtifactType
from corrobora.parsers.case_ingest import DiscoveredArtifacts
from corrobora.parsers.evtx import EventRecord, RecordParseFailure
from corrobora.parsers.prefetch import ParseFailure as PrefetchParseFailure
from corrobora.parsers.prefetch import PrefetchRecord
from corrobora.extractors.userassist import USERASSIST_KEY_PATH
from corrobora.parsers.registry import (
    ParseFailure,
    RegistryFileError,
    RegistryKeyNotFoundError,
    RegistryValue,
)

BASE = datetime(2026, 9, 27, 14, 31, 42, tzinfo=UTC)
_PS_PATH = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"


def _prefetch(path: str) -> PrefetchRecord:
    return PrefetchRecord(
        source_path=path,
        executable_name="POWERSHELL.EXE",
        prefetch_hash="12345678",
        filename_hash_matches=True,
        format_version=30,
        run_count=4,
        last_run_times=(BASE,),
        referenced_filenames=(),
        volumes=(),
    )


def _event() -> EventRecord:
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


def _reg_value(key_path: str, name: str, value_type: int, data) -> RegistryValue:
    raw = data if isinstance(data, bytes) else b""
    return RegistryValue(
        key_path=key_path,
        name=name,
        value_type=value_type,
        value_type_str="",
        data=data,
        raw_data=raw.hex(),
        raw_data_bytes=raw,
    )


def _bam_bytes() -> bytes:
    delta = BASE + timedelta(seconds=9) - datetime(1601, 1, 1, tzinfo=UTC)
    ticks = (delta.days * 86_400 + delta.seconds) * 10_000_000
    return ticks.to_bytes(8, "little") + b"\x00" * 16


class FakePrefetchParser:
    """Parses any path except ones containing 'CORRUPT'.

    A file whose path contains 'PARTIAL' has one unreadable part.
    """

    def __init__(self, path):
        self.path = str(path)
        self.parse_failures = (
            [PrefetchParseFailure(field_group="last_run_times", reason="bad time")]
            if "PARTIAL" in self.path
            else []
        )

    def parse(self):
        if "CORRUPT" in self.path:
            raise ValueError("bad signature")
        return _prefetch(self.path)


class FakeEvtxParser:
    """Records which files were parsed; yields one 4688 event each.

    In a file whose path contains 'PARTIAL', three records can't be read.
    """

    parsed: list[str] = []

    def __init__(self, path):
        self.path = str(path)
        self.parse_failures = (
            [
                RecordParseFailure(record_number=7, reason="bad chunk"),
                RecordParseFailure(record_number=8, reason="bad chunk"),
                RecordParseFailure(record_number=None, reason="bad header"),
            ]
            if "PARTIAL" in self.path
            else []
        )

    def parse(self):
        FakeEvtxParser.parsed.append(Path(self.path).name)
        return [_event()]


def _userassist_bytes() -> bytes:
    delta = BASE + timedelta(seconds=1) - datetime(1601, 1, 1, tzinfo=UTC)
    ticks = (delta.days * 86_400 + delta.seconds) * 10_000_000
    data = bytearray(72)
    data[4:8] = (2).to_bytes(4, "little")
    data[60:68] = ticks.to_bytes(8, "little")
    return bytes(data)


class FakeRegistryParser:
    """A SYSTEM hive with Select -> ControlSet001, BAM only (no DAM).

    An NTUSER.DAT has a UserAssist entry for powershell.exe unless its
    name contains 'EMPTY'; one whose name contains 'CORRUPT' can't be read;
    in one whose name contains 'PARTIAL', two values can't be read.
    """

    roots: list[str] = []

    def __init__(self, path):
        self.path = str(path)
        self.parse_failures: list[ParseFailure] = []

    def parse(self, root_path=None):
        FakeRegistryParser.roots.append(root_path)
        self.parse_failures = []
        if "PARTIAL" in self.path:
            self.parse_failures = [
                ParseFailure(path=f"{root_path}/x", reason="bad cell"),
                ParseFailure(path=f"{root_path}/y", reason="bad cell"),
            ]
        if "CORRUPT" in self.path:
            raise RegistryFileError("not a hive")
        if root_path == USERASSIST_KEY_PATH and "EMPTY" not in self.path:
            key = f"ROOT\\{USERASSIST_KEY_PATH}\\{{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}}\\Count"
            name = codecs.encode(_PS_PATH, "rot13")
            return [], [_reg_value(key, name, 3, _userassist_bytes())]
        if root_path == "Select":
            return [], [
                _reg_value(r"ROOT\Select", "Current", 4, 1),
                _reg_value(r"ROOT\Select", "Default", 4, 1),
                _reg_value(r"ROOT\Select", "LastKnownGood", 4, 1),
                _reg_value(r"ROOT\Select", "Failed", 4, 0),
            ]
        if root_path == r"ControlSet001\Services\bam":
            key = rf"ROOT\ControlSet001\Services\bam\State\UserSettings\{_SID}"
            name = r"\Device\HarddiskVolume3" + _PS_PATH[2:]
            return [], [_reg_value(key, name, 3, _bam_bytes())]
        raise RegistryKeyNotFoundError(f"key not found: {root_path}")


@pytest.fixture(autouse=True)
def fake_parsers(monkeypatch):
    FakeEvtxParser.parsed = []
    FakeRegistryParser.roots = []
    monkeypatch.setattr(cli, "PrefetchParser", FakePrefetchParser)
    monkeypatch.setattr(cli, "EvtxParser", FakeEvtxParser)
    monkeypatch.setattr(cli, "RegistryHiveParser", FakeRegistryParser)
    # The fake parsers read no files, so there are none to hash.
    monkeypatch.setattr(cli, "try_hash_file", lambda path: ("0" * 64, None))


def _artifacts(prefetch=(), evtx=(), registry=(), mft=()) -> DiscoveredArtifacts:
    return DiscoveredArtifacts(
        evtx_paths=tuple(evtx),
        registry_paths=tuple(registry),
        prefetch_paths=tuple(prefetch),
        mft_paths=tuple(mft),
        unclassified_count=0,
    )


class TestCollectEvidence:
    """File selection, failure handling, and examined-source accounting."""

    def test_all_three_sources_examined(self):
        result = cli.collect_evidence(
            _artifacts(["POWERSHELL.EXE-12345678.pf"], ["Security.evtx"], ["SYSTEM"])
        )
        assert result.examined == {ArtifactType.PREFETCH, ArtifactType.EVTX, ArtifactType.REGISTRY}
        assert {r.artifact_type for r in result.records} == result.examined

    def test_default_evtx_selection(self):
        evtx = ["Security.evtx", "Microsoft-Windows-Sysmon%4Operational.evtx", "System.evtx"]
        result = cli.collect_evidence(_artifacts(evtx=evtx))
        assert FakeEvtxParser.parsed == evtx[:2]
        assert result.sources[ArtifactType.EVTX].skipped == ["System.evtx"]

    def test_all_evtx_flag(self):
        evtx = ["Security.evtx", "System.evtx"]
        cli.collect_evidence(_artifacts(evtx=evtx), all_evtx=True)
        assert FakeEvtxParser.parsed == evtx

    def test_only_system_and_ntuser_hives_examined(self):
        result = cli.collect_evidence(_artifacts(registry=["SOFTWARE", "NTUSER.DAT"]))
        assert ArtifactType.REGISTRY not in result.examined
        assert result.sources[ArtifactType.REGISTRY].skipped == ["SOFTWARE"]
        assert result.sources[ArtifactType.USERASSIST].parsed == ["NTUSER.DAT"]
        assert result.examined == {ArtifactType.USERASSIST}

    def test_ntuser_hive_walks_only_userassist(self):
        result = cli.collect_evidence(_artifacts(registry=["NTUSER.DAT"]))
        assert FakeRegistryParser.roots == [USERASSIST_KEY_PATH]
        [record] = result.records
        assert record.artifact_type is ArtifactType.USERASSIST
        assert record.subject == "powershell.exe"
        assert record.timestamp == BASE + timedelta(seconds=1)

    def test_ntuser_hive_without_userassist_is_examined(self):
        result = cli.collect_evidence(_artifacts(registry=["EMPTY/NTUSER.DAT"]))
        info = result.sources[ArtifactType.USERASSIST]
        assert info.parsed == ["EMPTY/NTUSER.DAT"]
        assert not info.failed
        assert not result.records

    def test_partly_unreadable_hive_is_reported(self):
        result = cli.collect_evidence(_artifacts(registry=["PARTIAL/NTUSER.DAT"]))
        info = result.sources[ArtifactType.USERASSIST]
        assert info.parsed == ["PARTIAL/NTUSER.DAT"]
        [(path, reason)] = info.incomplete
        assert path == "PARTIAL/NTUSER.DAT"
        assert reason.startswith("2 key(s) or value(s) could not be read")
        text = cli.render_collection_summary("case", timedelta(seconds=30), result, 0)
        assert "      incomplete: PARTIAL/NTUSER.DAT (2 key(s)" in text

    def test_partly_unreadable_system_hive_is_reported(self):
        result = cli.collect_evidence(_artifacts(registry=["PARTIAL/SYSTEM"]))
        [(path, reason)] = result.sources[ArtifactType.REGISTRY].incomplete
        assert path == "PARTIAL/SYSTEM"
        # Select and the BAM subtree each had two unreadable items.
        assert reason.startswith("4 key(s) or value(s) could not be read")

    def test_unread_event_records_are_reported(self):
        result = cli.collect_evidence(_artifacts(evtx=["PARTIAL/Security.evtx"]))
        info = result.sources[ArtifactType.EVTX]
        assert info.parsed == ["PARTIAL/Security.evtx"]
        assert not info.failed
        [(path, reason)] = info.incomplete
        assert path == "PARTIAL/Security.evtx"
        assert reason == (
            "3 record(s) could not be read, so evidence in them may be missing; "
            "first: record 7: bad chunk"
        )
        # The records that could be read still count.
        assert len(result.records) == 1
        text = cli.render_collection_summary("case", timedelta(seconds=30), result, 0)
        assert "      incomplete: PARTIAL/Security.evtx (3 record(s) could not be read" in text

    def test_unread_prefetch_parts_are_reported(self):
        result = cli.collect_evidence(_artifacts(prefetch=["PARTIAL/A.EXE-12345678.pf"]))
        [(path, reason)] = result.sources[ArtifactType.PREFETCH].incomplete
        assert path == "PARTIAL/A.EXE-12345678.pf"
        assert reason.startswith("1 part(s) could not be read")
        assert "last_run_times: bad time" in reason

    def test_fully_read_files_are_not_incomplete(self):
        result = cli.collect_evidence(
            _artifacts(["POWERSHELL.EXE-12345678.pf"], ["Security.evtx"], ["SYSTEM"])
        )
        assert not any(info.incomplete for info in result.sources.values())

    def test_unreadable_ntuser_hive_is_a_failure(self):
        result = cli.collect_evidence(_artifacts(registry=["CORRUPT/NTUSER.DAT"]))
        info = result.sources[ArtifactType.USERASSIST]
        assert info.failed == [("CORRUPT/NTUSER.DAT", "not a hive")]
        assert ArtifactType.USERASSIST not in result.examined

    def test_system_hive_walks_only_selected_bam_and_dam(self):
        cli.collect_evidence(_artifacts(registry=["SYSTEM"]))
        assert FakeRegistryParser.roots == [
            "Select",
            r"ControlSet001\Services\bam",
            r"ControlSet001\Services\dam",
        ]

    def test_failed_file_recorded_and_others_continue(self):
        result = cli.collect_evidence(
            _artifacts(["CORRUPT-00000000.pf", "POWERSHELL.EXE-12345678.pf"])
        )
        info = result.sources[ArtifactType.PREFETCH]
        assert info.parsed == ["POWERSHELL.EXE-12345678.pf"]
        assert info.failed == [("CORRUPT-00000000.pf", "bad signature")]
        assert ArtifactType.PREFETCH in result.examined

    def test_source_with_only_failures_not_examined(self):
        result = cli.collect_evidence(_artifacts(["CORRUPT-00000000.pf"]))
        assert ArtifactType.PREFETCH not in result.examined


def _case(tmp_path: Path, names: list[str]) -> Path:
    for name in names:
        (tmp_path / name).write_bytes(b"")
    return tmp_path


class TestCollectionSummary:
    """How the list of examined files is shown."""

    def _collection(self) -> cli.CollectionResult:
        result = cli.CollectionResult()
        info = result.sources[ArtifactType.PREFETCH]
        info.parsed = [f"APP{index}.EXE-00000000.pf" for index in range(8)]
        info.failed = [(f"BAD{index}.pf", "bad signature") for index in range(7)]
        return result

    def test_parsed_files_truncated_by_default(self):
        text = cli.render_collection_summary("case", timedelta(seconds=30), self._collection(), 0)
        assert text.count("parsed: APP") == 5
        assert "... and 3 more (use --list-files to show all, with their SHA-256)" in text

    def test_failed_files_always_listed(self):
        text = cli.render_collection_summary("case", timedelta(seconds=30), self._collection(), 0)
        assert text.count("failed: BAD") == 7

    def test_list_all_files(self):
        text = cli.render_collection_summary(
            "case", timedelta(seconds=30), self._collection(), 0, list_all_files=True
        )
        assert text.count("parsed: APP") == 8
        assert "more (use --list-files" not in text


class TestMain:
    """Command-line behaviour end to end, with real case discovery."""

    def test_subject_report_corroborated(self, tmp_path, capsys):
        case = _case(tmp_path, ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SYSTEM"])
        code = cli._main(  # pylint: disable=protected-access
            [str(case), "--window", "300", "--subject", r"C:\Windows\POWERSHELL.EXE"]
        )
        out = capsys.readouterr().out
        assert code == 0
        assert "Prefetch: examined -- 1 file(s) parsed, 0 failed" in out
        assert "Subject: powershell.exe" in out
        assert "Result: CORROBORATED" in out

    def test_subject_report_partial_without_system_hive(self, tmp_path, capsys):
        case = _case(tmp_path, ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SOFTWARE"])
        cli._main([str(case), "--window", "300", "--subject", "powershell.exe"])  # pylint: disable=protected-access
        out = capsys.readouterr().out
        assert "Registry: NOT examined" in out
        assert "1 other hive(s) not opened (only SYSTEM and NTUSER.DAT files are read)" in out
        assert "UserAssist: NOT examined" in out
        # Registry was not examined, so it is not expected: Prefetch and
        # EVTX alone fully corroborate.
        assert "Result: CORROBORATED" in out

    def test_subject_report_with_userassist(self, tmp_path, capsys):
        case = _case(
            tmp_path, ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SYSTEM", "NTUSER.DAT"]
        )
        cli._main([str(case), "--window", "300", "--subject", "powershell.exe"])  # pylint: disable=protected-access
        out = capsys.readouterr().out
        assert "UserAssist: examined -- 1 file(s) parsed, 0 failed" in out
        assert (
            "Timestamp: 2026-09-27 14:31:43 UTC "
            "(last run; offset from process start not yet measured)" in out
        )
        assert "Run count: 2, focus count: 0" in out
        assert r"Value (ROT13-decoded): C:\Windows\System32" in out
        assert "4 independent artifact sources" in out
        assert "Result: CORROBORATED" in out

    def test_missing_userassist_is_explained(self, tmp_path, capsys):
        (tmp_path / "EMPTY").mkdir()
        case = _case(tmp_path, ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SYSTEM"])
        (case / "EMPTY" / "NTUSER.DAT").write_bytes(b"")
        cli._main([str(case), "--window", "300", "--subject", "powershell.exe"])  # pylint: disable=protected-access
        out = capsys.readouterr().out
        assert "Result: PARTIALLY CORROBORATED" in out
        assert "UserAssist records only programs started through the Windows shell" in out

    def test_list_evidence(self, tmp_path, capsys):
        case = _case(tmp_path, ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SYSTEM"])
        cli._main(  # pylint: disable=protected-access
            [str(case), "--window", "30", "--subject", "powershell.exe", "--list-evidence"]
        )
        out = capsys.readouterr().out
        assert "All execution records for powershell.exe in the examined files" in out
        assert "(1 Prefetch, 1 EVTX, 1 Registry)" in out
        assert "2026-09-27 14:31:42.000  Prefetch  start" in out
        assert "2026-09-27 14:31:51.000  Registry  exit   BAM ControlSet001" in out

    def test_list_evidence_requires_subject(self, tmp_path, capsys):
        with pytest.raises(SystemExit) as exc:
            cli._main([str(tmp_path), "--window", "30", "--list-evidence"])  # pylint: disable=protected-access
        assert exc.value.code == 2
        assert "--list-evidence requires --subject" in capsys.readouterr().err

    def test_unknown_subject(self, tmp_path, capsys):
        case = _case(tmp_path, ["POWERSHELL.EXE-12345678.pf"])
        cli._main([str(case), "--window", "300", "--subject", "cmd.exe"])  # pylint: disable=protected-access
        assert "No execution evidence for cmd.exe" in capsys.readouterr().out

    def test_summary_without_subject(self, tmp_path, capsys):
        case = _case(tmp_path, ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SYSTEM"])
        cli._main([str(case), "--window", "300"])  # pylint: disable=protected-access
        out = capsys.readouterr().out
        assert "powershell.exe" in out
        assert "CORROBORATED" in out
        assert "Prefetch, EVTX, Registry" in out
        assert "do not establish deletion or anti-forensic activity" in out

    def test_missing_case_returns_1(self, tmp_path):
        missing = str(tmp_path / "nope")
        assert cli._main([missing, "--window", "300"]) == 1  # pylint: disable=protected-access

    @pytest.mark.parametrize("window", ["0", "-5", "abc"])
    def test_invalid_window_rejected(self, tmp_path, window):
        with pytest.raises(SystemExit) as exc:
            cli._main([str(tmp_path), "--window", window])  # pylint: disable=protected-access
        assert exc.value.code == 2

    def test_window_required(self, tmp_path):
        with pytest.raises(SystemExit) as exc:
            cli._main([str(tmp_path)])  # pylint: disable=protected-access
        assert exc.value.code == 2


class TestReproducibleOutput:
    """--relative-paths and --output give byte-identical output across locations."""

    _NAMES = ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SYSTEM"]

    def _run(self, case: Path, out_file: Path, *extra: str) -> bytes:
        cli._main(  # pylint: disable=protected-access
            [
                str(case),
                "--window",
                "30",
                "--subject",
                "powershell.exe",
                "--list-evidence",
                "--relative-paths",
                "--output",
                str(out_file),
                *extra,
            ]
        )
        return out_file.read_bytes()

    def test_same_bytes_from_different_locations(self, tmp_path):
        first = tmp_path / "one" / "demo-case"
        second = tmp_path / "somewhere" / "else" / "demo-case"
        for folder in (first, second):
            folder.mkdir(parents=True)
            _case(folder, self._NAMES)
        out_a = self._run(first, tmp_path / "a.txt")
        out_b = self._run(second, tmp_path / "b.txt")
        assert out_a == out_b

    def test_paths_are_relative_with_forward_slashes(self, tmp_path):
        case = tmp_path / "demo-case"
        (case / "Windows" / "Prefetch").mkdir(parents=True)
        (case / "Windows" / "Prefetch" / "POWERSHELL.EXE-12345678.pf").write_bytes(b"")
        (case / "Security.evtx").write_bytes(b"")
        text = self._run(case, tmp_path / "out.txt").decode("utf-8")
        assert "Case: demo-case\n" in text
        assert "parsed: Windows/Prefetch/POWERSHELL.EXE-12345678.pf" in text
        assert str(tmp_path) not in text
        assert "\\" not in text.split("Evidence")[0].split("Sources")[1]

    def test_output_uses_lf_line_endings(self, tmp_path):
        case = tmp_path / "demo-case"
        case.mkdir()
        _case(case, self._NAMES)
        data = self._run(case, tmp_path / "out.txt")
        assert b"\r\n" not in data
        assert data.endswith(b"\n")

    def test_files_processed_in_display_order(self, tmp_path):
        case = tmp_path / "demo-case"
        case.mkdir()
        _case(case, ["B.EXE-00000002.pf", "A.EXE-00000001.pf", "C.EXE-00000003.pf"])
        text = self._run(case, tmp_path / "out.txt").decode("utf-8")
        listed = [line.split("parsed: ")[1] for line in text.splitlines() if "parsed: " in line]
        assert listed == sorted(listed)

    def test_output_without_relative_paths_keeps_absolute(self, tmp_path):
        case = tmp_path / "demo-case"
        case.mkdir()
        _case(case, self._NAMES)
        out_file = tmp_path / "out.txt"
        cli._main(  # pylint: disable=protected-access
            [str(case), "--window", "30", "--output", str(out_file)]
        )
        assert str(case) in out_file.read_text(encoding="utf-8")


class TestJsonOutput:
    """--format json gives the same results as the text report, as JSON."""

    _NAMES = ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SYSTEM", "CORRUPT.EXE-0.pf"]

    def _run(self, tmp_path: Path, *extra: str) -> dict:
        case = tmp_path / "demo-case"
        case.mkdir(exist_ok=True)
        _case(case, self._NAMES)
        out_file = tmp_path / "out.json"
        code = cli._main(  # pylint: disable=protected-access
            [
                str(case),
                "--window",
                "30",
                "--format",
                "json",
                "--relative-paths",
                "--output",
                str(out_file),
                *extra,
            ]
        )
        assert code == 3  # The case has a corrupt Prefetch file.
        data = out_file.read_bytes()
        assert b"\r\n" not in data
        assert data.endswith(b"\n")
        return json.loads(data.decode("utf-8"))

    def test_summary_document(self, tmp_path):
        doc = self._run(tmp_path)
        assert doc["format_version"] == 1
        assert doc["case"] == "demo-case"
        assert doc["window_seconds"] == 30
        prefetch = doc["sources"][0]
        assert prefetch["source"] == "prefetch"
        assert prefetch["examined"] is True
        assert prefetch["parsed"] == ["POWERSHELL.EXE-12345678.pf"]
        assert prefetch["failed"] == [{"path": "CORRUPT.EXE-0.pf", "reason": "bad signature"}]
        assert [finding["subject"] for finding in doc["findings"]] == ["powershell.exe"]
        assert doc["subjects_without_evidence"] == []

    def test_finding_sources_and_evidence(self, tmp_path):
        finding = self._run(tmp_path, "--subject", "powershell.exe")["findings"][0]
        assert finding["status"] == "corroborated"
        assert finding["status_label"] == "CORROBORATED"
        assert [s["label"] for s in finding["sources"]] == ["Prefetch", "EVTX", "Registry"]
        assert all(s["in_window"] and s["representative_index"] == 0 for s in finding["sources"])
        evtx = finding["sources"][1]["evidence"][0]
        assert evtx["timestamp"] == (BASE + timedelta(seconds=5)).isoformat()
        assert evtx["anchor"] == "process_start"
        assert evtx["source_path"] == "Security.evtx"
        assert evtx["metadata"]["event_id"] == 4688
        bam = finding["sources"][2]["evidence"][0]
        assert bam["anchor"] == "process_end"
        # Raw registry bytes are written as hex.
        assert bam["metadata"]["raw_data"] == _bam_bytes().hex()
        assert finding["explanation"]

    def test_subject_without_evidence(self, tmp_path):
        doc = self._run(tmp_path, "--subject", "cmd.exe", "--subject", "powershell.exe")
        assert doc["subjects_without_evidence"] == ["cmd.exe"]
        assert [finding["subject"] for finding in doc["findings"]] == ["powershell.exe"]

    def test_same_bytes_from_different_locations(self, tmp_path):
        first = tmp_path / "one"
        second = tmp_path / "two" / "deeper"
        first.mkdir()
        second.mkdir(parents=True)
        assert self._run(first, "--subject", "powershell.exe") == self._run(
            second, "--subject", "powershell.exe"
        )
        assert (first / "out.json").read_bytes() == (second / "out.json").read_bytes()

    def test_text_is_still_the_default(self, tmp_path, capsys):
        case = _case(tmp_path, self._NAMES)
        cli._main([str(case), "--window", "30"])  # pylint: disable=protected-access
        assert capsys.readouterr().out.startswith("CORROBORA\n")


class TestPublicApi:
    """corrobora.correlation.api.corroborate_case, the library entry point."""

    _NAMES = ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SYSTEM"]

    def _case(self, tmp_path: Path) -> Path:
        case = tmp_path / "demo-case"
        case.mkdir()
        return _case(case, self._NAMES)

    def test_same_document_as_the_command(self, tmp_path):
        case = self._case(tmp_path)
        out_file = tmp_path / "out.json"
        cli._main(  # pylint: disable=protected-access
            [
                str(case),
                "--window",
                "30",
                "--relative-paths",
                "--format",
                "json",
                "--subject",
                "powershell.exe",
                "--subject",
                "cmd.exe",
                "--output",
                str(out_file),
            ]
        )
        document = corroborate_case(
            case, timedelta(seconds=30), subjects=["powershell.exe", "cmd.exe"]
        )
        assert dump_json_document(document) == out_file.read_text(encoding="utf-8")
        assert document["subjects_without_evidence"] == ["cmd.exe"]

    def test_relative_paths_by_default(self, tmp_path):
        document = corroborate_case(self._case(tmp_path), timedelta(seconds=30))
        assert document["case"] == "demo-case"
        assert document["sources"][0]["parsed"] == ["POWERSHELL.EXE-12345678.pf"]

    def test_absolute_paths_when_asked(self, tmp_path):
        case = self._case(tmp_path)
        document = corroborate_case(str(case), timedelta(seconds=30), relative_paths=False)
        assert document["case"] == str(case)

    def test_no_output_and_no_logging_setup(self, tmp_path, capsys):
        root = logging.getLogger()
        handlers, level = list(root.handlers), root.level
        corroborate_case(self._case(tmp_path), timedelta(seconds=30))
        assert capsys.readouterr().out == ""
        assert root.handlers == handlers
        assert root.level == level

    @pytest.mark.parametrize("seconds", [0, -5, 1.5])
    def test_invalid_window(self, tmp_path, seconds):
        with pytest.raises(ValueError, match="positive whole number of seconds"):
            corroborate_case(tmp_path, timedelta(seconds=seconds))

    def test_missing_case(self, tmp_path):
        with pytest.raises(InvalidCasePathError):
            corroborate_case(tmp_path / "nope", timedelta(seconds=30))


def _hindsight_file(directory: Path, version: str = "2026.11") -> Path:
    """A synthetic Hindsight JSONL file, outside the case, with two downloads."""
    directory.mkdir(parents=True, exist_ok=True)
    lines = [
        {
            "parser": f"hindsight/{version}",
            "data_type": "chrome:history:file_downloaded",
            "timestamp_desc": "File Downloaded",
            "datetime": (BASE - timedelta(minutes=1)).isoformat(),
            "url": "https://example.test/powershell.exe",
            "full_path": _PS_PATH,
            "state_friendly": "Complete",
            "opened": 0,
        },
        {
            "parser": f"hindsight/{version}",
            "data_type": "chrome:history:file_downloaded",
            "timestamp_desc": "File Downloaded",
            "datetime": (BASE + timedelta(minutes=10)).isoformat(),
            "url": "https://example.test/setup.exe",
            "full_path": r"C:\Users\analyst\Downloads\setup.exe",
        },
    ]
    path = directory / "hindsight output.jsonl"
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
    return path


class TestHindsight:
    """--hindsight: browser downloads linked to execution evidence."""

    _NAMES = ["POWERSHELL.EXE-12345678.pf", "Security.evtx", "SYSTEM"]

    def _case(self, tmp_path: Path) -> Path:
        case = tmp_path / "demo-case"
        case.mkdir()
        return _case(case, self._NAMES)

    def _text(self, tmp_path, capsys, *extra: str) -> str:
        case = self._case(tmp_path)
        hindsight = _hindsight_file(tmp_path / "examiner")
        code = cli._main(  # pylint: disable=protected-access
            [str(case), "--window", "300", "--hindsight", str(hindsight), *extra]
        )
        assert code == 0
        return capsys.readouterr().out

    def test_summary_and_downloads_section(self, tmp_path, capsys):
        out = self._text(tmp_path, capsys)
        assert "Browser downloads (Hindsight): 1 file(s) read, 0 failed" in out
        assert "Hindsight 2026.11; 2 download(s)" in out
        assert "SHA-256 " in out
        assert "powershell.exe: SAME-NAME EXECUTION DATED AFTER DOWNLOAD" in out
        assert "RAN AFTER" not in out
        assert "setup.exe: NO EXECUTION EVIDENCE" in out
        # The download is not an execution source: the result is unchanged.
        assert "powershell.exe  CORROBORATED" in out

    def test_subject_limits_downloads(self, tmp_path, capsys):
        out = self._text(tmp_path, capsys, "--subject", "setup.exe")
        assert "setup.exe: NO EXECUTION EVIDENCE" in out
        assert "powershell.exe: SAME-NAME EXECUTION" not in out

    def test_relative_paths_show_only_the_file_name(self, tmp_path, capsys):
        out = self._text(tmp_path, capsys, "--relative-paths")
        assert "read: hindsight output.jsonl (" in out
        assert "Record: hindsight output.jsonl, line 1" in out
        assert str(tmp_path) not in out

    def test_untested_version_warned(self, tmp_path, capsys):
        case = self._case(tmp_path)
        hindsight = _hindsight_file(tmp_path / "examiner", version="2099.01")
        cli._main(  # pylint: disable=protected-access
            [str(case), "--window", "300", "--hindsight", str(hindsight)]
        )
        out = capsys.readouterr().out
        assert "was written by Hindsight 2099.01; this reader was tested with 2026.11" in out

    def test_not_hindsight_output_is_a_failure(self, tmp_path, capsys):
        case = self._case(tmp_path)
        other = tmp_path / "other.jsonl"
        other.write_text('{"parser": "plaso"}\n', encoding="utf-8")
        code = cli._main(  # pylint: disable=protected-access
            [str(case), "--window", "300", "--hindsight", str(other)]
        )
        out = capsys.readouterr().out
        assert code == 3
        assert "0 file(s) read, 1 failed" in out
        assert "not Hindsight JSONL" in out

    def test_missing_file_returns_1(self, tmp_path):
        case = self._case(tmp_path)
        code = cli._main(  # pylint: disable=protected-access
            [str(case), "--window", "300", "--hindsight", str(tmp_path / "missing.jsonl")]
        )
        assert code == 1

    def test_no_download_section_without_hindsight(self, tmp_path, capsys):
        cli._main([str(self._case(tmp_path)), "--window", "300"])  # pylint: disable=protected-access
        out = capsys.readouterr().out
        assert "Downloads (Hindsight)" not in out
        assert "Browser downloads" not in out

    def test_json_keys(self, tmp_path):
        case = self._case(tmp_path)
        hindsight = _hindsight_file(tmp_path / "examiner")
        document = corroborate_case(case, timedelta(seconds=300), hindsight=[hindsight])
        (file,) = document["hindsight_files"]
        assert file["path"] == "hindsight output.jsonl"
        assert file["hindsight_versions"] == ["2026.11"]
        assert file["untested_versions"] == []
        assert file["downloads"] == 2
        assert document["hindsight_failed"] == []
        assert document["downloads_not_listed"] == 0
        first, second = document["downloads"]
        assert first["subject"] == "powershell.exe"
        assert first["status"] == "ran_after_download"
        assert first["status_label"] == "SAME-NAME EXECUTION DATED AFTER DOWNLOAD"
        assert first["download"]["timestamp_semantics"] == "browser_download_start"
        assert first["download"]["anchor"] == "not_execution_time"
        evtx = next(m for m in first["matches"] if m["source"] == "evtx")
        assert evtx["after_download"] is True
        assert evtx["path_match"] is True
        assert second["status"] == "no_execution_evidence"
        assert second["matches"] == []

    def test_json_same_as_command(self, tmp_path):
        case = self._case(tmp_path)
        hindsight = _hindsight_file(tmp_path / "examiner")
        out_file = tmp_path / "out.json"
        cli._main(  # pylint: disable=protected-access
            [
                str(case),
                "--window",
                "300",
                "--relative-paths",
                "--format",
                "json",
                "--hindsight",
                str(hindsight),
                "--output",
                str(out_file),
            ]
        )
        document = corroborate_case(case, timedelta(seconds=300), hindsight=[hindsight])
        assert dump_json_document(document) == out_file.read_text(encoding="utf-8")

    def test_files_with_the_same_name_are_told_apart(self, tmp_path):
        case = self._case(tmp_path)
        first = _hindsight_file(tmp_path / "alice")
        second = _hindsight_file(tmp_path / "bob", version="2026.12")
        document = corroborate_case(
            case, timedelta(seconds=300), hindsight=[first, second]
        )
        paths = [file["path"] for file in document["hindsight_files"]]
        assert len(set(paths)) == 2
        assert all(path.startswith("hindsight output.jsonl (") for path in paths)
        sources = {d["download"]["source_path"] for d in document["downloads"]}
        assert sources == set(paths)
        assert "alice" not in str(document) and "bob" not in str(document)

    def test_json_keys_absent_without_hindsight(self, tmp_path):
        document = corroborate_case(self._case(tmp_path), timedelta(seconds=300))
        assert "downloads" not in document
        assert "hindsight_files" not in document

    def test_api_unreadable_file_listed(self, tmp_path):
        document = corroborate_case(
            self._case(tmp_path), timedelta(seconds=300), hindsight=[tmp_path / "missing.jsonl"]
        )
        assert document["hindsight_files"] == []
        failed = document["hindsight_failed"][0]
        assert failed["path"] == "missing.jsonl"
        assert "No such file" in failed["reason"] or "cannot find" in failed["reason"]
        assert tmp_path.name not in failed["reason"]
