"""Damaged and cut-off event logs and $MFT files must never pass as fully read.

All data is synthetic: the reference case's event log and built MFT records.
"""

# pylint: disable=missing-function-docstring,protected-access

from __future__ import annotations

import binascii
import importlib.util
import json
import struct
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from mft_fixtures import build_mft_record  # type: ignore[import-not-found]

from corrobora.correlation import cli
from corrobora.parsers import case_ingest, evtx, mft
from corrobora.parsers.correlation_engine import load_mft_entries
from corrobora.parsers.evtx import EvtxFileError, EvtxParser
from corrobora.parsers.mft import MftParser
from corrobora.parsers.source_files import SourceFile

_CHUNK = 0x10000
_FIRST_CHUNK = 0x1000
_OLD = datetime(2025, 1, 1, tzinfo=UTC)
_NEW = datetime(2025, 7, 1, tzinfo=UTC)


def _load_reference():
    name = "build_reference_case"
    if name not in sys.modules:
        path = Path(__file__).parents[1] / "scripts" / f"{name}.py"
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


reference = _load_reference()


# --------------------------------------------------------------------------
# Event logs
# --------------------------------------------------------------------------


@pytest.fixture(name="one_chunk", scope="module")
def _one_chunk() -> bytes:
    [data] = [d for name, d in reference.case_files().items() if name.endswith("Security.evtx")]
    return data


@pytest.fixture(name="log")
def _log(one_chunk) -> bytearray:
    """A log with three chunks. Their records have the same numbers."""
    data = bytearray(one_chunk + one_chunk[_FIRST_CHUNK:] * 2)
    struct.pack_into("<H", data, 42, 3)
    return _with_header_checksum(data)


def _with_header_checksum(data: bytearray) -> bytearray:
    struct.pack_into("<I", data, 0x7C, binascii.crc32(bytes(data[:0x78])))
    return data


def _read(tmp_path: Path, data: bytes) -> tuple[int, list[tuple[str, str]]]:
    path = tmp_path / "Security.evtx"
    path.write_bytes(data)
    parser = EvtxParser(path)
    records = parser.parse()
    return len(records), [(f.label, f.reason) for f in parser.parse_failures]


def test_an_intact_log_has_no_problems(tmp_path, one_chunk, log):
    count, problems = _read(tmp_path, one_chunk)
    assert count > 1 and not problems
    assert _read(tmp_path, log) == (3 * count, [])


def test_empty_space_after_the_last_chunk_is_normal(tmp_path, log):
    assert _read(tmp_path, log + bytes(2 * _CHUNK))[1] == []


@pytest.mark.parametrize(
    ("kept", "missing"),
    [
        (2.5, ["chunk 3 of 3"]),
        (2, ["chunk 3 of 3"]),
        (1, ["chunks 2 to 3 of 3"]),
        (0.1, ["chunk 1 of 3", "chunks 2 to 3 of 3"]),
    ],
)
def test_a_cut_off_log_is_incomplete(tmp_path, log, kept, missing):
    count, problems = _read(tmp_path, log[: _FIRST_CHUNK + int(kept * _CHUNK)])
    assert count == _read(tmp_path, log)[0] // 3 * int(kept)
    assert [place for place, _ in problems] == missing
    is_partly_there = kept != int(kept)
    assert ("the part that is there can hold records" in problems[0][1]) == is_partly_there
    assert ("the records there are missing" in problems[-1][1]) == (kept != 2.5)


def test_an_overwritten_record_is_noticed(tmp_path, log):
    count = _read(tmp_path, log)[0]
    middle = _FIRST_CHUNK + _CHUNK + 0x200
    size = struct.unpack_from("<I", log, middle + 4)[0]
    log[middle + size : middle + size + 256] = bytes(256)
    left, [(place, reason)] = _read(tmp_path, log)
    assert left < count
    assert place == "chunk 2 of 3" and "its header lists 9 record(s), but 1 were found" in reason


def test_a_changed_byte_is_noticed_by_the_checksum(tmp_path, log):
    end = struct.unpack_from("<I", log, _FIRST_CHUNK + 0x30)[0]
    log[_FIRST_CHUNK + end - 8] ^= 0xFF
    [(place, reason), *_] = _read(tmp_path, log)[1][-1:]
    assert place == "chunk 1 of 3" and "checksum of its records does not match" in reason


def test_an_overwritten_chunk_does_not_stop_the_others(tmp_path, log):
    count = _read(tmp_path, log)[0]
    log[_FIRST_CHUNK + _CHUNK : _FIRST_CHUNK + 2 * _CHUNK] = b"\xa5" * _CHUNK
    left, problems = _read(tmp_path, log)
    assert left == count // 3 * 2
    reasons = dict(problems)
    assert reasons["chunk 2 of 3"].startswith("it has no valid chunk header")


def test_a_damaged_chunk_header_is_noticed(tmp_path, log):
    log[_FIRST_CHUNK + 0x80] ^= 0xFF
    assert any(
        place == "chunk 1 of 3" and "checksum of its header" in reason
        for place, reason in _read(tmp_path, log)[1]
    )


def test_chunks_that_the_header_does_not_list_are_reported(tmp_path, log):
    struct.pack_into("<H", log, 42, 1)
    [(place, reason)] = _read(tmp_path, _with_header_checksum(log))[1]
    assert place == "2 chunk(s) after the 1 that the file header lists"
    assert "copied while Windows was using it" in reason


def test_a_damaged_file_header_is_noticed(tmp_path, log):
    struct.pack_into("<H", log, 42, 1)
    places = [place for place, _ in _read(tmp_path, log)[1]]
    assert places == ["file header", "2 chunk(s) after the 1 that the file header lists"]


def test_a_cut_off_log_with_a_wrong_header_checksum_is_called_short(tmp_path, log):
    log[8] ^= 0xFF
    [(place, reason)] = _read(tmp_path, log[: _FIRST_CHUNK + _CHUNK])[1]
    assert place == "file header" and "copied while Windows was using it" in reason
    assert "It lists 3 chunk(s), but the file holds only 1" in reason


def test_a_cut_chunk_that_the_header_lists_is_not_called_extra(tmp_path, log):
    log[8] ^= 0xFF
    problems = _read(tmp_path, log[: _FIRST_CHUNK + int(2.5 * _CHUNK)])[1]
    assert [place for place, _ in problems] == ["file header", "chunk 3 of 3"]
    assert "the part that is there can hold records" in problems[1][1]


def test_more_records_than_the_header_lists_are_noticed(tmp_path, log):
    struct.pack_into("<I", log, 120, 0x4)
    last = _FIRST_CHUNK + 32
    struct.pack_into("<Q", log, last, struct.unpack_from("<Q", log, last)[0] - 1)
    struct.pack_into("<I", log, _FIRST_CHUNK + 0x7C, 0)
    [(place, reason)] = _read(tmp_path, log)[1]
    assert place == "chunk 1 of 3" and "its header lists 8 record(s), but 9 were found" in reason


def test_a_log_without_checksums_is_not_called_damaged(tmp_path, log):
    struct.pack_into("<I", log, 120, 0x4)
    struct.pack_into("<I", log, 124, 0)
    for number in range(3):
        struct.pack_into("<I", log, _FIRST_CHUNK + number * _CHUNK + 0x34, 0)
        struct.pack_into("<I", log, _FIRST_CHUNK + number * _CHUNK + 0x7C, 0)
    assert _read(tmp_path, log)[1] == []


def test_the_flag_for_no_checksums_does_not_hide_a_wrong_one(tmp_path, log):
    end = struct.unpack_from("<I", log, _FIRST_CHUNK + 0x30)[0]
    log[_FIRST_CHUNK + end - 8] ^= 0xFF
    for flags in (120, _FIRST_CHUNK + 0x78):
        damaged = bytearray(log)
        struct.pack_into("<I", damaged, flags, 0x4)
        places = [place for place, _ in _read(tmp_path, damaged)[1]]
        assert "chunk 1 of 3" in places


@pytest.mark.parametrize("end", [0, 0x1FF, _CHUNK + 1])
def test_an_impossible_end_of_a_chunk_does_not_stop_the_others(tmp_path, log, end):
    count = _read(tmp_path, log)[0]
    chunk = _FIRST_CHUNK + _CHUNK
    struct.pack_into("<I", log, chunk + 0x30, end)
    covered = bytes(log[chunk : chunk + 0x78] + log[chunk + 0x80 : chunk + 0x200])
    struct.pack_into("<I", log, chunk + 0x7C, binascii.crc32(covered))
    left, problems = _read(tmp_path, log)
    assert left >= count // 3 * 2
    assert "chunk 2 of 3" in dict(problems)
    assert "impossible end" in dict(problems)["chunk 2 of 3"]


@pytest.mark.parametrize("wiped", [8, _FIRST_CHUNK])
def test_a_log_with_a_wiped_header_is_still_an_event_log(tmp_path, log, wiped):
    log[:wiped] = bytes(wiped)
    count, problems = _read(tmp_path, log)
    assert problems[0][0] == "file header"
    if wiped == _FIRST_CHUNK:
        [_, (place, reason)] = problems
        assert (count, place) == (0, "3 chunk(s)")
        assert "not read, because the file header can't be relied on" in reason
    else:
        assert count and len(problems) == 1


def test_the_html_report_says_which_part_is_damaged(tmp_path, log):
    evidence, report = tmp_path / "Security.evtx", tmp_path / "report.html"
    evidence.write_bytes(log[: _FIRST_CHUNK + _CHUNK])
    assert _exit_code(evtx._main, str(evidence), "--html", str(report)) == 3
    text = report.read_text(encoding="utf-8")
    assert "<li>Chunks 2 to 3 of 3: the file ends" in text and "Record None" not in text


def test_another_kind_of_file_is_not_an_event_log(tmp_path):
    path = tmp_path / "Security.evtx"
    path.write_bytes(b"not an event log " * 20_000)
    with pytest.raises(EvtxFileError):
        EvtxParser(path).parse()


# --------------------------------------------------------------------------
# $MFT
# --------------------------------------------------------------------------


def _record(name: str = "report.txt") -> bytearray:
    times = {f"fn_{field}": _NEW for field in ("creation", "modification", "access")}
    return bytearray(build_mft_record(filename=name, si_creation=_OLD, **times))


def _own_record(records: int) -> bytearray:
    """The $MFT's own record, with a $DATA attribute that holds its size."""
    record = _record("$MFT")
    end = int.from_bytes(record[24:28], "little") - 4
    data = bytearray(72)
    struct.pack_into("<IIBB", data, 0, 0x80, len(data), 1, 0)
    struct.pack_into("<QQQ", data, 40, records * 1024, records * 1024, records * 1024)
    record[end : end + len(data) + 4] = data + b"\xff" * 4
    record[24:28] = (end + len(data) + 4).to_bytes(4, "little")
    return record


def _read_mft(tmp_path: Path, data: bytes) -> tuple[int, list[tuple[int, str]]]:
    path = tmp_path / "$MFT"
    path.write_bytes(data)
    parser = MftParser(path)
    return len(parser.parse()), [(f.record_number, f.reason) for f in parser.parse_failures]


def _attribute(record: bytes, attr_type: int) -> int:
    offset = int.from_bytes(record[20:22], "little")
    while int.from_bytes(record[offset : offset + 4], "little") != attr_type:
        offset += int.from_bytes(record[offset + 4 : offset + 8], "little")
    return offset


def test_an_intact_mft_has_no_problems(tmp_path):
    assert _read_mft(tmp_path, _own_record(3) + _record() + bytes(1024)) == (2, [])


@pytest.mark.parametrize("attr_type", [0x10, 0x30])
@pytest.mark.parametrize(
    ("offset", "value"),
    [(0, 0), (4, 0), (4, 0xFFFF), (8, 1), (16, 4), (16, 0xFFFF)],
    ids=["no type", "no length", "too long", "not resident", "too short", "past the end"],
)
def test_a_damaged_attribute_is_noticed(tmp_path, attr_type, offset, value):
    record = _record()
    struct.pack_into("<I", record, _attribute(record, attr_type) + offset, value)
    count, [(number, reason)] = _read_mft(tmp_path, record)
    assert (count, number) == (1, 0) and "its name or times can be missing" in reason


@pytest.mark.parametrize("attr_type", [0x10, 0x30])
def test_content_that_starts_in_the_header_is_noticed(tmp_path, attr_type):
    record = _record()
    struct.pack_into("<H", record, _attribute(record, attr_type) + 20, 0)
    assert len(_read_mft(tmp_path, record)[1]) == 1


def test_a_size_is_not_read_from_outside_the_attribute(tmp_path):
    record = _own_record(3)
    data = _attribute(record, 0x80)
    struct.pack_into("<I", record, data + 4, 48)
    record[data + 48 : data + 56] = b"\xff" * 4 + bytes(4)
    record[24:28] = (data + 52).to_bytes(4, "little")
    [(number, reason)] = _read_mft(tmp_path, record)[1]
    assert number == 0 and "is damaged" in reason


def test_a_name_that_is_too_long_is_noticed(tmp_path):
    record = _record()
    record[_attribute(record, 0x30) + 24 + 64] = 200
    assert len(_read_mft(tmp_path, record)[1]) == 1


def test_a_missing_end_marker_is_noticed(tmp_path):
    record = _record()
    record[24:28] = (_attribute(record, 0xFFFFFFFF)).to_bytes(4, "little")
    assert "has no end" in _read_mft(tmp_path, record)[1][0][1]


def test_an_mft_cut_between_two_records_is_incomplete(tmp_path):
    count, [(number, reason)] = _read_mft(tmp_path, _own_record(5) + _record())
    assert (count, number) == (2, 2)
    assert "gives its own size as 5120, so 3 record(s) are missing" in reason


def _reason(tmp_path: Path, data: bytes) -> str:
    _read_mft(tmp_path, data)
    sources: list[SourceFile] = []
    load_mft_entries([tmp_path / "$MFT"], sources)
    assert len(sources) == 1 and sources[0].reason is not None
    return sources[0].reason


def test_the_reason_does_not_count_missing_records_as_one(tmp_path):
    reason = _reason(tmp_path, _own_record(5) + _record())
    assert "1 problem(s) found" in reason and "all records from 2 on" in reason
    assert "1 record(s)" not in reason


def test_missing_records_are_named_before_damaged_ones(tmp_path):
    damaged = _record()
    struct.pack_into("<I", damaged, _attribute(damaged, 0x30) + 4, 0)
    reason = _reason(tmp_path, _own_record(9) + damaged * 4)
    assert "5 problem(s) found" in reason
    assert "first 3: all records from 5 on" in reason and "part of record 1" in reason


# --------------------------------------------------------------------------
# Commands and reports
# --------------------------------------------------------------------------


def _exit_code(main, *argv: str) -> int:
    try:
        return main(list(argv)) or 0
    except SystemExit as stop:
        return int(stop.code or 0)


@pytest.mark.parametrize("name", ["Security.evtx", "$MFT"])
def test_every_command_says_that_a_cut_off_file_is_incomplete(tmp_path, one_chunk, name):
    case = tmp_path / "case"
    case.mkdir()
    evidence = case / name
    is_log = name.endswith(".evtx")
    evidence.write_bytes(one_chunk[:-1024] if is_log else _own_record(5) + _record())
    report = tmp_path / "report.json"

    assert _exit_code(evtx._main if is_log else mft._main, str(evidence)) == 3
    options = ("--format", "json", "--output", str(report))
    assert _exit_code(case_ingest._main, str(case), "--analyze", *options) == 3
    [source] = json.loads(report.read_text(encoding="utf-8"))["source_files"]
    assert source["status"] == "incomplete" and "missing" in source["reason"]

    if is_log:
        assert _exit_code(cli._main, str(case), "--window", "30", *options, "--force") == 3
        assert "chunk 1 of 1" in report.read_text(encoding="utf-8")
