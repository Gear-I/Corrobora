"""The bytes for a check by hand: where a time is, and that it is the file of the analysis."""

from __future__ import annotations

import ast
import hashlib
import os
from pathlib import Path

import pytest

from corrobora.window import source_bytes
from corrobora.window.checks import points, same_time
from corrobora.window.session import SessionError
from corrobora.window.source_bytes import (
    SourceBytes, as_number, as_time, find_value, lines, own_number, touches_sector_end,
)
from corrobora.window.workflow import Workflow


@pytest.fixture(name="data")
def _data(case):
    return (case / "$MFT").read_bytes()


def _source(path):
    return SourceBytes(path, hashlib.sha256(path.read_bytes()).hexdigest())


def test_every_time_is_found_and_is_the_one_of_the_analysis(session, case, data):
    """Read here without the parser. Each difference would be listed."""
    flow = Workflow(session)
    session.load(case)
    flow.finish_run(flow.prepare_run()())
    before = sorted(case.iterdir())
    source = _source(case / "$MFT")
    source.verify()
    compared, different = 0, []
    for finding in flow.outcome.results.findings:
        for point in points(finding):
            if not point.name.startswith(("$FILE_NAME ", "Older $STANDARD_INFORMATION ")):
                continue
            start = point.record * 1024
            places = find_value(source.read(start, 1024), start, point.name)
            shown = as_time(as_number(source.read(places[0].position, 8)))
            assert data[places[0].position:][:8] == source.read(places[0].position, 8)
            compared += 1
            if not same_time(shown, point.value):
                different.append((point, shown))
    assert compared > 100 and not different
    assert sorted(case.iterdir()) == before


def test_a_record_with_two_names(data):
    """The first place is the one that the analysis uses."""
    start = 92 * 1024
    record = data[start:start + 1024]
    places = find_value(record, start, "$FILE_NAME creation_time")
    assert [(one.position, one.kind) for one in places] == [
        (0x17130, "long name"), (0x170B8, "short DOS name"),
    ]
    [place] = find_value(record, start, "Older $STANDARD_INFORMATION access_time")
    assert place.position == 0x17050 + 24 and not place.kind


@pytest.mark.parametrize("at, new, reason", [
    (0, b"BAAD", "no intact record"),
    (510, b"\xee\xee", "damaged"),  # the end of the first sector
    (6, b"\x01", "damaged"),
    (0x98 + 4, b"\x01\x00", "damaged"),  # the length of the attribute
    (0x98 + 4, b"\xff\xff", "damaged"),
    (0x2F0, bytes(8), "damaged"),  # the end of the list
])
def test_a_damaged_record_gives_no_position(data, at, new, reason):
    """A wrong position would be worse than none."""
    record = bytearray(data[92 * 1024:93 * 1024])
    record[at:at + len(new)] = new
    with pytest.raises(SessionError, match=reason):
        find_value(bytes(record), 92 * 1024, "$FILE_NAME creation_time")


def test_a_record_says_its_number(data):
    """The analysis counts by the place in the file, and both can be different."""
    record = bytearray(data[92 * 1024:93 * 1024])
    assert own_number(record) == 92
    record[44] = 7
    assert own_number(record) == 7
    assert find_value(bytes(record), 92 * 1024, "$FILE_NAME creation_time")
    record[4] = 42  # Older records have other data there.
    assert own_number(record) is None


def test_what_has_no_position(data):
    """Only times of the two attributes have one."""
    record = data[92 * 1024:93 * 1024]
    for name in ("Whole finding", "$FILE_NAME size", "Statement 2"):
        with pytest.raises(SessionError, match="can't say"):
            find_value(record, 92 * 1024, name)
    with pytest.raises(SessionError, match="no intact record"):
        find_value(record[:500], 92 * 1024, "$FILE_NAME creation_time")


def test_only_the_analyzed_file_is_read(case, tmp_path):
    """Its hash is compared first, and each read notices a later change."""
    copy = tmp_path / "copy"
    copy.write_bytes((case / "$MFT").read_bytes())
    source = _source(copy)
    with pytest.raises(SessionError, match="not the same"):
        source.read(0, 4)  # not compared yet
    source.verify()
    assert source.read(0, 4) == b"FILE" and source.size == copy.stat().st_size
    os.utime(copy, ns=(0, 0))
    with pytest.raises(SessionError, match="not the same"):
        source.read(0, 4)
    source.verify()
    assert source.read(0, 4) == b"FILE"
    with open(copy, "ab") as handle:
        handle.write(b"x")
    with pytest.raises(SessionError, match="not the same"):
        source.verify()
    with pytest.raises(SessionError, match="no hash"):
        SourceBytes(copy, None).verify()
    stopped = _source(copy)
    stopped.stop()
    with pytest.raises(SessionError, match="stopped"):
        stopped.verify()
    copy.unlink()
    with pytest.raises(OSError):
        SourceBytes(copy, "0").verify()


@pytest.mark.parametrize("position, touches", [
    (0, False), (502, False), (503, True), (511, True), (512, False), (0x17130, False),
])
def test_ends_of_sectors(position, touches):
    """NTFS replaces the bytes 510 and 511 of each sector."""
    assert touches_sector_end(position) is touches


@pytest.mark.parametrize("number, time", [
    (128245125883750000, "2007-05-24 20:36:28.3750000 UTC"),
    (1125899906843067, "1604-07-27 02:59:50.6843067 UTC"),
    (0, "1601-01-01 00:00:00.0000000 UTC"),
    (-1, ""), (None, ""), (2**63 - 1, ""),
])
def test_numbers_as_times(number, time):
    """All seven digits are kept."""
    assert as_time(number) == time


def test_lines_look_like_those_of_a_hex_viewer(data):
    """Compared with the record as it was seen in HxD."""
    assert lines(data[0x170B0:0x170C4], 0x170B0) == [
        "00000170B0  BB 01 00 00 00 00 04 00  70 E6 79 34 43 9E C7 01  ........p.y4C...",
        "00000170C0  F4 BD 91 34                                       ...4",
    ]
    assert as_number(data[0x170B8:0x170C0]) == 128245125883750000
    assert as_number(b"1234567") is None


def test_it_does_not_use_the_parser():
    """So that the two can disagree."""
    tree = ast.parse(Path(source_bytes.__file__).read_text(encoding="utf-8"))
    own = [
        (node.module, [one.name for one in node.names]) for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.level
    ]
    assert own == [("session", ["SessionError"])]
