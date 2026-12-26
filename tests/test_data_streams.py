"""Tests for Prefetch data in alternate data streams of a case folder.

The Prefetch files are synthetic. Streams need Windows and NTFS, so most of
these tests only run there.
"""

# pylint: disable=missing-function-docstring,redefined-outer-name

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from corrobora.correlation import cli
from corrobora.parsers import case_ingest, data_streams
from corrobora.parsers.correlation_engine import load_prefetch_entries
from corrobora.parsers.prefetch import parse_folder

_ROOT = Path(__file__).resolve().parent.parent
_STREAM = "EVIL.EXE-12345678.pf"


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, _ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


build = _load_script("build_reference_case")


def _prefetch() -> bytes:
    return build.build_prefetch(
        executable="NOTES.TXT:EVIL.EXE",
        prefetch_hash=0x12345678,
        run_times=[build.T0],
        run_count=1,
        referenced_files=[build.VOLUME + r"\USERS\ANALYST\NOTES.TXT:EVIL.EXE"],
        volume_device_path=build.VOLUME,
        volume_serial=0x5A4B3C2D,
        volume_created=build.T0 - timedelta(days=30),
    )


@pytest.fixture
def folder(tmp_path):
    """A case folder where streams can be stored."""
    case = tmp_path / "case"
    case.mkdir()
    if sys.platform != "win32":
        pytest.skip("alternate data streams need Windows")
    probe = tmp_path / "probe.txt"
    try:
        Path(f"{probe}:stream").write_bytes(b"x")
    except OSError:
        pytest.skip("the temporary folder's file system has no alternate data streams")
    return case


def _add_stream(path: Path, name: str = _STREAM, data: bytes | None = None) -> str:
    stream = f"{path}:{name}"
    Path(stream).write_bytes(_prefetch() if data is None else data)
    return stream


def test_streams_on_files_and_folders_are_found(folder):
    (folder / "TEXT.TXT").write_text("text", encoding="utf-8")
    (folder / "sub").mkdir()
    expected = {
        _add_stream(folder / "EMPTY.TXT"),
        _add_stream(folder / "TEXT.TXT"),
        _add_stream(folder / "sub"),
        _add_stream(folder / "sub" / "A"),  # "A:..." must not become a drive.
        _add_stream(folder),
    }
    artifacts = case_ingest.discover_artifacts(folder)

    assert set(artifacts.prefetch_paths) == expected
    assert not artifacts.unread
    assert artifacts.unclassified_count == 3


@pytest.mark.parametrize("name", ["a", "."])
def test_a_relative_folder_with_a_one_letter_name_works(folder, monkeypatch, name):
    # "a:EVIL.EXE-12345678.pf" would be a file on drive A.
    target = folder / name
    target.mkdir(exist_ok=True)
    _add_stream(target)
    monkeypatch.chdir(folder)

    [stream] = data_streams.prefetch_streams(Path(name))
    assert stream.read_bytes() == _prefetch()
    assert len(load_prefetch_entries([name])) == 1


def test_other_streams_are_ignored(folder):
    _add_stream(folder / "NOTES.TXT", "Zone.Identifier", b"[ZoneTransfer]")
    assert case_ingest.discover_artifacts(folder).total_count == 0


def test_a_prefetch_folder_includes_its_streams(folder):
    stream = _add_stream(folder / "NOTES.TXT")

    records = parse_folder(folder)
    assert [str(path) for path in records] == [stream]
    record = records[Path(stream)]
    assert record.executable_name == "NOTES.TXT:EVIL.EXE"
    assert record.filename_hash_matches

    assert [str(entry.source_path) for entry in load_prefetch_entries([folder])] == [stream]


def test_a_report_shows_the_stream(folder, capsys):
    _add_stream(folder / "NOTES.TXT")
    assert cli._main([str(folder), "--window", "30", "--format", "json"]) == 0  # pylint: disable=protected-access

    document = json.dumps(json.loads(capsys.readouterr().out))
    assert f"NOTES.TXT:{_STREAM}" in document


def test_a_damaged_stream_is_reported(folder):
    stream = _add_stream(folder / "NOTES.TXT", data=b"not a Prefetch file")
    source_files: list = []

    assert not parse_folder(folder, source_files)
    assert [(file.path, file.status.value) for file in source_files] == [(stream, "failed")]


def test_a_file_whose_streams_cannot_be_listed_is_reported(tmp_path, monkeypatch):
    path = tmp_path / "NOTES.TXT"
    path.write_bytes(b"")

    def stream_names(checked: Path) -> list[str]:
        if checked == path:
            raise PermissionError(13, "Access is denied")
        return []

    monkeypatch.setattr(data_streams, "_stream_names", stream_names)
    reason = "its data streams could not be listed: Access is denied"

    assert case_ingest.discover_artifacts(tmp_path).unread == ((str(path), reason),)
    for read in (parse_folder, lambda folder, files: load_prefetch_entries([folder], files)):
        source_files: list = []
        read(tmp_path, source_files)
        assert [(file.path, file.reason) for file in source_files] == [(str(path), reason)]


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has streams")
def test_there_are_no_streams_on_other_systems(tmp_path):
    assert not data_streams.prefetch_streams(tmp_path)
