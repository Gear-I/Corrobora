"""What the parser commands report, and where commands refuse to write.

``corrobora-prefetch``, ``corrobora-registry`` and ``corrobora-mft`` show
each file's hash and what could not be read, and exit with 3 if anything
could not. The commands with ``--output`` or ``--html`` refuse a target
inside the evidence (``corrobora-ez-run`` is not covered).

All files are synthetic: from the reference case builder and the sample
``$MFT`` generator, or invented bytes that don't parse.
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import hashlib
import importlib.util
import logging
import sys
import zipfile
from pathlib import Path

import pytest

from corrobora.correlation import cli
from corrobora.parsers import case_ingest, evtx, mft, prefetch, registry
from corrobora.parsers.corrobora_gui import generate_sample_mft_bytes
from corrobora.parsers.source_files import HASH_NOTES, ReadStatus, SourceFile

_BAD = b"not an artifact"


def _load_builder():
    path = Path(__file__).resolve().parent.parent / "scripts" / "build_reference_case.py"
    spec = importlib.util.spec_from_file_location("reference_case_files", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_FILES = _load_builder().case_files()
_PF_NAME, _PF_BYTES = next((n, d) for n, d in _FILES.items() if n.endswith(".pf"))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def run(caplog):
    """Run a command; return its exit code and what it logged."""
    caplog.set_level(logging.INFO)

    def run_command(main, *args) -> tuple[int, str]:
        caplog.clear()
        try:
            code = main([str(arg) for arg in args]) or 0
        except SystemExit as exc:
            code = exc.code
        return code, caplog.text

    return run_command


# --------------------------------------------------------------------------
# Single files
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("main", "name", "data"),
    [
        (prefetch._main, _PF_NAME, _PF_BYTES),
        (registry._main, "SYSTEM", _FILES["SYSTEM"]),
        (mft._main, "C_MFT", generate_sample_mft_bytes()),
    ],
)
def test_a_fully_read_file_exits_0_and_shows_its_hash(run, tmp_path, main, name, data):
    path = tmp_path / name
    path.write_bytes(data)

    code, log = run(main, path)

    assert code == 0
    assert f"Source file: {path} | read | SHA-256 {_sha256(data)}" in log
    assert HASH_NOTES["files"] in log


@pytest.mark.parametrize(
    ("main", "name"),
    [(prefetch._main, "A.EXE-12345678.pf"), (registry._main, "SYSTEM")],
)
def test_a_file_that_cannot_be_opened_exits_1_and_shows_its_hash(run, tmp_path, main, name):
    path = tmp_path / name
    path.write_bytes(_BAD)

    code, log = run(main, path)

    assert code == 1
    assert f"Source file: {path} | failed | SHA-256 {_sha256(_BAD)}" in log
    assert f"Failed: {path}: " in log


def test_an_mft_that_is_missing_exits_1(run, tmp_path):
    code, log = run(mft._main, tmp_path / "C_MFT")

    assert code == 1
    assert "failed | SHA-256 not available" in log


def test_a_prefetch_file_read_in_part_exits_3(run, tmp_path, monkeypatch):
    path = tmp_path / _PF_NAME
    path.write_bytes(_PF_BYTES)
    extract = prefetch.PrefetchExtractor.extract

    def extract_without_volumes(self, scca_file, source_path):
        record, _failures = extract(self, scca_file, source_path)
        return record, [prefetch.ParseFailure("volumes", "bad offset")]

    monkeypatch.setattr(prefetch.PrefetchExtractor, "extract", extract_without_volumes)

    code, log = run(prefetch._main, path)

    assert code == 3
    assert f"Source file: {path} | incomplete | SHA-256 {_sha256(_PF_BYTES)}" in log
    assert "1 part(s) could not be read" in log
    assert "volumes: bad offset" in log


def test_a_hive_read_in_part_exits_3(run, tmp_path, monkeypatch):
    path = tmp_path / "SYSTEM"
    path.write_bytes(_FILES["SYSTEM"])
    extract_key = registry.RegistryHiveParser._extract_key

    def extract_most_keys(self, raw_key, key_path):
        if key_path.endswith("Select"):
            raise registry.KeyExtractionError("damaged key")
        return extract_key(self, raw_key, key_path)

    monkeypatch.setattr(registry.RegistryHiveParser, "_extract_key", extract_most_keys)

    code, log = run(registry._main, path)

    assert code == 3
    assert f"Source file: {path} | incomplete | SHA-256 {_sha256(_FILES['SYSTEM'])}" in log
    assert "1 key(s) or value(s) could not be read" in log
    assert "damaged key" in log


def test_an_mft_with_a_damaged_record_exits_3(run, tmp_path):
    data = b"BAAD" + generate_sample_mft_bytes()[4:]
    path = tmp_path / "C_MFT"
    path.write_bytes(data)

    code, log = run(mft._main, path)

    assert code == 3
    assert f"Source file: {path} | incomplete | SHA-256 {_sha256(data)}" in log
    assert "1 record(s) could not be read" in log
    assert "first: record 0: " in log


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (_BAD, 3),
        (generate_sample_mft_bytes()[:-100] + b"x", 3),
        (generate_sample_mft_bytes() + bytes(100), 0),
    ],
)
def test_an_mft_that_ends_inside_a_record_is_not_called_read(run, tmp_path, data, code):
    path = tmp_path / "C_MFT"
    path.write_bytes(data)

    actual, log = run(mft._main, path)

    assert actual == code
    assert ("the file ends after" in log) == (code == 3)


# --------------------------------------------------------------------------
# Prefetch folders
# --------------------------------------------------------------------------


def test_a_prefetch_folder_lists_the_files_it_could_not_read(run, tmp_path):
    (tmp_path / _PF_NAME).write_bytes(_PF_BYTES)
    bad = tmp_path / "BAD.EXE-12345678.PF"  # Upper case, so found on Linux too.
    bad.write_bytes(_BAD)

    code, log = run(prefetch._main, tmp_path)

    assert code == 3
    assert f"{_PF_NAME} | read | SHA-256 {_sha256(_PF_BYTES)}" in log
    assert f"{bad} | failed | SHA-256 {_sha256(_BAD)}" in log
    assert f"Failed: {bad}: " in log


def test_a_prefetch_folder_where_every_file_failed_exits_3(run, tmp_path):
    (tmp_path / "BAD.EXE-12345678.pf").write_bytes(_BAD)
    assert run(prefetch._main, tmp_path)[0] == 3


def test_a_folder_without_prefetch_files_exits_0(run, tmp_path):
    code, log = run(prefetch._main, tmp_path)
    assert code == 0
    assert "No .pf files found" in log


def test_a_subfolder_named_like_a_prefetch_file_is_not_an_unread_file(run, tmp_path):
    (tmp_path / _PF_NAME).write_bytes(_PF_BYTES)
    (tmp_path / "backup.pf").mkdir()

    code, log = run(prefetch._main, tmp_path)

    assert code == 0
    assert "backup.pf" not in log


def test_a_prefetch_folder_that_cannot_be_listed_exits_1(run, tmp_path, monkeypatch):
    def refuse(_self):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "iterdir", refuse)

    code, log = run(prefetch._main, tmp_path)

    assert code == 1
    assert "Could not list folder" in log


def test_prefetch_parse_folder_still_returns_only_the_parsed_files(tmp_path, monkeypatch):
    good = tmp_path / _PF_NAME
    good.write_bytes(_PF_BYTES)
    crash = tmp_path / "CRASH.EXE-12345678.pf"
    crash.write_bytes(_PF_BYTES)
    parse = prefetch.PrefetchParser.parse

    def parse_or_crash(self):
        if self.file_path == crash:
            raise ValueError("unexpected")
        return parse(self)

    monkeypatch.setattr(prefetch.PrefetchParser, "parse", parse_or_crash)
    source_files: list[SourceFile] = []

    assert list(prefetch.parse_folder(tmp_path)) == [good]
    assert list(prefetch.parse_folder(tmp_path, source_files)) == [good]
    outcomes = {file.path: (file.status, file.reason) for file in source_files}
    assert outcomes == {
        str(good): (ReadStatus.READ, None),
        str(crash): (ReadStatus.FAILED, "unexpected"),
    }


# --------------------------------------------------------------------------
# No output into the evidence
# --------------------------------------------------------------------------


@pytest.fixture
def evidence(tmp_path, monkeypatch):
    """A case folder, zip, image and log; processing any of them fails the test."""
    folder = tmp_path / "case"
    folder.mkdir()
    log = folder / "Security.evtx"
    log.write_bytes(_BAD)
    with zipfile.ZipFile(tmp_path / "case.zip", "w") as archive:
        archive.write(log, "Security.evtx")
    (tmp_path / "case.E01").write_bytes(_BAD)
    (tmp_path / "hindsight.jsonl").write_bytes(b"")

    def unexpected(*_args, **_kwargs):
        pytest.fail("the evidence was processed")

    for module, name in (
        (case_ingest, "_write_json"),
        (cli, "load_case_evidence"),
        (evtx, "_run_folder"),
        (evtx, "_run_single_file"),
    ):
        monkeypatch.setattr(module, name, unexpected)
    return tmp_path


def _contents(folder: Path) -> dict[Path, bytes]:
    return {path: path.read_bytes() for path in folder.rglob("*") if path.is_file()}


_CASE_JSON = ("--analyze", "--format", "json", "--output")


@pytest.mark.parametrize(
    ("main", "source", "options", "target"),
    [
        (case_ingest._main, "case", _CASE_JSON, "case/out.json"),
        (case_ingest._main, "case", _CASE_JSON, "case/new/out.json"),
        (case_ingest._main, "case", _CASE_JSON, "other/../case/Security.evtx"),
        (case_ingest._main, "case.zip", _CASE_JSON, "case.zip"),
        (case_ingest._main, "case.E01", _CASE_JSON, "case.E01"),
        (cli._main, "case", ("--window", "30", "--output"), "case/out.txt"),
        (cli._main, "case.zip", ("--window", "30", "--output"), "case.zip"),
        (evtx._main, "case", ("--html",), "case/report.html"),
        (evtx._main, "case/Security.evtx", ("--html",), "case/Security.evtx"),
    ],
)
def test_output_into_the_evidence_is_refused(run, evidence, capsys, main, source, options, target):
    # pylint: disable=too-many-arguments,too-many-positional-arguments
    before = _contents(evidence)

    code, _log = run(main, evidence / source, *options, evidence / target)

    assert code == 2
    assert f"{options[-1]} must not write into the evidence" in capsys.readouterr().err
    assert _contents(evidence) == before
    assert not (evidence / "case" / "new").exists()


def test_output_over_a_hindsight_file_is_refused(run, evidence, capsys):
    other = evidence / "other.jsonl"
    other.write_bytes(b"")
    args = [evidence / "case", "--window", "30", "--hindsight", other]
    args += ["--hindsight", evidence / "hindsight.jsonl", "--output", evidence / "hindsight.jsonl"]

    code, _log = run(cli._main, *args)

    assert code == 2
    assert "hindsight.jsonl" in capsys.readouterr().err


def test_output_next_to_a_single_evidence_file_is_allowed(run, evidence, monkeypatch):
    calls = []
    monkeypatch.setattr(case_ingest, "_write_json", lambda *args, **_kwargs: calls.append(args))
    monkeypatch.setattr(evtx, "_run_single_file", lambda *args: calls.append(args))

    code, _log = run(case_ingest._main, evidence / "case.zip", *_CASE_JSON, evidence / "out.json")
    assert code == 0
    log = evidence / "case" / "Security.evtx"
    code, _log = run(evtx._main, log, "--html", evidence / "case" / "report.html")
    assert code == 0
    assert len(calls) == 2
