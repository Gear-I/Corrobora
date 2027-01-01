"""Unread files, failed rules and source hashes reach every output.

All files are synthetic: a generated ``$MFT`` that parses, and files of
invented bytes that don't.
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import sys
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from corrobora.correlation import cli
from corrobora.parsers.Base import ArtifactType
from corrobora.parsers import case_ingest, correlation_engine, evtx
from corrobora.parsers.analysis import run_analysis
from corrobora.parsers.case_ingest import discover_artifacts
from corrobora.parsers.evtx import EvtxFileError, RecordParseFailure
from corrobora.parsers.sample_mft import generate_sample_mft_bytes
from corrobora.parsers.source_files import (
    HASH_NOTES,
    INCOMPLETE_EXIT_CODE,
    PARTIAL_COPY_REASON,
    ReadStatus,
    RunCoverage,
    SourceFile,
    is_inside,
)
from corrobora.rules.html_report import findings_to_html
from corrobora.rules.selection import Selection
from corrobora.window.session import Session

_BAD = b"not an artifact"
_BAD_HASH = hashlib.sha256(_BAD).hexdigest()
_MFT_HASH = hashlib.sha256(generate_sample_mft_bytes()).hexdigest()


@pytest.fixture
def case(tmp_path: Path) -> Path:
    """A case with one readable file and three that can't be read."""
    folder = tmp_path / "case"
    folder.mkdir()
    (folder / "C_MFT").write_bytes(generate_sample_mft_bytes())
    for name in ("Security.evtx", "SYSTEM", "A.EXE-12345678.pf"):
        (folder / name).write_bytes(_BAD)
    return folder


def _exit_code(run, *args) -> int:
    try:
        return run(*args) or 0
    except SystemExit as exc:
        return exc.code


# --------------------------------------------------------------------------
# Rules: JSON, log, exit code
# --------------------------------------------------------------------------


def _analyze(case: Path, output: Path) -> tuple[int, dict]:
    args = [str(case), "--analyze", "--format", "json", "--relative-paths", "--output", str(output)]
    code = _exit_code(case_ingest._main, args)
    return code, json.loads(output.read_text(encoding="utf-8"))


def test_rules_json_lists_unread_files_with_hashes(case, tmp_path):
    code, document = _analyze(case, tmp_path / "out.json")

    assert code == INCOMPLETE_EXIT_CODE == 3
    files = {file["path"]: file for file in document["source_files"]}
    assert files["C_MFT"] == {
        "path": "C_MFT", "kind": "mft", "status": "read", "sha256": _MFT_HASH, "reason": None,
    }
    for name in ("Security.evtx", "SYSTEM", "A.EXE-12345678.pf"):
        assert files[name]["status"] == "failed"
        assert files[name]["sha256"] == _BAD_HASH
        assert files[name]["reason"]
    assert "not compared with any recorded hash" in document["hash_note"]
    assert str(tmp_path) not in json.dumps(document).replace("\\\\", "\\")


def test_a_fully_read_case_exits_0(tmp_path):
    folder = tmp_path / "case"
    folder.mkdir()
    (folder / "C_MFT").write_bytes(generate_sample_mft_bytes())

    code, document = _analyze(folder, tmp_path / "out.json")

    assert code == 0
    assert [file["status"] for file in document["source_files"]] == ["read"]
    assert not document["unread_paths"]


def test_a_zip_says_the_extracted_files_were_hashed(case, tmp_path):
    archive = tmp_path / "case.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.write(case / "C_MFT", "C_MFT")

    _code, document = _analyze(archive, tmp_path / "out.json")

    assert document["hash_note"] == HASH_NOTES["zip"]
    assert "The archive itself was not hashed" in document["hash_note"]
    assert document["source_files"][0]["sha256"] == _MFT_HASH


def test_rules_log_lists_unread_files_and_hashes(case, caplog):
    with caplog.at_level(logging.INFO):
        assert _exit_code(case_ingest._main, [str(case), "--analyze"]) == INCOMPLETE_EXIT_CODE

    assert f"C_MFT | read | SHA-256 {_MFT_HASH}" in caplog.text
    assert f"SYSTEM | failed | SHA-256 {_BAD_HASH}" in caplog.text


def test_a_failed_rule_makes_the_run_incomplete(tmp_path, monkeypatch):
    folder = tmp_path / "case"
    folder.mkdir()
    (folder / "C_MFT").write_bytes(generate_sample_mft_bytes())

    def fail(_self, _context):
        raise RuntimeError("boom")

    monkeypatch.setattr(correlation_engine.MftTimestompingRule, "evaluate", fail)

    code, document = _analyze(folder, tmp_path / "out.json")

    assert code == INCOMPLETE_EXIT_CODE
    assert [error["error"] for error in document["rule_errors"]] == ["boom"]


def test_records_that_could_not_be_read_are_carried_through(tmp_path, monkeypatch):
    class PartialParser:  # pylint: disable=too-few-public-methods
        """Opens, but can't read one record."""

        def __init__(self, _path):
            self.parse_failures = [RecordParseFailure(record_number=7, reason="bad chunk")]

        def parse(self):
            return []

    monkeypatch.setattr(correlation_engine, "EvtxParser", PartialParser)
    log = tmp_path / "Security.evtx"
    log.write_bytes(_BAD)

    [file] = correlation_engine.build_context(evtx_paths=[log]).source_files

    assert file.status is ReadStatus.INCOMPLETE
    assert file.reason.startswith("1 record(s) could not be read")
    assert "record 7: bad chunk" in file.reason


def test_an_unexpected_parser_error_does_not_stop_the_other_files(case, monkeypatch):
    def crash(_self):
        raise ValueError("unexpected")

    monkeypatch.setattr(correlation_engine.RegistryHiveParser, "parse", crash)

    context = correlation_engine.build_context(
        registry_paths=[case / "SYSTEM"], mft_paths=[case / "C_MFT"]
    )

    assert context.mft_entries
    assert [(f.status, f.reason) for f in context.source_files] == [
        (ReadStatus.FAILED, "unexpected"),
        (ReadStatus.READ, None),
    ]


# --------------------------------------------------------------------------
# Folders that can't be listed
# --------------------------------------------------------------------------


def test_a_folder_that_cannot_be_opened_is_listed(tmp_path, monkeypatch):
    locked = tmp_path / "locked"
    locked.mkdir()
    real_scandir = os.scandir

    def scandir(path):
        if Path(path) == locked:
            raise PermissionError(13, "Permission denied", str(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)

    assert discover_artifacts(tmp_path).unread == ((str(locked), "Permission denied"),)


def test_a_file_without_access_is_called_that(tmp_path, monkeypatch):
    log = tmp_path / "Security.evtx"
    log.write_bytes(_BAD)
    real_stat = Path.stat

    def stat(self, **kwargs):
        if self == log:
            raise PermissionError(13, "Permission denied", str(self))
        return real_stat(self, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    # What Python 3.14 returns when access is denied.
    monkeypatch.setattr(Path, "is_file", lambda self: False)

    assert discover_artifacts(tmp_path).unread == ((str(log), "Permission denied"),)


def test_a_partial_copy_that_parses_is_incomplete_everywhere(tmp_path, monkeypatch):
    folder = tmp_path / "staging"
    folder.mkdir()
    mft = folder / "$MFT"
    mft.write_bytes(generate_sample_mft_bytes()[:1024])  # Cut at a record boundary.
    artifacts = replace(
        discover_artifacts(folder), origin="disk_image", partial_copies=(str(mft),)
    )
    monkeypatch.setattr(
        "corrobora.parsers.case_ingest.load_case", lambda _path, **_options: artifacts
    )

    code, document = _analyze(folder, tmp_path / "out.json")

    assert code == INCOMPLETE_EXIT_CODE
    [file] = document["source_files"]
    assert file["status"] == "incomplete"
    assert "partial copy" in file["reason"]

    monkeypatch.setattr(
        "corrobora.window.session.load_case", lambda _path, **_options: artifacts
    )
    session = Session()
    session.load(folder)
    [file] = session.analyze(Selection()).coverage.source_files
    assert file.status is ReadStatus.INCOMPLETE


def test_corroborate_marks_a_partial_copy(tmp_path, monkeypatch):
    log = tmp_path / "Security.evtx"
    log.write_bytes(_BAD)
    monkeypatch.setattr(cli, "_extract_evtx_file", lambda _path, _incomplete: [])
    artifacts = replace(discover_artifacts(tmp_path), partial_copies=(str(log),))

    result = cli.collect_evidence(artifacts)

    assert not result.complete
    assert result.sources[ArtifactType.EVTX].incomplete == [(str(log), PARTIAL_COPY_REASON)]


def test_a_linked_folder_is_listed_and_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "Security.evtx").write_bytes(_BAD)
    folder = tmp_path / "case"
    folder.mkdir()
    link = folder / "Documents and Settings"
    if sys.platform == "win32":
        # A junction, which, unlike a symbolic link, needs no special rights.
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True
        )
    else:
        link.symlink_to(outside, target_is_directory=True)

    artifacts = discover_artifacts(folder)

    assert not artifacts.evtx_paths
    [(path, reason)] = artifacts.unread
    assert path == str(link)
    assert "not followed" in reason


# --------------------------------------------------------------------------
# corrobora-corroborate
# --------------------------------------------------------------------------


def test_corroborate_shows_hashes_and_exits_3(case, tmp_path):
    output = tmp_path / "out.txt"
    args = [str(case), "--window", "30", "--relative-paths", "--output", str(output)]

    assert cli._main(args) == INCOMPLETE_EXIT_CODE
    text = output.read_text(encoding="utf-8")
    assert "failed: SYSTEM" in text
    assert text.count(f"SHA-256: {_BAD_HASH}") == 3
    assert HASH_NOTES["folder"] in text

    assert cli._main([*args, "--format", "json", "--force"]) == INCOMPLETE_EXIT_CODE
    document = json.loads(output.read_text(encoding="utf-8"))
    hashes = {}
    for source in document["sources"]:
        hashes.update(source["sha256"])
    assert hashes == dict.fromkeys(("A.EXE-12345678.pf", "Security.evtx", "SYSTEM"), _BAD_HASH)
    assert document["hash_note"] == HASH_NOTES["folder"]


# --------------------------------------------------------------------------
# Event log HTML
# --------------------------------------------------------------------------


def test_batch_html_lists_logs_that_could_not_be_read(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "Broken.evtx").write_bytes(_BAD)
    report = tmp_path / "report.html"

    with pytest.raises(SystemExit) as exc:
        evtx._run_folder(logs, False, 1, report)

    assert exc.value.code == INCOMPLETE_EXIT_CODE
    document = report.read_text(encoding="utf-8")
    assert "Broken.evtx" in document
    assert _BAD_HASH in document
    assert "1 file(s) could not be read" in document


def test_parse_folder_still_returns_only_the_parsed_files(tmp_path):
    (tmp_path / "Broken.evtx").write_bytes(_BAD)
    source_files: list[SourceFile] = []

    assert not evtx.parse_folder(tmp_path, max_workers=1, source_files=source_files)
    assert [file.status for file in source_files] == [ReadStatus.FAILED]


def test_parse_folder_reports_a_folder_it_cannot_list(tmp_path, monkeypatch):
    def refuse(_self):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "iterdir", refuse)
    with pytest.raises(EvtxFileError, match="Could not list folder"):
        evtx.parse_folder(tmp_path)


# --------------------------------------------------------------------------
# Findings HTML
# --------------------------------------------------------------------------


def test_findings_html_lists_problems_and_hashes(case):
    outcome = run_analysis([], [str(case / "SYSTEM")], [], [str(case / "C_MFT")])
    document = findings_to_html(
        list(outcome.findings),
        coverage=RunCoverage(
            source_files=outcome.context.source_files,
            unread=(("locked", "Permission denied"),),
            rule_errors=(("some_rule", "<boom>"),),
            hash_note=HASH_NOTES["disk_image"],
            skipped=("2 Prefetch file(s)",),
        ),
    )

    assert f"Failed: {case / 'SYSTEM'}" in document
    assert _BAD_HASH in document
    assert _MFT_HASH in document
    assert "Not read: locked: Permission denied" in document
    assert "Rule failed: some_rule: &lt;boom&gt;" in document
    assert "Not examined, by choice: 2 Prefetch file(s)" in document
    assert "The image itself was not hashed" in document


def test_findings_html_without_coverage_does_not_look_complete():
    assert "does not say whether any file could not be read" in findings_to_html([])


def test_is_inside(tmp_path):
    folder = tmp_path / "case"
    folder.mkdir()
    assert is_inside(folder, folder / "new" / "sample_MFT")
    assert is_inside(folder, tmp_path / "other" / ".." / "case" / "x")
    assert not is_inside(folder, tmp_path / "case2" / "x")
