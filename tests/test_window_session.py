"""The connection between the coming Tkinter window and the analysis.

The tests need public files, checked by SHA-256, in the folder that
``CORROBORA_TEST_IMAGES`` names. Without them, they are skipped:

- ``Unknown_xw_MFT``: ``Windows/NTFSArtifacts/MFT/Unknown/xw/$MFT`` in
  https://github.com/AndrewRathbun/DFIRArtifactMuseum
- ``Setup.evtx``: ``Windows/System32/winevt/Logs/Setup.evtx`` in the 2018 Lone
  Wolf image, https://digitalcorpora.org/corpora/scenarios/2018-lone-wolf-scenario/
"""

# pylint: disable=missing-function-docstring,redefined-outer-name

from __future__ import annotations

import hashlib
import os
import shutil
import threading
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from corrobora.parsers.case_ingest import InvalidCasePathError
from corrobora.parsers.output_file import OutputFileError
from corrobora.rules.selection import Selection, select
from corrobora.window import session as session_module
from corrobora.window.session import (
    Session,
    SessionError,
    application_details,
    finding_details,
)

_MFT_SHA256 = "2811d925d87be7e90cdc7943432a32b8c22f141c4eeb13ca708e0a67f12cfe08"
_LOG_SHA256 = "e2a0008c49289d6c3ac0c64add6495a0845ceb04d1a38c8463427a264ff5c90d"


def _hashes(folder: Path) -> dict[str, str]:
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in folder.iterdir()
    }


def _copy_public_file(public_name: str, target: Path) -> None:
    source = os.environ.get("CORROBORA_TEST_IMAGES")
    public = Path(source or "", public_name)
    if not source or not public.is_file():
        pytest.skip(f"needs {public_name} in the folder CORROBORA_TEST_IMAGES")
    shutil.copyfile(public, target)


@pytest.fixture
def case(tmp_path):
    """A case folder with a copy of the public ``$MFT``, checked before and after."""
    folder = tmp_path / "case"
    folder.mkdir()
    _copy_public_file("Unknown_xw_MFT", folder / "$MFT")
    assert _hashes(folder) == {"$MFT": _MFT_SHA256}
    yield folder
    assert _hashes(folder)["$MFT"] == _MFT_SHA256


@pytest.fixture
def case_with_log(case):
    """The same with a public event log."""
    _copy_public_file("Setup.evtx", case / "Setup.evtx")
    assert _hashes(case) == {"$MFT": _MFT_SHA256, "Setup.evtx": _LOG_SHA256}
    yield case
    assert _hashes(case) == {"$MFT": _MFT_SHA256, "Setup.evtx": _LOG_SHA256}


@pytest.fixture
def session(tmp_path, monkeypatch):
    """A session whose extracted files go to a folder that is empty at the end."""
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(temp))
    opened = Session()
    yield opened
    opened.close()
    assert not list(temp.iterdir())


@pytest.fixture
def zipped(case, tmp_path) -> Path:
    return Path(shutil.make_archive(str(tmp_path / "zipped"), "zip", case))


def test_a_case_is_loaded_and_analyzed(session, case):
    loaded = session.load(case)
    results = session.analyze(Selection(), timedelta(seconds=300))

    assert (loaded.artifacts.total_count, loaded.folders) == (1, ())
    assert len(results.findings) == 32
    assert "MFT record #92" in finding_details(results.findings[0])
    assert not results.coverage.complete  # This public $MFT has damaged records.
    assert results.programs == ()
    [examined] = results.coverage.source_files
    assert (Path(examined.path).name, examined.sha256) == ("$MFT", _MFT_SHA256)


def test_program_execution_is_not_compared_without_a_time_window(session, case):
    session.load(case)

    results = session.analyze(Selection())

    assert results.programs is None
    assert results.time_window is None


def test_an_artifact_type_that_was_not_read_is_called_not_examined(session, case):
    session.load(case)

    results = session.analyze(select(artifact_types=["mft"]))

    details = application_details(results.applications[0])
    assert "Event Log: Not Examined" in details
    assert "MFT: Found" in details


def test_what_the_examiner_leaves_out_is_in_the_results(session, case_with_log):
    session.load(case_with_log)

    results = session.analyze(select(["evtx_record_number_gap"], ["evtx"]))

    assert "1 MFT file(s)" in results.coverage.skipped
    assert "mft_si_older_than_fn" in results.coverage.rules_not_run
    assert [Path(file.path).name for file in results.coverage.source_files] == ["Setup.evtx"]


def test_nothing_to_examine_is_an_error(session, case):
    with pytest.raises(SessionError, match="No case is loaded"):
        session.analyze(Selection())
    session.load(case)
    with pytest.raises(SessionError, match="no files of the selected"):
        session.analyze(select(artifact_types=["prefetch"]))


def test_a_failed_analysis_is_an_error(session, case, monkeypatch):
    def fail(**_kwargs):
        raise ValueError("no memory")

    monkeypatch.setattr("corrobora.parsers.analysis.build_context", fail)
    session.load(case)
    with pytest.raises(SessionError, match="The analysis failed: no memory"):
        session.analyze(Selection())


def test_extracted_files_are_deleted_with_the_next_case(session, case, zipped):
    first = session.load(zipped)
    assert first.folders[0].is_dir()

    session.load(case)

    assert not first.folders[0].exists()


def test_a_case_that_cannot_be_loaded_leaves_the_one_before(session, zipped, tmp_path):
    loaded = session.load(zipped)

    with pytest.raises(InvalidCasePathError):
        session.load(tmp_path / "missing")

    assert session.case is loaded
    assert len(session.analyze(Selection()).findings) == 32


def test_nothing_extracted_stays_if_loading_fails_late(session, zipped, monkeypatch):
    def fail(*_args):
        raise ValueError("no common folder")

    monkeypatch.setattr(session_module, "CasePathDisplay", fail)

    with pytest.raises(ValueError, match="no common folder"):
        session.load(zipped)

    assert session.case is None  # The fixture checks that no extracted file is left.


def test_closing_waits_for_the_analysis(session, zipped, monkeypatch):
    started, go_on = threading.Event(), threading.Event()
    real = session_module.run_analysis

    def slow(*args, **kwargs):
        started.set()
        assert go_on.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(session_module, "run_analysis", slow)
    session.load(zipped)
    results = []
    analysis = threading.Thread(target=lambda: results.append(session.analyze(Selection())))
    closing = threading.Thread(target=session.close)
    analysis.start()
    assert started.wait(30)
    closing.start()
    closing.join(0.2)
    assert closing.is_alive()

    go_on.set()
    analysis.join(60)
    closing.join(60)

    assert len(results[0].findings) == 32
    assert all(file.sha256 for file in results[0].coverage.source_files)


def test_a_report_is_saved_once_and_never_replaced(session, case, tmp_path):
    session.load(case)
    results = session.analyze(Selection())
    target = tmp_path / "new" / "report.html"

    session.save_report(results, target, {"Examiner": "A & B"})
    saved = target.read_bytes()
    with pytest.raises(SessionError, match="already exists"):
        session.save_report(results, target)

    assert target.read_bytes() == saved
    assert b"A &amp; B" in saved
    assert [path.name for path in target.parent.iterdir()] == ["report.html"]


def test_a_file_that_appears_while_saving_is_not_replaced(session, case, tmp_path, monkeypatch):
    session.load(case)
    results = session.analyze(Selection())
    target = tmp_path / "report.html"
    target.write_text("earlier", encoding="utf-8")
    monkeypatch.setattr(session, "output_problem", lambda *_args: None)

    with pytest.raises(OutputFileError):
        session.save_report(results, target)

    assert target.read_text(encoding="utf-8") == "earlier"


def test_a_report_is_never_saved_in_the_evidence(session, case, tmp_path):
    session.load(case)
    results = session.analyze(Selection())
    other = tmp_path / "other"
    other.mkdir()
    shutil.copyfile(case / "$MFT", other / "$MFT")
    session.load(other)

    for folder in (case, other):
        with pytest.raises(SessionError, match="must not write into the evidence"):
            session.save_report(results, folder / "report.html")
        assert not (folder / "report.html").exists()


def test_a_report_is_never_saved_in_a_case_that_is_being_loaded(
    session, case, tmp_path, monkeypatch
):
    session.load(case)
    results = session.analyze(Selection())
    other = tmp_path / "other"
    other.mkdir()
    shutil.copyfile(case / "$MFT", other / "$MFT")
    started, go_on = threading.Event(), threading.Event()
    real = session_module.load_case

    def slow(source):
        started.set()
        assert go_on.wait(30)
        return real(source)

    monkeypatch.setattr(session_module, "load_case", slow)
    loading = threading.Thread(target=session.load, args=(other,))
    loading.start()
    try:
        assert started.wait(30)
        with pytest.raises(SessionError, match="must not write into the evidence"):
            session.save_report(results, other / "report.html")
    finally:
        go_on.set()
        loading.join(60)

    assert _hashes(other) == {"$MFT": _MFT_SHA256}


def test_loading_waits_until_a_report_is_written(session, case, tmp_path, monkeypatch):
    session.load(case)
    results = session.analyze(Selection())
    other = tmp_path / "other"
    other.mkdir()
    shutil.copyfile(case / "$MFT", other / "$MFT")
    started, go_on = threading.Event(), threading.Event()
    real = session_module.open_output

    def slow(*args, **kwargs):
        started.set()
        assert go_on.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(session_module, "open_output", slow)
    target = tmp_path / "report.html"
    saving = threading.Thread(target=session.save_report, args=(results, target))
    loading = threading.Thread(target=session.load, args=(other,))
    saving.start()
    try:
        assert started.wait(30)
        loading.start()
        loading.join(0.2)
        assert session.case.source == case
    finally:
        go_on.set()
        saving.join(60)
        loading.join(60)

    assert target.is_file()
    assert session.case.source == other


def test_an_unreadable_zip_only_matters_with_the_mft(session, case_with_log):
    loaded = session.load(case_with_log)
    other = ("vol_0:/Windows/other", "could not be read from the image")
    damaged = ("vol_0:/a.zip", "could not be read as a ZIP file: File is not a zip file")
    session.case = replace(
        loaded, artifacts=replace(loaded.artifacts, unread=(damaged, other))
    )

    assert session.analyze(select(artifact_types=["evtx"])).coverage.unread == (other,)
    assert session.analyze(Selection()).coverage.unread == (damaged, other)
