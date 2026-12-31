"""Files extracted from a ZIP or disk image are deleted after use.

Deleting is tested with plain text that is not evidence. Complete runs use a
ZIP made from a public file, checked by SHA-256. They are skipped unless the
setting ``CORROBORA_TEST_IMAGES`` names a folder that holds it:
``Unknown_NIST_DFR-16_MFT``, from ``Windows/NTFSArtifacts/MFT/Unknown/NIST/DFR-16/$MFT``
in https://github.com/AndrewRathbun/DFIRArtifactMuseum
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import hashlib
import logging
import os
import tempfile
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest

from corrobora.correlation import api, cli
from corrobora.parsers import case_ingest, extracted_files
from corrobora.parsers.extracted_files import (
    extracted_files_removed,
    extraction_folder,
    remove_folders,
)

_NAME = "Unknown_NIST_DFR-16_MFT"
_SHA256 = "9d42474a778c6c5c817c8b0ec59607df637eff24917e6266602d78fbd97b95f6"


@pytest.fixture
def temp(tmp_path, monkeypatch) -> Path:
    """An empty folder used as the temporary folder."""
    folder = tmp_path / "temp folder"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    return folder


def _zip(path: Path, name: str = "notes.txt", content: bytes = b"not evidence") -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(name, content)
    return path


@pytest.fixture
def public_zip(tmp_path) -> Path:
    folder = os.environ.get("CORROBORA_TEST_IMAGES")
    source = Path(folder or "", _NAME)
    if not folder or not source.is_file():
        pytest.skip(f"needs {_NAME} in the folder CORROBORA_TEST_IMAGES")
    content = source.read_bytes()
    assert hashlib.sha256(content).hexdigest() == _SHA256
    return _zip(tmp_path / "case.zip", _NAME, content)


def _run(main, *args) -> int:
    try:
        return main([str(arg) for arg in args]) or 0
    except SystemExit as stop:
        return int(stop.code or 0)


# --------------------------------------------------------------------------
# The folders
# --------------------------------------------------------------------------


@pytest.mark.parametrize("error", [ValueError, KeyboardInterrupt, SystemExit])
def test_files_are_deleted_after_an_error(temp, error):
    with pytest.raises(error), extracted_files_removed():
        case_ingest.load_case(_zip(temp.parent / "case.zip"))
        assert list(temp.rglob("notes.txt"))
        raise error
    assert not list(temp.iterdir())


@pytest.mark.parametrize("error", [ValueError, KeyboardInterrupt])
def test_a_failed_extraction_leaves_nothing(temp, error):
    with pytest.raises(error), extraction_folder("corrobora_case_") as folder:
        (folder / "part").write_bytes(b"x")
        raise error
    assert not list(temp.iterdir())


def test_a_zip_that_is_refused_leaves_nothing(temp):
    archive = _zip(temp.parent / "case.zip", "../outside.txt")
    with pytest.raises(case_ingest.InvalidCasePathError):
        case_ingest.load_case(archive)
    assert not list(temp.iterdir())


def test_only_own_folders_are_deleted(temp):
    other = temp / "corrobora_case_other"
    other.mkdir()
    (other / "notes.txt").write_bytes(b"of another run")
    archive = _zip(temp.parent / "case.zip")

    with extracted_files_removed():
        case_ingest.load_case(archive)
    with extracted_files_removed():
        case_ingest.load_case(temp.parent)  # A folder is read in place.

    assert [path.name for path in temp.iterdir()] == ["corrobora_case_other"]
    assert (other / "notes.txt").read_bytes() == b"of another run"
    assert archive.is_file()


def test_without_a_caller_that_cleans_up_the_files_stay(temp):
    case_ingest.load_case(_zip(temp.parent / "case.zip"))
    assert list(temp.rglob("notes.txt"))


def test_a_link_in_the_folder_is_not_followed(temp):
    outside = temp.parent / "outside"
    outside.mkdir()
    (outside / "notes.txt").write_bytes(b"x")
    with extraction_folder("corrobora_case_") as folder:
        try:
            (folder / "link").symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            pytest.skip(f"this account can't create symbolic links: {exc}")
    remove_folders([folder])
    assert not folder.exists()
    assert (outside / "notes.txt").exists()


def test_what_can_not_be_deleted_is_reported(temp, monkeypatch, caplog):
    monkeypatch.setattr(extracted_files, "_PAUSE_SECONDS", 0)
    monkeypatch.setattr(extracted_files.shutil, "rmtree", lambda *_args, **_kwargs: None)
    with extracted_files_removed():
        case_ingest.load_case(_zip(temp.parent / "case.zip"))
    (folder,) = temp.iterdir()
    assert "could not be deleted" in caplog.text
    assert str(folder) in caplog.text


@pytest.mark.skipif(os.name != "nt", reason="elsewhere, open files can be deleted")
@pytest.mark.usefixtures("temp")
def test_a_file_in_use_doesnt_keep_the_others(monkeypatch, caplog):
    monkeypatch.setattr(extracted_files, "_PAUSE_SECONDS", 0)
    with extraction_folder("corrobora_case_") as folder:
        for name in ("a", "b", "c"):
            (folder / name).write_bytes(b"x")
    with open(folder / "b", "rb"):
        remove_folders([folder])
        assert [path.name for path in folder.iterdir()] == ["b"]
    assert "could not be deleted" in caplog.text


# --------------------------------------------------------------------------
# The commands and functions, with a public file
# --------------------------------------------------------------------------

_CASE = (case_ingest._main, ())
_TEXT = (case_ingest._main, ("--analyze",))
_JSON = (case_ingest._main, ("--analyze", "--format", "json"))
_CORROBORATE = (cli._main, ("--window", "30"))


@pytest.mark.parametrize("logged", [False, True], ids=["plain", "log"])
@pytest.mark.parametrize(
    ("main", "options"),
    [_CASE, _TEXT, _JSON, _CORROBORATE],
    ids=["list", "text", "json", "corroborate"],
)
def test_a_command_deletes_what_it_extracted(public_zip, temp, main, options, logged):
    before = public_zip.read_bytes()
    log = temp.parent / "log.txt"
    more = ("--log-file", log) if logged else ()

    assert _run(main, public_zip, *options, *more) == 0

    assert not list(temp.iterdir())
    assert public_zip.read_bytes() == before
    if logged:
        assert "Deleted the extracted files in" in log.read_text(encoding="utf-8")


@pytest.mark.parametrize("times", [1, 2])
def test_ctrl_c_during_the_deletion(public_zip, temp, monkeypatch, caplog, times):
    """The deletion is finished first. Only a second Ctrl+C stops it."""
    delete, calls = extracted_files.shutil.rmtree, []

    def interrupted(folder, **options):
        calls.append(folder)
        if len(calls) <= times:
            raise KeyboardInterrupt
        delete(folder, **options)

    monkeypatch.setattr(extracted_files.shutil, "rmtree", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _run(case_ingest._main, public_zip, "--analyze", "--format", "json",
             "--output", temp.parent / "result.json")
    left = list(temp.iterdir())
    assert len(left) == times - 1
    assert ("still holds copies of evidence" in caplog.text) == bool(left)


@pytest.mark.usefixtures("temp")
def test_a_second_ctrl_c_during_the_first_message(monkeypatch):
    """What stays is still named."""
    def interrupted(*_args, **_options):
        raise KeyboardInterrupt

    messages = []

    def warning(message, *args):
        messages.append(message % args)
        if len(messages) == 1:
            raise KeyboardInterrupt

    with extraction_folder("corrobora_case_") as folder:
        pass
    monkeypatch.setattr(extracted_files.shutil, "rmtree", interrupted)
    monkeypatch.setattr(extracted_files.logger, "warning", warning)
    with pytest.raises(KeyboardInterrupt):
        remove_folders([folder])
    assert len(messages) == 2 and str(folder) in messages[1]


def test_a_command_that_is_interrupted_deletes_them_too(public_zip, temp, monkeypatch):
    def interrupt(*_args, **_kwargs):
        assert list(temp.rglob(_NAME))
        raise KeyboardInterrupt

    monkeypatch.setattr("corrobora.parsers.correlation_engine.build_context", interrupt)
    with pytest.raises(KeyboardInterrupt):
        case_ingest._main([str(public_zip), "--analyze"])
    assert not list(temp.iterdir())


def test_the_python_functions_delete_them(public_zip, temp):
    document = api.analyze_case(public_zip)
    assert document["source_files"][0]["sha256"] == _SHA256
    assert not list(temp.iterdir())

    api.corroborate_case(public_zip, timedelta(seconds=30))
    assert not list(temp.iterdir())


# --------------------------------------------------------------------------
# The window
# --------------------------------------------------------------------------


@pytest.fixture
def window(temp, monkeypatch):  # pylint: disable=unused-argument
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    corrobora_gui = pytest.importorskip("corrobora.parsers.corrobora_gui")
    for name in ("warning", "critical"):
        monkeypatch.setattr(corrobora_gui.QMessageBox, name, lambda *_args: None)
    root = logging.getLogger()
    level, handlers = root.level, list(root.handlers)
    app = corrobora_gui.QApplication.instance() or corrobora_gui.QApplication([])
    shown = corrobora_gui.CorroboraMainWindow()
    yield shown
    root.setLevel(level)
    root.handlers[:] = handlers
    shown.close()
    app.processEvents()


def _extracted(temp: Path) -> set[str]:
    return {path.name for path in temp.rglob("*.txt")}


def test_the_window_deletes_them_with_the_next_case_and_on_closing(window, temp):
    window._scan_evidence(str(_zip(temp.parent / "1.zip", "first.txt")))
    assert _extracted(temp) == {"first.txt"}

    window._scan_evidence(str(temp.parent / "missing.zip"))
    assert _extracted(temp) == {"first.txt"}  # The first case is still loaded.

    window._scan_evidence(str(_zip(temp.parent / "2.zip", "second.txt")))
    assert _extracted(temp) == {"second.txt"}

    window.remove_extracted_files()
    assert not list(temp.iterdir())


def test_the_window_waits_for_a_running_analysis(window, temp):
    window._scan_evidence(str(_zip(temp.parent / "1.zip", "first.txt")))
    window._analysis_running = True
    window._scan_evidence(str(_zip(temp.parent / "2.zip", "second.txt")))
    assert _extracted(temp) == {"first.txt", "second.txt"}

    window._handle_analysis_result(_failed_outcome())
    assert _extracted(temp) == {"second.txt"}


def test_closing_waits_for_a_running_analysis(window, temp):
    window._scan_evidence(str(_zip(temp.parent / "1.zip", "first.txt")))
    window.show()
    window._analysis_running = True

    window.close()
    assert window.isVisible()
    assert "close again" in window.windowTitle()

    window._handle_analysis_result(_failed_outcome())
    assert not window.isVisible()


@pytest.mark.parametrize("extracted", [True, False])
def test_closing_does_not_always_wait(window, temp, extracted):
    window._scan_evidence(str(_zip(temp.parent / "1.zip") if extracted else temp.parent))
    window.show()
    window._analysis_running = True

    if extracted:
        window.close()  # The second time, it closes at once.
    window.close()
    assert not window.isVisible()


def _failed_outcome():
    # pylint: disable-next=import-outside-toplevel
    from corrobora.parsers.corrobora_gui import run_analysis

    return run_analysis([], [], [], ["does not exist"], rules=[])
