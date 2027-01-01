"""The GUI doesn't save over evidence: reports, profiles and the sample ``$MFT``.

The tests need a public file, checked by SHA-256, in the folder that
``CORROBORA_TEST_IMAGES`` names. Without it, they are skipped:

- ``Unknown_xw_MFT``: ``Windows/NTFSArtifacts/MFT/Unknown/xw/$MFT`` in
  https://github.com/AndrewRathbun/DFIRArtifactMuseum
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from unittest import mock

import pytest

from corrobora.parsers import corrobora_gui
from corrobora.parsers.corrobora_gui import CorroboraMainWindow
from corrobora.parsers.source_files import HASH_NOTES, RunCoverage

_PUBLIC_MFT_SHA256 = "2811d925d87be7e90cdc7943432a32b8c22f141c4eeb13ca708e0a67f12cfe08"
_PARTS = ("Disk.E01", "Disk.E02", "Disk.E03")


@pytest.fixture
def split_image(tmp_path):
    """Files named like a split image. Their content is a public ``$MFT``.

    The check goes by names and folders, so this does not need a real image.
    """
    folder = os.environ.get("CORROBORA_TEST_IMAGES")
    source = Path(folder or "", "Unknown_xw_MFT")
    if not folder or not source.is_file():
        pytest.skip("needs Unknown_xw_MFT in the folder CORROBORA_TEST_IMAGES")
    content = source.read_bytes()
    assert hashlib.sha256(content).hexdigest() == _PUBLIC_MFT_SHA256
    folder = tmp_path / "evidence"
    folder.mkdir()
    for name in _PARTS:
        (folder / name).write_bytes(content)
    yield folder / "Disk.E01"
    assert {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in folder.iterdir()
    } == dict.fromkeys(_PARTS, _PUBLIC_MFT_SHA256)


@pytest.mark.parametrize("save", ["_export_html", "_save_profile", "_generate_sample_mft"])
@pytest.mark.parametrize("name", ["Disk.E01", "Disk.E02", "Disk.E03", "Disk.E04"])
def test_the_gui_never_writes_to_a_part_of_a_split_image(split_image, monkeypatch, save, name):
    messages = mock.Mock()
    monkeypatch.setattr(corrobora_gui, "QMessageBox", messages)
    target = str(split_image.with_name(name))
    monkeypatch.setattr(
        corrobora_gui.QFileDialog, "getSaveFileName", lambda *args, **kwargs: (target, "")
    )

    getattr(CorroboraMainWindow, save)(_saving_window(split_image))

    [refused] = messages.critical.call_args_list
    assert "must not write into the evidence" in refused[0][2]
    assert not messages.information.called


@pytest.mark.parametrize("save", ["_export_html", "_save_profile", "_generate_sample_mft"])
def test_the_gui_still_saves_outside_the_evidence(split_image, tmp_path, monkeypatch, save):
    messages = mock.Mock()
    monkeypatch.setattr(corrobora_gui, "QMessageBox", messages)
    target = tmp_path / "saved"
    monkeypatch.setattr(
        corrobora_gui.QFileDialog, "getSaveFileName", lambda *args, **kwargs: (str(target), "")
    )

    getattr(CorroboraMainWindow, save)(_saving_window(split_image))

    assert target.stat().st_size
    assert not messages.critical.called


@pytest.mark.parametrize("name", ["reports", "out.001"])
def test_a_report_folder_next_to_the_image_can_have_any_name(split_image, monkeypatch, name):
    monkeypatch.setattr(corrobora_gui, "QMessageBox", mock.Mock())
    folder = split_image.with_name(name)
    window = _saving_window(split_image)
    window._effective_output_dir.return_value = folder

    CorroboraMainWindow._auto_export(window, [])

    [report] = folder.iterdir()
    assert report.suffix == ".html" and report.stat().st_size
    report.unlink()
    folder.rmdir()  # The fixture checks that only the image is left.


@pytest.mark.parametrize("name", ["Disk.E02", "Disk.E02/reports"])
def test_a_part_of_the_image_is_no_report_folder(split_image, monkeypatch, name):
    messages = mock.Mock()
    monkeypatch.setattr(corrobora_gui, "QMessageBox", messages)
    window = _saving_window(split_image)
    window._effective_output_dir.return_value = split_image.parent / name

    CorroboraMainWindow._auto_export(window, [])

    messages.critical.assert_called_once()


def _saving_window(image: Path) -> mock.MagicMock:
    """A stand-in for the main window with a disk image open and a finished run."""
    window = mock.MagicMock(
        _case_path=str(image), _case_data={}, _last_findings=[], _last_coverage=None
    )
    window._last_coverage = RunCoverage((), (), (), HASH_NOTES["disk_image"])
    window._artifact_items, window._rule_items = {}, {}
    window._effective_output_dir.return_value = None
    window._refuse_evidence_target = lambda target: CorroboraMainWindow._refuse_evidence_target(
        window, target
    )
    return window
