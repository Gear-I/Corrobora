"""Tests that user hives in a disk image reach the analysis.

A disk image is not needed: the two functions that read one are replaced
by a synthetic directory listing. The image libraries (the optional
``images`` extra) are replaced by empty modules, so unlike
``test_disk_image.py`` these tests also run where the extra is not
installed, such as in CI.
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

import corrobora.parsers
from corrobora.correlation.context import is_ntuser_hive
from corrobora.parsers.case_ingest import discover_artifacts

_MODULE = "corrobora.parsers.disk_image"
_USRCLASS_DIR = "AppData/Local/Microsoft/Windows"


@pytest.fixture
def disk_image(monkeypatch):
    """The disk image module, imported with stand-in image libraries."""
    saved_module = sys.modules.pop(_MODULE, None)
    saved_attribute = corrobora.parsers.__dict__.get("disk_image")
    for name in ("pyewf", "pytsk3", "pyvhdi", "pyvmdk"):
        monkeypatch.setitem(sys.modules, name, ModuleType(name))
    # The only library name used while the module is being imported.
    monkeypatch.setattr(sys.modules["pytsk3"], "Img_Info", object, raising=False)
    yield importlib.import_module(_MODULE)
    # Leave the import state as it was, so other tests see the real
    # libraries, or their absence.
    del sys.modules[_MODULE]
    del corrobora.parsers.disk_image
    if saved_module is not None:
        sys.modules[_MODULE] = saved_module
    if saved_attribute is not None:
        corrobora.parsers.disk_image = saved_attribute


def _extract(disk_image, monkeypatch, users: list[str], staging: Path) -> None:
    """Extract a synthetic volume that holds both hives for each user."""
    listing = {"/Users": [(user, True) for user in users]}
    for user in users:
        listing[f"/Users/{user}"] = [("NTUSER.DAT", False), ("notes.txt", False)]
        listing[f"/Users/{user}/{_USRCLASS_DIR}"] = [("UsrClass.dat", False)]

    def fake_extract(_fs_info, path, destination):
        if path.endswith("$MFT"):
            return False
        destination.write_text(path, encoding="utf-8")
        return True

    monkeypatch.setattr(disk_image, "_list_directory", lambda _fs, path: listing.get(path, []))
    monkeypatch.setattr(disk_image, "_extract_file", fake_extract)
    staging.mkdir()
    disk_image._extract_from_filesystem(None, staging)


def test_user_hives_are_recognized(disk_image, monkeypatch, tmp_path):
    # Regression test: hives were written as "<user>_NTUSER.DAT", which
    # classify_file does not know, so UserAssist was never examined.
    staging = tmp_path / "vol_0"
    _extract(disk_image, monkeypatch, ["alice", "bob"], staging)

    artifacts = discover_artifacts(staging)

    assert artifacts.unclassified_count == 0
    relative = {Path(p).relative_to(staging).as_posix() for p in artifacts.registry_paths}
    assert relative == {
        "Users/alice/NTUSER.DAT",
        "Users/alice/UsrClass.dat",
        "Users/bob/NTUSER.DAT",
        "Users/bob/UsrClass.dat",
    }
    hives = [p for p in artifacts.registry_paths if is_ntuser_hive(p)]
    assert len(hives) == 2


def test_each_hive_stays_with_its_user(disk_image, monkeypatch, tmp_path):
    staging = tmp_path / "vol_0"
    _extract(disk_image, monkeypatch, ["alice", "bob"], staging)
    for user in ("alice", "bob"):
        hive = staging / "Users" / user / "NTUSER.DAT"
        assert hive.read_text(encoding="utf-8") == f"/Users/{user}/NTUSER.DAT"


def test_profiles_with_the_same_local_name_do_not_overwrite(disk_image, monkeypatch, tmp_path):
    # NTFS allows both names; Windows file names can't end in a dot.
    staging = tmp_path / "vol_0"
    _extract(disk_image, monkeypatch, ["alice", "alice."], staging)
    sources = {p.read_text(encoding="utf-8") for p in staging.rglob("NTUSER.DAT")}
    assert sources == {"/Users/alice/NTUSER.DAT", "/Users/alice./NTUSER.DAT"}


@pytest.mark.parametrize(
    "name", ["CON", "nul", "Aux.old", "COM1", "lpt9.a.b", "CON .x", "COM\u00b9"]
)
def test_reserved_device_names_do_not_stop_the_extraction(disk_image, monkeypatch, tmp_path, name):
    # Windows can't create a folder with these names; NTFS can hold one.
    staging = tmp_path / "vol_0"
    _extract(disk_image, monkeypatch, [name, "alice"], staging)
    folders = {p.name for p in (staging / "Users").iterdir()}
    assert folders == {f"_{name}", "alice"}
    assert len(list(staging.rglob("NTUSER.DAT"))) == 2


@pytest.mark.parametrize("name", ["Connor", "console", "com10", "auxiliary"])
def test_ordinary_names_like_device_names_are_kept(disk_image, tmp_path, name):
    assert disk_image._create_profile_dir(tmp_path / "Users", name).name == name


@pytest.mark.parametrize("name", [r"..\..\outside", "../outside", "C:evil", "...", "a|b?"])
def test_profile_folder_stays_inside_the_staging_folder(disk_image, tmp_path, name):
    users = tmp_path / "Users"
    created = disk_image._create_profile_dir(users, name)
    assert created.is_dir()
    assert created.resolve().parent == users.resolve()


def test_a_short_read_is_reported_with_its_partial_copy(disk_image, monkeypatch, tmp_path):
    class FakeFile:  # pylint: disable=too-few-public-methods
        """An image file of 1024 bytes, of which 512 can be read."""

        info = SimpleNamespace(meta=SimpleNamespace(size=1024))

        def read_random(self, _offset, _size):
            return b"x" * 512

    fs_info = SimpleNamespace(open=lambda _path: FakeFile())
    monkeypatch.setattr(disk_image, "_list_directory", lambda _fs, _path: [])

    assert disk_image._extract_from_filesystem(fs_info, tmp_path) == [
        ("/$MFT", tmp_path / "$MFT")
    ]
    assert (tmp_path / "$MFT").stat().st_size == 512


@pytest.mark.parametrize("second_is_readable", [True, False])
def test_files_with_one_name_do_not_share_a_copy(
    disk_image, monkeypatch, tmp_path, second_is_readable
):
    log = f"{disk_image._EVTX_LOGS_DIR}/Security.evtx"
    other = f"{disk_image._CONFIG_DIR}/Security.evtx"
    listing = {
        disk_image._EVTX_LOGS_DIR: [("Security.evtx", False)],
        disk_image._CONFIG_DIR: [("Security.evtx", False)],
    }

    def fake_extract(_fs_info, path, destination):
        if path == other and not second_is_readable:
            return False
        destination.write_text(path, encoding="utf-8")
        return True

    monkeypatch.setattr(disk_image, "_list_directory", lambda _fs, path: listing.get(path, []))
    monkeypatch.setattr(disk_image, "_extract_file", fake_extract)

    unread = disk_image._extract_from_filesystem(None, tmp_path)

    assert (tmp_path / "Security.evtx").read_text(encoding="utf-8") == log
    assert unread == ([] if second_is_readable else [(other, None)])
    assert len(discover_artifacts(tmp_path).evtx_paths) == 1 + second_is_readable
