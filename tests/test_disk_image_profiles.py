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


# --------------------------------------------------------------------------
# Folders that are missing, or can't be opened
# --------------------------------------------------------------------------


class _FakeVolume:  # pylint: disable=too-few-public-methods
    """Stands in for ``pytsk3.FS_Info``.

    As measured with pytsk3 20261210 on a synthetic NTFS image: opening a
    missing folder and one with a damaged record raise the same type of
    error, a damaged folder is still in its parent's listing, and a deleted
    one is listed there without the "allocated" flag.
    """

    def __init__(self, folders: dict[str, list[tuple[str, str]]], damaged: set[str]) -> None:
        self._folders = folders
        self._damaged = damaged

    def open_dir(self, path: str):
        entries = self._folders.get(path.lower())
        if entries is None or path.lower() in self._damaged:
            raise OSError("Unable to open directory")
        return [
            SimpleNamespace(
                info=SimpleNamespace(
                    name=SimpleNamespace(
                        name=name.encode("utf-8"),
                        type="file" if kind == "file" else "dir",
                        flags=2 if kind == "deleted" else 1,
                    )
                )
            )
            for name, kind in [(".", "dir"), ("..", "dir"), *entries]
        ]

    def open(self, _path: str) -> list:
        """A file or folder without attributes, so without data streams."""
        return []


_FOLDERS = {
    "/": [("WINDOWS", "dir"), ("Users", "dir")],
    "/windows": [("System32", "dir"), ("Prefetch", "dir")],
    "/windows/prefetch": [("A.EXE-12345678.pf", "file")],
    "/windows/system32": [("config", "dir"), ("winevt", "dir")],
    "/windows/system32/config": [("SYSTEM", "file")],
    "/windows/system32/winevt": [("Logs", "dir")],
    "/windows/system32/winevt/logs": [("Security.evtx", "file")],
    "/users": [("alice", "dir")],
    "/users/alice": [("NTUSER.DAT", "file")],
}


@pytest.fixture
def unread_folders(disk_image, monkeypatch, tmp_path):
    """Extract a stand-in volume; return the folders reported as unread."""
    tsk = sys.modules["pytsk3"]
    monkeypatch.setattr(tsk, "TSK_FS_NAME_TYPE_DIR", "dir", raising=False)
    monkeypatch.setattr(tsk, "TSK_FS_NAME_FLAG_ALLOC", 1, raising=False)

    def fake_extract(_fs_info, path, destination):
        destination.write_text(path, encoding="utf-8")
        return True

    def extract(folders=None, damaged=()) -> list[tuple[str, str]]:
        volume = _FakeVolume(folders or _FOLDERS, set(damaged))
        monkeypatch.setattr(disk_image, "_extract_file", fake_extract)
        monkeypatch.setattr(disk_image, "_open_image", lambda _path: None)
        monkeypatch.setattr(disk_image, "_find_ntfs_filesystems", lambda _image: [volume])
        monkeypatch.setattr(disk_image.tempfile, "mkdtemp", lambda prefix: str(tmp_path / prefix))
        image = tmp_path / "case.dd"
        image.write_bytes(b"")
        return list(disk_image.load_disk_image(image).unread)

    return extract


@pytest.mark.parametrize(
    ("damaged", "reported"),
    [
        ({"/windows/prefetch"}, "/Windows/Prefetch"),
        ({"/users/alice"}, "/Users/alice"),
        ({"/users"}, "/Users"),
        # Three of the folders examined are below this one: reported once.
        ({"/windows", "/windows/prefetch"}, "/Windows"),
        ({"/"}, "/"),
    ],
)
def test_a_folder_that_exists_but_cannot_be_opened_is_reported(unread_folders, damaged, reported):
    [(path, reason)] = unread_folders(damaged=damaged)
    assert path == f"vol_0:{reported}"
    assert "could not be opened" in reason


def test_missing_folders_are_not_reported(unread_folders):
    # alice has no AppData folder either.
    assert not unread_folders()
    assert not unread_folders({"/": []})


@pytest.mark.parametrize("kind", ["deleted", "file"])
def test_a_deleted_folder_or_a_file_of_that_name_is_not_reported(unread_folders, kind):
    folders = {"/": [("Windows", "dir")], "/windows": [("Prefetch", kind)]}
    assert not unread_folders(folders)


# --------------------------------------------------------------------------
# Prefetch data in alternate data streams
# --------------------------------------------------------------------------


class _FakeEntry:
    """Stands in for a ``pytsk3.File``: iterating it gives its attributes."""

    def __init__(self, streams: dict[str | None, bytes], readable: int | None = None) -> None:
        self._contents = list(streams.values())
        self._names = list(streams)
        self._readable = readable

    def __iter__(self):
        for number, name in enumerate(self._names):
            yield SimpleNamespace(
                info=SimpleNamespace(
                    type="data",
                    id=number,
                    name=None if name is None else name.encode("utf-8"),
                    size=len(self._contents[number]),
                )
            )

    def read_random(self, _offset, size, _type, number):
        if self._readable is None:
            return self._contents[number][:size]
        if self._readable == 0:
            raise OSError("read error")
        return self._contents[number][: self._readable]


@pytest.fixture
def extract_entry(disk_image, monkeypatch, tmp_path):
    """Extract a volume with one entry in its Prefetch folder."""
    monkeypatch.setattr(
        sys.modules["pytsk3"], "TSK_FS_ATTR_TYPE_NTFS_DATA", "data", raising=False
    )
    staging = tmp_path / "staging" / "vol_0"
    staging.mkdir(parents=True)

    def extract(name: str, entry, is_folder: bool = False, readable: bool = True):
        folder = disk_image._PREFETCH_DIR
        monkeypatch.setattr(
            disk_image,
            "_list_directory",
            lambda _fs, path: [(name, is_folder)] if path == folder else [],
        )
        monkeypatch.setattr(
            disk_image,
            "_extract_file",
            lambda _fs, path, _to: readable or path != f"{folder}/{name}",
        )

        def open_entry(path):
            assert path == f"{folder}/{name}"
            if entry is None:
                raise OSError("Unable to open file")
            return entry

        unread = disk_image._extract_from_filesystem(SimpleNamespace(open=open_entry), staging)
        files = {p.name: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        return unread, files

    return extract


@pytest.mark.parametrize(
    ("main", "is_folder"), [({None: b""}, False), ({None: b"text"}, False), ({}, True)]
)
def test_a_prefetch_stream_is_extracted(extract_entry, caplog, main, is_folder):
    entry = _FakeEntry({**main, "EVIL.EXE-12345678.pf": b"prefetch"})
    unread, files = extract_entry("NOTES.TXT", entry, is_folder)

    assert not unread
    assert files == {"NOTES.TXT_EVIL.EXE-12345678.pf": b"prefetch"}
    assert "/Windows/Prefetch/NOTES.TXT:EVIL.EXE-12345678.pf" in caplog.text


def test_other_streams_are_not_extracted(extract_entry):
    entry = _FakeEntry({None: b"", "Zone.Identifier": b"[ZoneTransfer]"})
    assert extract_entry("NOTES.TXT", entry) == ([], {})


@pytest.mark.parametrize(
    ("name", "stream", "local_name"),
    [
        ("NOTES.TXT", r"..\..\OUT.EXE-12345678.pf", "NOTES.TXT_.._.._OUT.EXE-12345678.pf"),
        ("LPT1.TXT", "EVIL.EXE-12345678.pf", "_LPT1.TXT_EVIL.EXE-12345678.pf"),
    ],
)
def test_a_stream_gets_a_safe_local_name(extract_entry, tmp_path, name, stream, local_name):
    extract_entry(name, _FakeEntry({stream: b"prefetch"}))
    assert (tmp_path / "staging" / "vol_0" / local_name).read_bytes() == b"prefetch"


def test_a_stream_that_cannot_be_read_is_reported(extract_entry):
    path = "/Windows/Prefetch/NOTES.TXT:EVIL.EXE-12345678.pf"
    entry = _FakeEntry({"EVIL.EXE-12345678.pf": b"prefetch"}, readable=0)
    assert extract_entry("NOTES.TXT", entry) == ([(path, None)], {})


def test_a_stream_read_in_part_is_reported_with_its_partial_copy(extract_entry):
    entry = _FakeEntry({"EVIL.EXE-12345678.pf": b"prefetch"}, readable=3)
    [(path, partial_copy)], files = extract_entry("NOTES.TXT", entry)

    assert path == "/Windows/Prefetch/NOTES.TXT:EVIL.EXE-12345678.pf"
    assert files == {partial_copy.name: b"pre"}


def test_an_entry_whose_streams_cannot_be_listed_is_reported(extract_entry):
    assert extract_entry("NOTES.TXT", None) == ([("/Windows/Prefetch/NOTES.TXT", None)], {})


def test_a_prefetch_file_that_cannot_be_opened_is_reported_once(extract_entry):
    unread, _files = extract_entry("CMD.EXE-12345678.pf", None, readable=False)
    assert unread == [("/Windows/Prefetch/CMD.EXE-12345678.pf", None)]


def test_a_stream_of_a_file_with_a_long_name_is_extracted(extract_entry):
    entry = _FakeEntry({"EVIL.EXE-12345678.pf": b"prefetch"})
    unread, files = extract_entry("N" * 245, entry)

    assert not unread
    [(name, data)] = files.items()
    assert name.endswith("_EVIL.EXE-12345678.pf")
    assert data == b"prefetch"


def test_a_stream_that_cannot_be_saved_is_reported(extract_entry, monkeypatch):
    def write_bytes(_path, _data):
        raise OSError("no space left")

    monkeypatch.setattr(Path, "write_bytes", write_bytes)
    unread, files = extract_entry("NOTES.TXT", _FakeEntry({"EVIL.EXE-12345678.pf": b"prefetch"}))

    assert unread == [("/Windows/Prefetch/NOTES.TXT:EVIL.EXE-12345678.pf", None)]
    assert not files


def test_a_stream_saved_in_part_keeps_its_source(disk_image, monkeypatch, tmp_path):
    monkeypatch.setattr(
        sys.modules["pytsk3"], "TSK_FS_ATTR_TYPE_NTFS_DATA", "data", raising=False
    )

    def write_bytes(path, _data):
        path.touch()
        raise OSError("no space left")

    monkeypatch.setattr(Path, "write_bytes", write_bytes)
    entry = _FakeEntry({"EVIL.EXE-12345678.pf": b"prefetch"})
    sources: list = []
    [(path, partial_copy)] = disk_image._extract_prefetch_streams(
        SimpleNamespace(open=lambda _path: entry), "/NOTES.TXT", tmp_path, sources
    )

    assert path == "/NOTES.TXT:EVIL.EXE-12345678.pf"
    assert sources == [(partial_copy, path)]


def test_reports_say_where_a_stream_was_in_the_image(disk_image, monkeypatch, tmp_path):
    entry = _FakeEntry({"EVIL.EXE-12345678.pf": b"prefetch"})
    volume = _FakeVolume({"/windows/prefetch": [("NOTES.TXT", "file")]}, set())
    monkeypatch.setattr(volume, "open", lambda _path: entry, raising=False)
    monkeypatch.setattr(
        sys.modules["pytsk3"], "TSK_FS_ATTR_TYPE_NTFS_DATA", "data", raising=False
    )
    monkeypatch.setattr(
        disk_image,
        "_list_directory",
        lambda _fs, path: [("NOTES.TXT", False)] if path == disk_image._PREFETCH_DIR else [],
    )
    monkeypatch.setattr(disk_image, "_extract_file", lambda *_args: True)
    monkeypatch.setattr(disk_image, "_open_image", lambda _path: None)
    monkeypatch.setattr(disk_image, "_find_ntfs_filesystems", lambda _image: [volume])
    monkeypatch.setattr(disk_image.tempfile, "mkdtemp", lambda prefix: str(tmp_path / prefix))
    image = tmp_path / "case.dd"
    image.write_bytes(b"")

    artifacts = disk_image.load_disk_image(image)

    assert len(artifacts.prefetch_paths) == 1
    assert artifacts.hash_note.endswith(
        "'vol_0/NOTES.TXT_EVIL.EXE-12345678.pf' was copied from the alternate data stream "
        "'vol_0:/Windows/Prefetch/NOTES.TXT:EVIL.EXE-12345678.pf'."
    )
