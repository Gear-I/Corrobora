"""Corrobora Disk Image Support -- single-file module.

Extracts Corrobora's four known Windows artifact types (EVTX,
registry hives, Prefetch, ``$MFT``) directly out of a raw forensic
disk image -- E01/EWF, VHD/VHDX, VMDK, or a raw/dd image -- without
mounting it. Once extraction is done, the result is handed to
``case_ingest.discover_artifacts()`` exactly like a folder of
already-extracted files, so every downstream consumer (the
correlation engine, the GUI, ``corrobora-case --analyze``) needs no
changes at all to work with a disk image as an evidence source.

This module owns all of the heavier, niche C-extension dependencies
this capability needs (``pytsk3``, ``libewf-python``,
``libvhdi-python``, ``libvmdk-python`` -- install with
``pip install corrobora[images]``), so ``case_ingest.py`` itself stays
dependency-free for users who only need folder/zip triage;
``case_ingest.load_case()`` only imports this module lazily, when it
actually recognizes an image file extension, converting an
``ImportError`` (the ``images`` extra isn't installed) into a clear
``InvalidCasePathError`` rather than a raw traceback.

Unlike folder/zip discovery, this does not walk every file on the
volume -- a full disk can be huge -- it goes straight to the specific
well-known paths Windows keeps these artifacts at:

- ``$MFT`` at the volume root.
- ``Windows\\System32\\winevt\\Logs\\*.evtx``
- ``Windows\\Prefetch\\*.pf``
- ``Windows\\System32\\config\\{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}``
- ``Users\\*\\NTUSER.DAT``
- ``Users\\*\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat``

ZIP files are found through the ``$MFT``, in any folder, but only if a file
has an older creation time that one could explain (see ``zip_times.py``).
Their lists of files are read in place, and only a ZIP that could match is
copied out.

Each user's hives are written to their own ``Users/<name>`` folder under
their original file names: hives are recognized by exact name, and the
folder says whose hive it is.

A folder that isn't there is normal and is not reported. One that is
there but can't be opened is listed in ``DiscoveredArtifacts.unread``.

Known limitations (explicitly out of scope for now, not silently
unsupported): encrypted/password-protected E01 images, legacy
``Documents and Settings\\*`` (Windows XP-style) user profiles, and
non-NTFS filesystems (FAT, exFAT).

Command-line usage:
    python disk_image.py <path-to-image>
"""

from __future__ import annotations

import argparse
import io
import logging
import re
import shutil
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pyewf
import pytsk3
import pyvhdi
import pyvmdk

from .case_ingest import (
    DiscoveredArtifacts,
    InvalidCasePathError,
    classify_file,
    discover_artifacts,
)
from .command_log import add_logging_options, command_log
from .extracted_files import extraction_folder
from .zip_times import may_explain, read_zip_members, scan_mft

logger = logging.getLogger(__name__)

_EWF_SUFFIXES = frozenset({".e01", ".ex01"})
_VHDI_SUFFIXES = frozenset({".vhd", ".vhdx"})
_VMDK_SUFFIXES = frozenset({".vmdk"})

# Anything not matching a recognized container suffix (including no
# suffix at all, and common raw/dd conventions like .raw/.img/.dd) is
# treated as a raw image -- pytsk3 opens those natively, no library
# needed to unwrap a container format first.
IMAGE_SUFFIXES = _EWF_SUFFIXES | _VHDI_SUFFIXES | _VMDK_SUFFIXES | frozenset(
    {".raw", ".img", ".dd"}
)

_EVTX_LOGS_DIR = "/Windows/System32/winevt/Logs"
_PREFETCH_DIR = "/Windows/Prefetch"
_CONFIG_DIR = "/Windows/System32/config"
_USERS_DIR = "/Users"
_MFT_PATH = "/$MFT"

# NTFS's standard sector size. Partition offsets from pytsk3's
# Volume_Info are reported in sectors, not bytes.
_SECTOR_SIZE = 512


def _detect_image_kind(path: str | Path) -> str:
    """Classify a disk image file by its container format.

    Args:
        path: Path to the image file (for EWF, the first segment,
            e.g. ``case.E01``).

    Returns:
        One of ``"ewf"``, ``"vhdi"``, ``"vmdk"``, or ``"raw"``.
    """
    suffix = Path(path).suffix.lower()
    if suffix in _EWF_SUFFIXES:
        return "ewf"
    if suffix in _VHDI_SUFFIXES:
        return "vhdi"
    if suffix in _VMDK_SUFFIXES:
        return "vmdk"
    return "raw"


class _LibyalImgInfo(pytsk3.Img_Info):
    """Bridges an EWF/VHDI/VMDK handle to pytsk3's expected Img_Info interface.

    pytsk3.Img_Info subclasses must override ``read``/``get_size``/
    ``close`` -- pytsk3 dispatches to them internally while walking a
    filesystem, so they can't just be assigned as instance attributes
    on a base ``Img_Info``, real subclassing is required. pyewf,
    pyvhdi, and pyvmdk handles already expose equivalent
    read/seek/get_media_size/close methods under those names, so this
    just delegates. This is the standard, documented pattern for
    using pytsk3 against a non-raw container format.
    """

    def __init__(self, handle: pyewf.handle | pyvhdi.file | pyvmdk.handle) -> None:
        """Initialize the bridge.

        Args:
            handle: An already-opened pyewf/pyvhdi/pyvmdk handle.
        """
        self._handle = handle
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def close(self) -> None:
        """Close the underlying handle."""
        self._handle.close()

    def read(self, offset: int, size: int) -> bytes:
        """Read ``size`` bytes at ``offset`` from the underlying handle.

        Args:
            offset: Byte offset to seek to before reading.
            size: Number of bytes to read.

        Returns:
            The bytes read.
        """
        self._handle.seek(offset)
        return self._handle.read(size)

    def get_size(self) -> int:
        """Return the underlying handle's total media size in bytes."""
        return self._handle.get_media_size()


def _open_libyal_handle(kind: str, path: Path) -> pyewf.handle | pyvhdi.file | pyvmdk.handle:
    """Open an EWF/VHDI/VMDK container and return its libyal handle.

    Args:
        kind: One of ``"ewf"``, ``"vhdi"``, ``"vmdk"`` (never
            ``"raw"`` -- raw images don't go through this function).
        path: Path to the image file.

    Returns:
        The opened, ready-to-read libyal handle.

    Raises:
        InvalidCasePathError: If the container can't be opened (bad
            file, unsupported/encrypted format, missing segments).
    """
    try:
        if kind == "ewf":
            handle = pyewf.handle()
            handle.open(pyewf.glob(str(path)))
            return handle
        if kind == "vhdi":
            handle = pyvhdi.file()
            handle.open(str(path))
            return handle
        handle = pyvmdk.handle()
        handle.open(str(path))
        handle.open_extent_data_files()
        return handle
    except OSError as exc:
        raise InvalidCasePathError(f"Could not open disk image '{path}': {exc}") from exc


def _open_image(path: Path) -> pytsk3.Img_Info:
    """Open a disk image of any recognized format as a pytsk3 image handle.

    Args:
        path: Path to the image file.

    Returns:
        A ``pytsk3.Img_Info`` (or compatible bridge) object.

    Raises:
        InvalidCasePathError: If the image can't be opened.
    """
    kind = _detect_image_kind(path)
    if kind == "raw":
        try:
            return pytsk3.Img_Info(str(path))
        except OSError as exc:
            raise InvalidCasePathError(f"Could not open disk image '{path}': {exc}") from exc

    return _LibyalImgInfo(_open_libyal_handle(kind, path))


def _is_ntfs(fs_info: pytsk3.FS_Info) -> bool:
    """Check whether a filesystem pytsk3 opened is NTFS.

    Note:
        ``no-member`` is intentionally suppressed: ``fs_info.info`` is
        a SWIG-wrapped ``TSK_FS_INFO`` C struct pylint can't fully
        introspect, but ``.ftype`` is a real, confirmed attribute
        (verified directly against the installed pytsk3 at
        implementation time), not a typo.
    """
    return fs_info.info.ftype in (  # pylint: disable=no-member
        pytsk3.TSK_FS_TYPE_NTFS,
        pytsk3.TSK_FS_TYPE_NTFS_DETECT,
    )


def _find_ntfs_filesystems(img_info: pytsk3.Img_Info) -> list[pytsk3.FS_Info]:
    """Find every NTFS filesystem within a disk image.

    Tries the image as a partitioned disk first (MBR/GPT); falls back
    to treating the whole image as a single volume if no partition
    table is found (a raw single-volume capture).

    Args:
        img_info: A ``pytsk3.Img_Info``-compatible object.

    Returns:
        Every NTFS ``pytsk3.FS_Info`` found, in partition order.
        Empty if none were found.
    """
    filesystems = []
    try:
        volume_info = pytsk3.Volume_Info(img_info)
    except OSError:
        volume_info = None

    if volume_info is not None:
        for partition in volume_info:
            try:
                fs_info = pytsk3.FS_Info(img_info, offset=partition.start * _SECTOR_SIZE)
            except OSError:
                continue  # Unallocated space, EFI/recovery partition, etc.
            if _is_ntfs(fs_info):
                filesystems.append(fs_info)
        return filesystems

    try:
        fs_info = pytsk3.FS_Info(img_info)
    except OSError:
        return []
    if _is_ntfs(fs_info):
        filesystems.append(fs_info)
    return filesystems


class _UnreadableFolderError(Exception):
    """A folder that exists in the image but can't be opened.

    Attributes:
        path: The folder, which can be a parent of the one asked for.
    """

    def __init__(self, path: str, reason: OSError) -> None:
        """Initialize the error."""
        super().__init__(f"'{path}' could not be opened: {reason}")
        self.path = path


def _is_existing_folder(entry: pytsk3.File, name: str) -> bool:
    """Whether a directory entry is the named folder, and not a deleted one."""
    info = entry.info.name
    return (
        info is not None
        and info.type == pytsk3.TSK_FS_NAME_TYPE_DIR
        and bool(int(info.flags) & int(pytsk3.TSK_FS_NAME_FLAG_ALLOC))
        and info.name.decode("utf-8", errors="replace").lower() == name.lower()
    )


def _raise_if_exists(fs_info: pytsk3.FS_Info, path: str, error: OSError) -> None:
    """Raise if a folder that can't be opened exists; return if it doesn't.

    pytsk3 raises the same ``OSError`` for both. But a folder's name is
    stored in its parent, so the parent still lists a folder whose own
    record is damaged. This goes down from the root to the first folder
    that is not listed, or can't be opened.

    A folder can't be told from a missing one if its entry in the parent
    is damaged too.

    Args:
        fs_info: The filesystem to look in.
        path: The folder that could not be opened.
        error: Why.

    Raises:
        _UnreadableFolderError: For the topmost folder in ``path`` that
            exists but can't be opened.
    """
    folder = ""
    for name in path.strip("/").split("/"):
        try:
            entries = list(fs_info.open_dir(path=folder or "/"))
        except OSError as exc:
            raise _UnreadableFolderError(folder or "/", exc) from exc
        if not any(_is_existing_folder(entry, name) for entry in entries):
            return
        folder = f"{folder}/{name}"
    raise _UnreadableFolderError(folder, error)


def _list_directory(fs_info: pytsk3.FS_Info, path: str) -> list[tuple[str, bool]]:
    """List the immediate entries of a directory.

    Args:
        fs_info: The filesystem to look in.
        path: The TSK-style (forward-slash) directory path.

    Returns:
        ``(name, is_directory)`` pairs, excluding ``.``/``..``. Empty
        (not an error) if the directory doesn't exist -- a real
        image's layout can reasonably differ from the expected one.

    Raises:
        _UnreadableFolderError: If the directory, or one above it, exists
            but can't be opened.
    """
    try:
        directory = list(fs_info.open_dir(path=path))
    except OSError as exc:
        _raise_if_exists(fs_info, path, exc)
        return []

    results = []
    for entry in directory:
        if entry.info.name is None or entry.info.name.name in (b".", b".."):
            continue
        name = entry.info.name.name.decode("utf-8", errors="replace")
        is_directory = entry.info.name.type == pytsk3.TSK_FS_NAME_TYPE_DIR
        results.append((name, is_directory))
    return results


def _extract_file(fs_info: pytsk3.FS_Info, path: str, destination: Path) -> bool:
    """Extract a single named file from a filesystem to a local path.

    Args:
        fs_info: The filesystem to read from.
        path: The TSK-style path to the file (e.g. ``"/$MFT"``).
        destination: Local path to write the file's contents to.

    Returns:
        ``True`` if the whole file was extracted, ``False`` otherwise.
        What could be read of a file is still extracted. Failures are
        logged, not raised, matching this codebase's resilience
        philosophy: one damaged artifact shouldn't abort the whole image scan.
    """
    try:
        tsk_file = fs_info.open(path)
        size = tsk_file.info.meta.size
        data = tsk_file.read_random(0, size)
    except OSError as exc:
        logger.warning("Skipping unreadable image file '%s': %s", path, exc)
        return False
    destination.write_bytes(data)
    if len(data) != size:
        logger.warning("Read only %d of %d bytes of image file '%s'", len(data), size, path)
        return False
    return True


# Names Windows reserves for devices, with or without an extension.
_RESERVED_NAME = re.compile(
    r"(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9\u00b9\u00b2\u00b3]) *(?:\..*)?",
    re.IGNORECASE,
)


def _safe_name(name: str) -> str:
    """Make a name from the image usable as a local Windows file name.

    Characters that are not allowed in one (including path separators) are
    replaced, and a name Windows reserves for a device gets a leading ``_``.
    """
    safe_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).rstrip(". ") or "_"
    return f"_{safe_name}" if _RESERVED_NAME.fullmatch(safe_name) else safe_name


def _create_profile_dir(users_dir: Path, user_name: str) -> Path:
    """Create the local folder for one user profile's hives.

    The name comes from the image, so it is made safe first. Names that
    become equal get a number, so no profile overwrites another.

    Args:
        users_dir: Local folder that holds the profile folders.
        user_name: The profile folder's name in the image.

    Returns:
        The new, empty folder.
    """
    safe_name = _safe_name(user_name)
    candidate = users_dir / safe_name
    number = 2
    while candidate.exists():
        candidate = users_dir / f"{safe_name} ({number})"
        number += 1
    candidate.mkdir(parents=True)
    return candidate


def _unused_path(destination: Path) -> Path:
    """Keep a file from overwriting another of the same name.

    Files from several image folders are copied into one. The name must
    stay as it is, since files are recognized by it, so a second file
    goes into a ``duplicate_<n>`` folder.
    """
    candidate = destination
    number = 0
    while candidate.exists():
        number += 1
        candidate = destination.parent / f"duplicate_{number}" / destination.name
    if number:
        candidate.parent.mkdir(exist_ok=True)
        logger.warning("Another '%s' is already extracted; using %s", destination.name, candidate)
    return candidate


# Longer than any name Windows gives a Prefetch file.
_MAX_STREAM_NAME = 80


def _extract_prefetch_streams(
    fs_info: pytsk3.FS_Info,
    path: str,
    staging_dir: Path,
    stream_sources: list[tuple[Path, str]],
) -> list[tuple[str, Path | None]]:
    """Extract Prefetch data stored in alternate data streams of an entry.

    Windows names a Prefetch file after the program. For a program run from
    a stream, such as ``notes.txt:evil.exe``, that name has a colon in it, so
    the data ends up in a stream of ``NOTES.TXT``.

    Args:
        fs_info: The filesystem to read from.
        path: The path in the image of a file or folder.
        staging_dir: Local directory to extract the streams into.
        stream_sources: Gets each local copy and its path in the image
            appended.

    Returns:
        The same as :func:`_extract_from_filesystem`, for the streams.
    """
    unread: list[tuple[str, Path | None]] = []
    try:
        entry = fs_info.open(path)
        streams = [
            (attribute.info.name.decode("utf-8", errors="replace"), attribute.info)
            for attribute in entry
            if attribute.info.type == pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA and attribute.info.name
        ]
    except OSError as exc:
        logger.warning("Could not list the data streams of image file '%s': %s", path, exc)
        return [(path, None)]

    for name, info in streams:
        if classify_file(Path(name)) != "prefetch":
            continue
        stream_path = f"{path}:{name}"
        # The colon is replaced, since it would create a stream again. Only the
        # end of a long name is kept, since both names together can be too long.
        local_name = f"{path.rpartition('/')[2]}:{name}"[-_MAX_STREAM_NAME:]
        destination = _unused_path(staging_dir / _safe_name(local_name))
        try:
            data = entry.read_random(0, info.size, info.type, info.id)
            destination.write_bytes(data)
        except OSError as exc:
            logger.warning("Could not extract image file '%s': %s", stream_path, exc)
            partial_copy = destination if destination.exists() else None
            if partial_copy is not None:
                stream_sources.append((partial_copy, stream_path))
            unread.append((stream_path, partial_copy))
            continue
        stream_sources.append((destination, stream_path))
        logger.warning(
            "Prefetch data in an alternate data stream: '%s', extracted as %s",
            stream_path,
            destination,
        )
        if len(data) != info.size:
            logger.warning(
                "Read only %d of %d bytes of image file '%s'", len(data), info.size, stream_path
            )
            unread.append((stream_path, destination))
    return unread


def _extract_from_filesystem(  # pylint: disable=too-many-locals
    fs_info: pytsk3.FS_Info,
    staging_dir: Path,
    unread_folders: list[str] | None = None,
    stream_sources: list[tuple[Path, str]] | None = None,
) -> list[tuple[str, Path | None]]:
    """Extract every well-known artifact type from one NTFS filesystem.

    Args:
        fs_info: The NTFS filesystem to extract from.
        staging_dir: Local directory to extract matched files into.
        unread_folders: Gets the path of each folder appended that exists
            but can't be opened. Any artifact in it is missing.
        stream_sources: Gets the local copy of each alternate data stream,
            and its path in the image, appended.

    Returns:
        For each file not (fully) extracted, its path in the image, and
        the partial copy, or ``None`` if nothing could be read.
    """
    unread: list[tuple[str, Path | None]] = []
    folders: list[str] = [] if unread_folders is None else unread_folders
    sources: list[tuple[Path, str]] = [] if stream_sources is None else stream_sources

    def list_folder(path: str) -> list[tuple[str, bool]]:
        try:
            return _list_directory(fs_info, path)
        except _UnreadableFolderError as exc:
            # Several paths can lead through the same folder.
            if exc.path not in folders:
                logger.warning("Skipping image folder %s", exc)
                folders.append(exc.path)
            return []

    def extract(path: str, destination: Path) -> None:
        destination = _unused_path(destination)
        if not _extract_file(fs_info, path, destination):
            failed = (path, destination if destination.exists() else None)
            # Listing its data streams can have failed for the same reason.
            if failed not in unread:
                unread.append(failed)

    extract(_MFT_PATH, staging_dir / "$MFT")

    for directory_path in (_EVTX_LOGS_DIR, _PREFETCH_DIR, _CONFIG_DIR):
        for name, is_directory in list_folder(directory_path):
            if directory_path == _PREFETCH_DIR:
                unread += _extract_prefetch_streams(
                    fs_info, f"{directory_path}/{name}", staging_dir, sources
                )
            if is_directory or classify_file(Path(name)) is None:
                logger.debug(
                    "Skipped, since it is not a file Corrobora looks for: %s/%s in the image",
                    directory_path,
                    name,
                )
                continue
            extract(f"{directory_path}/{name}", staging_dir / name)

    for user_name, is_user_directory in list_folder(_USERS_DIR):
        if not is_user_directory:
            continue
        profile_dir = _create_profile_dir(staging_dir / "Users", user_name)
        for name, _is_dir in list_folder(f"{_USERS_DIR}/{user_name}"):
            if name.lower() == "ntuser.dat":
                extract(f"{_USERS_DIR}/{user_name}/{name}", profile_dir / "NTUSER.DAT")
        usrclass_dir = f"{_USERS_DIR}/{user_name}/AppData/Local/Microsoft/Windows"
        for name, _is_dir in list_folder(usrclass_dir):
            if name.lower() == "usrclass.dat":
                extract(f"{usrclass_dir}/{name}", profile_dir / "UsrClass.dat")
    return unread


class _ImageFile(io.RawIOBase):
    """A file in the image, readable at any position without copying it."""

    def __init__(self, tsk_file: pytsk3.File) -> None:
        super().__init__()
        self._file = tsk_file
        self._size = tsk_file.info.meta.size
        self._position = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        start = {io.SEEK_SET: 0, io.SEEK_CUR: self._position, io.SEEK_END: self._size}[whence]
        if start + offset < 0:
            raise OSError("negative position in the file")
        self._position = start + offset
        return self._position

    def tell(self) -> int:
        return self._position

    def readinto(self, buffer: memoryview) -> int:  # type: ignore[override]
        size = min(len(buffer), self._size - self._position)
        if size <= 0:
            return 0
        data = self._file.read_random(self._position, size)
        if not data:
            raise OSError(f"no data at byte {self._position} of {self._size}")
        buffer[: len(data)] = data
        self._position += len(data)
        return len(data)


def _copy_if_matching(
    fs_info: pytsk3.FS_Info, number: int, destination: Path, wanted: dict[str, set[datetime]]
) -> bool:
    """Copy a ZIP file, by its MFT record number, if it could match.

    Raises:
        Exception: If it can't be read; :mod:`zipfile` raises many kinds.
    """
    with io.BufferedReader(_ImageFile(fs_info.open_meta(inode=number))) as file:
        if not may_explain(read_zip_members(file), wanted):
            return False
        file.seek(0)
        destination.parent.mkdir()
        with open(destination, "wb") as copy:
            shutil.copyfileobj(file, copy, 1 << 20)
    return True


def _extract_zips(  # pylint: disable=too-many-locals
    filesystems: Sequence[pytsk3.FS_Info],
    staging_root: Path,
    unread: list[tuple[str, str]],
    partial_copies: list[str],
) -> list[tuple[Path, str]]:
    """Copy the ZIP files that could explain an older creation time.

    A ZIP can be on another volume than the files extracted from it, so the
    creation times of all volumes are collected first.

    Args:
        filesystems: The NTFS filesystems, in the order of their folders.
        staging_root: Where each volume's ``$MFT`` is, in ``vol_<n>``.
        unread: Gets each ZIP appended that could not be (fully) read.
        partial_copies: Gets each copy appended that is not complete.

    Returns:
        The copy of each ZIP, and its path in the image.
    """
    wanted: dict[str, set[datetime]] = {}
    zips: list[tuple[int, int, str]] = []
    for index in range(len(filesystems)):
        try:
            times, found = scan_mft(staging_root / f"vol_{index}" / "$MFT")
        except OSError as exc:
            # Already in the list of unread files, if it could not be extracted.
            logger.debug("No $MFT of volume %d to look for ZIP files in: %s", index, exc)
            continue
        for name, moments in times.items():
            wanted.setdefault(name, set()).update(moments)
        zips += [(index, number, path) for number, path in found]
    if not wanted or not zips:
        return []

    copies: list[tuple[Path, str]] = []
    unreadable = 0
    for index, number, path in zips:
        source = f"vol_{index}:{path}"
        destination = staging_root / f"vol_{index}" / f"zip_{number}" / _safe_name(
            path.rpartition("/")[2]
        )
        try:
            if not _copy_if_matching(filesystems[index], number, destination, wanted):
                continue
        except Exception as exc:  # noqa: BLE001 pylint: disable=broad-exception-caught
            # Deliberately broad: one damaged file must not stop the others
            # from being read.
            logger.warning("Could not read ZIP file '%s' in the image: %s", source, exc)
            reason = f"could not be read as a ZIP file: {exc or exc.__class__.__name__}"
            unread.append((source, reason))
            unreadable += 1
            if not destination.exists():
                continue
            partial_copies.append(str(destination))
        copies.append((destination, source))
    logger.info(
        "Found %d ZIP file(s) in the image to check for the time of a file with an older "
        "creation time in whole seconds; copied %d that could match, and could not (fully) "
        "read %d.",
        len(zips),
        len(copies),
        unreadable,
    )
    return copies


def load_disk_image(
    path: str | Path, *, with_zips: bool = True
) -> DiscoveredArtifacts:
    """Extract known Windows artifacts from a disk image and classify them.

    Args:
        path: Path to the disk image (E01/EWF, VHD/VHDX, VMDK, or
            raw/dd).
        with_zips: Whether to look for ZIP files that may explain older
            creation times.

    Returns:
        The classified artifact paths extracted from the image.

    Raises:
        InvalidCasePathError: If the image can't be opened, or if it
            has no recognizable partition table or NTFS filesystem.

    The folder with the copies is deleted as described for
    :func:`~corrobora.parsers.case_ingest.load_case`.
    """
    image_path = Path(path)
    if not image_path.exists():
        raise InvalidCasePathError(f"Disk image not found: {image_path}")

    img_info = _open_image(image_path)
    filesystems = _find_ntfs_filesystems(img_info)
    if not filesystems:
        raise InvalidCasePathError(f"No NTFS filesystem found in disk image: {image_path}")

    with extraction_folder("corrobora_image_") as staging_root:
        logger.info(
            "Extracting artifacts from '%s' (%d NTFS volume(s)) to '%s'",
            image_path,
            len(filesystems),
            staging_root,
        )
        return _extract_volumes(filesystems, staging_root, with_zips)


def _extract_volumes(  # pylint: disable=too-many-locals
    filesystems: list[pytsk3.FS_Info], staging_root: Path, with_zips: bool
) -> DiscoveredArtifacts:
    """Extract the known artifacts of each volume into a folder and classify them."""
    unread: list[tuple[str, str]] = []
    partial_copies: list[str] = []
    stream_sources: list[tuple[str, str]] = []
    for index, fs_info in enumerate(filesystems):
        volume_dir = staging_root / f"vol_{index}"
        volume_dir.mkdir(parents=True, exist_ok=True)
        unread_folders: list[str] = []
        streams: list[tuple[Path, str]] = []
        for source, partial_copy in _extract_from_filesystem(
            fs_info, volume_dir, unread_folders, streams
        ):
            if partial_copy is None:
                reason = "could not be read from the image"
            else:
                reason = "could be read only in part from the image; the partial copy was used"
                partial_copies.append(str(partial_copy))
            unread.append((f"vol_{index}:{source}", reason))
        unread.extend(
            (f"vol_{index}:{folder}", "a folder in the image that could not be opened")
            for folder in unread_folders
        )
        stream_sources.extend(
            (copy.relative_to(staging_root).as_posix(), f"vol_{index}:{source}")
            for copy, source in streams
        )

    zips = _extract_zips(filesystems, staging_root, unread, partial_copies) if with_zips else []
    artifacts = discover_artifacts(staging_root)
    return replace(
        artifacts,
        unread=(*unread, *artifacts.unread),
        origin="disk_image",
        partial_copies=tuple(partial_copies),
        stream_sources=tuple(stream_sources),
        zip_sources=tuple(
            (copy.relative_to(staging_root).as_posix(), source) for copy, source in zips
        ),
    )


# --------------------------------------------------------------------------
# Command-line entry point
# --------------------------------------------------------------------------


def _main() -> None:
    """Run disk image extraction as a script.

    Usage:
        python disk_image.py <path-to-image>
    """
    parser = argparse.ArgumentParser(
        prog="disk_image.py",
        description="Extract Corrobora-recognized artifacts from a disk image.",
    )
    parser.add_argument("image", help="Path to an E01/EWF, VHD/VHDX, VMDK, or raw/dd image.")
    add_logging_options(parser)
    args = parser.parse_args()

    # The copies are what this script is for, so they stay.
    with command_log(parser, args, evidence=[args.image], keep_extracted=True):
        _run_command(args)


def _run_command(args: argparse.Namespace) -> None:
    """Run the command with parsed arguments."""
    try:
        artifacts = load_disk_image(args.image)
    except InvalidCasePathError as exc:
        logger.error("Disk image extraction failed: %s", exc)
        raise SystemExit(1) from exc

    logger.info(
        "Discovered %d recognized artifact file(s): %d EVTX, %d registry, "
        "%d Prefetch, %d MFT (%d file(s) unclassified).",
        artifacts.total_count,
        len(artifacts.evtx_paths),
        len(artifacts.registry_paths),
        len(artifacts.prefetch_paths),
        len(artifacts.mft_paths),
        artifacts.unclassified_count,
    )


if __name__ == "__main__":
    _main()
