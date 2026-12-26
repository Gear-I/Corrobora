"""Finds Prefetch data stored in NTFS alternate data streams.

Windows names a Prefetch file after the program. For a program run from a
stream, such as ``notes.txt:evil.exe``, that name has a colon in it, so the
data ends up in a stream of ``NOTES.TXT``, which looks like an empty file.
Listing a folder does not show it.

Streams can only be listed on Windows, and only exist on file systems that
have them, such as NTFS.
"""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

_PREFETCH_SUFFIX = ".pf"
_DATA_TYPE = ":$DATA"

# Windows error codes.
_ERROR_HANDLE_EOF = 38  # No more streams, or none at all.
# What file systems without streams answer, such as FAT32.
_NOT_SUPPORTED = frozenset({1, 50, 87})


class _StreamData(ctypes.Structure):  # pylint: disable=too-few-public-methods
    """``WIN32_FIND_STREAM_DATA``."""

    _fields_ = [("size", ctypes.c_longlong), ("name", ctypes.c_wchar * 296)]


def _stream_names(path: Path) -> list[str]:
    """List the streams of a file or folder, such as ``:notes.pf:$DATA``.

    Raises:
        OSError: If they can't be listed.
    """
    if sys.platform != "win32":
        return []
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.FindFirstStreamW.restype = ctypes.c_void_p
    kernel32.FindNextStreamW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.FindClose.argtypes = [ctypes.c_void_p]

    data = _StreamData()
    handle = kernel32.FindFirstStreamW(str(path), 0, ctypes.byref(data), 0)
    if handle == ctypes.c_void_p(-1).value:
        error = ctypes.get_last_error()
        if error == _ERROR_HANDLE_EOF or error in _NOT_SUPPORTED:
            return []
        raise ctypes.WinError(error)
    try:
        names = [data.name]
        while kernel32.FindNextStreamW(handle, ctypes.byref(data)):
            names.append(data.name)
        error = ctypes.get_last_error()
        if error != _ERROR_HANDLE_EOF:
            raise ctypes.WinError(error)
        return names
    finally:
        kernel32.FindClose(handle)


def prefetch_streams(path: Path) -> list[Path]:
    """Return the Prefetch streams of a file or folder.

    Args:
        path: The file or folder.

    Returns:
        Paths such as ``NOTES.TXT:EVIL.EXE-12345678.pf``, which can be
        opened like any other file.

    Raises:
        OSError: If its streams can't be listed.
    """
    if len(str(path)) == 1:
        # "a:notes.pf" would be a file on drive A, not a stream of "a".
        path = path.absolute()
    names = [name.removeprefix(":").removesuffix(_DATA_TYPE) for name in _stream_names(path)]
    return [Path(f"{path}:{name}") for name in names if name.lower().endswith(_PREFETCH_SUFFIX)]


def prefetch_streams_in_folder(folder: Path) -> tuple[list[Path], list[tuple[Path, str]]]:
    """Find the Prefetch streams of a folder and of everything directly in it.

    Args:
        folder: The folder.

    Returns:
        The streams, and ``(path, reason)`` for each file or folder whose
        streams could not be listed.

    Raises:
        OSError: If the folder can't be listed.
    """
    streams: list[Path] = []
    unread: list[tuple[Path, str]] = []
    for path in (folder, *sorted(folder.iterdir())):
        try:
            streams += prefetch_streams(path)
        except OSError as exc:
            unread.append((path, f"its data streams could not be listed: {exc.strerror or exc}"))
    return streams, unread
