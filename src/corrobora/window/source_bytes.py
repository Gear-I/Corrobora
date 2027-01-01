"""The bytes of an evidence file, for a check by hand. Needs no window toolkit.

Nothing here uses the ``$MFT`` parser: positions and times are worked out again, so that they
can disagree with it. The file is only read.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import NamedTuple

from .session import SessionError

WIDTH = 16  # bytes in a line
RECORD_SIZE = 1024
_BLOCK = 1 << 20
_SECTOR = 512
_TIMES = {  # as in $STANDARD_INFORMATION. In $FILE_NAME, they begin 8 bytes later.
    "creation_time": 0, "modification_time": 8, "mft_modification_time": 16, "access_time": 24,
}
_VALUE = re.compile(r"(?:Older )?\$(STANDARD_INFORMATION|FILE_NAME) (\w+)")
_ATTRIBUTES = {"STANDARD_INFORMATION": 0x10, "FILE_NAME": 0x30}
_END = 0xFFFFFFFF
# The kinds of a name, and the order in which the analysis prefers them
_KINDS = {1: "long name", 3: "only name", 0: "POSIX name", 2: "short DOS name"}


class SourceBytes:
    """One file. Its bytes are given only if it is still the file that was analyzed."""

    def __init__(self, path: str | Path, sha256: str | None) -> None:
        self.path, self.sha256 = Path(path), sha256
        self.size = 0
        self._state: tuple[int, ...] | None = None
        self._stop = threading.Event()

    def verify(self) -> None:
        """Compares the hash with the one of the analysis.

        Raises:
            SessionError: If it is different, or :meth:`stop` was called.
            OSError: If the file can't be read.
        """
        if self.sha256 is None:
            raise SessionError("The analysis has no hash of this file to compare with.")
        digest = hashlib.sha256()
        with open(self.path, "rb") as handle:
            before = _state(handle.fileno())
            while block := handle.read(_BLOCK):
                if self._stop.is_set():
                    raise SessionError("Reading was stopped.")
                digest.update(block)
            unchanged = _state(handle.fileno()) == before
        if digest.hexdigest() != self.sha256 or not unchanged:
            raise SessionError(_CHANGED)
        self.size, self._state = before[0], before

    def stop(self) -> None:
        """Ends :meth:`verify` early, so that the file can be deleted if it was extracted."""
        self._stop.set()

    def read(self, position: int, count: int) -> bytes:
        """Some of the bytes. The file is closed again at once.

        Raises:
            SessionError: If the file was not verified, or changed since.
            OSError: If it can't be read.
        """
        with open(self.path, "rb") as handle:
            if self._state is None or _state(handle.fileno()) != self._state:
                self._state = None
                raise SessionError(_CHANGED)
            handle.seek(position)
            return handle.read(count)


_CHANGED = "The file is not the same as in the analysis, so its bytes are not shown."


def _state(handle: int) -> tuple[int, ...]:
    """What tells of a change without reading the whole file again.

    Windows does not tell of one that keeps the size and sets the time back.
    """
    found = os.fstat(handle)
    return found.st_size, found.st_mtime_ns, found.st_ctime_ns, found.st_dev, found.st_ino


class Place(NamedTuple):
    """Where a record has a value."""

    position: int  # in the file
    kind: str  # of the name that it belongs to, if it belongs to one


def find_value(record: bytes, start: int, value_name: str) -> list[Place]:
    """Where a record has a time. If it has several names, the one the analysis uses is first.

    Only the structure of the record is followed. The time itself is never searched for.

    Args:
        record: The bytes of the record, as they are in the file.
        start: Where the record starts in the file.
        value_name: What a finding calls the time.

    Raises:
        SessionError: If the record does not say where it is.
    """
    wanted = _VALUE.fullmatch(value_name)
    if not wanted or wanted[2] not in _TIMES:
        raise SessionError("Corrobora can't say where this value is.")
    record = _with_real_ends(record)
    is_name = wanted[1] == "FILE_NAME"
    found: list[tuple[int, Place]] = []
    for content, size in _contents(record, _ATTRIBUTES[wanted[1]]):
        position = content + _TIMES[wanted[2]] + (8 if is_name else 0)
        if size < (66 if is_name else 32):
            continue
        kind = record[content + 65] if is_name else -1
        rank = list(_KINDS).index(kind) if kind in _KINDS else len(_KINDS)
        text = _KINDS.get(kind, "name of an unknown kind") if is_name else ""
        found.append((rank, Place(start + position, text)))
    if not found:
        raise SessionError("The record does not have this value.")
    return [place for _, place in sorted(found, key=lambda one: one[0])]


def own_number(record: bytes) -> int | None:
    """Which number the record says it has. Before NTFS 3.1, none is stored."""
    return _number(record, 44, 4) if _number(record, 4, 2) >= 48 else None


def _with_real_ends(record: bytes) -> bytes:
    """NTFS keeps the last two bytes of each sector elsewhere in the record."""
    if len(record) < RECORD_SIZE or record[:4] != b"FILE":
        raise SessionError("There is no intact record at this position in this file.")
    at, count = _number(record, 4, 2), _number(record, 6, 2)
    kept = record[at:at + 2 * count]
    repaired = bytearray(record)
    ends = range(_SECTOR, len(record) + 1, _SECTOR)
    if len(kept) < 2 * (len(ends) + 1):
        raise SessionError("The record is damaged. Its values can't be located.")
    for sector, end in enumerate(ends, 1):
        if record[end - 2:end] != kept[:2]:
            raise SessionError("The record is damaged. Its values can't be located.")
        repaired[end - 2:end] = kept[2 * sector:2 * sector + 2]
    return bytes(repaired)


def _contents(record: bytes, wanted: int) -> list[tuple[int, int]]:
    """Where the contents of each attribute of this type begin, and how long they are."""
    found = []
    at = _number(record, 20, 2)
    while _number(record, at, 4) != _END:
        length = _number(record, at + 4, 4)
        if length < 24 or at + length > len(record):  # also if the list has no end
            raise SessionError("The record is damaged. Its values can't be located.")
        if _number(record, at, 4) == wanted and record[at + 8] == 0:  # kept in the record
            size, begins = _number(record, at + 16, 4), _number(record, at + 20, 2)
            if begins + size <= length:
                found.append((at + begins, size))
        at += length
    return found


def _number(data: bytes, at: int, size: int) -> int:
    return int.from_bytes(data[at:at + size], "little")


def touches_sector_end(position: int) -> bool:
    """Whether 8 bytes from here have some that NTFS replaced in a record."""
    return position % _SECTOR + 8 > _SECTOR - 2


def lines(data: bytes, position: int) -> list[str]:
    """The bytes as a hex viewer shows them. ``position`` is the one of the first."""
    shown = []
    for first in range(0, len(data), WIDTH):
        part = data[first:first + WIDTH]
        left, right = (half.hex(" ").upper().ljust(23) for half in (part[:8], part[8:]))
        text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in part)
        shown.append(f"{position + first:010X}  {left}  {right}  {text}")
    return shown


def as_number(data: bytes) -> int | None:
    """Eight bytes as a signed whole number, the lowest byte first."""
    return int.from_bytes(data[:8], "little", signed=True) if len(data) >= 8 else None


def as_time(number: int | None) -> str:
    """Such a number as a Windows time with all its digits, or nothing if it can't be one."""
    if number is None or number < 0:
        return ""
    seconds, rest = divmod(number, 10_000_000)
    try:
        return f"{datetime(1601, 1, 1) + timedelta(seconds=seconds)}.{rest:07d} UTC"
    except OverflowError:
        return ""
