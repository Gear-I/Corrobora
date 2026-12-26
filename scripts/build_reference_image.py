"""Build Corrobora's synthetic reference disk image, deterministically.

Writes a 1 MiB raw image with one NTFS volume. It holds the evidence files
of the reference case (see ``build_reference_case.py``) at their normal
Windows paths, plus what a zip can't hold: Prefetch data in alternate data
streams. Everything in it is made up, and nothing in it can be run.

Usage:
    python scripts/build_reference_image.py [OUTPUT_DIR]

Writes ``OUTPUT_DIR/corrobora-reference-image-1.dd`` (default: the current
directory) and prints its SHA-256, which is the same on every machine.

What is in ``Windows\\Prefetch``, besides the reference case's files:

- ``NOTES.TXT``, empty, with the stream ``HIDDEN.EXE-A3B4C5D6.pf``. Windows
  leaves this behind when ``notes.txt:hidden.exe`` is run.
- ``TOOLS``, a folder with the stream ``SECRET.EXE-B4C5D6E7.pf``.
- ``OTHER.TXT``, empty, with the stream ``Zone.Identifier``. It is not
  Prefetch data, so it must not be reported.

The volume has the NTFS system files and structures that The Sleuth Kit and
ntfs-3g need to read it. It is not a full reproduction of what Windows
writes: ``$LogFile`` is empty, ``$UpCase`` covers only ASCII, and there are
no security descriptors. Don't expect Windows to mount it.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import build_reference_case as case

IMAGE_NAME = "corrobora-reference-image-1"

_SECTOR = 512
_CLUSTER = 4096
_RECORD = 1024  # Size of an MFT record.
_CLUSTERS = 256  # 1 MiB.
_FIRST_FILE = 24  # MFT records before this one are for the system.
_SERIAL = 0x5A4B3C2D5A4B3C2D
_CREATED = case.T0 - timedelta(days=30)

_ROOT = 5
_IN_USE, _IS_FOLDER = 1, 2

_STANDARD_INFORMATION = 0x10
_FILE_NAME = 0x30
_VOLUME_NAME = 0x60
_VOLUME_INFORMATION = 0x70
_DATA = 0x80
_INDEX_ROOT = 0x90
_INDEX_ALLOCATION = 0xA0
_BITMAP = 0xB0

# Name, type, flags and size limits of each attribute type, for $AttrDef.
_ATTRIBUTE_TYPES = (
    ("$STANDARD_INFORMATION", 0x10, 0x40, 48, 72),
    ("$ATTRIBUTE_LIST", 0x20, 0x80, 0, -1),
    ("$FILE_NAME", 0x30, 0x42, 68, 578),
    ("$OBJECT_ID", 0x40, 0x40, 0, 256),
    ("$SECURITY_DESCRIPTOR", 0x50, 0x80, 0, -1),
    ("$VOLUME_NAME", 0x60, 0x40, 2, 256),
    ("$VOLUME_INFORMATION", 0x70, 0x40, 12, 12),
    ("$DATA", 0x80, 0, 0, -1),
    ("$INDEX_ROOT", 0x90, 0x40, 0, -1),
    ("$INDEX_ALLOCATION", 0xA0, 0x80, 0, -1),
    ("$BITMAP", 0xB0, 0x80, 0, -1),
    ("$REPARSE_POINT", 0xC0, 0x80, 0, 16384),
    ("$EA_INFORMATION", 0xD0, 0x40, 8, 8),
    ("$EA", 0xE0, 0, 0, 65536),
)


@dataclass
class _Entry:
    """A file or folder of the volume, and its MFT record number."""

    name: str
    number: int
    parent: int
    data: bytes = b""
    is_folder: bool = False
    streams: dict[str, bytes] = field(default_factory=dict)

    @property
    def reference(self) -> int:
        """The record number and sequence number, as other records store it."""
        return self.number | self.sequence << 48

    @property
    def sequence(self) -> int:
        """System files use their record number, all others 1."""
        return max(self.number, 1) if self.number < _FIRST_FILE else 1


class _Clusters:
    """The volume's clusters, handed out from the start."""

    def __init__(self) -> None:
        self.image = bytearray(_CLUSTERS * _CLUSTER)
        self.used = 0

    def add(self, data: bytes) -> tuple[int, int]:
        """Store data and return its first cluster and number of clusters."""
        start, count = self.used, -(-len(data) // _CLUSTER)
        if start + count >= _CLUSTERS:
            raise ValueError("the files do not fit in the image")
        self.used += count
        self.write(start, data)
        return start, count

    def write(self, start: int, data: bytes) -> None:
        """Write data to clusters that were handed out before."""
        self.image[start * _CLUSTER : start * _CLUSTER + len(data)] = data


def _pad(data: bytes, multiple: int = 8) -> bytes:
    return data + bytes(-len(data) % multiple)


def _with_fixups(record: bytes, array_offset: int) -> bytes:
    """Replace the last two bytes of each sector, which NTFS uses to notice
    a sector that was not written. The originals go into the array."""
    fixed = bytearray(record)
    fixed[array_offset : array_offset + 2] = b"\x01\x00"
    for number in range(len(record) // _SECTOR):
        end = (number + 1) * _SECTOR
        slot = array_offset + 2 + number * 2
        fixed[slot : slot + 2] = record[end - 2 : end]
        fixed[end - 2 : end] = b"\x01\x00"
    return bytes(fixed)


def _resident(kind: int, value: bytes, name: str = "", indexed: int = 0) -> bytes:
    """An attribute whose value is stored in the MFT record."""
    encoded = case.utf16(name)
    offset = 24 + len(_pad(encoded))
    header = struct.pack("<IIBBHHH", kind, offset + len(_pad(value)), 0, len(name), 24, 0, 0)
    header += struct.pack("<IHBB", len(value), offset, indexed, 0)
    return header + _pad(encoded) + _pad(value)


def _non_resident(kind: int, run: tuple[int, int], size: int, name: str = "") -> bytes:
    """An attribute whose value is stored in one run of clusters.

    A run that starts at cluster -1 is sparse: it has no clusters.
    """
    start, count = run
    encoded = _pad(case.utf16(name))
    runs = b"\x02" + struct.pack("<H", count)
    if start >= 0:
        runs = b"\x22" + struct.pack("<HH", count, start)
    runs = _pad(runs + b"\x00")
    offset = 64 + len(encoded)
    header = struct.pack("<IIBBHHH", kind, offset + len(runs), 1, len(name), 64, 0, 0)
    header += struct.pack("<QQHHI", 0, count - 1, offset, 0, 0)
    header += struct.pack("<QQQ", count * _CLUSTER, size, size)
    return header + encoded + runs


def _record(number: int, sequence: int, flags: int, attributes: list[bytes]) -> bytes:
    """An MFT record."""
    numbered = b""
    for instance, attribute in enumerate(attributes):
        numbered += attribute[:14] + struct.pack("<H", instance) + attribute[16:]
    used = 56 + len(numbered) + 8
    if used > _RECORD - 2:
        raise ValueError(f"MFT record {number} is too large")
    links = 1 if attributes else 0
    header = b"FILE" + struct.pack("<HHQHHHH", 48, 3, 0, sequence, links, 56, flags)
    header += struct.pack("<IIQHHI", used, _RECORD, 0, len(attributes), 0, number)
    header += bytes(8)  # The fixup array.
    record = header + numbered + struct.pack("<II", 0xFFFFFFFF, 0)
    return _with_fixups(record.ljust(_RECORD, b"\x00"), 48)


def _file_name(entry: _Entry, parent_reference: int) -> bytes:
    """The value of $FILE_NAME, which the parent folder's index repeats."""
    size = len(entry.data)
    flags = 0x10000000 if entry.is_folder else 0
    if entry.number < _FIRST_FILE:
        flags |= 0x06  # Hidden, system.
    value = struct.pack("<Q4Q", parent_reference, *[case.filetime(_CREATED)] * 4)
    value += struct.pack("<QQII", -(-size // _CLUSTER) * _CLUSTER, size, flags, 0)
    return value + struct.pack("<BB", len(entry.name), 3) + case.utf16(entry.name)


def _index_header(entries: bytes, allocated: int, offset: int, has_children: bool) -> bytes:
    return struct.pack("<IIIB3x", offset, offset + len(entries), allocated, has_children)


def _folder_index(children: list[tuple[int, bytes]], clusters: _Clusters) -> list[bytes]:
    """The attributes that list a folder's files, in one index block."""
    entries = b""
    for reference, name in children:
        body = _pad(name)
        entries += struct.pack("<QHHHH", reference, 16 + len(body), len(name), 0, 0) + body
    root = struct.pack("<IIIB3x", _FILE_NAME, 1, _CLUSTER, 1)
    if not children:
        end = struct.pack("<QHHHH", 0, 16, 0, 2, 0)
        value = root + _index_header(end, 16 + len(end), 16, False) + end
        return [_resident(_INDEX_ROOT, value, "$I30")]

    entries += struct.pack("<QHHHH", 0, 16, 0, 2, 0)
    # 24 bytes of block header, 16 of index header, 18 of fixup array, padded.
    block = b"INDX" + struct.pack("<HHQQ", 40, 9, 0, 0)
    block += _index_header(entries, _CLUSTER - 24, 40, False) + bytes(24) + entries
    if len(block) > _CLUSTER - 2:
        raise ValueError("a folder has too many files for one index block")
    run = clusters.add(_with_fixups(block.ljust(_CLUSTER, b"\x00"), 40))
    end = struct.pack("<QHHHHQ", 0, 24, 0, 3, 0, 0)  # Points to index block 0.
    value = root + _index_header(end, 16 + len(end), 16, True) + end
    return [
        _resident(_INDEX_ROOT, value, "$I30"),
        _non_resident(_INDEX_ALLOCATION, run, _CLUSTER, "$I30"),
        _resident(_BITMAP, _bits([0]), "$I30"),
    ]


def _data_attribute(data: bytes, clusters: _Clusters, name: str = "") -> bytes:
    if len(data) <= 64:
        return _resident(_DATA, data, name)
    return _non_resident(_DATA, clusters.add(data), len(data), name)


def _standard_information(is_system: bool) -> bytes:
    value = struct.pack("<4QI", *[case.filetime(_CREATED)] * 4, 0x06 if is_system else 0)
    return _resident(_STANDARD_INFORMATION, value.ljust(72, b"\x00"))


def _attribute_definitions() -> bytes:
    table = b""
    for name, kind, flags, smallest, largest in _ATTRIBUTE_TYPES:
        table += case.utf16(name).ljust(128, b"\x00")
        table += struct.pack("<IIIIqq", kind, 0, 0, flags, smallest, largest)
    return table + bytes(160)


def _boot_sector(mft_cluster: int, mirror_cluster: int) -> bytes:
    boot = b"\xeb\x52\x90NTFS    " + struct.pack("<HB", _SECTOR, _CLUSTER // _SECTOR)
    boot += bytes(7) + struct.pack("<BHHHII", 0xF8, 0, 63, 255, 0, 0)
    # The last sector of the volume holds the copy of the boot sector.
    boot += struct.pack("<IQ", 0x00800080, _CLUSTERS * _CLUSTER // _SECTOR - 1)
    boot += struct.pack("<QQ", mft_cluster, mirror_cluster)
    # A negative size is a power of two in bytes: 2**10 per MFT record.
    boot += struct.pack("<b3xb3xQI", -10, 1, _SERIAL, 0)
    return boot.ljust(_SECTOR - 2, b"\x00") + b"\x55\xaa"


def _prefetch(program: str, prefetch_hash: int, minutes: int) -> bytes:
    """Prefetch data of a program that was run from a stream."""
    host = program.partition(":")[0]
    return case.build_prefetch(
        executable=program,
        prefetch_hash=prefetch_hash,
        run_times=[case.T0 + timedelta(minutes=minutes)],
        run_count=1,
        referenced_files=[
            case.VOLUME + r"\WINDOWS\SYSTEM32\NTDLL.DLL",
            case.VOLUME + r"\USERS\ANALYST" + "\\" + program,
            case.VOLUME + r"\USERS\ANALYST" + "\\" + host,
        ],
        volume_device_path=case.VOLUME,
        volume_serial=_SERIAL & 0xFFFFFFFF,
        volume_created=_CREATED,
    )


def image_files() -> dict[str, bytes | None]:
    """Every file, folder (``None``) and stream (``file:stream``), by path."""
    files: dict[str, bytes | None] = {}
    for path, data in case.case_files().items():
        if path.endswith(".pf"):
            files[f"Windows/Prefetch/{path}"] = data
        elif path.endswith(".evtx"):
            files[f"Windows/System32/winevt/Logs/{path}"] = data
        elif path == "SYSTEM":
            files[f"Windows/System32/config/{path}"] = data
        elif path.startswith("Users/"):
            files[path] = data
    prefetch = "Windows/Prefetch"
    files |= {
        f"{prefetch}/NOTES.TXT": b"",
        f"{prefetch}/NOTES.TXT:HIDDEN.EXE-A3B4C5D6.pf": _prefetch(
            "NOTES.TXT:HIDDEN.EXE", 0xA3B4C5D6, 6
        ),
        f"{prefetch}/TOOLS": None,
        f"{prefetch}/TOOLS:SECRET.EXE-B4C5D6E7.pf": _prefetch(
            "TOOLS:SECRET.EXE", 0xB4C5D6E7, 7
        ),
        f"{prefetch}/OTHER.TXT": b"",
        f"{prefetch}/OTHER.TXT:Zone.Identifier": b"[ZoneTransfer]\r\nZoneId=3\r\n",
        "Users/analyst/notes.txt": b"Made-up notes.\r\n",
        "Users/analyst/notes.txt:hidden.exe": b"This is not a program.\r\n",
    }
    return files


def _entries(files: dict[str, bytes | None]) -> list[_Entry]:
    """Give each file and folder an MFT record. Streams belong to their file."""
    entries: dict[str, _Entry] = {}

    def add(path: str, data: bytes | None) -> _Entry:
        parent, _, name = path.rpartition("/")
        if parent and parent not in entries:
            add(parent, None)
        number = _FIRST_FILE + len(entries)
        entries[path] = _Entry(
            name, number, entries[parent].number if parent else _ROOT, data or b"", data is None
        )
        return entries[path]

    for path, data in files.items():
        base, _, stream = path.partition(":")
        if stream:
            entries[base].streams[stream] = data or b""
        elif path not in entries:
            add(path, data)
    return list(entries.values())


def _system_entries(record_count: int) -> list[_Entry]:
    """The files every NTFS volume has, in the order of their MFT records."""
    contents = {
        "$MFT": bytes(record_count * _RECORD),  # Filled in at the end.
        "$MFTMirr": bytes(4 * _RECORD),  # Filled in at the end.
        "$LogFile": b"\xff" * (64 * _CLUSTER),  # All FF is a new, empty log.
        "$Volume": b"",
        "$AttrDef": _attribute_definitions(),
        ".": b"",
        "$Bitmap": bytes(_CLUSTERS // 8),  # Filled in at the end.
        "$Boot": bytes(8192),  # Filled in at the end.
        "$BadClus": b"",
        "$Secure": b"",
        "$UpCase": b"".join(
            struct.pack("<H", code - 32 if ord("a") <= code <= ord("z") else code)
            for code in range(0x10000)
        ),
        "$Extend": b"",
    }
    return [
        _Entry(name, number, _ROOT, data, is_folder=name in (".", "$Extend"))
        for number, (name, data) in enumerate(contents.items())
    ]


def _children(entries: list[_Entry], folder: _Entry) -> Iterator[tuple[int, bytes]]:
    """The index entries of a folder, in the order NTFS needs."""
    for entry in sorted(entries, key=lambda entry: entry.name.upper()):
        if entry.parent == folder.number:
            yield entry.reference, _file_name(entry, folder.reference)


def _special_attributes(number: int, in_use: list[int]) -> list[bytes]:
    """What some system files have besides their unnamed data."""
    if number == 0:
        return [_resident(_BITMAP, _bits(in_use))]
    if number == 8:  # The bad clusters of the volume: none.
        return [_non_resident(_DATA, (-1, _CLUSTERS), _CLUSTERS * _CLUSTER, "$Bad")]
    return []


def build_image(files: dict[str, bytes | None]) -> bytes:
    """The disk image, as one NTFS volume without a partition table."""
    clusters = _Clusters()
    entries = _entries(files)
    record_count = -(-(entries[-1].number + 1) // 8) * 8
    entries = _system_entries(record_count) + entries
    by_number = {entry.number: entry for entry in entries}
    # The boot sector has to be in the first cluster.
    runs = {number: clusters.add(by_number[number].data) for number in (7, 0, 1, 2, 4, 6, 10)}
    # Records 12 to 15 are reserved, and marked as in use.
    in_use = sorted({*range(16), *by_number})

    records = []
    for number in range(record_count):
        entry = by_number.get(number)
        if entry is None:
            flags = _IN_USE if number in in_use else 0
            records.append(_record(number, max(number, 1), flags, []))
            continue
        attributes = [
            _standard_information(number < _FIRST_FILE),
            _resident(_FILE_NAME, _file_name(entry, by_number[entry.parent].reference), indexed=1),
        ]
        if number == 3:
            attributes.append(_resident(_VOLUME_NAME, case.utf16("DEMO")))
            attributes.append(_resident(_VOLUME_INFORMATION, struct.pack("<QBBH", 0, 3, 1, 0)))
        if number in runs:
            attributes.append(_non_resident(_DATA, runs[number], len(entry.data)))
        elif not entry.is_folder:
            attributes.append(_data_attribute(entry.data, clusters))
        for name, data in sorted(entry.streams.items(), key=lambda item: item[0].upper()):
            attributes.append(_data_attribute(data, clusters, name))
        attributes += _special_attributes(number, in_use)
        if entry.is_folder:
            attributes += _folder_index(list(_children(entries, entry)), clusters)
        flags = _IN_USE | _IS_FOLDER if entry.is_folder else _IN_USE
        records.append(_record(number, entry.sequence, flags, attributes))

    clusters.write(runs[0][0], b"".join(records))
    clusters.write(runs[1][0], b"".join(records[:4]))
    # The last cluster is not part of the volume: its last sector is the
    # copy of the boot sector.
    clusters.write(runs[6][0], _bits([*range(clusters.used), _CLUSTERS - 1]))
    boot_sector = _boot_sector(runs[0][0], runs[1][0])
    clusters.write(runs[7][0], boot_sector)
    clusters.image[-_SECTOR:] = boot_sector
    return bytes(clusters.image)


def _bits(numbers: list[int]) -> bytes:
    """A bitmap with the given bits set, in units of eight bytes."""
    return sum(1 << number for number in numbers).to_bytes(
        -(-(max(numbers) + 1) // 64) * 8, "little"
    )


def main(argv: list[str] | None = None) -> int:
    """Build the reference image and print its SHA-256."""
    parser = argparse.ArgumentParser(
        prog="build_reference_image.py",
        description="Build Corrobora's synthetic reference disk image, deterministically.",
    )
    parser.add_argument(
        "output_dir",
        nargs="?",
        type=Path,
        default=Path("."),
        help="Folder to write the image into (default: current folder).",
    )
    options = parser.parse_args(argv)
    options.output_dir.mkdir(parents=True, exist_ok=True)
    data = build_image(image_files())
    target = options.output_dir / f"{IMAGE_NAME}.dd"
    target.write_bytes(data)
    print(f"Wrote {target} ({len(data)} bytes)")
    print(f"SHA-256: {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
