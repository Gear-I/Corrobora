"""ShellBags: the folders Windows Explorer kept view settings for.

Each user's hives hold a tree of keys under ``BagMRU``, where every numbered
value is one *shell item*, the binary name of a folder:

- ``UsrClass.dat``: ``Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU``
- ``NTUSER.DAT``: ``Software\\Microsoft\\Windows\\Shell\\BagMRU``, and
  ``ShellNoRoam`` instead of ``Shell`` on Windows XP

The value ``2`` of the key ``BagMRU\\0`` is a folder in the folder that value
``0`` of ``BagMRU`` names, and its own folders are in ``BagMRU\\0\\2``.

A ZIP file is in this tree if Explorer showed it as a folder. That does not
show that anything was extracted from it, and a ZIP can be extracted without
being shown as a folder, so its absence means nothing.

The layouts of the items below were checked against items that Windows 11
Insider build 10.0.26300 made for synthetic folders and ZIP files. No hive
written by Windows was used for that. Any other item is listed as not
recognized, with its type and size, so that it can be looked up in the hive.

Command-line usage:
    corrobora-shellbags <hive-file>
"""

from __future__ import annotations

import argparse
import logging
import struct
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from uuid import UUID

from .command_log import add_logging_options, command_log
from .registry import (
    RegistryFileError,
    RegistryHiveParser,
    RegistryKey,
    RegistryKeyNotFoundError,
    RegistryValue,
)
from .source_files import (
    HASH_NOTES,
    INCOMPLETE_EXIT_CODE,
    ReadStatus,
    SourceFile,
    log_source_files,
    read_result,
    try_hash_file,
)

logger = logging.getLogger(__name__)

_BAGMRU_PATHS = (
    "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",
    "Software\\Microsoft\\Windows\\Shell\\BagMRU",
    "Software\\Microsoft\\Windows\\ShellNoRoam\\BagMRU",
)
_SHELL_KEYS = ("shell", "shellnoroam")
_REG_BINARY = 3

_DIRECTORY = 0x10  # The file attribute.
_EXTENSION_SIGNATURE = 0xBEEF0004
# Extension version: where its long name starts.
_LONG_NAME_OFFSETS = {3: 20, 7: 38, 8: 42, 9: 46}

_ROOT_NAMES = {
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "This PC",
    "59031a47-3f72-44a7-89c5-5595fe6b30ee": "User folder",
    "374de290-123f-4565-9164-39c4925e467b": "Downloads",
    "26ee0668-a00a-44d7-9371-beb064c98683": "Control Panel",
    "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
}


class ItemKind(str, Enum):
    """What a shell item names."""

    ROOT = "root"
    DRIVE = "drive"
    FOLDER = "folder"
    FILE = "file"
    ZIP_FOLDER = "folder in a ZIP"
    UNRECOGNIZED = "not recognized"


@dataclass(frozen=True, slots=True)
class ShellItem:  # pylint: disable=too-many-instance-attributes
    """One decoded shell item.

    Attributes:
        kind: What it names.
        name: The folder's name, or a description in brackets if the item
            was not recognized.
        created: Creation time of the folder or file, as copied into the
            item, in UTC and steps of 2 seconds.
        modified: Modification time, likewise.
        accessed: Access time, likewise.
        mft_record: The folder or file's record number in the ``$MFT``.
        mft_sequence: The sequence number of that record.
        zip_time: The time shown for a folder in a ZIP, as the text Windows
            stored. Its format depends on the user's settings.
    """

    kind: ItemKind
    name: str
    created: datetime | None = None
    modified: datetime | None = None
    accessed: datetime | None = None
    mft_record: int | None = None
    mft_sequence: int | None = None
    zip_time: str | None = None


@dataclass(frozen=True, slots=True)
class ShellBag:
    """One folder in the ``BagMRU`` tree.

    Attributes:
        path: Its full path, from the names of the items above it.
        item: The item itself.
        key_path: The key that holds it.
        value_name: The number of its value in that key.
    """

    path: str
    item: ShellItem
    key_path: str
    value_name: str

    @property
    def is_zip_file(self) -> bool:
        """Whether this is a ZIP file that was shown as a folder."""
        return self.item.kind is ItemKind.FILE and self.item.name.lower().endswith(".zip")


def _dos_time(data: bytes, offset: int) -> datetime | None:
    """Read an MS-DOS date and time, which shell items hold in UTC."""
    date, time = struct.unpack_from("<HH", data, offset)
    try:
        return datetime(
            1980 + (date >> 9), date >> 5 & 15, date & 31,
            time >> 11, time >> 5 & 63, (time & 31) * 2, tzinfo=UTC,
        )  # fmt: skip
    except ValueError:
        return None


def _text(data: bytes, offset: int) -> str:
    """Read UTF-16 text up to its terminator, or to the end of the data."""
    end = offset
    while end + 2 <= len(data) and data[end : end + 2] != b"\x00\x00":
        end += 2
    return data[offset:end].decode("utf-16-le", errors="replace")


def _short_file_entry(data: bytes, modified: datetime | None) -> ShellItem | None:
    """Decode a file or folder that has only a short name."""
    kind = data[2]
    if kind & 4:
        name = _text(data, 14)
    else:
        name = data[14:].split(b"\x00")[0].decode("ascii", errors="replace")
    item_kind = ItemKind.FOLDER if kind & 1 else ItemKind.FILE
    return ShellItem(item_kind, name, modified=modified) if name else None


def _file_entry(data: bytes) -> ShellItem | None:
    """Decode a file or folder on a disk."""
    kind = data[2]
    # The last two bytes say where the extension with the long name starts.
    (start,) = struct.unpack_from("<H", data, len(data) - 2)
    extension = data[start : len(data) - 2]
    is_delegate = kind == 0x74
    first = 0x0A if is_delegate else 0
    modified = _dos_time(data, first + 8)
    has_extension = (
        start >= 0x0E
        and len(extension) > 20
        and struct.unpack_from("<I", extension, 4)[0] == _EXTENSION_SIGNATURE
    )
    if not has_extension:
        return None if is_delegate else _short_file_entry(data, modified)

    version = struct.unpack_from("<H", extension, 2)[0]
    known = [offset for since, offset in _LONG_NAME_OFFSETS.items() if since <= version]
    name = _text(extension, known[-1]) if known else ""
    if not name:
        return None
    record = sequence = None
    if version >= 7 and len(extension) >= 28:
        reference = int.from_bytes(extension[20:28], "little")
        if reference:  # Zero if there is none.
            record, sequence = reference & 0xFFFFFFFFFFFF, reference >> 48
    is_folder = data[first + 2] & 1
    return ShellItem(
        ItemKind.FOLDER if is_folder else ItemKind.FILE,
        name,
        created=_dos_time(extension, 8),
        modified=modified,
        accessed=_dos_time(extension, 12),
        mft_record=record,
        mft_sequence=sequence,
    )


def _zip_folder(data: bytes) -> ShellItem | None:
    """Decode a folder inside a ZIP.

    Windows doesn't set bytes 2 to 9 or the last 4 of these items: they hold
    whatever was in memory, which can look like the type of another item. So
    they are told apart by their structure: the lengths of the name and of
    the parent's path have to fit the item exactly.
    """
    if len(data) < 0x5C or not data[0x20] & _DIRECTORY:
        return None
    name_length, parent_length = struct.unpack_from("<II", data, 0x54)
    name_end = 0x5C + name_length * 2
    parent_end = name_end + 2 + parent_length * 2
    if not name_length or parent_end + 6 != len(data):
        return None
    if any(data[name_end : name_end + 2]) or any(data[parent_end : parent_end + 2]):
        return None
    time = _text(data[:0x54], 0x24)
    return ShellItem(
        ItemKind.ZIP_FOLDER,
        data[0x5C:name_end].decode("utf-16-le", errors="replace"),
        zip_time=time if any(character.isdigit() for character in time) else None,
    )


def _recognize(data: bytes) -> ShellItem | None:
    in_zip = _zip_folder(data)
    if in_zip is not None:
        return in_zip
    kind = data[2]
    if kind == 0x1F and len(data) >= 20:
        guid = str(UUID(bytes_le=data[4:20]))
        return ShellItem(ItemKind.ROOT, _ROOT_NAMES.get(guid, f"{{{guid.upper()}}}"))
    if kind & 0x70 == 0x20 and data[4:6] == b":\\":
        return ShellItem(ItemKind.DRIVE, data[3:5].decode("ascii", errors="replace"))
    if kind & 0x70 == 0x30 or (kind == 0x74 and data[6:10] == b"CFSF"):
        return _file_entry(data)
    return None


def parse_shell_item(data: bytes) -> ShellItem:
    """Decode the shell item in a ``BagMRU`` value.

    Args:
        data: The value's data: one item, then two zero bytes.

    Returns:
        The item. One that is damaged or of another type is returned with
        the kind :attr:`ItemKind.UNRECOGNIZED`, never left out.
    """
    size = int.from_bytes(data[:2], "little")
    if size < 3 or size > len(data):
        return ShellItem(ItemKind.UNRECOGNIZED, f"[damaged item, {len(data)} bytes]")
    try:
        item = _recognize(data[:size])
    except struct.error:
        item = None
    return item or ShellItem(
        ItemKind.UNRECOGNIZED, f"[item of type 0x{data[2]:02X}, {size} bytes, not recognized]"
    )


def _bagmru_numbers(key_path: str) -> tuple[str, tuple[str, ...]] | None:
    """Split a key path into its ``BagMRU`` key and the numbers after it."""
    segments = key_path.split("\\")
    lowered = [segment.lower() for segment in segments]
    for index in range(1, len(segments)):
        if lowered[index] == "bagmru" and lowered[index - 1] in _SHELL_KEYS:
            numbers = tuple(segments[index + 1 :])
            if all(number.isdigit() for number in numbers):
                return "\\".join(segments[: index + 1]), numbers
            return None
    return None


def read_shellbags(values: Iterable[RegistryValue]) -> list[ShellBag]:
    """Find and decode the ShellBags among the values of one hive.

    Args:
        values: Values of a single hive; all others are ignored.

    Returns:
        Every folder, in the order of the values. If an item above one is
        missing, its place in the path is shown as ``[missing]``.
    """
    items: dict[tuple[str, tuple[str, ...]], tuple[ShellItem, RegistryValue]] = {}
    for value in values:
        location = _bagmru_numbers(value.key_path) if value.name.isdigit() else None
        if location is None or value.value_type != _REG_BINARY:
            continue
        root, numbers = location
        items[root, (*numbers, value.name)] = parse_shell_item(value.raw_data_bytes), value

    bags = []
    for (root, numbers), (item, value) in items.items():
        above = [items.get((root, numbers[:depth])) for depth in range(1, len(numbers))]
        names = [found[0].name if found else "[missing]" for found in above]
        path = "\\".join([*names, item.name])
        bags.append(ShellBag(path, item, value.key_path, value.name))
    return bags


# --------------------------------------------------------------------------
# Command-line entry point
# --------------------------------------------------------------------------


def _main(argv: Sequence[str] | None = None) -> None:
    """Run the parser as a script: ``corrobora-shellbags <hive-file>``.

    Exits with 0 if everything was read, 1 if the hive could not be opened
    or holds no ShellBags, 2 for a wrong command line, and 3 if part of the
    ShellBags could not be read or recognized.

    Args:
        argv: Arguments (without the program name); ``None`` uses
            ``sys.argv``.
    """
    arg_parser = argparse.ArgumentParser(
        prog="corrobora-shellbags",
        description="List the folders in a user's ShellBags, from UsrClass.dat or NTUSER.DAT.",
    )
    arg_parser.add_argument("hive", help="Path to the registry hive file.")
    add_logging_options(arg_parser)
    args = arg_parser.parse_args(argv)
    with command_log(arg_parser, args, evidence=[args.hive]):
        _run_command(args.hive)


def _read_hive(parser: RegistryHiveParser) -> tuple[list[RegistryKey], list[RegistryValue]] | None:
    """Read the keys and values under every ``BagMRU`` key, if there is one."""
    keys: list[RegistryKey] = []
    values: list[RegistryValue] = []
    failures = []
    found = False
    for path in _BAGMRU_PATHS:
        try:
            new_keys, new_values = parser.parse(root_path=path)
        except RegistryKeyNotFoundError:
            continue
        found = True
        keys += new_keys
        values += new_values
        failures += parser.parse_failures
    parser.parse_failures = failures
    return (keys, values) if found else None


def _describe(item: ShellItem) -> list[str]:
    """What the item says about its folder, for the listing."""
    details = [item.kind.value]
    for label, moment in (
        ("Created", item.created),
        ("Modified", item.modified),
        ("Accessed", item.accessed),
    ):
        if moment is not None:
            details.append(f"{label}={moment.isoformat()}")
    if item.mft_record is not None:
        details.append(f"MFT record={item.mft_record}, sequence={item.mft_sequence}")
    if item.zip_time is not None:
        details.append(f"Time in ZIP={item.zip_time}")
    return details


def _run_command(hive_path: str) -> None:
    hashed = try_hash_file(hive_path)
    parser = RegistryHiveParser(hive_path)
    try:
        read = _read_hive(parser)
    except RegistryFileError as exc:
        logger.error("Parsing failed: %s", exc)
        failed = SourceFile(hive_path, "registry", ReadStatus.FAILED, hashed[0], str(exc))
        log_source_files(logger, [failed], HASH_NOTES["files"])
        raise SystemExit(1) from exc
    if read is None:
        logger.error("The hive holds no ShellBags (no BagMRU key).")
        raise SystemExit(1)

    keys, values = read
    written = {key.path: key.last_written for key in keys}
    parts = [(f.path or "path unknown", f.reason) for f in parser.parse_failures]
    for bag in read_shellbags(values):
        item = bag.item
        details = _describe(item)
        # Written again when the order of the folders in the key changes, so
        # it is a time of the key, not of this folder.
        where = f"{bag.key_path}\\{bag.value_name}"
        details.append(f"{where} (key last written {written.get(bag.key_path)})")
        logger.info("SHELLBAG %s | %s", bag.path, " | ".join(details))
        if item.kind is ItemKind.UNRECOGNIZED:
            parts.append((where, item.name))

    source_file = read_result(hive_path, "registry", hashed, "ShellBag(s)", parts)
    log_source_files(logger, [source_file], HASH_NOTES["files"])
    if source_file.status is not ReadStatus.READ:
        raise SystemExit(INCOMPLETE_EXIT_CODE)


if __name__ == "__main__":
    _main()
