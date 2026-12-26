"""Tests for the ShellBags parser.

The items in ``ITEMS`` were made by Windows 11 Insider build 10.0.26300 for
synthetic folders and a synthetic ZIP. The hives around them are built here.
"""

# pylint: disable=missing-function-docstring,protected-access

from __future__ import annotations

import importlib.util
import struct
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from corrobora.parsers import shellbags
from corrobora.parsers.registry import RegistryHiveParser
from corrobora.parsers.shellbags import ItemKind, parse_shell_item, read_shellbags

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "build_reference_case.py"
if "build_reference_case" not in sys.modules:
    _spec = importlib.util.spec_from_file_location("build_reference_case", _SCRIPT)
    assert _spec is not None and _spec.loader is not None
    sys.modules["build_reference_case"] = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(sys.modules["build_reference_case"])
reference = sys.modules["build_reference_case"]

_WRITTEN = datetime(2026, 12, 26, 21, 0, tzinfo=UTC)
ITEMS = {
    "this pc": "14001f50e04fd020ea3a6910a2d808002b30309d",
    "drive": "19002f433a5c00000000000000000000000000000000000000",
    "folder": (
        "66003100000000009a5d18a01000504c41494e467e3100004e0009000400efbe9a5d18a09a5d18a02e000000"
        "6c1a2b00000023000000000000000000000000000000ae98300150006c00610069006e00200066006f006c00"
        "6400650072002000fc0000001800"
    ),
    "zip": (
        "6e003200fc0100009a5d55a0200053414d504c457e312e5a49500000520009000400efbe9a5d18a09a5d55a0"
        "2e0000007b1a2b0000001d000000000000000000000000000000b4240e00530061006d0070006c0065002000"
        "660069006c00650073002e007a006900700000001c00"
    ),
    # Bytes 2 to 9 and the last 4 are left over from other data.
    "docs": (
        "6c0000364235323800000000000000000000000000000000000000000000000010000100300031002f003100"
        "35002f00320030003200350020002000310032003a00300030003a0030003200000000000100000004000000"
        "0000000064006f006300730000000000db59b697"
    ),
    "deep er": (
        "7c00000000000000000000000000000000000000000000000000000000000000100000004e002f0041000000"
        "000000000000000000000000000000000000000000000000000000002f00000000000000ffff000007000000"
        "050000006400650065007000200065007200000064006f00630073002f00000000000000"
    ),
    "implied": (
        "7200f34c004c006f000000000000000000000000000000000000000000000000100000004e002f0041000000"
        "000000000000000000000000000000000000000000000000000000002f00000000000000ffff000007000000"
        "0000000069006d0070006c006900650064000000000000636c61"
    ),
}


def item(name: str) -> bytes:
    """An item as a registry value holds it: with two zero bytes after it."""
    return bytes.fromhex(ITEMS[name]) + b"\x00\x00"


def bag_key(name: str, *children: tuple[bytes, object]):
    """A BagMRU key with numbered values, and a key for each with folders in it."""
    binary = reference.REG_BINARY
    values = [(str(number), binary, data) for number, (data, _) in enumerate(children)]
    values.append(("MRUListEx", binary, struct.pack("<i", -1)))
    subkeys = [bag_key(str(number), *below) for number, (_, below) in enumerate(children) if below]
    return reference.RegistryKey(name, values, subkeys)


def build_usrclass(*children) -> bytes:
    key = bag_key("BagMRU", *children)
    for name in ("Shell", "Windows", "Microsoft", "Software", "Local Settings", "ROOT"):
        key = reference.RegistryKey(name, [], [key])
    return reference.build_hive(key, _WRITTEN, "UsrClass.dat")


def zip_tree(*in_zip) -> bytes:
    """A hive in which a ZIP file on C: was shown as a folder."""
    on_drive = [(item("folder"), []), (item("zip"), list(in_zip))]
    return build_usrclass((item("this pc"), [(item("drive"), on_drive)]))


_IN_ZIP = ((item("docs"), [(item("deep er"), [])]), (item("implied"), []))


def test_items_made_by_windows():
    created = datetime(2026, 12, 26, 20, 0, 48, tzinfo=UTC)
    folder = parse_shell_item(item("folder"))
    assert (folder.kind, folder.name) == (ItemKind.FOLDER, "Plain folder \u00fc")
    assert (folder.created, folder.modified, folder.accessed) == (created,) * 3

    archive = parse_shell_item(item("zip"))
    assert (archive.kind, archive.name) == (ItemKind.FILE, "Sample files.zip")
    assert archive.modified == datetime(2026, 12, 26, 20, 2, 42, tzinfo=UTC)
    # What Windows gave as the file's number and sequence.
    assert (archive.file_number, archive.sequence) == (2824827, 29)

    docs = parse_shell_item(item("docs"))
    assert (docs.kind, docs.name) == (ItemKind.ZIP_FOLDER, "docs")
    assert docs.zip_time == "01/15/2025  12:00:02"
    assert parse_shell_item(item("implied")).zip_time == "N/A"


@pytest.mark.parametrize("kind", [0x00, 0x1F, 0x2F, 0x31, 0x74, 0xF3])
def test_leftover_bytes_do_not_hide_a_folder_in_a_zip(kind):
    data = bytearray(item("docs"))
    data[2] = kind
    assert parse_shell_item(bytes(data)).name == "docs"


@pytest.mark.parametrize("name", ITEMS)
def test_a_cut_off_item_is_never_an_error(name):
    data = item(name)
    for size in range(len(data) - 2):
        assert parse_shell_item(data[:size]).kind is ItemKind.UNRECOGNIZED
        # The same, with a size that fits what is left.
        parse_shell_item(struct.pack("<H", size) + data[2:size])


def test_paths_are_built_from_the_tree(tmp_path):
    hive = tmp_path / "UsrClass.dat"
    hive.write_bytes(zip_tree(*_IN_ZIP))
    bags = read_shellbags(RegistryHiveParser(hive).parse()[1])

    archive = "This PC\\C:\\Sample files.zip"
    assert {bag.path for bag in bags} == {
        "This PC",
        "This PC\\C:",
        "This PC\\C:\\Plain folder \u00fc",
        archive,
        f"{archive}\\docs",
        f"{archive}\\docs\\deep er",
        f"{archive}\\implied",
    }
    assert [bag.path for bag in bags if bag.is_zip_file] == [archive]


def test_a_missing_item_shows_in_the_path(tmp_path):
    hive = tmp_path / "UsrClass.dat"
    hive.write_bytes(zip_tree(*_IN_ZIP))
    values = RegistryHiveParser(hive).parse()[1]
    kept = [value for value in values if not value.key_path.endswith("BagMRU\\0")]
    [archive] = [bag for bag in read_shellbags(kept) if bag.is_zip_file]
    assert archive.path == "This PC\\[missing]\\Sample files.zip"
    assert archive.problem == "an item above it is missing"


def test_the_command_lists_every_folder(tmp_path, caplog):
    hive = tmp_path / "UsrClass.dat"
    hive.write_bytes(zip_tree(*_IN_ZIP))
    caplog.set_level("INFO")
    shellbags._main([str(hive)])

    lines = [message for message in caplog.messages if message.startswith("SHELLBAG ")]
    assert len(lines) == 7
    [archive] = [line for line in lines if "\\C:\\Sample files.zip |" in line]
    assert "File number=2824827, sequence=29" in archive
    assert "Listed 7 ShellBag(s)." in caplog.text
    assert "BagMRU\\0\\0\\1 (key last written 2026-12-26 21:00:00+00:00)" in archive


def test_an_unrecognized_item_is_listed_and_exits_with_3(tmp_path, caplog):
    hive = tmp_path / "UsrClass.dat"
    hive.write_bytes(build_usrclass((b"\x08\x00\x99abcde\x00\x00", [(item("folder"), [])])))
    caplog.set_level("INFO")
    with pytest.raises(SystemExit) as stopped:
        shellbags._main([str(hive)])

    assert stopped.value.code == 3
    unknown = "[item of type 0x99, 8 bytes, not recognized]"
    assert f"SHELLBAG {unknown}\\Plain folder \u00fc |" in caplog.text


def test_a_hive_without_shellbags_exits_with_1(tmp_path, caplog):
    hive = tmp_path / "SYSTEM"
    empty = reference.RegistryKey("ROOT", [], [])
    hive.write_bytes(reference.build_hive(empty, _WRITTEN, "SYSTEM"))
    with pytest.raises(SystemExit) as stopped:
        shellbags._main([str(hive)])
    assert stopped.value.code == 1
    assert "No BagMRU key was found" in caplog.text


def test_an_item_with_only_a_short_name():
    # Windows XP and earlier, and other programs, leave out the extension.
    data = bytes.fromhex("1a003100000000009a5d18a0100053484f525400000000000000") + b"\x00\x00"
    short = parse_shell_item(data)
    assert (short.kind, short.name) == (ItemKind.FOLDER, "SHORT")
    assert short.problem == "only the short name and modification time could be read"


def test_an_unknown_layout_falls_back_to_the_short_name():
    data = item("zip").replace(bytes.fromhex("09000400efbe"), bytes.fromhex("14000400efbe"))
    archive = parse_shell_item(data)
    assert archive.name == "SAMPLE~1.ZIP" and archive.problem


def test_a_longer_item_is_not_read_as_a_special_folder():
    data = b"\x3c\x00\x1f\x50" + b"\x11" * 56
    assert parse_shell_item(data).kind is ItemKind.UNRECOGNIZED


def test_data_after_an_item_is_reported():
    data = bytes.fromhex(ITEMS["drive"]) + item("zip")
    drive = parse_shell_item(data)
    assert drive.name == "C:"
    assert drive.problem == "112 bytes after the item were not read"


def test_a_value_of_another_type_is_listed(tmp_path):
    hive = tmp_path / "UsrClass.dat"
    hive.write_bytes(zip_tree())
    values = RegistryHiveParser(hive).parse()[1]
    changed = [
        replace(value, value_type=1, value_type_str="RegSZ")
        if value.key_path.endswith("BagMRU\\0\\0")
        else value
        for value in values
    ]
    problems = [bag.problem for bag in read_shellbags(changed) if bag.problem]
    assert problems == ["value of type RegSZ, not a shell item"] * 2
