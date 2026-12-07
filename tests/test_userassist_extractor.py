"""Tests for :mod:`corrobora.extractors.userassist`.

Every value here is synthetic: invented names and times, built in the
Windows 7 and later 72-byte layout.
"""

# pylint: disable=missing-function-docstring,too-few-public-methods

from __future__ import annotations

import codecs
import struct
from datetime import UTC, datetime

import pytest

from corrobora.extractors.userassist import USERASSIST_KEY_PATH, extract_userassist_evidence
from corrobora.models.evidence import EvidenceType, TimestampAnchor, TimestampSemantics
from corrobora.parsers.Base import ArtifactType
from corrobora.parsers.registry import RegistryValue

_EXECUTABLES = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"
_SHORTCUTS = "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}"
_COUNT_KEY = f"ROOT\\{USERASSIST_KEY_PATH}\\{_EXECUTABLES}\\Count"
_SYSTEM32 = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}"
_DECODED = _SYSTEM32 + r"\WindowsPowerShell\v1.0\powershell.exe"
_TIME = datetime(2026, 9, 27, 14, 31, 42, 123000, tzinfo=UTC)


def _ticks(moment: datetime) -> int:
    delta = moment - datetime(1601, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * 10_000_000 + delta.microseconds * 10


def _data(
    run_count: int = 4, focus_count: int = 3, focus_ms: int = 9000, ticks: int | None = None
) -> bytes:
    stamp = _ticks(_TIME) if ticks is None else ticks
    return (
        struct.pack("<IIII", 0, run_count, focus_count, focus_ms)
        + struct.pack("<10f", *([-1.0] * 10))
        + struct.pack("<iQI", -1, stamp, 0)
    )


def _value(
    decoded: str = _DECODED,
    key_path: str = _COUNT_KEY,
    value_type: int = 3,
    data: bytes | None = None,
) -> RegistryValue:
    raw = _data() if data is None else data
    return RegistryValue(
        key_path=key_path,
        name=codecs.encode(decoded, "rot13"),
        value_type=value_type,
        value_type_str="RegBin",
        data=raw,
        raw_data=raw.hex(),
        raw_data_bytes=raw,
    )


class TestExecutableEntries:
    """UserAssist executable values that should produce evidence."""

    def test_extracts_execution_evidence(self):
        value = _value()
        [item] = extract_userassist_evidence(value, r"Users\analyst\NTUSER.DAT")
        assert item.artifact_type is ArtifactType.USERASSIST
        assert item.evidence_type is EvidenceType.PROGRAM_EXECUTION
        assert item.subject == "powershell.exe"
        assert item.subject_raw == _DECODED
        assert item.timestamp == _TIME
        assert item.timestamp_semantics is TimestampSemantics.USERASSIST_LAST_RUN
        assert item.source_path == r"Users\analyst\NTUSER.DAT"
        # The reference keeps the value name exactly as stored (ROT13).
        assert item.record_ref == f"{_COUNT_KEY}\\{value.name}"

    def test_metadata(self):
        value = _value()
        [item] = extract_userassist_evidence(value, "NTUSER.DAT")
        assert item.metadata["guid"] == _EXECUTABLES
        assert item.metadata["encoded_name"] == value.name
        assert item.metadata["run_count"] == 4
        assert item.metadata["focus_count"] == 3
        assert item.metadata["focus_time_ms"] == 9000
        assert item.metadata["data_format"] == "windows7+"
        assert item.metadata["raw_data"] == value.raw_data

    def test_last_run_is_start_anchored(self):
        assert TimestampSemantics.USERASSIST_LAST_RUN.anchor is TimestampAnchor.PROCESS_START

    @pytest.mark.parametrize("name", ["EDIT.COM", "Bubbles.scr"])
    def test_other_executable_types(self, name):
        [item] = extract_userassist_evidence(_value(_SYSTEM32 + "\\" + name), "NTUSER.DAT")
        assert item.subject == name.lower()

    def test_drive_path_name(self):
        [item] = extract_userassist_evidence(
            _value(r"C:\Tools\Portable\SomeTool.EXE"), "NTUSER.DAT"
        )
        assert item.subject == "sometool.exe"

    def test_key_path_matched_case_insensitively(self):
        key = _COUNT_KEY.upper().replace("ROOT", "CMI-CreateHive{0000}")
        [item] = extract_userassist_evidence(_value(key_path=key), "NTUSER.DAT")
        assert item.metadata["guid"] == _EXECUTABLES.upper()

    def test_zero_filetime_gives_no_timestamp(self):
        [item] = extract_userassist_evidence(_value(data=_data(ticks=0)), "NTUSER.DAT")
        assert item.timestamp is None
        assert item.metadata["run_count"] == 4

    def test_out_of_range_filetime_gives_no_timestamp(self):
        [item] = extract_userassist_evidence(_value(data=_data(ticks=2**64 - 1)), "NTUSER.DAT")
        assert item.timestamp is None

    @pytest.mark.parametrize("size", [16, 0, 71, 73])
    def test_other_data_size_kept_without_timestamp(self, size):
        [item] = extract_userassist_evidence(_value(data=bytes(size)), "NTUSER.DAT")
        assert item.timestamp is None
        assert item.metadata["data_format"] == f"unrecognized ({size} bytes; expected 72)"
        assert "run_count" not in item.metadata


class TestSkipped:
    """Values that are not UserAssist executable entries."""

    @pytest.mark.parametrize(
        "decoded",
        [
            "UEME_CTLSESSION",
            "UEME_CTLCUACount:ctor",
            r"{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}\Accessories\Paint.lnk",
            "Microsoft.Windows.Explorer",
            r"C:\Users\analyst\Documents\notes.txt",
        ],
    )
    def test_non_executable_names(self, decoded):
        assert not extract_userassist_evidence(_value(decoded), "NTUSER.DAT")

    def test_shortcut_key_executable_name_is_still_read(self):
        # Entries are kept by name, not by GUID.
        key = f"ROOT\\{USERASSIST_KEY_PATH}\\{_SHORTCUTS}\\Count"
        [item] = extract_userassist_evidence(_value(key_path=key), "NTUSER.DAT")
        assert item.metadata["guid"] == _SHORTCUTS

    @pytest.mark.parametrize(
        "key_path",
        [
            f"ROOT\\{USERASSIST_KEY_PATH}\\{_EXECUTABLES}",
            f"ROOT\\{USERASSIST_KEY_PATH}",
            f"ROOT\\{USERASSIST_KEY_PATH}\\{_EXECUTABLES}\\Count\\Deeper",
            r"ROOT\Software\Microsoft\Windows\CurrentVersion\Run",
            r"ROOT\ControlSet001\Services\bam\State\UserSettings\S-1-5-21-1",
        ],
    )
    def test_other_keys(self, key_path):
        assert not extract_userassist_evidence(_value(key_path=key_path), "NTUSER.DAT")

    def test_non_binary_value(self):
        assert not extract_userassist_evidence(_value(value_type=4), "NTUSER.DAT")
