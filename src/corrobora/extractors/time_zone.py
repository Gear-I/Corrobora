"""The UTC offsets a computer can use, from its SYSTEM hive.

``ControlSetNNN\\Control\\TimeZoneInformation`` holds a time zone setting for
each control set, and all of them are used. An earlier setting may not be
there.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..rules.base import RegistryValueEntry

_KEY = ["control", "timezoneinformation"]
_BIAS = "bias"
_SEASONAL = ("standardbias", "daylightbias")


def utc_offsets(entries: Iterable[RegistryValueEntry]) -> dict[timedelta, str]:
    """Read the standard and daylight-saving offsets of each SYSTEM hive.

    Args:
        entries: Parsed registry values.

    Returns:
        Each offset (local time minus UTC, so negative west of Greenwich),
        with the path of the hive it came from. Empty if there is no
        readable time zone.
    """
    keys: dict[tuple[str, str], dict[str, int]] = {}
    for entry in entries:
        value = entry.value
        if value.key_path.lower().split("\\")[-2:] != _KEY or len(value.raw_data_bytes) != 4:
            continue
        # Signed, though the registry type (REG_DWORD) isn't.
        minutes = int.from_bytes(value.raw_data_bytes, "little", signed=True)
        keys.setdefault((entry.source_path, value.key_path), {})[value.name.lower()] = minutes

    offsets: dict[timedelta, str] = {}
    for (source_path, _key_path), minutes_by_name in keys.items():
        if _BIAS not in minutes_by_name:
            continue
        for name in _SEASONAL:
            # Windows stores what to add to local time to get UTC.
            to_utc = minutes_by_name[_BIAS] + minutes_by_name.get(name, 0)
            offsets.setdefault(timedelta(minutes=-to_utc), source_path)
    return offsets


def offset_label(offset: timedelta) -> str:
    """Write an offset as ``UTC-05:00``."""
    minutes = int(offset / timedelta(minutes=1))
    return f"UTC{'-' if minutes < 0 else '+'}{abs(minutes) // 60:02}:{abs(minutes) % 60:02}"
