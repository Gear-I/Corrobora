"""Unit tests for corrobora.parsers.disk_image.

Only the pure, framework-independent logic is covered here (image-type
detection from a file extension). tests/test_reference_image.py tests the
extraction from a raw NTFS volume. Partition tables and the E01, VHD/VHDX
and VMDK formats have no synthetic image, so they are only verified
manually. tests/test_case_ingest.py's
TestLoadCaseFromDiskImage covers the *wiring* (that load_case()
correctly routes image extensions here) using deliberately invalid
image content, which doesn't require a real image either.

Requires the optional 'images' extra; skips entirely if it isn't
installed.
"""

# pylint: disable=missing-function-docstring
# Test function names are self-descriptive; per-test docstrings would
# just restate the name.

from __future__ import annotations

import pytest

disk_image = pytest.importorskip("corrobora.parsers.disk_image")

from corrobora.parsers.case_ingest import (  # noqa: E402 pylint: disable=wrong-import-position
    _IMAGE_SUFFIXES,
)


class TestDetectImageKind:
    """Tests for _detect_image_kind()'s extension-based classification."""

    @pytest.mark.parametrize("suffix", [".e01", ".E01", ".ex01", ".Ex01"])
    def test_ewf_extensions(self, suffix: str) -> None:
        assert disk_image._detect_image_kind(  # pylint: disable=protected-access
            f"case{suffix}"
        ) == "ewf"

    @pytest.mark.parametrize("suffix", [".vhd", ".VHD", ".vhdx", ".VHDX"])
    def test_vhdi_extensions(self, suffix: str) -> None:
        assert disk_image._detect_image_kind(  # pylint: disable=protected-access
            f"case{suffix}"
        ) == "vhdi"

    @pytest.mark.parametrize("suffix", [".vmdk", ".VMDK"])
    def test_vmdk_extensions(self, suffix: str) -> None:
        assert disk_image._detect_image_kind(  # pylint: disable=protected-access
            f"case{suffix}"
        ) == "vmdk"

    @pytest.mark.parametrize("suffix", [".raw", ".img", ".dd", ".txt", ""])
    def test_everything_else_is_raw(self, suffix: str) -> None:
        assert disk_image._detect_image_kind(  # pylint: disable=protected-access
            f"case{suffix}"
        ) == "raw"


def test_image_suffixes_kept_in_sync_with_case_ingest() -> None:
    # case_ingest.py deliberately duplicates this set rather than
    # importing disk_image.py (to avoid pulling in its C-extension
    # dependencies for ordinary folder/zip usage) -- this test is the
    # guard against the two silently drifting apart.
    assert disk_image.IMAGE_SUFFIXES == _IMAGE_SUFFIXES
