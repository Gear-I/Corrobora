"""Tests for case-relative display paths."""

# pylint: disable=missing-function-docstring
# Test function names are self-descriptive.

from __future__ import annotations

import os

from corrobora.correlation.paths import CasePathDisplay
from corrobora.parsers.case_ingest import DiscoveredArtifacts


def _artifacts(*, evtx=(), registry=(), prefetch=(), mft=()) -> DiscoveredArtifacts:
    return DiscoveredArtifacts(
        evtx_paths=tuple(evtx),
        registry_paths=tuple(registry),
        prefetch_paths=tuple(prefetch),
        mft_paths=tuple(mft),
        unclassified_count=0,
    )


def test_folder_case_paths_are_relative_with_forward_slashes(tmp_path):
    case = tmp_path / "case01"
    case.mkdir()
    pf = str(case / "Windows" / "Prefetch" / "CMD.EXE-0BD30981.pf")
    display = CasePathDisplay(case, _artifacts(prefetch=[pf]))

    assert display.root == str(case)
    assert display(pf) == "Windows/Prefetch/CMD.EXE-0BD30981.pf"


def test_archive_case_root_is_the_folder_its_artifacts_share(tmp_path):
    extracted = tmp_path / "extract" / "C"
    evtx = str(extracted / "Windows" / "System32" / "winevt" / "Logs" / "Security.evtx")
    pf = str(extracted / "Windows" / "Prefetch" / "CMD.EXE-0BD30981.pf")
    display = CasePathDisplay(tmp_path / "case.zip", _artifacts(evtx=[evtx], prefetch=[pf]))

    assert display.root == str(extracted / "Windows")
    assert display(pf) == "Prefetch/CMD.EXE-0BD30981.pf"


def test_archive_case_with_no_artifacts_uses_the_archive_folder(tmp_path):
    display = CasePathDisplay(tmp_path / "case.zip", _artifacts())

    assert display.root == str(tmp_path)


def test_scrub_removes_the_case_root_from_free_text(tmp_path):
    case = tmp_path / "case01"
    case.mkdir()
    display = CasePathDisplay(case, _artifacts())
    pf = os.path.join("Windows", "Prefetch", "CMD.EXE-0BD30981.pf")
    text = f"Prefetch source: {case}{os.sep}{pf}\nLoaded case {case}"

    assert display.scrub(text) == f"Prefetch source: {pf}\nLoaded case ."
    assert str(tmp_path) not in display.scrub(text)
