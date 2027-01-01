"""``corrobora-case --applications``: which artifact types have a program's name.

How names are found and counted is tested in ``test_app_corroboration.py``.
Results are tested here with public files, checked by SHA-256, in the folder
that ``CORROBORA_TEST_IMAGES`` names. Without them, these tests are skipped:

- ``Unknown_xw_MFT``: ``Windows/NTFSArtifacts/MFT/Unknown/xw/$MFT``, with
  damaged records, in https://github.com/AndrewRathbun/DFIRArtifactMuseum
- ``Setup.evtx``: ``Windows/System32/winevt/Logs/Setup.evtx`` in the 2018 Lone
  Wolf image, https://digitalcorpora.org/corpora/scenarios/2018-lone-wolf-scenario/

On GitHub, only the ``$MFT`` is there, so the tests that need the event log are
skipped. The others run with the ``$MFT`` alone, and with both files.
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest

from corrobora.parsers import case_ingest
from corrobora.parsers.source_files import INCOMPLETE_EXIT_CODE
from corrobora.rules.app_corroboration import DISCLAIMER, MATCHING_NOTE

_PUBLIC_FILES = {
    "Unknown_xw_MFT": "2811d925d87be7e90cdc7943432a32b8c22f141c4eeb13ca708e0a67f12cfe08",
    "Setup.evtx": "e2a0008c49289d6c3ac0c64add6495a0845ceb04d1a38c8463427a264ff5c90d",
}
_MFT_ONLY = ["Unknown_xw_MFT"]
_MFT_AND_LOG = ["Unknown_xw_MFT", "Setup.evtx"]
_needs_the_log = pytest.mark.parametrize(
    "public_case", [_MFT_AND_LOG], indirect=True, ids=["mft-and-log"]
)


def _run(*args) -> int:
    try:
        case_ingest._main([str(arg) for arg in args])
    except SystemExit as stop:
        return int(stop.code or 0)
    return 0


@pytest.fixture(params=[_MFT_ONLY, _MFT_AND_LOG], ids=["mft-only", "mft-and-log"])
def public_case(request, tmp_path):
    """A case folder with copies of public files, checked before and after."""
    source = os.environ.get("CORROBORA_TEST_IMAGES")
    folder = tmp_path / "public case"
    folder.mkdir()
    files = {name: _PUBLIC_FILES[name] for name in request.param}
    for name, sha256 in files.items():
        path = Path(source or "", name)
        if not source or not path.is_file():
            pytest.skip(f"needs {name} in the folder CORROBORA_TEST_IMAGES")
        shutil.copyfile(path, folder / name)
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == sha256
    yield folder
    assert {path.name for path in folder.iterdir()} == set(files)
    for name, sha256 in files.items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == sha256


def _text(case: Path, output: Path, *options) -> str:
    options = ("--format", "json", "--output", output, *options)
    # The public $MFT is damaged, so the run is never complete.
    assert _run(case, "--analyze", *options) == INCOMPLETE_EXIT_CODE
    return output.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (["--applications"], "--applications requires --analyze"),
        (
            ["--analyze", "--applications", "--format", "html", "--output", "report.html"],
            "--applications requires --format text or json",
        ),
    ],
)
def test_options_that_do_not_fit(tmp_path, capsys, options, message):
    assert _run(tmp_path, *options) == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("more", [(), ("--relative-paths",), ("--record-times",)])
def test_the_json_only_gets_one_more_entry(public_case, tmp_path, more):
    plain = _text(public_case, tmp_path / "plain.json", *more)
    document = json.loads(_text(public_case, tmp_path / "apps.json", "--applications", *more))

    applications = document.pop("applications")
    if "--record-times" in more:
        assert document == json.loads(plain)
    else:
        assert json.dumps(document, indent=2, ensure_ascii=False) + "\n" == plain
    assert applications["programs"]
    assert applications["notes"] == [DISCLAIMER, MATCHING_NOTE]


def test_every_program_has_its_counts_and_places_but_no_score(public_case, tmp_path):
    has_log = (public_case / "Setup.evtx").exists()
    options = ("--applications", "--relative-paths")
    programs = json.loads(_text(public_case, tmp_path / "a.json", *options))["applications"][
        "programs"
    ]

    assert programs
    for program in programs:
        assert set(program) == {
            "application", "found_in", "examined", "assessment", "artifact_types"
        }
        places = program["artifact_types"]
        assert list(places) == ["prefetch", "registry", "evtx", "mft"]
        states = [place["status"] for place in places.values()]
        log_state = "not_found" if has_log else "not_examined"
        assert states == ["not_examined", "not_examined", log_state, "found"]
        assert (program["found_in"], program["examined"]) == (1, 2 if has_log else 1)
        expected = "1 of 2" if has_log else "Cannot be corroborated"
        assert expected in program["assessment"]
        assert places["mft"]["detail"].startswith("MFT record #")
    names = [program["application"] for program in programs]
    assert names == sorted(set(names))


@_needs_the_log
def test_one_artifact_type_can_not_corroborate(public_case, tmp_path):
    options = ("--applications", "--artifact", "mft")
    programs = json.loads(_text(public_case, tmp_path / "a.json", *options))["applications"][
        "programs"
    ]

    assert programs
    for program in programs:
        assert program["examined"] == 1
        assert "Cannot be corroborated" in program["assessment"]
        places = program["artifact_types"]
        # The case has an event log that was left out, but no Prefetch file.
        assert places["evtx"] == {
            "status": "not_examined",
            "detail": "Not examined, by choice: 1 Event Log file(s) in the case were left out "
            "(see 'skipped').",
        }
        assert places["prefetch"]["detail"] == "Not examined -- no Prefetch data was loaded."


def test_the_text_says_the_same_as_the_json(public_case, tmp_path, caplog):
    programs = json.loads(_text(public_case, tmp_path / "a.json", "--applications"))[
        "applications"
    ]["programs"]
    caplog.clear()

    with caplog.at_level("INFO"):
        assert _run(public_case, "--analyze", "--applications") == INCOMPLETE_EXIT_CODE

    if (public_case / "Setup.evtx").exists():
        other_types = "Not found: Event Log | Not examined: Prefetch, Registry"
    else:
        other_types = "Not examined: Prefetch, Registry, Event Log"
    lines = [record.getMessage() for record in caplog.records]
    assert [line for line in lines if line.startswith("Application: ")] == [
        f"Application: {program['application']} | {program['assessment']} | "
        f"{program['artifact_types']['mft']['detail']} | {other_types}"
        for program in programs
    ]
    assert f"Applications: {len(programs)} program name(s)." in lines
    assert lines[-2:] == [MATCHING_NOTE, DISCLAIMER]


@_needs_the_log
def test_no_program_names_is_said_too(public_case, caplog):
    with caplog.at_level("INFO"):
        assert _run(public_case, "--analyze", "--applications", "--artifact", "evtx") == 0

    assert "no program names in the Prefetch and $MFT data read" in caplog.text


def test_without_the_option_the_text_has_no_applications(public_case, caplog):
    with caplog.at_level("INFO"):
        assert _run(public_case, "--analyze") == INCOMPLETE_EXIT_CODE

    assert "Application" not in caplog.text


def test_the_gui_shows_the_same(public_case, tmp_path, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PyQt5.QtWidgets")
    gui = pytest.importorskip("corrobora.parsers.corrobora_gui")
    _application = widgets.QApplication.instance() or widgets.QApplication([])
    programs = json.loads(_text(public_case, tmp_path / "a.json", "--applications"))[
        "applications"
    ]["programs"]
    window = gui.CorroboraMainWindow()
    found = case_ingest.load_case(public_case)
    window._handle_analysis_result(
        gui.run_analysis(
            *(list(getattr(found, field)) for field, _ in case_ingest.ARTIFACT_TYPES.values())
        )
    )

    tree = window._corroboration_tree
    rows = [tree.topLevelItem(index) for index in range(tree.topLevelItemCount())]
    status = {"found": "✓ Found", "not_found": "✗ Not Found", "not_examined": "– Not Examined"}
    assert [
        (row.text(0), [row.child(index).text(1) for index in range(row.childCount())])
        for row in rows
    ] == [
        (
            program["application"],
            [status[place["status"]] for place in program["artifact_types"].values()],
        )
        for program in programs
    ]
    for row, program in zip(rows, programs, strict=True):
        if program["examined"] < 2:
            assert row.text(1) == f"{program['found_in']} of {program['examined']} examined"
        else:
            assert int(row.text(1)) == round(100 * program["found_in"] / program["examined"])
    window.close()
