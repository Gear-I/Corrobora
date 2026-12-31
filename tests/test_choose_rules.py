"""``corrobora-case``: choosing rules and artifact types, and the GUI's profiles.

Wrong options and profiles are refused before anything is read, so those
tests need no evidence. Results are tested with public files, checked by
SHA-256, in the folder that ``CORROBORA_TEST_IMAGES`` names. Without them,
these tests are skipped:

- ``Unknown_NIST_DFR-16_MFT``: ``Windows/NTFSArtifacts/MFT/Unknown/NIST/DFR-16/$MFT`` in
  https://github.com/AndrewRathbun/DFIRArtifactMuseum
- ``Setup.evtx``: ``Windows/System32/winevt/Logs/Setup.evtx`` in the 2018 Lone
  Wolf image, https://digitalcorpora.org/corpora/scenarios/2018-lone-wolf-scenario/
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
from corrobora.rules import json_report
from corrobora.rules.rule_registry import RULE_REGISTRY
from corrobora.rules.selection import (
    CHOICE_NOTE,
    RULE_DESCRIPTIONS,
    Selection,
    read_profile,
    select,
)

_PUBLIC_FILES = {
    "Unknown_NIST_DFR-16_MFT": "9d42474a778c6c5c817c8b0ec59607df637eff24917e6266602d78fbd97b95f6",
    "Setup.evtx": "e2a0008c49289d6c3ac0c64add6495a0845ceb04d1a38c8463427a264ff5c90d",
}
_MFT_RULE = "mft_si_older_than_fn"
_OLD_MFT_RULE = "mft_timestomping_detected"
_GAP_RULE = "evtx_record_number_gap"


def _run(*args) -> int:
    try:
        case_ingest._main([str(arg) for arg in args])
    except SystemExit as stop:
        return int(stop.code or 0)
    return 0


@pytest.fixture
def unread_case(tmp_path, monkeypatch) -> Path:
    """An empty folder. Loading it fails the test."""

    def unexpected(*_args, **_kwargs):
        pytest.fail("the evidence was processed")

    monkeypatch.setattr(case_ingest, "load_case", unexpected)
    folder = tmp_path / "case"
    folder.mkdir()
    return folder


@pytest.fixture
def public_case(tmp_path):
    """A case folder with copies of the public files, checked before and after."""
    source = os.environ.get("CORROBORA_TEST_IMAGES")
    folder = tmp_path / "public case"
    folder.mkdir()
    for name, sha256 in _PUBLIC_FILES.items():
        path = Path(source or "", name)
        if not source or not path.is_file():
            pytest.skip(f"needs {name} in the folder CORROBORA_TEST_IMAGES")
        shutil.copyfile(path, folder / name)
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == sha256
    yield folder
    assert {path.name for path in folder.iterdir()} == set(_PUBLIC_FILES)
    for name, sha256 in _PUBLIC_FILES.items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == sha256


def _document(case: Path, output: Path, *options) -> dict:
    options = ("--format", "json", "--output", output, *options)
    assert _run(case, "--analyze", *options) == 0
    return json.loads(output.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# Options and profiles, without evidence
# --------------------------------------------------------------------------


def test_the_rules_are_listed_without_a_case(capsys):
    assert _run("--list-rules") == 0

    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[:2] for line in lines] == [
        [name, rule.category] for name, rule in RULE_REGISTRY.items()
    ]
    assert set(RULE_DESCRIPTIONS) == set(RULE_REGISTRY)
    for line, text in zip(lines, RULE_DESCRIPTIONS.values(), strict=True):
        assert line.endswith(text)


@pytest.mark.parametrize("option", ["--rule", "--artifact"])
def test_an_unknown_name_is_refused_with_the_valid_ones(unread_case, capsys, option):
    assert _run(unread_case, "--analyze", option, "nonsense") == 2

    error = capsys.readouterr().err
    assert option in error and "nonsense" in error
    for name in RULE_REGISTRY if option == "--rule" else case_ingest.ARTIFACT_TYPES:
        assert name in error.split("nonsense")[1]


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ("--rule {rule}", "--rule requires --analyze"),
        ("--artifact mft", "--artifact requires --analyze"),
        ("--profile {profile}", "--profile requires --analyze"),
        ("--save-profile {new}", "--save-profile requires --analyze"),
        ("--analyze --profile {profile} --rule {rule}", "can't be combined"),
        ("--analyze --profile {profile} --artifact mft", "can't be combined"),
        ("--analyze --profile {missing}", "can't be used"),
        ("--analyze --profile=", "--profile requires the name of a file"),
        ("--analyze --save-profile=", "--save-profile requires the name of a file"),
        ("--analyze --save-profile {profile}", "add --force"),
        ("--analyze --save-profile {case}/p.json --force", "must not write into the evidence"),
        (
            "--analyze --profile {profile} --save-profile {profile} --force",
            "must not write into the evidence",
        ),
        (
            "--analyze --format json --output {new} --save-profile {new}",
            "must be different files",
        ),
        ("--analyze --force", "--force requires --output"),
    ],
)
def test_options_that_can_not_be_used(unread_case, tmp_path, capsys, options, message):
    profile = tmp_path / "profile.json"
    profile.write_text("{}", encoding="utf-8")
    names = {"rule": _GAP_RULE, "profile": profile, "case": unread_case}
    names |= {"new": tmp_path / "new.json", "missing": tmp_path / "missing.json"}

    assert _run(unread_case, *(word.format(**names) for word in options.split())) == 2

    assert message in capsys.readouterr().err
    assert profile.read_text(encoding="utf-8") == "{}"
    assert {path.name for path in tmp_path.iterdir()} == {"case", "profile.json"}
    assert not list(unread_case.iterdir())


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ('{"rules": {"nonsense": true}}', "unknown rule 'nonsense'; valid are: prefetch_"),
        ('{"rules": {"nonsense": false}}', "unknown rule 'nonsense'"),
        ('{"artifact_categories": {"evtx": true}}', "valid are: evtx_paths, registry_paths"),
        ('{"rule": {}}', "unknown entry 'rule'"),
        (f'{{"rules": {{"{_GAP_RULE}": 1}}}}', "must be true or false"),
        ('{"rules": ["a"]}', "'rules' must be a JSON object"),
        (f'{{"rules": {{"{_GAP_RULE}": true, "{_GAP_RULE}": false}}}}', "given twice"),
        (f'{{"rules": {{"{_MFT_RULE}": true, "{_OLD_MFT_RULE}": false}}}}', "earlier name"),
        (json.dumps({"rules": dict.fromkeys(RULE_REGISTRY, False)}), "leaves out every rule"),
        (
            json.dumps(
                {
                    "artifact_categories": {
                        field: False for field, _ in case_ingest.ARTIFACT_TYPES.values()
                    }
                }
            ),
            "leaves out every artifact category",
        ),
        ("[]", "must be one JSON object"),
        ("", "Expecting value"),
        ("[" * 200_000, "can't be used"),
    ],
)
def test_a_wrong_profile_is_refused(unread_case, tmp_path, capsys, content, message):
    profile = tmp_path / "profile.json"
    profile.write_text(content, encoding="utf-8")

    assert _run(unread_case, "--analyze", "--profile", profile) == 2

    error = capsys.readouterr().err
    assert "--profile" in error and message in error


def test_what_a_profile_does_not_name_is_included(tmp_path):
    profile = tmp_path / "profile.json"
    profile.write_text("{}", encoding="utf-8")
    assert read_profile(profile) == Selection()

    profile.write_text(f'{{"rules": {{"{_OLD_MFT_RULE}": false}}}}', encoding="utf-8-sig")
    assert read_profile(profile).rule_names == set(RULE_REGISTRY) - {_MFT_RULE}


def test_names_can_be_old_or_repeated_and_the_order_does_not_matter():
    chosen = select([_OLD_MFT_RULE, _GAP_RULE, _MFT_RULE], ["mft", "evtx", "mft"])

    assert chosen == select([_GAP_RULE, _MFT_RULE], ["evtx", "mft"])
    assert [rule.rule_name for rule in chosen.rules()] == [_GAP_RULE, _MFT_RULE]


def test_choosing_everything_is_no_choice():
    assert select().everything
    assert select(RULE_REGISTRY, case_ingest.ARTIFACT_TYPES).everything


def test_the_hash_note_names_no_file_that_was_left_out():
    unread = (("vol_0:/Windows/System32/config/SYSTEM", "could not be read from the image"),)
    found = case_ingest.DiscoveredArtifacts(
        evtx_paths=(),
        registry_paths=(),
        prefetch_paths=("vol_0/A.TXT_B.EXE-1.pf",),
        mft_paths=("vol_0/$MFT",),
        unclassified_count=1,
        unread=unread,
        origin="disk_image",
        stream_sources=(("vol_0/A.TXT_B.EXE-1.pf", "vol_0:/Windows/Prefetch/A.TXT:B.EXE-1.pf"),),
        zip_paths=("vol_0/a.zip",),
        zip_sources=(("vol_0/a.zip", "vol_0:/a.zip"),),
    )

    mft = select(artifact_types=["mft"]).chosen(found)
    prefetch = select(artifact_types=["prefetch"]).chosen(found)

    assert "B.EXE" not in mft.hash_note and "a.zip" in mft.hash_note
    assert "B.EXE" in prefetch.hash_note and "a.zip" not in prefetch.hash_note
    assert Selection().chosen(found) == found
    # What could not be opened is always reported.
    assert mft.unread == prefetch.unread == unread


# --------------------------------------------------------------------------
# Profiles and the GUI
# --------------------------------------------------------------------------


@pytest.fixture
def window(monkeypatch):
    """The GUI's window, not shown."""
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    corrobora_gui = pytest.importorskip("corrobora.parsers.corrobora_gui")
    widgets = pytest.importorskip("PyQt5.QtWidgets")
    app = widgets.QApplication.instance() or widgets.QApplication([])
    shown = corrobora_gui.CorroboraMainWindow()
    yield shown
    shown.close()
    shown.deleteLater()
    app.processEvents()


def test_the_names_are_those_of_the_gui():
    corrobora_gui = pytest.importorskip("corrobora.parsers.corrobora_gui")
    assert tuple(case_ingest.ARTIFACT_TYPES.values()) == corrobora_gui._ARTIFACT_CATEGORIES


def test_the_gui_loads_a_profile_and_saves_the_same_one(window, tmp_path, monkeypatch):
    dialogs = pytest.importorskip("PyQt5.QtWidgets").QFileDialog
    chosen = select([_GAP_RULE, _MFT_RULE], ["evtx", "registry"])
    ours, theirs = tmp_path / "ours.json", tmp_path / "theirs.json"
    case_ingest._save_profile(chosen, ours, False)
    monkeypatch.setattr(dialogs, "getOpenFileName", lambda *_a, **_k: (str(ours), ""))
    monkeypatch.setattr(dialogs, "getSaveFileName", lambda *_a, **_k: (str(theirs), ""))

    window._load_profile()
    window._save_profile()

    assert {rule.rule_name for rule in window._selected_rules()} == chosen.rule_names
    assert theirs.read_text(encoding="utf-8") == ours.read_text(encoding="utf-8")
    assert read_profile(theirs) == chosen


# --------------------------------------------------------------------------
# Results, with public files
# --------------------------------------------------------------------------


def test_only_the_chosen_files_are_read_and_the_rest_is_listed(public_case, tmp_path):
    everything = _document(public_case, tmp_path / "all.json", "--relative-paths")
    chosen = _document(
        public_case, tmp_path / "mft.json", "--relative-paths", "--artifact", "mft"
    )

    assert "skipped" not in everything
    assert chosen["artifacts"]["evtx"] == []
    assert [file["kind"] for file in chosen["source_files"]] == ["mft"]
    assert chosen["skipped"] == {
        "artifacts": {"evtx": ["Setup.evtx"], "registry": [], "prefetch": []},
        "rules": [],
        "note": CHOICE_NOTE,
    }
    assert chosen["rules"] == everything["rules"]
    assert chosen["findings"] == [
        finding for finding in everything["findings"] if finding["rule"] == _MFT_RULE
    ]
    assert chosen["findings"]


def test_only_the_chosen_rules_run_and_the_rest_is_listed(public_case, tmp_path):
    everything = _document(public_case, tmp_path / "all.json")
    chosen = _document(public_case, tmp_path / "gap.json", "--rule", _GAP_RULE)

    assert [rule["rule"] for rule in chosen["rules"]] == [_GAP_RULE]
    assert chosen["skipped"]["artifacts"] == {}
    assert chosen["skipped"]["rules"] == [
        rule for rule in everything["rules"] if rule["rule"] != _GAP_RULE
    ]
    assert chosen["source_files"] == everything["source_files"]
    assert chosen["findings"] == [
        finding for finding in everything["findings"] if finding["rule"] == _GAP_RULE
    ]


def test_choosing_everything_gives_the_same_bytes(public_case, tmp_path):
    options = [word for name in RULE_REGISTRY for word in ("--rule", name)]
    options += [word for name in case_ingest.ARTIFACT_TYPES for word in ("--artifact", name)]
    plain, chosen = tmp_path / "plain.json", tmp_path / "chosen.json"

    _document(public_case, plain)
    _document(public_case, chosen, *options)

    assert chosen.read_bytes() == plain.read_bytes()


def test_a_saved_profile_repeats_the_run(public_case, tmp_path):
    profile, first, second = (tmp_path / name for name in ("p.json", "1.json", "2.json"))
    choice = ("--artifact", "mft", "--rule", _OLD_MFT_RULE)

    _document(public_case, first, *choice, "--save-profile", profile)
    _document(public_case, second, "--profile", profile)

    assert second.read_bytes() == first.read_bytes()
    assert _OLD_MFT_RULE not in profile.read_text(encoding="utf-8")


def test_force_replaces_a_profile_without_an_output(public_case, tmp_path):
    profile = tmp_path / "p.json"
    profile.write_text("earlier", encoding="utf-8")

    options = ("--artifact", "evtx", "--save-profile", profile, "--force")
    assert _run(public_case, "--analyze", *options) == 0

    assert read_profile(profile) == select(artifact_types=["evtx"])


def test_text_and_html_list_what_was_left_out(public_case, tmp_path, caplog):
    choice = ("--artifact", "evtx", "--rule", _GAP_RULE)
    report = tmp_path / "report.html"

    with caplog.at_level("INFO"):
        assert _run(public_case, "--analyze", *choice) == 0
    assert _run(public_case, "--analyze", *choice, "--format", "html", "--output", report) == 0

    for text in (caplog.text, report.read_text(encoding="utf-8")):
        assert "Not examined, by choice: 1 MFT file(s)" in text
        assert "Not examined, by choice: 0 Registry file(s)" in text
        assert f"Rule not run, by choice: {_MFT_RULE}" in text
        assert f"Rule not run, by choice: {_GAP_RULE}" not in text
        assert CHOICE_NOTE in text


def test_a_choice_that_leaves_no_file_is_a_warning(public_case, caplog):
    assert _run(public_case, "--analyze", "--artifact", "prefetch") == 0
    assert "none of the chosen types" in caplog.text


@pytest.mark.parametrize("kind", ["evtx", "mft"])
def test_the_gui_finds_the_same_with_the_same_profile(public_case, kind):
    corrobora_gui = pytest.importorskip("corrobora.parsers.corrobora_gui")
    chosen = select(artifact_types=[kind])
    found = case_ingest.load_case(public_case)
    paths = [list(getattr(chosen.chosen(found), field)) for field, _ in
             case_ingest.ARTIFACT_TYPES.values()]

    outcome = corrobora_gui.run_analysis(*paths, chosen.rules())

    run = json_report.run_case(str(public_case), selection=chosen)
    assert run.findings == outcome.findings
