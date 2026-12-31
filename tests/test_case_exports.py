"""``corrobora-case``: the HTML report and the exact ``$MFT`` times.

Two kinds of tests:

- Wrong options and case data are refused before anything is read, so these
  use empty files that only have the names of evidence.
- Results are tested with public ``$MFT`` files, checked by SHA-256. These
  tests are skipped unless the setting ``CORROBORA_TEST_IMAGES`` names a
  folder that holds them. All are from ``Windows/NTFSArtifacts/MFT/Unknown`` in
  https://github.com/AndrewRathbun/DFIRArtifactMuseum:

  - ``Unknown_NIST_DFR-16_MFT``: ``NIST/DFR-16/$MFT``
  - ``Unknown_xw_MFT``: ``xw/$MFT``, with damaged records
  - ``Unknown_tdungan_MFT``: ``tdungan/$MFT.7z``, unpacked
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import hashlib
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from corrobora.parsers import case_ingest
from corrobora.rules import json_report
from corrobora.rules.html_report import read_case_data
from corrobora.rules.json_report import write_document_with_times

_PUBLIC_FILES = {
    "nist": (
        "Unknown_NIST_DFR-16_MFT",
        "9d42474a778c6c5c817c8b0ec59607df637eff24917e6266602d78fbd97b95f6",
    ),
    "xw": (
        "Unknown_xw_MFT",
        "2811d925d87be7e90cdc7943432a32b8c22f141c4eeb13ca708e0a67f12cfe08",
    ),
    "tdungan": (
        "Unknown_tdungan_MFT",
        "bd96a16ee812f9c7724ef31a87686a71eada6c80a4e5131a94945e42500a6a2e",
    ),
}
_TIMES = ("creation_time", "modification_time", "mft_modification_time", "access_time")


def _run(*args) -> int:
    try:
        case_ingest._main([str(arg) for arg in args])
    except SystemExit as stop:
        return int(stop.code or 0)
    return 0


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# --------------------------------------------------------------------------
# Refused before anything is read
# --------------------------------------------------------------------------


@pytest.fixture
def case(tmp_path, monkeypatch) -> Path:
    """A folder with an empty file named like evidence. Reading it fails the test."""

    def unexpected(*_args, **_kwargs):
        pytest.fail("the evidence was processed")

    monkeypatch.setattr(case_ingest, "load_case", unexpected)
    folder = tmp_path / "case"
    folder.mkdir()
    (folder / "$MFT").write_bytes(b"")
    return folder


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ("--format html --output {out}", "--format html requires --analyze"),
        ("--analyze --format html", "--format html requires --output"),
        (
            "--analyze --format html --output {out} --relative-paths",
            "--relative-paths requires --format json",
        ),
        (
            "--analyze --format html --output {out} --record-times",
            "--record-times requires --format json",
        ),
        ("--record-times --output {out}", "--output requires --format json or html"),
        ("--analyze --record-times", "--record-times requires --format json"),
        ("--format json --record-times --output {out}", "--format json requires --analyze"),
        ("--analyze --format json --record-times", "--record-times requires --output"),
        ("--analyze --case-data {data}", "--case-data requires --format html"),
        (
            "--analyze --format json --case-data {data} --output {out}",
            "--case-data requires --format html",
        ),
        ("--analyze --format html --force", "--format html requires --output"),
    ],
)
def test_options_that_do_not_fit_together(case, tmp_path, capsys, options, message):
    data = tmp_path / "data.json"
    data.write_text("{}", encoding="utf-8")
    output = tmp_path / "report"

    words = [word.format(out=output, data=data) for word in options.split()]
    assert _run(case, *words) == 2
    assert message in capsys.readouterr().err
    assert not output.exists()


_NEW_OUTPUTS = pytest.mark.parametrize(
    "options", [("--format", "html"), ("--format", "json", "--record-times")], ids=["html", "times"]
)


@_NEW_OUTPUTS
@pytest.mark.parametrize("force", [(), ("--force",)], ids=["plain", "force"])
def test_no_output_goes_into_the_case(case, capsys, options, force):
    for name in ("$MFT", "report.new"):
        assert _run(case, "--analyze", *options, "--output", case / name, *force) == 2
        assert "must not write into the evidence" in capsys.readouterr().err
    assert [path.name for path in case.iterdir()] == ["$MFT"]
    assert (case / "$MFT").read_bytes() == b""


@_NEW_OUTPUTS
def test_an_existing_file_needs_force(case, tmp_path, capsys, options):
    output = tmp_path / "report"
    output.write_text("earlier", encoding="utf-8")

    assert _run(case, "--analyze", *options, "--output", output) == 2
    assert "add --force" in capsys.readouterr().err
    assert output.read_text(encoding="utf-8") == "earlier"


@pytest.mark.parametrize("option", ["--output", "--log-file"])
def test_the_case_data_file_is_not_written_to(case, tmp_path, capsys, option):
    data = tmp_path / "data.json"
    data.write_text("{}", encoding="utf-8")
    options = ["--format", "html", "--case-data", data, "--force"]
    if option == "--log-file":
        options += ["--output", tmp_path / "report.html"]

    assert _run(case, "--analyze", *options, option, data) == 2
    assert f"{option} must not write into the evidence" in capsys.readouterr().err
    assert data.read_text(encoding="utf-8") == "{}"
    assert not (tmp_path / "report.html").exists()


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b'{"examiner": "A", "adress": "B"}', "unknown field 'adress'"),
        (b'{"case_number": 7}', "the value of 'case_number' must be text"),
        (b'{"notes": "one", "notes": "two"}', "given twice"),
        (b'["examiner"]', "must be one JSON object"),
        (b"examiner: A", "Expecting value"),
        (b"", "Expecting value"),
        (b'{"notes": "\xe9"}', "can't decode"),
        (b'{"notes": "\\ud800"}', "can't encode"),
        (b"[" * 200_000, "can't be used"),
        (None, "can't be used"),
    ],
)
def test_wrong_case_data_is_refused(case, tmp_path, capsys, content, message):
    data = tmp_path / "data.json"
    if content is not None:
        data.write_bytes(content)
    output = tmp_path / "report.html"

    options = ("--analyze", "--format", "html", "--case-data", data, "--output", output)
    assert _run(case, *options) == 2
    error = capsys.readouterr().err
    assert "--case-data" in error and message in error
    assert not output.exists()


def test_case_data_uses_the_names_and_order_of_the_report(tmp_path):
    data = tmp_path / "data.json"
    data.write_text('{"notes": " N ", "examiner": "E", "evidence_number": ""}', "utf-8-sig")

    values = read_case_data(data)

    assert list(values.items()) == [("Examiner", "E"), ("Evidence Number", ""), ("Notes", "N")]


def test_the_help_names_the_new_options(capsys):
    assert _run("--help") == 0
    text = " ".join(capsys.readouterr().out.split())
    for part in ("{text,json,html}", "--record-times", "--case-data FILE", "examiner, case_number"):
        assert part in text


def test_a_document_without_records_to_export_is_still_valid():
    handle = io.StringIO()
    document = {"a": [], "b": {"c": "ä"}}

    assert write_document_with_times(handle, document, []) == 0

    assert json.loads(handle.getvalue()) == {**document, "mft_times": []}
    assert handle.getvalue().endswith(']\n}\n')


# --------------------------------------------------------------------------
# Results, with public files
# --------------------------------------------------------------------------


@pytest.fixture
def public(tmp_path):
    """Copy a public file into a case folder of its own, and check it before and after."""
    used = []

    def copy(name: str) -> Path:
        folder = os.environ.get("CORROBORA_TEST_IMAGES")
        file_name, sha256 = _PUBLIC_FILES[name]
        source = Path(folder or "", file_name)
        if not folder or not source.is_file():
            pytest.skip(f"needs {file_name} in the folder CORROBORA_TEST_IMAGES")
        assert _sha256(source) == sha256, f"{source} is not the public file"
        target = tmp_path / "public case" / name / file_name
        target.parent.mkdir(parents=True)
        shutil.copyfile(source, target)
        used.append((target, sha256))
        return target

    yield copy
    for target, sha256 in used:
        assert _sha256(target) == sha256
        assert list(target.parent.iterdir()) == [target]


def _records(mft: bytes) -> dict[int, tuple[tuple[int, ...] | None, list]]:
    """Read the stored times directly, without Corrobora: number -> SI, [(name, FN)]."""
    records = {}
    for start in range(0, len(mft), 1024):
        record = bytearray(mft[start : start + 1024])
        if record[:4] != b"FILE":
            continue
        usa = int.from_bytes(record[4:6], "little")
        for block in (1, 2):  # The ends of both sectors are stored elsewhere.
            record[block * 512 - 2 : block * 512] = record[usa + block * 2 : usa + block * 2 + 2]
        at, si, names = int.from_bytes(record[20:22], "little"), None, []
        while record[at : at + 4] != b"\xff\xff\xff\xff":
            kind, length = (int.from_bytes(record[at + n : at + n + 4], "little") for n in (0, 4))
            content = at + int.from_bytes(record[at + 20 : at + 22], "little")
            first = content + (8 if kind == 0x30 else 0)
            times = tuple(
                int.from_bytes(record[first + n * 8 : first + n * 8 + 8], "little")
                for n in range(4)
            )
            if kind == 0x10:
                si = times
            elif kind == 0x30:
                name = record[content + 66 : content + 66 + record[content + 64] * 2]
                names.append((name.decode("utf-16-le"), times))
            at += length
        records[start // 1024] = (si, names)
    return records


def _export(mft: Path, output: Path, *options) -> dict:
    options = ("--format", "json", "--record-times", "--output", output, *options)
    assert _run(mft.parent, "--analyze", *options) == 0
    return json.loads(output.read_text(encoding="utf-8"))


def test_every_exported_time_is_the_stored_one(public, tmp_path):
    mft = public("nist")
    stored = _records(mft.read_bytes())

    exported = _export(mft, tmp_path / "times.json")["mft_times"]

    assert len(exported) == 46
    for entry in exported:
        si, names = stored[entry["record_number"]]
        assert tuple(entry["standard_information"][name]["filetime"] for name in _TIMES) == si
        fn = tuple(entry["file_name"][name]["filetime"] for name in _TIMES)
        assert (entry["filename"], fn) in names
        for time in (*entry["standard_information"].values(), *entry["file_name"].values()):
            moment = datetime(1601, 1, 1, tzinfo=UTC)
            moment += timedelta(microseconds=time["filetime"] // 10)
            assert time["utc"] == (moment.isoformat() if time["filetime"] else None)


def test_no_record_is_missing_extra_or_repeated(public, tmp_path):
    mft = public("nist")
    # An independent reading of the condition, in stored steps cut to microseconds.
    expected = set()
    for number, (si, names) in _records(mft.read_bytes()).items():
        created = {times[0] // 10 for _name, times in names if times[0]}
        if si and created:
            assert len(created) == 1  # So it doesn't matter which name is used.
            if any(time and time // 10 < min(created) - 1_000_000 for time in si):
                expected.add(number)

    exported = [e["record_number"] for e in _export(mft, tmp_path / "t.json")["mft_times"]]

    assert len(exported) == len(set(exported))
    assert set(exported) == expected


def test_records_close_to_the_limit_and_last_digits(public, tmp_path):
    exported = _export(public("tdungan"), tmp_path / "times.json")["mft_times"]
    entries = {entry["record_number"]: entry for entry in exported}

    assert len(exported) == len(entries) == 24_734
    assert 584 in entries  # 1,536 steps of 100 ns past the limit of 1 second.
    assert 6364 not in entries  # 785,852 steps short of it.
    times = [
        time["filetime"]
        for entry in exported
        for part in ("standard_information", "file_name")
        for time in entry[part].values()
    ]
    assert sum(time % 10 != 0 for time in times) == 116_728


@pytest.mark.parametrize("relative", [(), ("--relative-paths",)], ids=["full", "relative"])
def test_everything_else_in_the_json_stays_the_same(public, tmp_path, relative):
    mft = public("nist")
    plain, times = tmp_path / "plain.json", tmp_path / "times.json"

    assert _run(mft.parent, "--analyze", "--format", "json", "--output", plain, *relative) == 0
    _export(mft, times, *relative)

    text = plain.read_text(encoding="utf-8")
    assert "mft_times" not in text
    start = text.removesuffix("\n}\n") + ',\n  "mft_times": [\n'
    assert times.read_text(encoding="utf-8").startswith(start)
    assert b"\r" not in times.read_bytes()


def test_relative_paths_name_no_folder_of_this_computer(public, tmp_path):
    mft = public("nist")
    document = _export(mft, tmp_path / "times.json", "--relative-paths")

    assert {entry["path"] for entry in document["mft_times"]} == {mft.name}
    assert "public case" not in (tmp_path / "times.json").read_text(encoding="utf-8")


def test_a_record_that_can_not_be_written_leaves_the_earlier_file(
    public, tmp_path, monkeypatch, caplog
):
    mft = public("nist")
    output = tmp_path / "times.json"
    output.write_text("earlier", encoding="utf-8")
    written = []
    original = json_report._times_of

    def full_disk(entry, display):
        written.append(entry)
        if len(written) == 20:
            raise OSError(28, "No space left on device")
        return original(entry, display)

    monkeypatch.setattr(json_report, "_times_of", full_disk)
    options = ("--format", "json", "--record-times", "--output", output, "--force")

    assert _run(mft.parent, "--analyze", *options) == 1

    assert "No space left on device" in caplog.text
    assert output.read_text(encoding="utf-8") == "earlier"
    assert not list(tmp_path.glob(".corrobora-*"))


def _cells(report: str, start: str) -> list[list[str]]:
    table = report.split(start, 1)[1].split("<tbody>", 1)[1].split("</tbody>", 1)[0]
    rows = re.findall(r"<tr.*?</tr>", table, re.DOTALL)
    return [
        [
            html.unescape(cell.replace("<br>", "\n"))
            for cell in re.findall(r"<td>(.*?)</td>", row, re.DOTALL)
        ]
        for row in rows
    ]


@pytest.mark.parametrize(("name", "code", "count"), [("nist", 0, 1), ("xw", 3, 32)])
def test_the_html_report_has_what_the_json_has(public, tmp_path, name, code, count):
    folder = public(name).parent
    report, result = tmp_path / "report.html", tmp_path / "result.json"
    assert _run(folder, "--analyze", "--format", "html", "--output", report) == code
    assert _run(folder, "--analyze", "--format", "json", "--output", result) == code
    text = report.read_text(encoding="utf-8")
    document = json.loads(result.read_text(encoding="utf-8"))

    assert _cells(text, "<h1>") == [
        [
            finding["severity"].upper(),
            str(finding["score"]),
            finding["rule"],
            finding["description"],
            "\n".join(finding["evidence"]),
            "\n".join(finding["source_paths"]),
        ]
        for finding in document["findings"]
    ]
    assert len(document["findings"]) == count
    assert _cells(text, "<h2>Source files</h2>") == [
        [file["path"], file["status"], file["sha256"]] for file in document["source_files"]
    ]
    for file in document["source_files"]:
        assert file["reason"] is None or file["reason"] in html.unescape(text)


def test_case_data_is_shown_as_text(public, tmp_path):
    folder = public("nist").parent
    data, report = tmp_path / "data.json", tmp_path / "report.html"
    data.write_text(json.dumps({"notes": '<b>A&B "x"</b>'}), encoding="utf-8")

    options = ("--format", "html", "--case-data", data, "--output", report)
    assert _run(folder, "--analyze", *options) == 0

    text = report.read_text(encoding="utf-8")
    assert "<th>Notes</th><td>&lt;b&gt;A&amp;B &quot;x&quot;&lt;/b&gt;</td>" in text
    assert "<b>" not in text


def test_no_window_toolkit_is_needed(public, tmp_path):
    folder = public("nist").parent
    script = """
        import sys
        for name in ("PyQt5", "PySide6", "tkinter"):
            sys.modules[name] = None
        from corrobora.parsers.case_ingest import _main
        case, out = sys.argv[1:]
        _main([case, "--analyze", "--format", "html", "--output", out + ".html"])
        _main([case, "--analyze", "--format", "json", "--record-times", "--output", out + ".json"])
    """
    command = [sys.executable, "-c", textwrap.dedent(script), folder, tmp_path / "out"]
    done = subprocess.run(command, capture_output=True, text=True, check=False, timeout=120)

    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out.html").exists() and (tmp_path / "out.json").exists()
