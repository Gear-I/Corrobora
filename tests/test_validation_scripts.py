"""The scripts for docs/validation-plan.md find the differences they are for.

Synthetic data only. The MFTECmd file is made here, in the layout its CSV has;
no output of the real program is used.
"""

# pylint: disable=missing-function-docstring,redefined-outer-name

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mft_fixtures import build_mft_record, datetime_to_filetime
from test_zip_times import _system_hive

_FOLDER = Path(__file__).resolve().parent.parent / "scripts" / "validation"
_NOW = datetime(2026, 1, 10, 9, 0, 0, 123456, tzinfo=UTC)
_WHOLE = datetime(2020, 1, 1, 10, 0, 0, tzinfo=UTC)
_FRACTION = datetime_to_filetime(_WHOLE) + 1_234_567
_COLUMNS = ("Created", "LastModified", "LastRecordChange", "LastAccess")

# Each file, and its $STANDARD_INFORMATION creation and modification times.
_FILES = {
    "create": (_NOW, _NOW),
    "set_whole_second": (_WHOLE, _NOW),
    "set_fraction": (_FRACTION, _NOW),
    "set_half_second_older": (_NOW - timedelta(seconds=0.5), _NOW),
    "set_modification_only": (_NOW, _WHOLE),
}
_EXPECTED = ("none", "high", "medium", "none", "older_times")


def _load():
    spec = importlib.util.spec_from_file_location(
        "compare_timestomping", _FOLDER / "compare_timestomping.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


compare = _load()


def _text(time: datetime | int) -> str:
    ticks = time if isinstance(time, int) else datetime_to_filetime(time)
    moment = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(seconds=ticks // 10_000_000)
    return f"{moment:%Y-%m-%d %H:%M:%S}.{ticks % 10_000_000:07}"


class Run:
    """A test run: its data in one folder, the results in another."""

    def __init__(self, root: Path) -> None:
        self.data, self.results = root / "run", root / "results"
        (self.data / "case").mkdir(parents=True)
        self.results.mkdir()
        self.mft = self.results / "MFT"
        self.csv = self.results / "mftecmd.csv"
        self.output = self.results / "result.json"
        self.rows: list[dict[str, str]] = []
        self.actions: dict = {
            "format_version": 1,
            "test": "timestomping",
            "system": {"build": "1"},
            "time_zone": {"id": "Test", "utc_offsets_minutes": [-300, -240]},
            "case": "case",
            "zip_entries": [],
            "actions": [],
        }
        records = [self._add(name, *times) for name, times in _FILES.items()]
        self.write_mft(b"".join(records))
        self.write_csv()

    def _add(self, name: str, created: datetime | int, modified: datetime | int) -> bytes:
        number = len(self.rows)
        file = f"{name}_01.txt"
        times = (created, modified, _NOW, _NOW)
        row = {"EntryNumber": str(number), "InUse": "True", "FileName": file, "IsAds": "False"}
        for column, time in zip(_COLUMNS, times, strict=True):
            row |= {f"{column}0x10": _text(time), f"{column}0x30": _text(_NOW)}
        self.rows.append(row)
        self.actions["actions"].append(
            {
                "name": name,
                "group": "ordinary" if name == "create" else "changed",
                "description": name,
                "status": "ok",
                "reason": None,
                "files": [{"path": f"actions\\{name}\\{file}", "record_number": number}],
            }
        )
        return build_mft_record(
            si_creation=created, si_modification=modified, si_mft_modification=_NOW,
            si_access=_NOW, fn_creation=_NOW, fn_modification=_NOW, fn_mft_modification=_NOW,
            fn_access=_NOW, filename=file,
        )

    def write_mft(self, data: bytes) -> None:
        (self.data / "case" / "$MFT").write_bytes(data)
        self.write_actions()

    def write_actions(self) -> None:
        self.actions["evidence"] = [
            {
                "path": path.relative_to(self.data).as_posix(),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
            for path in sorted((self.data / "case").iterdir())
        ]
        (self.data / "actions.json").write_text(json.dumps(self.actions), encoding="utf-8")

    def write_csv(self) -> None:
        with self.csv.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, self.rows[0])
            writer.writeheader()
            writer.writerows(self.rows)

    def extract(self) -> int:
        return compare.main(["extract", str(self.data / "actions.json"), "--mft", str(self.mft)])

    def compare(self, output: Path | None = None) -> int:
        arguments = ["compare", str(self.data / "actions.json"), "--mft", str(self.mft)]
        arguments += ["--mftecmd", str(self.csv), "--output", str(output or self.output)]
        return compare.main(arguments)

    def result(self) -> dict:
        return json.loads(self.output.read_text(encoding="utf-8"))


@pytest.fixture
def run(tmp_path: Path) -> Run:
    return Run(tmp_path)


def _outcomes(result: dict) -> list[str]:
    return [next(x for x in _EXPECTED + ("zip", "not_compared") if row[x])
            for row in result["b2_actions"]]


def test_a_run_without_differences_passes(run):
    assert run.extract() == 0
    assert run.compare() == 0
    result = run.result()
    assert result["a1_values"]["records_compared"] == len(_FILES)
    assert _outcomes(result) == list(_EXPECTED)
    assert result["ordinary_actions_with_a_high_finding"] == []


@pytest.mark.parametrize(
    ("column", "value", "part"),
    [
        ("LastAccess0x30", _text(_NOW + timedelta(seconds=1)), "a1_values"),
        ("Created0x10", _text(_WHOLE), "b1_findings"),
        ("InUse", "False", "a1_values"),
        ("FileName", "other.txt", "a1_values"),
        ("LastModified0x10", _text(_WHOLE), "b1_findings"),
    ],
)
def test_a_different_value_is_reported(run, column, value, part):
    run.rows[0][column] = value
    run.write_csv()
    run.extract()
    assert run.compare() == 3
    assert run.result()[part]["differences"]


def test_a_difference_of_one_tick_in_the_fraction_is_reported(run):
    run.rows[1]["Created0x10"] = run.rows[1]["Created0x10"][:-1] + "1"
    run.write_csv()
    run.extract()
    assert run.compare() == 3
    assert "zero fractional seconds" in run.result()["a1_values"]["differences"][0]


def test_a_record_only_the_other_tool_lists_is_reported(run):
    run.rows.append(run.rows[0] | {"EntryNumber": "77"})
    run.write_csv()
    run.extract()
    assert run.compare() == 3
    assert run.result()["a1_values"]["differences"] == ["record 77: only the other tool lists it"]


def test_a_zip_match_is_checked_against_the_recorded_times(run):
    with zipfile.ZipFile(run.data / "case" / "files.zip", "w") as archive:
        archive.writestr(zipfile.ZipInfo("set_whole_second_01.txt", (2020, 1, 1, 5, 0, 0)), b"x")
    run.write_actions()
    run.extract()
    # Without a SYSTEM hive the time zone is not known, so it stays high.
    assert run.compare() == 0
    run.output.unlink()
    run.actions["zip_entries"] = [
        {"zip": "files.zip", "name": "set_whole_second_01.txt",
         "stored_time": "2020-01-01T05:00:00"}
    ]
    run.write_actions()
    assert run.compare() == 3
    assert run.result()["b1_findings"]["differences"] == [
        "record 1: reported as high, expected zip"
    ]


def test_a_zip_match_that_both_expect_passes(run):
    with zipfile.ZipFile(run.data / "case" / "files.zip", "w") as archive:
        archive.writestr(zipfile.ZipInfo("set_whole_second_01.txt", (2020, 1, 1, 5, 0, 0)), b"x")
    (run.data / "case" / "SYSTEM").write_bytes(_system_hive())
    run.actions["zip_entries"] = [
        {"zip": "files.zip", "name": "set_whole_second_01.txt",
         "stored_time": "2020-01-01T05:00:00"}
    ]
    run.write_actions()
    run.extract()
    assert run.compare() == 0
    assert _outcomes(run.result())[1] == "zip"


def test_a_record_spread_over_several_is_counted_as_not_compared(run):
    data = bytearray((run.data / "case" / "$MFT").read_bytes())
    data[56:60] = (0x20).to_bytes(4, "little")  # The first attribute becomes a list.
    run.write_mft(bytes(data))
    run.extract()
    run.compare()
    result = run.result()
    assert result["a1_values"]["records_spread_over_several_not_compared"] == 1
    assert _outcomes(result)[0] == "not_compared"


def test_a_failed_action_is_not_a_pass(run):
    run.actions["actions"].append(
        {"name": "zip_7zip", "group": "ordinary", "description": "", "status": "skipped",
         "reason": "7-Zip is not installed", "files": []}
    )
    run.write_actions()
    run.extract()
    assert run.compare() == 3
    assert run.result()["problems"] == ["zip_7zip: skipped: 7-Zip is not installed"]


def test_changed_evidence_is_refused(run, capsys):
    run.extract()
    with (run.data / "case" / "$MFT").open("ab") as handle:
        handle.write(b"\0" * 1024)
    assert run.compare() == 1
    assert "SHA-256" in capsys.readouterr().err
    assert not run.output.exists()


def test_another_mft_is_refused(run, capsys):
    run.extract()
    run.mft.write_bytes(run.mft.read_bytes() + b"\0" * 1024)
    assert run.compare() == 1
    assert "is not the $MFT" in capsys.readouterr().err


def test_a_csv_without_the_file_name_times_is_refused(run, capsys):
    for row in run.rows:
        for column in _COLUMNS:
            if row[f"{column}0x30"] == row[f"{column}0x10"]:
                row[f"{column}0x30"] = ""
    # A record without any time must not look like one with equal times.
    empty = {key: "" for key in run.rows[0] if "0x" in key}
    run.rows.append(run.rows[0] | empty | {"EntryNumber": "77"})
    run.write_csv()
    run.extract()
    assert run.compare() == 1
    assert "--at" in capsys.readouterr().err


def test_nothing_is_written_into_the_test_data(run):
    run.extract()
    before = sorted(run.data.rglob("*"))
    assert run.compare(run.data / "result.json") == 1
    run.mft = run.data / "MFT"
    assert run.extract() == 1
    assert sorted(run.data.rglob("*")) == before


def test_the_powershell_script_has_no_syntax_errors():
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if shell is None:
        pytest.skip("PowerShell is not installed")
    script = _FOLDER / "make_timestomp_data.ps1"
    command = (
        "$errors = $null; [void][Management.Automation.Language.Parser]::ParseFile("
        f"'{script}', [ref]$null, [ref]$errors); $errors | ForEach-Object {{ \"$_\" }}; "
        "exit $errors.Count"
    )
    done = subprocess.run(
        [shell, "-NoProfile", "-Command", command], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr
