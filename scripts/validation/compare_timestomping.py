"""Compare Corrobora with another tool on the timestomping test data.

For tests A1 (``$MFT`` values) and B (``mft_si_older_than_fn``) of
``docs/validation-plan.md``. The data comes from ``make_timestomp_data.ps1``,
and ``docs/validation-timestomping.md`` describes the whole procedure.

Usage:
    python compare_timestomping.py extract RUN/actions.json --mft RESULTS/MFT
    MFTECmd.exe -f RESULTS\\MFT --at --csv RESULTS --csvf mftecmd.csv
    python compare_timestomping.py compare RUN/actions.json --mft RESULTS/MFT
        --mftecmd RESULTS/mftecmd.csv --output RESULTS/result.json

What should be reported is worked out here from MFTECmd's times and the ZIP
times in ``actions.json``. Corrobora's own values are used only to pick the name
to compare, and to count older times in records that are not compared.
``compare`` hashes the evidence and the ``$MFT`` copy before and after. The
script does not write to its input.

Exits with 0 if no differences or problems were found, 1 if the comparison could
not be made, 2 for a wrong command line, and 3 if there are differences, or an
action failed or was skipped. The result file is written in the last case too.
Records that were not compared are counted, but don't change the exit code.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from importlib import metadata
from pathlib import Path
from typing import Any

from corrobora.parsers.case_ingest import load_case
from corrobora.parsers.mft import MftParser, MftRecord, MftTimestamps

_RULE = "mft_si_older_than_fn"
_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
_TICKS = 10_000_000  # In a second; a tick is 100 nanoseconds.
_TOLERANCE = _TICKS  # The rule needs a difference of more than one second.
_RECORD_SIZE = 1024
_ATTRIBUTE_LIST = 0x20
_END = 0xFFFFFFFF

# Corrobora's name for each time, and MFTECmd's column without "0x10"/"0x30".
_TIMES = {
    "creation_time": "Created",
    "modification_time": "LastModified",
    "mft_modification_time": "LastRecordChange",
    "access_time": "LastAccess",
}
_COLUMNS = {
    "EntryNumber",
    "InUse",
    "FileName",
    "IsAds",
    *(f"{column}{attribute}" for column in _TIMES.values() for attribute in ("0x10", "0x30")),
}
_OUTCOMES = ("high", "medium", "zip", "older_times", "none", "not_compared")
_RECORD_TEXT = re.compile(r"MFT record #(\d+) \(")
_COUNT_TEXT = re.compile(
    r"(\d+) MFT record\(s\) have a modification, MFT-modification or access time"
)


class ComparisonError(Exception):
    """The comparison can't be made."""


@dataclass
class _Row:
    """One name of one record, as MFTECmd lists it. Times are in ticks."""

    name: str
    in_use: bool
    si: dict[str, int | None]
    fn: dict[str, int | None]


@dataclass
class _Reported:
    """What Corrobora's findings say about each record."""

    by_record: dict[int, str] = field(default_factory=dict)
    older_times_count: int = 0


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _ticks(text: str) -> int | None:
    """Read a time as MFTECmd writes it, keeping all 7 decimals."""
    text = text.strip()
    if not text:
        return None
    whole, _, fraction = text.partition(".")
    try:
        moment = datetime.strptime(whole, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        if len(fraction) != 7:
            raise ValueError("not 7 decimals")
        return (moment - _EPOCH) // timedelta(seconds=1) * _TICKS + int(fraction)
    except ValueError as exc:
        raise ComparisonError(f"Not a time with 7 decimals in the MFTECmd file: '{text}'") from exc


def read_mftecmd(path: Path) -> dict[int, list[_Row]]:
    """Read MFTECmd's CSV: each record number, with a row for each name."""
    rows: dict[int, list[_Row]] = {}
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = _COLUMNS - set(reader.fieldnames or ())
        if missing:
            raise ComparisonError(f"{path} has no column {', '.join(sorted(missing))}.")
        for line in reader:
            if line["IsAds"].lower() == "true":
                continue
            rows.setdefault(int(line["EntryNumber"]), []).append(
                _Row(
                    name=line["FileName"],
                    in_use=line["InUse"].lower() == "true",
                    si={name: _ticks(line[f"{column}0x10"]) for name, column in _TIMES.items()},
                    fn={name: _ticks(line[f"{column}0x30"]) for name, column in _TIMES.items()},
                )
            )
    if not rows:
        raise ComparisonError(f"{path} lists no records.")
    # Without --at, MFTECmd leaves a $FILE_NAME time out if it equals the other.
    pairs = [(row.si[name], row.fn[name]) for row in _all(rows) for name in _TIMES]
    if not any(si is not None and si == fn for si, fn in pairs):
        raise ComparisonError(
            f"No $FILE_NAME time in {path} equals the other one. Was it made with --at?"
        )
    return rows


def _all(rows: dict[int, list[_Row]]) -> list[_Row]:
    return [row for names in rows.values() for row in names]


def find_spread_records(data: bytes) -> set[int]:
    """Records whose attributes are spread over several, and those they continue in.

    Read from the raw bytes, as Corrobora reads each record on its own.
    """
    spread = set()
    for number in range(len(data) // _RECORD_SIZE):
        record = data[number * _RECORD_SIZE : (number + 1) * _RECORD_SIZE]
        if record[:4] != b"FILE":
            continue
        if int.from_bytes(record[32:38], "little"):  # The record that this one belongs to.
            spread.add(number)
            continue
        offset = int.from_bytes(record[20:22], "little")
        while offset + 8 <= _RECORD_SIZE:
            kind = int.from_bytes(record[offset : offset + 4], "little")
            length = int.from_bytes(record[offset + 4 : offset + 8], "little")
            if kind == _ATTRIBUTE_LIST:
                spread.add(number)
            if kind in (_ATTRIBUTE_LIST, _END) or length < 8:
                break
            offset += length
    return spread


def _time_differences(
    number: int, label: str, ours: MftTimestamps | None, theirs: dict[str, int | None]
) -> list[str]:
    differences = []
    for name, expected in theirs.items():
        found = None if ours is None else getattr(ours, name)
        place = f"record {number}: {label} {name}"
        # A time of 0 means that there is none.
        if found is None or not expected:
            if found is not None or expected:
                differences.append(f"{place}: only one of the tools shows a time")
            continue
        # Corrobora's times are exact to a microsecond, which is 10 ticks.
        if abs((found - _EPOCH) // timedelta(microseconds=1) * 10 - expected) > 10:
            differences.append(f"{place}: Corrobora has {found.isoformat()}, not the same time")
        whole = ours is not None and name in ours.whole_second_fields
        if whole != (expected % _TICKS == 0):
            differences.append(f"{place}: the tools disagree on zero fractional seconds")
    return differences


def _row_for(record: MftRecord, rows: dict[int, list[_Row]]) -> _Row | None:
    """The other tool's row for the name that Corrobora shows."""
    names = rows.get(record.record_number, [])
    return next((row for row in names if row.name == record.filename), None)


def compare_values(
    records: list[MftRecord], rows: dict[int, list[_Row]], spread: set[int]
) -> dict[str, Any]:
    """Test A1: compare every record's name, state and times."""
    differences: list[str] = []
    compared = nameless = 0
    ours = {record.record_number: record for record in records}
    for number, record in sorted(ours.items()):
        if number in spread:
            continue
        if record.filename is None and number not in rows:
            nameless += 1
            continue
        row = _row_for(record, rows)
        if row is None:
            differences.append(f"record {number}: '{record.filename}' is not in the other list")
            continue
        compared += 1
        if row.in_use != record.is_allocated:
            differences.append(f"record {number}: the tools disagree on whether it is in use")
        differences += _time_differences(
            number, "$STANDARD_INFORMATION", record.standard_information, row.si
        )
        differences += _time_differences(number, "$FILE_NAME", record.file_name_information, row.fn)
    differences += [
        f"record {number}: only the other tool lists it"
        for number in sorted(set(rows) - set(ours) - spread)
    ]
    return {
        "records_compared": compared,
        "records_without_a_name_in_either": nameless,
        "records_spread_over_several_not_compared": len(spread),
        "differences": differences,
    }


def _expected_outcome(row: _Row, zip_times: dict[str, set[int]]) -> str:
    """What the README says should be reported for these times."""
    created = row.fn["creation_time"]
    if not created:
        return "none"
    older = {name for name, time in row.si.items() if time and time < created - _TOLERANCE}
    if "creation_time" not in older:
        return "older_times" if older else "none"
    time = row.si["creation_time"] or 0
    if time % _TICKS:
        return "medium"
    return "zip" if time in zip_times.get(row.name.lower(), ()) else "high"


def _zip_times(actions: dict[str, Any]) -> dict[str, set[int]]:
    """For each file name in a ZIP, its stored time as UTC at each known offset."""
    times: dict[str, set[int]] = {}
    for entry in actions["zip_entries"]:
        local = datetime.fromisoformat(entry["stored_time"]).replace(tzinfo=UTC)
        for minutes in actions["time_zone"]["utc_offsets_minutes"]:
            utc = local - timedelta(minutes=minutes)
            seconds = (utc - _EPOCH) // timedelta(seconds=1)
            times.setdefault(entry["name"].lower(), set()).add(seconds * _TICKS)
    return times


def read_findings(document: dict[str, Any]) -> _Reported:
    """Read which records the rule reported from Corrobora's JSON output.

    Raises:
        ComparisonError: If a finding's text is not one of the known ones.
    """
    reported = _Reported()
    for finding in document["findings"]:
        if finding["rule"] != _RULE:
            continue
        text = finding["description"]
        counted = _COUNT_TEXT.match(text)
        single = _RECORD_TEXT.match(text)
        if finding["severity"] in ("high", "medium") and single:
            records, outcome = [int(single[1])], finding["severity"]
        elif finding["severity"] == "info" and "in the ZIP file '" in text:
            matches = [_RECORD_TEXT.match(line) for line in finding["evidence"]]
            records, outcome = [int(match[1]) for match in matches if match], "zip"
        elif finding["severity"] == "info" and counted:
            reported.older_times_count += int(counted[1])
            continue
        else:
            raise ComparisonError(f"Unknown finding, so this script has to be updated: {text}")
        for number in records:
            if number in reported.by_record:
                raise ComparisonError(f"Record {number} is in more than one finding.")
            reported.by_record[number] = outcome
    return reported


def compare_findings(
    records: list[MftRecord],
    rows: dict[int, list[_Row]],
    reported: _Reported,
    zip_times: dict[str, set[int]],
    spread: set[int],
) -> dict[str, Any]:
    """Test B1: check each record's finding against the other tool's times."""
    differences = []
    older_times = checked = 0
    for record in records:
        number = record.record_number
        found = reported.by_record.get(number, "none")
        row = _row_for(record, rows)
        if number in spread or row is None:
            if found != "none":
                differences.append(f"record {number}: reported as {found}, but not checked")
            # Corrobora's own count includes these too.
            older_times += bool(record.timestamp_anomalies) and not record.likely_timestomped
            continue
        checked += 1
        expected = _expected_outcome(row, zip_times)
        if expected == "older_times":
            # These are counted in one finding, and checked with the count below.
            older_times += 1
            expected = "none"
        if found != expected:
            differences.append(f"record {number}: reported as {found}, expected {expected}")
    if older_times != reported.older_times_count:
        differences.append(
            f"{reported.older_times_count} record(s) with only another older time are "
            f"counted, expected {older_times}"
        )
    return {
        "records_checked": checked,
        "records_with_only_another_older_time": older_times,
        "differences": differences,
    }


def count_outcomes(
    actions: dict[str, Any], records: list[MftRecord], reported: _Reported, spread: set[int]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Test B2: how many files of each action got which finding."""
    by_number = {record.record_number: record for record in records}
    table, problems = [], []
    for action in actions["actions"]:
        counts: Counter[str] = Counter()
        for file in action["files"]:
            number = file["record_number"]
            stem = file["path"].replace("\\", "/").rpartition("/")[2].rpartition(".")[0]
            record = by_number.get(number)
            if record is None or not record.is_allocated:
                problems.append(f"{file['path']}: record {number} is not listed as in use")
                continue
            if number in spread:
                outcome = reported.by_record.get(number, "not_compared")
            elif not (record.filename or "").startswith(stem):
                problems.append(f"{file['path']}: record {number} is '{record.filename}'")
                continue
            elif record.timestamp_anomalies and not record.likely_timestomped:
                outcome = "older_times"
            else:
                outcome = reported.by_record.get(number, "none")
            counts[outcome] += 1
        if action["status"] != "ok":
            problems.append(f"{action['name']}: {action['status']}: {action['reason']}")
        table.append(
            {
                "action": action["name"],
                "group": action["group"],
                "description": action["description"],
                "status": action["status"],
                "files": len(action["files"]),
                **{outcome: counts[outcome] for outcome in _OUTCOMES},
            }
        )
    return table, problems


def _load_actions(path: Path) -> dict[str, Any]:
    actions = json.loads(path.read_text(encoding="utf-8"))
    if actions.get("format_version") != 1 or actions.get("test") != "timestomping":
        raise ComparisonError(f"{path} is not a timestomping test, format 1.")
    return actions


def _check_evidence(actions: dict[str, Any], folder: Path) -> None:
    for file in actions["evidence"]:
        if _sha256(folder / file["path"]) != file["sha256"]:
            raise ComparisonError(f"{file['path']} does not have the SHA-256 in actions.json.")


def _refuse_evidence_folder(target: Path, folder: Path) -> None:
    if target.resolve().is_relative_to(folder.resolve()):
        raise ComparisonError(f"{target} is in the folder of the test data. Choose another one.")
    if target.exists():
        raise ComparisonError(f"{target} already exists.")


def extract(actions_path: Path, mft: Path) -> None:
    """Copy the ``$MFT`` out of the evidence, for MFTECmd."""
    folder = actions_path.parent
    _refuse_evidence_folder(mft, folder)
    actions = _load_actions(actions_path)
    _check_evidence(actions, folder)
    found = load_case(str(folder / actions["case"])).mft_paths
    if len(found) != 1:
        raise ComparisonError(f"Expected one $MFT, found {len(found)}.")
    mft.write_bytes(Path(found[0]).read_bytes())
    print(f"{mft}: SHA-256 {_sha256(mft)}")


def _run_corrobora(case: Path) -> tuple[dict[str, Any], int]:
    with tempfile.TemporaryDirectory() as scratch:
        output = Path(scratch) / "corrobora-case.json"
        arguments = ["--analyze", "--format", "json", "--relative-paths", "--output", str(output)]
        done = subprocess.run(
            [sys.executable, "-m", "corrobora.parsers.case_ingest", str(case), *arguments],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if not output.exists():
            raise ComparisonError(f"corrobora-case failed ({done.returncode}): {done.stderr}")
        return json.loads(output.read_text(encoding="utf-8")), done.returncode


def compare(actions_path: Path, mft: Path, mftecmd: Path) -> dict[str, Any]:
    """Run Corrobora on the evidence and compare. Returns the result document."""
    folder = actions_path.parent
    actions = _load_actions(actions_path)
    _check_evidence(actions, folder)
    document, exit_code = _run_corrobora(folder / actions["case"])
    mft_hash = _sha256(mft)
    if mft_hash not in [file["sha256"] for file in document["source_files"]]:
        raise ComparisonError(f"{mft} is not the $MFT that Corrobora read from the evidence.")

    parser = MftParser(str(mft))
    records = parser.parse()
    rows = read_mftecmd(mftecmd)
    spread = find_spread_records(mft.read_bytes())
    reported = read_findings(document)
    table, problems = count_outcomes(actions, records, reported, spread)
    problems += [f"$MFT {failure.label}: {failure.reason}" for failure in parser.parse_failures]
    if exit_code:
        problems.append(f"corrobora-case exited with {exit_code}; see source_files")
    _check_evidence(actions, folder)
    if _sha256(mft) != mft_hash:
        raise ComparisonError(f"{mft} changed during the comparison.")
    return {
        "format_version": 1,
        "corrobora_version": metadata.version("corrobora"),
        "python_version": sys.version.split()[0],
        "system": actions["system"],
        "time_zone": actions["time_zone"],
        "inputs": [
            *actions["evidence"],
            *(
                {"path": path.name, "sha256": _sha256(path)}
                for path in (actions_path, mft, mftecmd)
            ),
        ],
        "source_files": document["source_files"],
        "problems": problems,
        "a1_values": compare_values(records, rows, spread),
        "b1_findings": compare_findings(records, rows, reported, _zip_times(actions), spread),
        "b2_actions": table,
        "ordinary_actions_with_a_high_finding": [
            row["action"] for row in table if row["group"] == "ordinary" and row["high"]
        ],
    }


def _print_result(result: dict[str, Any]) -> bool:
    """Show a summary. Returns whether there is nothing to look into."""
    values, findings = result["a1_values"], result["b1_findings"]
    print(f"Corrobora {result['corrobora_version']}, Windows build {result['system']['build']}")
    print(
        f"A1: {values['records_compared']} records compared, "
        f"{len(values['differences'])} difference(s); "
        f"{values['records_spread_over_several_not_compared']} not compared (spread over "
        f"several), {values['records_without_a_name_in_either']} without a name"
    )
    print(
        f"B1: {findings['records_checked']} records compared, "
        f"{len(findings['differences'])} difference(s)"
    )
    print(f"B2:\n{'action':28}{'group':10}{'files':>6}" + "".join(f"{x:>14}" for x in _OUTCOMES))
    for row in result["b2_actions"]:
        print(
            f"{row['action']:28}{row['group']:10}{row['files']:>6}"
            + "".join(f"{row[outcome]:>14}" for outcome in _OUTCOMES)
        )
    high = result["ordinary_actions_with_a_high_finding"]
    print(f"Ordinary actions with a high finding: {', '.join(high) or 'none'}")
    problems = result["problems"] + values["differences"] + findings["differences"]
    for problem in problems[:20]:
        print(f"PROBLEM: {problem}")
    if len(problems) > 20:
        print(f"... and {len(problems) - 20} more, all in the result file")
    return not problems


def main(argv: list[str] | None = None) -> int:
    """Run the script; returns the exit code."""
    parser = argparse.ArgumentParser(description="Compare Corrobora with MFTECmd.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("extract", "Copy the $MFT out of the test data, for MFTECmd."),
        ("compare", "Compare Corrobora's values and findings with MFTECmd's values."),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("actions", type=Path, help="actions.json of the run.")
        command.add_argument("--mft", type=Path, required=True, help="The copy of the $MFT.")
        if name == "compare":
            command.add_argument("--mftecmd", type=Path, required=True, help="MFTECmd's CSV.")
            command.add_argument("--output", type=Path, required=True, help="Result file (JSON).")
    args = parser.parse_args(argv)
    try:
        if args.command == "extract":
            extract(args.actions, args.mft)
            return 0
        _refuse_evidence_folder(args.output, args.actions.parent)
        result = compare(args.actions, args.mft, args.mftecmd)
        text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        args.output.write_text(text, encoding="utf-8", newline="\n")
    except (ComparisonError, OSError, json.JSONDecodeError) as exc:
        print(f"Could not compare: {exc}", file=sys.stderr)
        return 1
    return 0 if _print_result(result) else 3


if __name__ == "__main__":
    sys.exit(main())
