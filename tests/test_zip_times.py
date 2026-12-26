"""Tests for explaining an older creation time with a ZIP archive.

The expected times are what Windows Explorer set when it extracted
synthetic ZIPs (issue 81): the stored local time, converted with the offset
in use at the time of the extraction.
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mft_fixtures import build_mft_record  # type: ignore[import-not-found]
from test_shellbags import zip_tree  # type: ignore[import-not-found]

from corrobora.extractors.time_zone import offset_label
from corrobora.parsers import case_ingest, zip_times
from corrobora.parsers.correlation_engine import CorrelationEngine, build_context
from corrobora.parsers.mft import MftParser
from corrobora.rules.base import Severity
from corrobora.rules.integrity.mft_timestomping import MftTimestompingRule
from corrobora.rules.json_report import analyze_case_document

_SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
_EXTRACTED = datetime(2025, 12, 20, 22, 39, 39, 734778, tzinfo=UTC)
_STORED = (2025, 7, 15, 12, 0, 2)
_WINTER = datetime(2025, 7, 15, 17, 0, 2, tzinfo=UTC)
_SUMMER = datetime(2025, 7, 15, 16, 0, 2, tzinfo=UTC)


def _load_script(name: str):
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f"{name}.py")
        assert spec is not None and spec.loader is not None
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


reference = _load_script("build_reference_case")


def _system_hive(bias: int = 300, daylight: int = -60) -> bytes:
    """A SYSTEM hive with a time zone. The default is US Eastern."""
    values = [
        (name, reference.REG_DWORD, (minutes % 2**32).to_bytes(4, "little"))
        for name, minutes in (("Bias", bias), ("StandardBias", 0), ("DaylightBias", daylight))
    ]
    key = reference.RegistryKey
    zone = key("TimeZoneInformation", values, [])
    root = key("ROOT", [], [key("ControlSet001", [], [key("Control", [], [zone])])])
    return reference.build_hive(root, _EXTRACTED, "SYSTEM")


def _record(name: str, creation: datetime, **options) -> bytes:
    times = {f"fn_{field}": _EXTRACTED for field in ("creation", "modification", "access")}
    return build_mft_record(filename=name, si_creation=creation, **times, **options)


def _write_zip(path: Path, *names: str, stored: tuple = _STORED) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        for name in names:
            archive.writestr(zipfile.ZipInfo(name, stored), b"" if name.endswith("/") else b"x")
    return path


@pytest.fixture
def case(tmp_path) -> Path:
    """A case with one extracted file, its ZIP, and the time zone."""
    folder = tmp_path / "case"
    folder.mkdir()
    (folder / "$MFT").write_bytes(_record("Report.txt", _WINTER))
    (folder / "SYSTEM").write_bytes(_system_hive())
    _write_zip(folder / "Downloads" / "files.zip", "docs/", "docs/report.txt")
    return folder


def _findings(folder: Path):
    artifacts = case_ingest.load_case(folder)
    context = build_context(
        registry_paths=list(artifacts.registry_paths),
        mft_paths=list(artifacts.mft_paths),
        zip_paths=artifacts.zip_paths,
    )
    return CorrelationEngine([MftTimestompingRule()]).run(context), context


# Explorer gave a July time the winter offset, as it was run in winter.
@pytest.mark.parametrize("creation", [_WINTER, _SUMMER])
def test_a_matching_zip_makes_the_finding_informational(case, creation):
    (case / "$MFT").write_bytes(_record("Report.txt", creation))
    [finding], context = _findings(case)

    archive = str(case / "Downloads" / "files.zip")
    assert (finding.severity, finding.score) == (Severity.INFO, 0)
    assert finding.description.startswith("1 MFT record(s)") and archive in finding.description
    assert finding.source_paths == (str(case / "$MFT"), archive, str(case / "SYSTEM"))
    offset = "UTC-05:00" if creation == _WINTER else "UTC-04:00"
    stored = f"'docs/report.txt' in the ZIP file '{archive}': 2025-07-15T12:00:02 local time"
    assert stored in finding.evidence[0]
    assert f"equal at {offset}" in finding.evidence[0]
    # The ZIP is hashed, like every file a result depends on.
    [read] = [file for file in context.source_files if file.kind == "zip"]
    assert read.sha256 == hashlib.sha256(Path(archive).read_bytes()).hexdigest()


@pytest.mark.parametrize(
    ("name", "creation"),
    [
        ("other.txt", _WINTER),
        ("report.txt", _WINTER + timedelta(seconds=2)),
    ],
)
def test_another_name_or_time_stays_high(case, name, creation):
    (case / "$MFT").write_bytes(_record(name, creation))
    [finding], _context = _findings(case)

    assert (finding.severity, finding.score) == (Severity.HIGH, 90)
    assert finding.evidence[-1].startswith("No ZIP file that could be read holds a file with this")
    assert finding.source_paths == (str(case / "$MFT"),)


def test_a_zip_that_fits_another_offset_is_named(case):
    (case / "$MFT").write_bytes(_record("report.txt", _WINTER + timedelta(hours=3)))
    [finding], _context = _findings(case)

    archive = str(case / "Downloads" / "files.zip")
    assert finding.severity == Severity.HIGH
    assert archive in finding.evidence[-1]
    assert "(UTC-05:00, UTC-04:00)" in finding.evidence[-1]
    assert finding.source_paths == (str(case / "$MFT"), archive)


def test_a_zip_whose_time_fits_no_time_zone_is_ignored(case):
    # Two days apart: the minutes and seconds fit, but no UTC offset does.
    (case / "$MFT").write_bytes(_record("report.txt", _WINTER + timedelta(days=2)))
    [finding], context = _findings(case)

    assert finding.evidence[-1].startswith("No ZIP file that could be read")
    assert not [file for file in context.source_files if file.kind == "zip"]


@pytest.mark.parametrize(
    ("hours", "fits"), [(-12, True), (14, True), (-12.25, False), (14.25, False)]
)
def test_only_offsets_in_use_fit(hours, fits):
    stored = datetime(*_STORED)
    created = (stored - timedelta(hours=hours)).replace(tzinfo=UTC)
    assert zip_times.fits_some_time_zone(zip_times.ZipMember("a", stored), created) is fits


def test_every_matching_zip_is_named(case):
    copy = _write_zip(case / "copy.zip", "report.txt")
    [finding], _context = _findings(case)

    assert len(finding.evidence) == 1
    for archive in (copy, case / "Downloads" / "files.zip"):
        assert str(archive) in finding.evidence[0]
        assert str(archive) in finding.source_paths


def test_a_zip_inside_a_case_zip_is_found(case, tmp_path):
    packed = tmp_path / "packed.zip"
    with zipfile.ZipFile(packed, "w") as archive:
        for file in case.rglob("*"):
            archive.write(file, file.relative_to(case))
    document = analyze_case_document(str(packed), relative_paths=True)

    [finding] = [f for f in document["findings"] if f["rule"] == "mft_si_older_than_fn"]
    assert finding["severity"] == "info"
    assert "'Downloads/files.zip'" in finding["description"]


def test_without_a_time_zone_the_possible_zip_is_only_named(case):
    (case / "SYSTEM").unlink()
    [finding], _context = _findings(case)

    archive = str(case / "Downloads" / "files.zip")
    assert finding.severity == Severity.HIGH
    assert archive in finding.evidence[-1] and "time zone is not known" in finding.evidence[-1]
    assert finding.source_paths == (str(case / "$MFT"), archive)


def test_a_folder_or_a_time_with_a_fraction_is_not_matched(case):
    _write_zip(case / "folder.zip", "docs/", "docs")
    fraction = _WINTER + timedelta(microseconds=5)
    (case / "$MFT").write_bytes(
        _record("docs", _WINTER, is_directory=True) + _record("report.txt", fraction)
    )
    findings, _context = _findings(case)

    assert [finding.severity for finding in findings] == [Severity.HIGH, Severity.MEDIUM]


def test_every_file_of_a_zip_is_listed_in_one_finding(case):
    names = [f"file{number}.txt" for number in range(7)]
    _write_zip(case / "Downloads" / "files.zip", *names)
    (case / "$MFT").write_bytes(b"".join(_record(name, _WINTER) for name in names))
    [finding], _context = _findings(case)

    assert finding.description.startswith("7 MFT record(s)")
    assert len(finding.evidence) == 7
    assert all(name in line for name, line in zip(names, finding.evidence, strict=True))


def test_a_damaged_zip_is_reported_but_an_unrelated_one_is_not_listed(case):
    (case / "damaged.zip").write_bytes(b"not a zip")
    _write_zip(case / "unrelated.zip", "something else.txt")
    _found, context = _findings(case)

    zips = {Path(f.path).name: f.status.value for f in context.source_files if f.kind == "zip"}
    assert zips == {"damaged.zip": "failed", "files.zip": "read"}


def test_zips_are_not_opened_if_no_creation_time_needs_one(case):
    (case / "$MFT").write_bytes(_record("report.txt", _EXTRACTED))
    (case / "damaged.zip").write_bytes(b"not a zip")
    _found, context = _findings(case)

    assert not [file for file in context.source_files if file.kind == "zip"]


def test_the_json_report_has_relative_paths(case):
    document = analyze_case_document(str(case), relative_paths=True)

    [finding] = [f for f in document["findings"] if f["rule"] == "mft_si_older_than_fn"]
    assert finding["source_paths"] == ["$MFT", "Downloads/files.zip", "SYSTEM"]
    assert "'Downloads/files.zip'" in finding["description"]
    assert str(case) not in json.dumps(document)


def test_the_quick_scan_finds_the_same_as_the_parser(tmp_path):
    mft = tmp_path / "MFT"
    records = [
        _record("report.txt", _WINTER),
        _record("fraction.txt", _WINTER + timedelta(microseconds=1)),
        _record("Downloads", _EXTRACTED, is_directory=True),
        _record("FILES.ZIP", _EXTRACTED, parent_record_number=2),
        _record("deleted.zip", _EXTRACTED, is_allocated=False),
        bytes(1024),
        _record("damaged.txt", _WINTER, corrupt_fixup=True),
    ]
    mft.write_bytes(b"".join(records) + b"FILE")

    wanted, zips = zip_times.scan_mft(mft)

    assert wanted == zip_times.creation_times_by_name(MftParser(mft).parse())
    assert wanted == {"report.txt": {_WINTER}}
    assert zips == [(3, "/Downloads/FILES.ZIP")]


@pytest.mark.parametrize(
    ("minutes", "label"), [(-300, "UTC-05:00"), (330, "UTC+05:30"), (0, "UTC+00:00")]
)
def test_offset_label(minutes, label):
    assert offset_label(timedelta(minutes=minutes)) == label


@pytest.fixture
def image(tmp_path, monkeypatch) -> Path:
    """A disk image with an extracted file, its ZIP, and two other ZIPs."""
    pytest.importorskip("corrobora.parsers.disk_image")
    build = _load_script("build_reference_image")
    standard = build._standard_information
    created = reference.filetime(_WINTER).to_bytes(8, "little")

    def backdated(is_system: bool) -> bytes:
        attribute = standard(is_system)
        return attribute if is_system else attribute[:24] + created + attribute[32:]

    monkeypatch.setattr(build, "_standard_information", backdated)
    files = build.image_files()
    files["Windows/System32/config/SYSTEM"] = _system_hive()
    files["Windows/files.zip"] = _write_zip(tmp_path / "a.zip", "NOTES.TXT").read_bytes()
    files["Windows/other.zip"] = _write_zip(tmp_path / "b.zip", "other").read_bytes()
    files["Windows/damaged.zip"] = b"not a zip"
    target = tmp_path / "image.dd"
    target.write_bytes(build.build_image(files))
    return target


def test_a_zip_in_a_disk_image_is_found(image):
    document = analyze_case_document(str(image), relative_paths=True)

    [finding] = [f for f in document["findings"] if "in the ZIP file" in f["description"]]
    [archive] = [f["path"] for f in document["source_files"] if f["kind"] == "zip"]
    assert finding["severity"] == "info" and "'NOTES.TXT'" in finding["evidence"][0]
    assert archive in finding["description"]
    assert "was copied from 'vol_0:/Windows/files.zip'" in document["hash_note"]
    [unread] = document["unread_paths"]
    assert unread["path"] == "vol_0:/Windows/damaged.zip"
    assert "could not be read as a ZIP file" in unread["reason"]


def test_an_empty_mft_can_be_scanned(tmp_path):
    (tmp_path / "MFT").touch()
    assert zip_times.scan_mft(tmp_path / "MFT") == ({}, [])


def test_a_damaged_zip_only_matters_to_the_analysis(image):
    case_ingest._main([str(image)])  # Would raise SystemExit(3).
    with pytest.raises(SystemExit) as stopped:
        case_ingest._main([str(image), "--analyze"])
    assert stopped.value.code == 3


def test_zips_in_a_disk_image_are_left_alone_if_not_needed(image):
    artifacts = case_ingest.load_case(image, with_zips=False)

    assert not artifacts.zip_paths and not artifacts.unread


def test_shellbags_of_a_zip_with_the_same_name_are_named(case):
    hive = case / "Users" / "demo" / "UsrClass.dat"
    hive.parent.mkdir(parents=True)
    hive.write_bytes(zip_tree())
    [without], _context = _findings(case)
    assert without.evidence[-1].startswith(
        "The 4 ShellBags read hold no ZIP file with this name (0 of them"
    )
    assert str(hive) not in without.source_paths

    _write_zip(case / "Sample files.zip", "report.txt")
    [finding], _context = _findings(case)
    assert finding.severity == Severity.INFO
    assert finding.evidence[-1].startswith(
        f"ShellBags in {hive} hold an entry for a ZIP file with the same name as one above: "
        "'This PC\\C:\\Sample files.zip', file number 2824827, sequence 29."
    )
    assert str(hive) in finding.source_paths
