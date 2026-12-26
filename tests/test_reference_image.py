"""The reference disk image, built from made-up data, and Corrobora's output on it.

The image is written by ``scripts/build_reference_image.py`` and read back
through pytsk3, so these tests cover the real extraction code. All but the
first need the optional 'images' extra.
"""

# pylint: disable=missing-function-docstring,redefined-outer-name

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from corrobora.correlation import cli
from corrobora.parsers.case_ingest import load_case
from corrobora.parsers.mft import MftParser

_ROOT = Path(__file__).resolve().parent.parent
_MANIFEST = _ROOT / "tests" / "reference" / "image-1" / "manifest.json"
_STREAMS = {
    "NOTES.TXT_HIDDEN.EXE-A3B4C5D6.pf": "NOTES.TXT:HIDDEN.EXE-A3B4C5D6.pf",
    "TOOLS_SECRET.EXE-B4C5D6E7.pf": "TOOLS:SECRET.EXE-B4C5D6E7.pf",
}


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, _ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


_load_script("build_reference_case")  # The image script imports it.
build = _load_script("build_reference_image")
verify = _load_script("verify_reference_case")


@pytest.fixture
def image(tmp_path) -> Path:
    pytest.importorskip("corrobora.parsers.disk_image")
    target = tmp_path / f"{build.IMAGE_NAME}.dd"
    target.write_bytes(build.build_image(build.image_files()))
    return target


def test_generator_output_matches_published_hash():
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    data = build.build_image(build.image_files())
    assert hashlib.sha256(data).hexdigest() == manifest["case_sha256"]


def test_every_file_and_stream_can_be_read_back(image):
    pytsk3 = pytest.importorskip("pytsk3")
    volume = pytsk3.FS_Info(pytsk3.Img_Info(str(image)))
    for path, expected in build.image_files().items():
        base, _, stream = path.partition(":")
        entry = volume.open(f"/{base}")
        if expected is None:
            assert entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR, path
            continue
        [attribute] = [
            attribute.info
            for attribute in entry
            if attribute.info.type == pytsk3.TSK_FS_ATTR_TYPE_NTFS_DATA
            and (attribute.info.name or b"").decode() == stream
        ]
        assert attribute.size == len(expected), path
        if expected:
            data = entry.read_random(0, attribute.size, attribute.type, attribute.id)
            assert data == expected, path


def test_prefetch_streams_are_found_with_their_source(image):
    artifacts = load_case(image)

    assert not artifacts.unread
    assert _STREAMS.keys() <= {Path(path).name for path in artifacts.prefetch_paths}
    assert dict(artifacts.stream_sources) == {
        f"vol_0/{copy}": f"vol_0:/Windows/Prefetch/{source}" for copy, source in _STREAMS.items()
    }


def test_everything_in_the_image_parses_cleanly(image):
    artifacts = load_case(image)
    collection = cli.collect_evidence(artifacts)
    for source, info in collection.sources.items():
        assert not info.failed, (source, info.failed)
        assert info.parsed, source

    [mft] = artifacts.mft_paths
    parser = MftParser(mft)
    names = {record.filename for record in parser.parse()}
    assert not parser.parse_failures
    assert {"NOTES.TXT", "TOOLS", "CMD.EXE-3C4D5E6F.pf"} <= names


def test_reference_outputs_are_byte_identical(image, capsys):
    exit_code = verify.main([str(image), "--manifest", str(_MANIFEST)])
    out = capsys.readouterr().out
    assert exit_code == 0, out
    assert "PASS: all" in out


def test_updating_writes_the_same_bytes_on_every_system(image, tmp_path, capsys):
    copy = tmp_path / "manifest.json"
    copy.write_bytes(_MANIFEST.read_bytes())
    assert verify.main([str(image), "--manifest", str(copy), "--update"]) == 0, capsys.readouterr()

    for name in ("manifest.json", "expected-rules.json", "expected-summary.json"):
        assert (tmp_path / name).read_bytes() == (_MANIFEST.parent / name).read_bytes(), name
