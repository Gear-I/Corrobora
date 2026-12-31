"""Output to other programs, on systems whose encoding lacks some characters.

On Windows, output that goes to another program has the encoding of the
system by default, such as cp1252. It lacks most of the world's letters.

The commands are tested with public files, checked by SHA-256, in the folder
that ``CORROBORA_TEST_IMAGES`` names. Without them, these tests are skipped:

- ``Unknown_xw_MFT``: ``Windows/NTFSArtifacts/MFT/Unknown/xw/$MFT``, with
  Chinese file names, in https://github.com/AndrewRathbun/DFIRArtifactMuseum
- ``Setup.evtx``: ``Windows/System32/winevt/Logs/Setup.evtx`` in the 2018 Lone
  Wolf image, https://digitalcorpora.org/corpora/scenarios/2018-lone-wolf-scenario/
"""

# pylint: disable=missing-function-docstring

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from corrobora.parsers.output_file import write_json_to_stdout, write_text_to_stdout
from corrobora.parsers.source_files import INCOMPLETE_EXIT_CODE

_CASE = "corrobora.parsers.case_ingest"
_CORROBORATE = "corrobora.correlation.cli"
_PUBLIC_FILES = {
    "Unknown_xw_MFT": "2811d925d87be7e90cdc7943432a32b8c22f141c4eeb13ca708e0a67f12cfe08",
    "Setup.evtx": "e2a0008c49289d6c3ac0c64add6495a0845ceb04d1a38c8463427a264ff5c90d",
}


def _cp1252_stdout(monkeypatch) -> io.BytesIO:
    """Set stdout up as Windows does for output to another program."""
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="cp1252", newline="\r\n"))
    return raw


def _public_case(folder: Path, name: str) -> Path:
    source = Path(os.environ.get("CORROBORA_TEST_IMAGES") or "", name)
    if not os.environ.get("CORROBORA_TEST_IMAGES") or not source.is_file():
        pytest.skip(f"needs {name} in the folder CORROBORA_TEST_IMAGES")
    folder.mkdir()
    shutil.copyfile(source, folder / name)
    assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == _PUBLIC_FILES[name]
    return folder


def _piped(module: str, *args) -> subprocess.CompletedProcess[bytes]:
    """Run a command in a real process, with its output going to this one."""
    env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONUTF8="0")
    command = [sys.executable, "-m", module, *map(str, args)]
    return subprocess.run(command, env=env, capture_output=True, check=False)


def test_json_is_utf_8_whatever_the_encoding_of_stdout(monkeypatch):
    raw = _cp1252_stdout(monkeypatch)
    sys.stdout.write("before ")
    write_json_to_stdout('{"name": "ä 中"}\n')

    assert raw.getvalue() == 'before {"name": "ä 中"}\n'.encode()


def test_json_for_a_console_window_is_text(monkeypatch):
    raw = _cp1252_stdout(monkeypatch)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    write_json_to_stdout('{"name": "ä 中 😀 \x81"}\n')
    sys.stdout.flush()

    written = raw.getvalue().decode("cp1252")
    assert written == '{"name": "ä \\u4e2d \\ud83d\\ude00 \\u0081"}\r\n'
    assert json.loads(written) == {"name": "ä 中 😀 \x81"}


def test_json_goes_to_a_stdout_without_bytes(monkeypatch):
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    write_json_to_stdout('{"name": "ä 中"}\n')

    assert stdout.getvalue() == '{"name": "ä 中"}\n'


def test_text_keeps_the_encoding_and_shows_codes_for_what_it_lacks(monkeypatch):
    raw = _cp1252_stdout(monkeypatch)
    write_text_to_stdout("ä 中\n")
    sys.stdout.flush()

    assert raw.getvalue() == "ä \\u4e2d\r\n".encode("cp1252")


def test_piped_json_of_a_case_is_the_output_file(tmp_path):
    case = _public_case(tmp_path / "case", "Unknown_xw_MFT")
    output = tmp_path / "output.json"
    options = (case, "--analyze", "--format", "json")

    piped = _piped(_CASE, *options)
    written = _piped(_CASE, *options, "--output", output)

    # The public $MFT is damaged, so the run is never complete.
    assert piped.returncode == written.returncode == INCOMPLETE_EXIT_CODE
    assert piped.stdout == output.read_bytes()
    with pytest.raises(UnicodeEncodeError):  # Otherwise this would test nothing.
        json.dumps(json.loads(piped.stdout), ensure_ascii=False).encode("cp1252")


@pytest.mark.parametrize("form", ["json", "text"])
def test_piped_corroboration_has_every_character(tmp_path, form):
    case = _public_case(tmp_path / "Fall ä 中", "Setup.evtx")
    output = tmp_path / "output"
    options = (case, "--window", "300", "--all-evtx", "--format", form)

    piped = _piped(_CORROBORATE, *options)
    written = _piped(_CORROBORATE, *options, "--output", output)

    assert piped.returncode == written.returncode == 0
    expected = output.read_bytes()
    assert "Fall ä 中".encode() in expected
    if form == "text":
        # The temporary folder can have such characters in its name, too.
        text = expected.decode().replace("\n", os.linesep)
        expected = text.encode("cp1252", "backslashreplace")
        assert b"Fall \xe4 \\u4e2d" in expected
    assert piped.stdout == expected
