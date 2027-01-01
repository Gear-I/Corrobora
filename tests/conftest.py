"""What the tests of the new window share.

``case`` and ``case_with_log`` need public files, checked by SHA-256, in the folder that
``CORROBORA_TEST_IMAGES`` names. Without them, the tests are skipped:

- ``Unknown_xw_MFT``: ``Windows/NTFSArtifacts/MFT/Unknown/xw/$MFT`` in
  https://github.com/AndrewRathbun/DFIRArtifactMuseum
- ``Setup.evtx``: ``Windows/System32/winevt/Logs/Setup.evtx`` in the 2018 Lone
  Wolf image, https://digitalcorpora.org/corpora/scenarios/2018-lone-wolf-scenario/
"""

from __future__ import annotations

import gc
import hashlib
import os
import shutil
import sys
import time
from pathlib import Path

import pytest

from corrobora.window.session import Session

_MFT_SHA256 = "2811d925d87be7e90cdc7943432a32b8c22f141c4eeb13ca708e0a67f12cfe08"
_LOG_SHA256 = "e2a0008c49289d6c3ac0c64add6495a0845ceb04d1a38c8463427a264ff5c90d"


def _new_window(tkinter):
    """On Windows, Tk was seen to fail to read one of its own files for a moment."""
    for _ in range(4 if sys.platform == "win32" else 0):
        try:
            return tkinter.Tk()
        except tkinter.TclError:
            time.sleep(0.5)
    return tkinter.Tk()


@pytest.fixture(name="tidy")
def _tidy():
    """Forgets closed windows on this thread. On another one, Tk would end the program."""
    yield
    gc.collect()


@pytest.fixture(name="root")
def _root(monkeypatch, tidy):  # pylint: disable=unused-argument
    """A window that does not depend on the settings of this computer."""
    tkinter = pytest.importorskip("tkinter")
    theme = pytest.importorskip("corrobora.window.theme")
    monkeypatch.setattr(theme, "contrast_colours", lambda: None)
    monkeypatch.setattr(theme, "system_is_dark", lambda: False)
    try:
        root = _new_window(tkinter)
    except tkinter.TclError as error:
        pytest.skip(f"no window possible: {error}")
    root.geometry("500x200+50+50")
    problems = []
    root.report_callback_exception = lambda *problem: problems.append(problem)
    yield root
    root.destroy()
    assert not problems


def _hashes(folder: Path) -> dict[str, str]:
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in folder.iterdir()
    }


def _copy_public_file(public_name: str, target: Path) -> None:
    source = os.environ.get("CORROBORA_TEST_IMAGES")
    public = Path(source or "", public_name)
    if not source or not public.is_file():
        pytest.skip(f"needs {public_name} in the folder CORROBORA_TEST_IMAGES")
    shutil.copyfile(public, target)


@pytest.fixture(name="case")
def _case(tmp_path):
    """A case folder with a copy of the public ``$MFT``, checked before and after."""
    folder = tmp_path / "case"
    folder.mkdir()
    _copy_public_file("Unknown_xw_MFT", folder / "$MFT")
    assert _hashes(folder) == {"$MFT": _MFT_SHA256}
    yield folder
    assert _hashes(folder)["$MFT"] == _MFT_SHA256


@pytest.fixture(name="case_with_log")
def _case_with_log(case):
    """The same with a public event log."""
    _copy_public_file("Setup.evtx", case / "Setup.evtx")
    assert _hashes(case) == {"$MFT": _MFT_SHA256, "Setup.evtx": _LOG_SHA256}
    yield case
    assert _hashes(case) == {"$MFT": _MFT_SHA256, "Setup.evtx": _LOG_SHA256}


@pytest.fixture(name="session")
def _session(tmp_path, monkeypatch):
    """A session whose extracted files go to a folder that is empty at the end."""
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(temp))
    opened = Session()
    yield opened
    opened.close()
    assert not list(temp.iterdir())


@pytest.fixture(name="zipped")
def _zipped(case, tmp_path) -> Path:
    return Path(shutil.make_archive(str(tmp_path / "zipped"), "zip", case))
