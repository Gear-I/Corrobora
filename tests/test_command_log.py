"""The ``--debug`` and ``--log-file`` options.

All evidence is synthetic: from the reference case builder, or invented
bytes that don't parse.
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import importlib.util
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from corrobora.correlation import cli
from corrobora.parsers import (
    case_ingest,
    correlation_engine,
    evtx,
    ez_tool_importer,
    ez_tool_orchestrator,
    mft,
    prefetch,
    registry,
)
from corrobora.parsers.command_log import RunLogFormatter


def _load_builder():
    path = Path(__file__).resolve().parent.parent / "scripts" / "build_reference_case.py"
    spec = importlib.util.spec_from_file_location("reference_case_for_logs", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_FILES = _load_builder().case_files()


@pytest.fixture
def case(tmp_path):
    """The reference case, plus files that are skipped or can't be parsed."""
    folder = tmp_path / "SecretClient"
    for name, data in _FILES.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    (folder / "SECRETTOOL.EXE-12345678.pf").write_bytes(b"not an artifact")
    (folder / "SecretNotes.txt").write_bytes(b"")
    (folder / "SecretLog.evtx").write_bytes(b"not an artifact")
    return folder


@pytest.fixture
def log_of(tmp_path):
    """Run a command with a log file; return its exit code and the log."""

    def run(main, *args) -> tuple[int, str]:
        path = tmp_path / "run.log"
        code = _exit_code(main, *args, "--log-file", path)
        return code, path.read_text(encoding="utf-8")

    return run


def _exit_code(main, *args) -> int:
    try:
        return main([str(arg) for arg in args]) or 0
    except SystemExit as exc:
        return exc.code


# --------------------------------------------------------------------------
# What the log holds
# --------------------------------------------------------------------------


def test_the_log_starts_with_versions_and_options(case, log_of):
    code, log = log_of(case_ingest._main, case)

    assert code == 0
    assert log.startswith("Corrobora log\nIt can contain names")
    assert f"Python: {sys.version.split()[0]}" in log
    assert "libscca-python" in log
    assert f"target = {str(case)!r}" in log
    assert "Ended with exit code 0" in log


def test_debug_says_why_a_file_was_skipped(case, log_of):
    _code, log = log_of(case_ingest._main, case, "--debug")

    skipped = [line for line in log.splitlines() if "SecretNotes.txt" in line]
    assert len(skipped) == 1
    assert "[DEBUG]" in skipped[0]
    assert "its name is not one Corrobora looks for" in skipped[0]


def test_without_debug_there_are_no_debug_messages(case, log_of):
    _code, log = log_of(case_ingest._main, case)

    assert "[DEBUG]" not in log
    assert "[INFO]" in log


def test_debug_shows_file_details_and_where_an_error_was_raised(case, log_of):
    _code, log = log_of(prefetch._main, case, "--debug")

    assert "15 bytes, format by its first bytes: not recognized" in log
    assert "format by its first bytes: Prefetch version 26" in log
    assert "in _validate_file_path" in log


def test_the_exit_code_is_logged(case, log_of):
    code, log = log_of(cli._main, case, "--window", "30")

    assert code == 3
    assert "Ended with exit code 3" in log


def test_an_unexpected_error_is_logged_and_still_raised(tmp_path, case, monkeypatch):
    def fail(_target, **_options):
        raise RuntimeError("SecretDetail")

    monkeypatch.setattr(case_ingest, "load_case", fail)
    path = tmp_path / "run.log"
    with pytest.raises(RuntimeError):
        case_ingest._main([str(case), "--log-file", str(path)])

    log = path.read_text(encoding="utf-8")
    assert "Stopped by an unexpected error: SecretDetail" in log
    assert "in fail" in log


# --------------------------------------------------------------------------
# Worker processes
# --------------------------------------------------------------------------


def test_messages_from_event_log_workers_are_in_the_log(case, log_of):
    _code, log = log_of(evtx._main, case, "--debug", "--workers", "2")

    assert "Extracted record" in log
    assert f"Failed to parse '{case / 'SecretLog.evtx'}'" in log
    assert "in parse" in log


# --------------------------------------------------------------------------
# Formatting
# --------------------------------------------------------------------------


def _error_record(message: str) -> logging.LogRecord:
    try:
        raise ValueError(message)
    except ValueError as exc:
        return logging.LogRecord("corrobora.x", logging.WARNING, "", 0, "Bad: %s", (exc,), None)


def test_the_same_error_location_is_shown_once():
    formatter = RunLogFormatter(debug=True)

    assert "in _error_record" in formatter.format(_error_record("a"))
    assert "in _error_record" not in formatter.format(_error_record("b"))


def test_a_value_cannot_imitate_a_log_line():
    record = logging.LogRecord(
        "corrobora.x", logging.INFO, "", 0, "Read %s", ("a\n2026-01-01 [INFO] fake",), None
    )

    lines = RunLogFormatter(debug=False).format(record).split("\n")
    assert all(line.startswith("    ") for line in lines[1:])


# --------------------------------------------------------------------------
# Refusals and cleaning up
# --------------------------------------------------------------------------


def test_the_log_is_not_written_into_the_evidence(case, capsys):
    assert _exit_code(case_ingest._main, case, "--log-file", case / "run.log") == 2
    assert "must not write into the evidence" in capsys.readouterr().err
    assert not (case / "run.log").exists()


def test_an_existing_file_is_not_overwritten(case, tmp_path, capsys):
    path = tmp_path / "evidence.bin"
    path.write_bytes(b"keep")

    assert _exit_code(case_ingest._main, case, "--log-file", path) == 2
    assert "already exists" in capsys.readouterr().err
    assert path.read_bytes() == b"keep"


def test_the_log_and_the_output_must_differ(case, tmp_path, capsys):
    path = tmp_path / "out.txt"
    args = [case, "--window", "30", "--output", path, "--log-file", path]

    assert _exit_code(cli._main, *args) == 2
    assert "same as the output" in capsys.readouterr().err


@pytest.mark.parametrize("path", ["", " "])
def test_an_empty_log_path_is_an_error(case, capsys, path):
    assert _exit_code(case_ingest._main, case, "--debug", "--log-file", path) == 2
    assert "--log-file needs a file name" in capsys.readouterr().err


def test_a_log_with_the_name_of_the_output_is_removed_again(case, tmp_path):
    path = tmp_path / "out.txt"
    _exit_code(cli._main, case, "--window", "30", "--output", path, "--log-file", path)

    assert not path.exists()


def test_letter_case_counts_as_the_file_system_says(case, tmp_path):
    output, log = tmp_path / "out.txt", tmp_path / "OUT.txt"
    code = _exit_code(cli._main, case, "--window", "30", "--output", output, "--log-file", log)

    output.touch()
    assert (code == 2) == (log.exists() and log.samefile(output))


def test_the_log_is_not_the_output_folder_of_an_ez_tool(tmp_path, monkeypatch, capsys):
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys,
        "argv",
        ["ez", "--tool", "mftecmd", "--tools-dir", str(tmp_path), "--input", "mft",
         "--output", str(out), "--log-file", str(out)],
    )  # fmt: skip
    with pytest.raises(SystemExit) as exc:
        ez_tool_orchestrator._main()

    assert exc.value.code == 2
    assert "same as the output" in capsys.readouterr().err
    assert not out.exists()


def test_an_option_set_to_zero_is_in_the_log(case, tmp_path):
    path = tmp_path / "run.log"
    with pytest.raises(ValueError):
        evtx._main([str(case), "--workers", "0", "--log-file", str(path)])

    assert "workers = 0" in path.read_text(encoding="utf-8")


def test_verbose_shows_the_same_with_a_log_file(case, tmp_path):
    command = [
        sys.executable, "-m", "corrobora.correlation.cli", str(case), "--window", "30", "--verbose",
    ]  # fmt: skip
    plain, logged = (
        subprocess.run([*command, *extra], capture_output=True, text=True, check=False)
        for extra in ([], ["--debug", "--log-file", str(tmp_path / "run.log")])
    )

    assert "INFO" in plain.stderr
    assert "exit code" not in plain.stderr.lower()
    assert plain.stderr == logged.stderr


@pytest.mark.parametrize("to_file", [False, True])
def test_a_module_run_with_python_m_logs_its_own_messages(case, tmp_path, to_file):
    prefetch_file = next(path for path in case.iterdir() if path.name.startswith("CMD.EXE"))
    log = tmp_path / "run.log"
    command = [sys.executable, "-m", "corrobora.parsers.prefetch", str(prefetch_file), "--debug"]
    result = subprocess.run(
        [*command, *(["--log-file", str(log)] if to_file else [])],
        capture_output=True, text=True, check=False,
    )  # fmt: skip

    assert "Executable=CMD.EXE" in result.stderr
    if to_file:
        assert "Executable=CMD.EXE" in log.read_text(encoding="utf-8")


def test_logging_is_restored_afterwards(case, log_of):
    package = logging.getLogger("corrobora")
    before = package.level, list(logging.getLogger().handlers)

    log_of(case_ingest._main, case, "--debug")

    assert (package.level, logging.getLogger().handlers) == before


def test_the_output_is_the_same_with_and_without_a_log(case, tmp_path):
    outputs = []
    for name, extra in (("a", []), ("b", ["--debug", "--log-file", tmp_path / "run.log"])):
        path = tmp_path / name
        _exit_code(cli._main, case, "--window", "30", "--output", path, *extra)
        outputs.append(path.read_bytes())

    assert outputs[0] == outputs[1]


def test_the_screen_stays_the_same_with_a_log_file(case, tmp_path):
    """In a real process, where the command sets up the screen itself."""
    command = [sys.executable, "-m", "corrobora.correlation.cli", str(case), "--window", "30"]
    log = tmp_path / "run.log"
    plain, logged = (
        subprocess.run([*command, *extra], capture_output=True, text=True, check=False)
        for extra in ([], ["--debug", "--log-file", str(log)])
    )

    assert plain.returncode == logged.returncode == 3
    assert plain.stdout == logged.stdout
    assert plain.stderr == logged.stderr
    assert "[DEBUG]" in log.read_text(encoding="utf-8")


def test_debug_without_a_file_goes_to_the_screen(case):
    command = [sys.executable, "-m", "corrobora.correlation.cli", str(case), "--window", "30"]
    result = subprocess.run([*command, "--debug"], capture_output=True, text=True, check=False)

    assert result.stderr.startswith("Corrobora log\n")
    assert "[DEBUG]" in result.stderr
    assert "[DEBUG]" not in result.stdout


@pytest.mark.parametrize(
    "module",
    [
        case_ingest, cli, correlation_engine, evtx, ez_tool_importer,
        ez_tool_orchestrator, mft, prefetch, registry,
    ],
)  # fmt: skip
def test_every_command_has_the_options(module, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["command", "--help"])
    with pytest.raises(SystemExit):
        module._main()

    text = capsys.readouterr().out
    assert all(option in text for option in ("--debug", "--log-file"))
