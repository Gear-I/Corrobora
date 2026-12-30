"""Output files: replaced only with ``--force``, only when complete, never evidence.

Three kinds of tests:

- Refusals happen before anything is read, so they use empty files that only
  have the names of evidence. Processing one fails the test.
- Writing is tested with plain text that is not evidence.
- Complete runs use public files, checked by SHA-256. They are skipped unless
  the setting ``CORROBORA_TEST_IMAGES`` names a folder that holds them:

  - ``Unknown_NIST_DFR-16_MFT``: ``Windows/NTFSArtifacts/MFT/Unknown/NIST/DFR-16/$MFT``
    from https://github.com/AndrewRathbun/DFIRArtifactMuseum
  - ``Setup.evtx``: ``Windows/System32/winevt/Logs/Setup.evtx`` in the 2018 Lone
    Wolf image, https://digitalcorpora.org/corpora/scenarios/2018-lone-wolf-scenario/
"""

# pylint: disable=missing-function-docstring,protected-access,redefined-outer-name

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from corrobora.correlation import cli
from corrobora.parsers import case_ingest, evtx, output_file
from corrobora.parsers.output_file import OutputFileError, open_output

_PUBLIC_FILES = {
    "Unknown_NIST_DFR-16_MFT": "9d42474a778c6c5c817c8b0ec59607df637eff24917e6266602d78fbd97b95f6",
    "Setup.evtx": "e2a0008c49289d6c3ac0c64add6495a0845ceb04d1a38c8463427a264ff5c90d",
}
_CASE = (case_ingest._main, ("--analyze", "--format", "json", "--output"))
_CORROBORATE = (cli._main, ("--window", "30", "--output"))
_EVTX = (evtx._main, ("--html",))
_COMMANDS = pytest.mark.parametrize(
    ("main", "options"), [_CASE, _CORROBORATE, _EVTX], ids=["case", "corroborate", "evtx"]
)
_FORCE = pytest.mark.parametrize("force", [(), ("--force",)], ids=["plain", "force"])


def _run(main, *args) -> int:
    try:
        return main([str(arg) for arg in args]) or 0
    except SystemExit as stop:
        return int(stop.code or 0)


def _hashes(folder: Path) -> dict[str, str]:
    return {
        str(path.relative_to(folder)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in folder.rglob("*")
        if path.is_file()
    }


def _link(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"this account can't create symbolic links: {exc}")


# --------------------------------------------------------------------------
# Refused before anything is read
# --------------------------------------------------------------------------


@pytest.fixture
def evidence(tmp_path, monkeypatch) -> Path:
    """Empty files with the names of evidence. Processing them fails the test."""

    def unexpected(*_args, **_kwargs):
        pytest.fail("the evidence was processed")

    monkeypatch.setattr(case_ingest, "_write_json", unexpected)
    monkeypatch.setattr(cli, "load_case_evidence", unexpected)
    monkeypatch.setattr(evtx, "_run_folder", unexpected)
    monkeypatch.setattr(evtx, "_run_single_file", unexpected)
    folder = tmp_path / "Evidence"
    (folder / "case").mkdir(parents=True)
    for name in (
        *(f"Disk.E{number:02}" for number in range(1, 4)),
        "Disk.E99",
        "Disk.EAA",
        "Disk.FAB",
        "New.Ex01",
        "New.Ex02",
        "New.Ex99",
        "New.ExAA",
        "case.zip",
        "case/Security.evtx",
    ):
        (folder / name).write_bytes(b"")
    return folder


@_COMMANDS
def test_an_existing_file_is_kept_without_force(evidence, tmp_path, capsys, main, options):
    output = tmp_path / "report.out"
    output.write_text("earlier", encoding="utf-8")

    assert _run(main, evidence / "case", *options, output) == 2

    message = capsys.readouterr().err
    assert "already exists" in message and "--force" in message
    assert output.read_text(encoding="utf-8") == "earlier"


@_COMMANDS
def test_force_needs_an_output_file(evidence, capsys, main, options):
    code = _run(main, evidence / "case", *options[:-1], "--force")

    assert code == 2
    assert f"--force requires {options[-1]}" in capsys.readouterr().err


@_FORCE
@_COMMANDS
@pytest.mark.parametrize("target", ["case/Security.evtx", "case/new.json", "case/new/new.json"])
def test_a_case_folder_is_never_written_to(evidence, capsys, main, options, target, force):
    # pylint: disable=too-many-arguments,too-many-positional-arguments
    before = _hashes(evidence)

    assert _run(main, evidence / "case", *options, evidence / target, *force) == 2

    assert "must not write into the evidence" in capsys.readouterr().err
    assert _hashes(evidence) == before
    assert not (evidence / "case" / "new").exists()


@_FORCE
@pytest.mark.parametrize(
    ("image", "target"),
    [
        ("Disk.E01", "Disk.E01"),
        ("Disk.E01", "Disk.E02"),
        ("Disk.E01", "Disk.E03"),
        ("Disk.E01", "disk.e02"),
        ("Disk.E01", "case/../Disk.E02"),
        ("Disk.E01", "Disk.E99"),
        ("Disk.E01", "Disk.EAA"),
        ("Disk.E01", "Disk.FAB"),
        ("Disk.E01", "Disk.E07"),  # Missing from the set: still a segment's name.
        ("Disk.E01", "New.Ex02"),  # Another image in the same folder.
        ("New.Ex01", "New.Ex02"),
        ("New.Ex01", "New.ExAA"),
    ],
)
@pytest.mark.parametrize(("main", "options"), [_CASE, _CORROBORATE], ids=["case", "corroborate"])
def test_no_part_of_a_split_image_is_written_to(
    evidence, capsys, main, options, image, target, force
):  # pylint: disable=too-many-arguments,too-many-positional-arguments
    before = _hashes(evidence)

    assert _run(main, evidence / image, *options, evidence / target, *force) == 2

    assert "must not write into the evidence" in capsys.readouterr().err
    assert _hashes(evidence) == before


@pytest.mark.parametrize("name", ["Disk-s001.vmdk", "Disk-flat.vmdk", "extent.bin", "base.disk"])
def test_no_file_that_a_vmdk_names_is_written_to(evidence, capsys, name):
    (evidence / "Disk.vmdk").write_text(
        '# Disk DescriptorFile\nversion=1\nparentFileNameHint="C:\\VMs\\base.disk"\n'
        'RW 4192256 SPARSE "Disk-s001.vmdk"\nRW 2048 FLAT "extent.bin" 0\n',
        encoding="utf-8",
    )
    (evidence / name).write_bytes(b"")
    main, options = _CASE

    assert _run(main, evidence / "Disk.vmdk", *options, evidence / name, "--force") == 2
    assert "must not write into the evidence" in capsys.readouterr().err


def test_a_vmdk_can_name_files_in_windows_folders(evidence, capsys):
    text = '# Disk DescriptorFile\nRW 2048 FLAT "parts\\extent.bin" 0\n'
    (evidence / "Disk.vmdk").write_text(text, encoding="utf-8")
    (evidence / "parts").mkdir()
    target = evidence / "parts" / "extent.bin"
    target.write_bytes(b"")
    main, options = _CASE

    assert _run(main, evidence / "Disk.vmdk", *options, target, "--force") == 2
    assert "must not write into the evidence" in capsys.readouterr().err


def test_a_damaged_vmdk_does_not_stop_the_check(evidence, capsys):
    text = '# Disk DescriptorFile\nRW 1 FLAT "ex\0tent.bin" 0\nRW 1 FLAT "extent.bin" 0\n'
    (evidence / "Disk.vmdk").write_text(text, encoding="utf-8")
    (evidence / "extent.bin").write_bytes(b"")
    main, options = _CASE

    assert _run(main, evidence / "Disk.vmdk", *options, evidence / "extent.bin") == 2
    assert "must not write into the evidence" in capsys.readouterr().err


@_FORCE
def test_a_hindsight_file_is_never_written_to(evidence, tmp_path, capsys, force):
    source = tmp_path / "hindsight.jsonl"
    source.write_bytes(b"")
    main, options = _CORROBORATE

    code = _run(main, evidence / "case", "--hindsight", source, *options, source, *force)

    assert code == 2
    assert "must not write into the evidence" in capsys.readouterr().err


@_FORCE
def test_links_to_evidence_are_recognized(evidence, tmp_path, capsys, force):
    main, options = _CASE
    before = _hashes(evidence)
    hard = tmp_path / "hard.json"
    os.link(evidence / "Disk.E02", hard)
    assert _run(main, evidence / "Disk.E01", *options, hard, *force) == 2
    assert "must not write into the evidence" in capsys.readouterr().err

    soft = tmp_path / "soft.json"
    _link(soft, evidence / "Disk.E02")
    assert _run(main, evidence / "Disk.E01", *options, soft, *force) == 2
    assert "must not write into the evidence" in capsys.readouterr().err
    folder = tmp_path / "folder"
    _link(folder, evidence)
    assert _run(main, evidence / "Disk.E01", *options, folder / "Disk.E05", *force) == 2
    assert "must not write into the evidence" in capsys.readouterr().err
    assert _hashes(evidence) == before


def test_the_parts_next_to_a_linked_image_are_protected(evidence, tmp_path, capsys):
    image = tmp_path / "image.E01"
    _link(image, evidence / "Disk.E01")
    main, options = _CASE

    assert _run(main, image, *options, evidence / "Disk.E02", "--force") == 2
    assert "must not write into the evidence" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "nt", reason="Windows path forms")
@pytest.mark.parametrize("form", ["{}.", "{} ", "\\\\?\\{}", "junction"])
def test_windows_path_forms_of_evidence_are_recognized(evidence, tmp_path, capsys, form):
    target = str(evidence / "Disk.E02")
    if form == "junction":
        folder = tmp_path / "junction"
        command = ["cmd", "/c", "mklink", "/J", str(folder), str(evidence)]
        subprocess.run(command, check=True, capture_output=True)
        target = str(folder / "Disk.E02")
    else:
        target = form.format(target)
    main, options = _CASE

    assert _run(main, evidence / "Disk.E01", *options, target, "--force") == 2
    assert "must not write into the evidence" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "nt", reason="only Windows has streams")
@pytest.mark.parametrize("option", ["--output", "--log-file"])
def test_nothing_is_attached_to_an_evidence_file(evidence, tmp_path, capsys, option):
    stream = f"{evidence / 'Disk.E01'}:report"
    args = ["--analyze", "--format", "json", option, stream]
    if option == "--log-file":
        args += ["--output", str(tmp_path / "new.json")]

    assert _run(case_ingest._main, evidence / "Disk.E01", *args) == 2

    assert "':'" in capsys.readouterr().err
    with pytest.raises(FileNotFoundError), open(stream, "rb"):
        pass


@_FORCE
def test_places_that_can_not_hold_a_file_are_refused_at_once(evidence, tmp_path, capsys, force):
    main, options = _CASE
    for target, problem in (
        (tmp_path, "is a folder"),
        (tmp_path / "missing" / "report.json", "does not exist"),
        (os.devnull, "is not a regular file"),
    ):
        assert _run(main, evidence / "case", *options, target, *force) == 2
        assert problem in capsys.readouterr().err


def test_a_folder_can_not_be_made_below_a_file(evidence, tmp_path, capsys):
    (tmp_path / "notes.txt").write_text("earlier", encoding="utf-8")
    main, options = _EVTX

    assert _run(main, evidence / "case", *options, tmp_path / "notes.txt" / "report.html") == 2
    assert "is below a file" in capsys.readouterr().err


def test_force_does_not_replace_a_read_only_file(evidence, tmp_path, capsys):
    output = tmp_path / "kept.json"
    output.write_text("earlier", encoding="utf-8")
    output.chmod(0o444)
    if os.access(output, os.W_OK):
        pytest.skip("this account can write to read-only files")
    main, options = _CASE
    try:
        assert _run(main, evidence / "case", *options, output, "--force") == 2
        assert "read-only" in capsys.readouterr().err
        assert output.read_text(encoding="utf-8") == "earlier"
    finally:
        output.chmod(0o644)


def test_ordinary_names_next_to_an_image_are_allowed(evidence, monkeypatch):
    calls = []
    monkeypatch.setattr(case_ingest, "_write_json", lambda *args, **_kwargs: calls.append(args))
    main, options = _CASE
    for name in ("Disk.json", "report.html", "Disk.E01.txt", "New.json", "New.html"):
        assert _run(main, evidence / "Disk.E01", *options, evidence / name) == 0
    folder = evidence / "job.001"
    folder.mkdir()
    assert _run(main, evidence / "Disk.E01", *options, folder / "report.json") == 0
    assert len(calls) == 6


# --------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------


@pytest.fixture
def output(tmp_path) -> Path:
    path = tmp_path / "out" / "report.json"
    path.parent.mkdir()
    path.write_text("earlier", encoding="utf-8")
    return path


def _only_the_earlier_file(output: Path) -> bool:
    return (
        list(output.parent.iterdir()) == [output]
        and output.read_text(encoding="utf-8") == "earlier"
    )


def test_a_file_gets_its_name_only_when_complete(tmp_path):
    output = tmp_path / "new.json"
    with open_output(output, replace=False) as handle:
        handle.write("a\nb")
        handle.flush()
        assert not output.exists()
        [partial] = tmp_path.iterdir()
        assert partial.name.startswith(".corrobora-") and partial.name.endswith(".partial")
    assert output.read_bytes() == b"a\nb"
    assert list(tmp_path.iterdir()) == [output]


def test_replacing_does_not_change_the_old_file_itself(output, tmp_path):
    # A hard link into a case folder can't always be recognized as evidence.
    other_name = tmp_path / "other.json"
    os.link(output, other_name)

    with open_output(output, replace=True) as handle:
        handle.write("new")

    assert output.read_text(encoding="utf-8") == "new"
    assert other_name.read_text(encoding="utf-8") == "earlier"


@pytest.mark.parametrize("problem", [KeyboardInterrupt, RuntimeError, OSError])
def test_the_old_file_survives_a_failure_while_writing(output, problem):
    expected = OutputFileError if problem is OSError else problem
    with pytest.raises(expected), open_output(output, replace=True) as handle:
        handle.write("incomplete")
        handle.flush()
        raise problem()
    assert _only_the_earlier_file(output)


def test_the_old_file_survives_a_full_disk(output, monkeypatch):
    # Simulated: the system reports it when the data is written out.
    def full(_descriptor):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(output_file.os, "fsync", full)
    failure = pytest.raises(OutputFileError, match="was not changed")
    with failure, open_output(output, replace=True) as handle:
        handle.write("incomplete")
    assert _only_the_earlier_file(output)


@pytest.mark.skipif(os.name == "nt", reason="Windows has no limit for file sizes")
def test_the_old_file_survives_a_write_that_the_system_stops(output):
    script = """
        import resource, signal, sys
        from corrobora.parsers.output_file import OutputFileError, open_output
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (100_000, 100_000))
        try:
            with open_output(sys.argv[1], replace=True) as handle:
                handle.write("x" * 1_000_000)
        except OutputFileError:
            sys.exit(7)
    """
    command = [sys.executable, "-c", textwrap.dedent(script), str(output)]
    assert subprocess.run(command, check=False).returncode == 7
    assert _only_the_earlier_file(output)


def test_the_old_file_survives_a_failure_at_the_last_step(output, monkeypatch):
    def denied(*_args):
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))

    monkeypatch.setattr(output_file.os, "replace", denied)
    with pytest.raises(OutputFileError), open_output(output, replace=True) as handle:
        handle.write("new")
    assert _only_the_earlier_file(output)


def test_a_read_only_file_is_kept(output):
    output.chmod(0o444)
    if os.access(output, os.W_OK):
        pytest.skip("this account can write to read-only files")
    try:
        with pytest.raises(OutputFileError), open_output(output, replace=True) as handle:
            handle.write("new")
    finally:
        output.chmod(0o644)
    assert _only_the_earlier_file(output)


@pytest.mark.skipif(os.name != "nt", reason="only Windows locks open files")
def test_a_file_that_is_open_elsewhere_is_kept(output):
    failure = pytest.raises(OutputFileError)
    with open(output, encoding="utf-8"), failure, open_output(output, replace=True) as handle:
        handle.write("new")
    assert _only_the_earlier_file(output)


@pytest.mark.skipif(os.name == "nt", reason="Windows uses access lists instead")
def test_a_folder_without_write_permission(output):
    output.parent.chmod(0o555)
    try:
        if os.access(output.parent, os.W_OK):
            pytest.skip("this account can write everywhere")
        with pytest.raises(OutputFileError), open_output(output, replace=True) as handle:
            handle.write("new")
    finally:
        output.parent.chmod(0o755)
    assert _only_the_earlier_file(output)


def test_the_old_file_survives_when_the_program_is_ended(output):
    script = """
        import sys, time
        from corrobora.parsers.output_file import open_output
        with open_output(sys.argv[1], replace=True) as handle:
            handle.write("incomplete")
            handle.flush()
            print("writing", flush=True)
            time.sleep(60)
    """
    command = [sys.executable, "-c", textwrap.dedent(script), str(output)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        assert process.stdout.readline() == "writing\n"
        process.kill()
    assert output.read_text(encoding="utf-8") == "earlier"
    # Nothing can clean up after this. The name says what the rest is.
    [rest] = [path for path in output.parent.iterdir() if path != output]
    assert rest.name.startswith(".corrobora-") and rest.name.endswith(".partial")


def test_a_file_that_appears_during_the_run_is_kept(tmp_path):
    output = tmp_path / "report.json"
    failure = pytest.raises(OutputFileError, match="already exists")
    with failure, open_output(output, replace=False) as handle:
        handle.write("new")
        output.write_text("earlier", encoding="utf-8")
    assert _only_the_earlier_file(output)


@pytest.mark.skipif(os.name == "nt", reason="Windows renames without replacing")
def test_a_new_file_never_appears_empty(tmp_path, monkeypatch):
    output = tmp_path / "report.json"
    monkeypatch.setattr(output_file.os, "replace", lambda *_args: pytest.fail("replaced"))
    with open_output(output, replace=False) as handle:
        handle.write("new")
    assert output.read_text(encoding="utf-8") == "new"
    assert list(tmp_path.iterdir()) == [output]


@pytest.mark.skipif(os.name == "nt", reason="Windows renames without replacing")
@pytest.mark.parametrize("taken", [False, True])
def test_a_file_system_without_hard_links(tmp_path, monkeypatch, taken):
    def unsupported(*_args):
        raise PermissionError(errno.EPERM, os.strerror(errno.EPERM))

    monkeypatch.setattr(output_file.os, "link", unsupported)
    output = tmp_path / "report.json"
    if taken:
        failure = pytest.raises(OutputFileError, match="already exists")
        with failure, open_output(output, replace=False) as handle:
            handle.write("new")
            output.write_text("earlier", encoding="utf-8")
        assert _only_the_earlier_file(output)
        return
    with open_output(output, replace=False) as handle:
        handle.write("new")
    assert output.read_text(encoding="utf-8") == "new"
    assert list(tmp_path.iterdir()) == [output]


def test_a_rest_that_can_not_be_removed_is_named(output, monkeypatch, caplog):
    def denied(*_args, **_kwargs):
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))

    monkeypatch.setattr(Path, "unlink", denied)
    with pytest.raises(RuntimeError), open_output(output, replace=True):
        raise RuntimeError
    assert ".partial" in caplog.text and "delete it" in caplog.text


# --------------------------------------------------------------------------
# Complete runs on public files
# --------------------------------------------------------------------------


@pytest.fixture(params=[_CASE, _CORROBORATE, _EVTX], ids=["case", "corroborate", "evtx"])
def public_run(request, tmp_path):
    """A command with a copy of a public file, and that file's folder."""
    main, options = request.param
    name = "Setup.evtx" if main is evtx._main else "Unknown_NIST_DFR-16_MFT"
    folder = os.environ.get("CORROBORA_TEST_IMAGES")
    if not folder or not (Path(folder) / name).is_file():
        pytest.skip(f"CORROBORA_TEST_IMAGES does not name a folder with {name}")
    case = tmp_path / "public case"
    case.mkdir()
    shutil.copyfile(Path(folder) / name, case / name)
    assert _hashes(case) == {name: _PUBLIC_FILES[name]}
    return main, options, case


def test_force_replaces_a_file_after_a_complete_run(public_run, tmp_path):
    main, options, case = public_run
    before = _hashes(case)
    first, second = tmp_path / "first.out", tmp_path / "second.out"

    assert _run(main, case, *options, first) == 0
    second.write_text("earlier", encoding="utf-8")
    assert _run(main, case, *options, second, "--force") == 0

    assert second.read_bytes() == first.read_bytes()
    assert _hashes(case) == before
    assert not list(tmp_path.glob(".corrobora-*"))


def test_a_run_that_can_not_write_exits_with_1(public_run, tmp_path, monkeypatch, caplog):
    main, options, case = public_run
    output = tmp_path / "report.out"
    output.write_text("earlier", encoding="utf-8")

    def full(_descriptor):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr(output_file.os, "fsync", full)

    assert _run(main, case, *options, output, "--force") == 1
    assert "could not be written" in caplog.text
    assert output.read_text(encoding="utf-8") == "earlier"


def test_an_interrupted_run_keeps_the_old_file(public_run, tmp_path, monkeypatch):
    main, options, case = public_run
    output = tmp_path / "report.out"
    output.write_text("earlier", encoding="utf-8")

    def interrupted(_descriptor):
        raise KeyboardInterrupt

    monkeypatch.setattr(output_file.os, "fsync", interrupted)

    with pytest.raises(KeyboardInterrupt):
        _run(main, case, *options, output, "--force")
    assert output.read_text(encoding="utf-8") == "earlier"
    assert not list(tmp_path.glob(".corrobora-*"))
