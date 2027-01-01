"""Output files of the commands: checked before the run, written safely after it.

A file gets its name only when it is complete. Until then it is written
under another name in the same folder, so a run that fails or is stopped
leaves an existing file as it was. An existing file is only replaced with
``--force``, and ``--force`` never allows writing into the evidence.

Without an output file, the output goes to stdout. On Windows, that often
can't hold every character of a file name, so it has functions here too.
"""

from __future__ import annotations

import argparse
import codecs
import errno
import json
import logging
import os
import secrets
import shutil
import sys
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TextIO

from .source_files import refuse_evidence_target

logger = logging.getLogger(__name__)


class OutputFileError(OSError):
    """An output file could not be written. An existing one was not changed."""


def add_force_option(parser: argparse.ArgumentParser, option: str) -> None:
    """Add ``--force``.

    Args:
        parser: The command's parser.
        option: The option that names the output (e.g. ``--output``).
    """
    parser.add_argument(
        "--force",
        action="store_true",
        help=(
            f"Replace the {option} file if it exists. Without it, an existing file is "
            "never replaced. Files being read are never replaced, with or without it."
        ),
    )


def check_output_file(
    parser: argparse.ArgumentParser,
    option: str,
    args: argparse.Namespace,
    evidence: Iterable[str | Path],
    *,
    make_folder: bool = False,
) -> Path | None:
    """Exit with a usage error if the output file can't be written as asked.

    Called before anything is read, so that a long run doesn't end with it.

    Args:
        parser: Reports the error, and exits with 2.
        option: The option that names the output (e.g. ``--output``).
        args: The parsed arguments, with that option and ``--force``.
        evidence: The files and folders being read.
        make_folder: Whether a missing folder will be created.

    Returns:
        The file to write, with links resolved, or ``None`` if none was
        asked for.
    """
    target = getattr(args, option.lstrip("-").replace("-", "_"))
    if not target:
        if args.force:
            parser.error(f"--force requires {option}")
        return None
    refuse_evidence_target(parser, option, target, evidence)
    try:
        path = Path(target).resolve()
        problem = _problem(Path(target), path, args.force, make_folder)
    except OSError as exc:
        problem = f"can't be used: {exc}"
    if problem:
        parser.error(f"{option}: '{target}' {problem}")
    return path


def _problem(  # pylint: disable=too-many-return-statements
    target: Path, path: Path, force: bool, make_folder: bool
) -> str | None:
    """Why a file can't be written, or ``None``."""
    if target.is_dir():
        return "is a folder; name a file"
    if target.exists():
        if not target.is_file():
            return "is not a regular file"
        if not force:
            return "already exists. Choose another name, or add --force to replace it"
        if not os.access(path, os.W_OK):
            return "is read-only, so it is not replaced"
    elif not make_folder and not path.parent.is_dir():
        return "is in a folder that does not exist"
    elif not next((p for p in path.parents if p.exists()), path.parent).is_dir():
        return "is below a file, or on a drive that does not exist"
    return None


def _json_escape(error: UnicodeError) -> tuple[str, int]:
    """Replace what an encoding lacks with JSON's own codes, so it stays valid JSON."""
    if not isinstance(error, UnicodeEncodeError):
        raise error
    return json.dumps(error.object[error.start : error.end])[1:-1], error.end


codecs.register_error("corrobora.json", _json_escape)


def write_json_to_stdout(text: str) -> None:
    """Write JSON to stdout: to another program or a file, the bytes ``--output`` writes.

    That is UTF-8 with ``\\n`` line endings on every system. A console
    window gets text, as it has its own encoding. A character that it lacks is
    written as a JSON code, which stands for the same character.

    Args:
        text: The JSON document.
    """
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is None or sys.stdout.isatty():
        write_text_to_stdout(text, "corrobora.json")
        return
    sys.stdout.flush()
    buffer.write(text.encode("utf-8"))
    buffer.flush()


def write_text_to_stdout(text: str, errors: str = "backslashreplace") -> None:
    """Write text to stdout, in the encoding it has.

    A character that the encoding lacks is written as a code such as
    ``\\u4e2d``, so that it neither stops the command nor gets lost.

    Args:
        text: The text.
        errors: How to write such a character, as for :meth:`str.encode`.
    """
    encoding = sys.stdout.encoding or "utf-8"
    sys.stdout.write(text.encode(encoding, errors).decode(encoding))


@contextmanager
def open_output(
    path: str | Path,
    *,
    replace: bool,
    newline: str | None = "\n",
    make_folder: bool = False,
) -> Iterator[TextIO]:
    """Write a UTF-8 text file that gets its name only when it is complete.

    If anything fails, or the run is interrupted, the incomplete file is
    removed and an existing file stays as it was.

    Args:
        path: The file to write.
        replace: Replace an existing file. Otherwise a file that has the
            name by the end is kept, and this fails.
        newline: The line ending, as for :func:`open`.
        make_folder: Create the folder if it is missing.

    Yields:
        The open file.

    Raises:
        OutputFileError: If the file can't be written.
    """
    path = Path(path).resolve()
    partial = path.with_name(f".corrobora-{secrets.token_hex(4)}.partial")
    try:
        if make_folder:
            path.parent.mkdir(parents=True, exist_ok=True)
        with open(partial, "x", encoding="utf-8", newline=newline) as handle:
            yield handle
            handle.flush()
            os.fsync(handle.fileno())  # A full disk may only be noticed here.
        if replace:
            if path.exists():
                if not os.access(path, os.W_OK):
                    raise PermissionError(errno.EACCES, "the file is read-only", str(path))
                shutil.copymode(path, partial)
            os.replace(partial, path)
        else:
            _rename_to_new(partial, path)
            _remove(partial)
    except BaseException as exc:  # Also when interrupted with Ctrl+C.
        _remove(partial)
        if not isinstance(exc, OSError):
            raise
        if isinstance(exc, FileExistsError):
            reason = "a file with this name already exists. It was not changed"
        else:
            reason = f"{exc}. An existing file was not changed"
        raise OutputFileError(f"'{path}' could not be written: {reason}") from exc


def _rename_to_new(partial: Path, path: Path) -> None:
    """Rename a file, but never over another one."""
    if os.name == "nt":
        os.rename(partial, path)  # Fails if the name is taken.
        return
    # Elsewhere, renaming replaces. A second name for the file doesn't, and
    # the first one is removed afterwards.
    try:
        os.link(partial, path)
        return
    except FileExistsError:
        raise
    except OSError as exc:
        logger.debug("No hard link for '%s': %s", path, exc)
    # Some file systems, such as exFAT, have no hard links. So take the name
    # with an empty file, which fails if it is taken, and replace that.
    with open(path, "x", encoding="utf-8"):
        pass
    try:
        os.replace(partial, path)
    except BaseException:
        path.unlink()
        raise


def _remove(partial: Path) -> None:
    try:
        partial.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning("The incomplete file '%s' is left over; delete it: %s", partial, exc)
