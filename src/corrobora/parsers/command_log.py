"""The logging options every command has: ``--debug`` and ``--log-file``.

People who report a problem usually can't share the evidence, so the log
has to say what happened. Both are off by default. Without them, commands
show what they always did.
"""

from __future__ import annotations

import argparse
import logging
import platform
import sys
import time
import traceback
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from types import TracebackType
from typing import TextIO, TypeVar

from .extracted_files import extracted_files_removed
from .source_files import refuse_evidence_target

CONSOLE_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"

_T = TypeVar("_T")

# "__main__" is the module itself when it is run with "python -m".
_OWN_LOGGERS = ("corrobora", "__main__")

# Packages that read evidence; a problem may depend on their version.
_LIBRARIES = (
    "python-evtx",
    "python-registry",
    "libscca-python",
    "pytsk3",
    "libewf-python",
    "libvhdi-python",
    "libvmdk-python",
)

_SHARING_NOTE = (
    "It can contain names, paths and other data from the evidence: read it, and remove "
    "what you can't share, before sending it to anyone."
)
_LOG_OPTIONS = frozenset({"debug", "log_file"})


def _exception_chain(exc: BaseException | None) -> Iterator[BaseException]:
    """The exception and the ones that led to it, as Python would show them."""
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        yield exc
        exc = exc.__cause__ or (None if exc.__suppress_context__ else exc.__context__)


def _lines_of(trace: TracebackType | None) -> list[tuple[str, int]]:
    return [(frame.f_code.co_filename, line) for frame, line in traceback.walk_tb(trace)]


class RunLogFormatter(logging.Formatter):
    """Formats records for the log file, or for ``--debug`` on the screen.

    With ``debug``, a message about an exception is followed by where it
    was raised, once for each distinct place, so that a file with thousands
    of damaged records does not fill the log with copies.

    Args:
        debug: Show where exceptions were raised.
    """

    def __init__(self, debug: bool) -> None:
        super().__init__(CONSOLE_FORMAT)
        self.debug = debug
        self._shown: set[tuple[object, ...]] = set()

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        """In UTC, like the times in the reports."""
        moment = datetime.fromtimestamp(record.created, UTC)
        return moment.isoformat(sep=" ", timespec="milliseconds").replace("+00:00", "Z")

    def format(self, record: logging.LogRecord) -> str:
        """Format one record, on a copy: other handlers get the original."""
        copy = logging.makeLogRecord(record.__dict__)
        copy.exc_info = copy.exc_text = copy.stack_info = None
        return _indent(super().format(copy)) + self._trace(record)

    def _trace(self, record: logging.LogRecord) -> str:
        """Where the exception a record is about was raised, or ``""``."""
        exc = record.exc_info[1] if record.exc_info else None
        if exc is None and self.debug and isinstance(record.args, tuple):
            exc = next((arg for arg in record.args if isinstance(arg, BaseException)), None)
        if exc is None:
            return ""
        place = tuple(
            (type(error), *_lines_of(error.__traceback__)) for error in _exception_chain(exc)
        )
        if place in self._shown:
            return "\n    (raised at the same place as an earlier one)"
        self._shown.add(place)
        return _indent("\n" + "".join(traceback.format_exception(exc)).rstrip("\n"))


def _indent(text: str) -> str:
    """Indent all but the first line: evidence can't imitate a log line."""
    return text.replace("\r", "\\r").replace("\n", "\n    ")


class _RunLogHandler(logging.StreamHandler[TextIO]):
    """Writes the detailed log, to a file or to standard error."""

    def __init__(self, stream: TextIO, debug: bool) -> None:
        super().__init__(stream)
        self.debug = debug
        self.setFormatter(RunLogFormatter(debug))

    def write_lines(self, lines: Iterable[str]) -> None:
        """Write lines that are already formatted."""
        self.acquire()
        try:
            for line in lines:
                self.stream.write(line + self.terminator)
            self.flush()
        finally:
            self.release()


class _ListHandler(logging.Handler):
    """Keeps formatted lines, to hand them to another process."""

    def __init__(self, debug: bool) -> None:
        super().__init__()
        self.lines: list[str] = []
        self.setFormatter(RunLogFormatter(debug))

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


# --------------------------------------------------------------------------
# Options
# --------------------------------------------------------------------------


def add_logging_options(parser: argparse.ArgumentParser) -> None:
    """Add ``--debug`` and ``--log-file`` to a command."""
    group = parser.add_argument_group("logging")
    group.add_argument(
        "--debug",
        action="store_true",
        help=(
            "Log more detail: why files were skipped, and where errors were raised. "
            "Goes to --log-file if given, or else to the screen."
        ),
    )
    group.add_argument(
        "--log-file",
        metavar="FILE",
        help=(
            "Write a log to FILE, starting with the versions and options used. FILE must "
            "not exist yet, and can't be in the evidence. What is shown on screen stays "
            "the same. The log can hold names and paths from the evidence."
        ),
    )


class LogFileError(Exception):
    """The log file can't be created at the given place."""


def create_log_file(path: str | Path, outputs: Iterable[str] = ()) -> TextIO:
    """Create a new log file.

    Args:
        path: Where to create it. The caller checks that it is not in the
            evidence.
        outputs: Files or folders that will be written too.

    Raises:
        LogFileError: If it exists, can't be created, or is an output.
    """
    if not str(path).strip():
        raise LogFileError("needs a file name")
    try:
        stream = _open_new(path)
    except FileExistsError as exc:
        raise LogFileError(f"already exists: '{path}'") from exc
    except OSError as exc:
        raise LogFileError(f"could not be created: {exc}") from exc
    # Compared now that it exists, so the file system decides whether names
    # that differ only in letter case are the same file.
    if any(_is_same_file(output, path) for output in outputs):
        stream.close()
        Path(path).unlink()
        raise LogFileError(f"can't be the same as the output: '{path}'")
    return stream


def _open_new(path: str | Path) -> TextIO:
    # Never overwrites: a mistyped path could name an evidence file.
    return open(path, "x", encoding="utf-8", errors="backslashreplace", newline="\n")


def _is_same_file(first: str | Path, second: str | Path) -> bool:
    try:
        return Path(first).samefile(second)
    except OSError:
        return False


def _level(debug: bool) -> int:
    return logging.DEBUG if debug else logging.INFO


def _version(package: str) -> str:
    try:
        return metadata.version(package)
    except metadata.PackageNotFoundError:
        return "not installed"


def _header(command: str, options: Mapping[str, object], debug: bool) -> list[str]:
    """What is needed to repeat the run, apart from the evidence."""
    shown = [
        f"  {name} = {value!r}"
        for name, value in sorted(options.items())
        # Not "in (None, False)": 0 equals False, but was chosen by the user.
        if value is not None and value is not False and value != []
    ]
    return [
        "Corrobora log",
        _SHARING_NOTE,
        f"Command: {command}",
        f"Corrobora: {_version('corrobora')}",
        f"Python: {platform.python_version()} ({platform.architecture()[0]})",
        f"System: {platform.platform()}",
        "Libraries: " + ", ".join(f"{name} {_version(name)}" for name in _LIBRARIES),
        f"Debug messages: {'on' if debug else 'off'}",
        "Options:",
        *(shown or ["  (none)"]),
        "",
    ]


class RunLog:
    """The detailed log, from :meth:`start` to :meth:`stop`.

    Handlers for the screen need a level of their own, or they show the
    debug messages too.

    Args:
        stream: Where to write. Closed by :meth:`stop`, unless it is
            standard error.
        debug: Whether to include debug messages.
    """

    def __init__(self, stream: TextIO, debug: bool) -> None:
        self.debug = debug
        self._handler = _RunLogHandler(stream, debug)
        self._earlier_levels: dict[str, int] = {}

    def start(self, command: str, options: Mapping[str, object]) -> None:
        """Write the header, and log from now on."""
        self._handler.write_lines(_header(command, options, self.debug))
        for name in _OWN_LOGGERS:
            self._earlier_levels[name] = logging.getLogger(name).level
            logging.getLogger(name).setLevel(_level(self.debug))
        logging.getLogger().addHandler(self._handler)

    def write(
        self, level: int, message: str, *values: object, exc: BaseException | None = None
    ) -> None:
        """Log a message here only, not on the screen."""
        exc_info = None if exc is None else (type(exc), exc, exc.__traceback__)
        self._handler.handle(
            logging.LogRecord(__name__, level, __file__, 0, message, values, exc_info)
        )

    def stop(self) -> None:
        """Stop logging, and close the file."""
        logging.getLogger().removeHandler(self._handler)
        for name, level in self._earlier_levels.items():
            logging.getLogger(name).setLevel(level)
        self._handler.close()
        if self._handler.stream is not sys.stderr:
            self._handler.stream.close()


# --------------------------------------------------------------------------
# Running a command
# --------------------------------------------------------------------------


@dataclass(slots=True)
class CommandResult:
    """How a command ended, for its log.

    Attributes:
        exit_code: Set by commands that return their exit code.
    """

    exit_code: int = 0


@contextmanager
def command_log(  # pylint: disable=too-many-arguments,too-many-locals
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
    *,
    evidence: Sequence[str],
    outputs: Sequence[str] = (),
    console_level: int = logging.INFO,
    console_format: str = CONSOLE_FORMAT,
    keep_extracted: bool = False,
) -> Iterator[CommandResult]:
    """Set up logging while a command runs, and clean up after it.

    What the command extracts from a ZIP or disk image into a temporary
    folder is deleted at the end, also after an error.

    Args:
        parser: The command's parser, for reporting usage errors.
        args: Its parsed arguments, including the logging options.
        evidence: The files and folders it reads. The log can't be there.
        outputs: Files or folders it will write.
        console_level: The lowest level normally shown on screen.
        console_format: The format normally used on screen.
        keep_extracted: Don't delete the extracted files.
    """
    cleanup = nullcontext if keep_extracted else extracted_files_removed
    stream: TextIO | None = None
    if args.log_file is not None:
        if args.log_file.strip():
            refuse_evidence_target(parser, "--log-file", args.log_file, evidence)
        try:
            stream = create_log_file(args.log_file, outputs)
        except LogFileError as exc:
            parser.error(f"--log-file {exc}")

    result = CommandResult()
    root = logging.getLogger()
    earlier_level = root.level
    if stream is None and args.debug:
        # The detailed log replaces the normal messages on the screen.
        root.setLevel(console_level)
    else:
        earlier = list(root.handlers)
        logging.basicConfig(level=console_level, format=console_format)
        for handler in root.handlers:
            if handler not in earlier:
                handler.setLevel(console_level)
        if stream is None:
            with cleanup():
                yield result
            return

    run_log = RunLog(stream or sys.stderr, args.debug)
    options = {name: value for name, value in vars(args).items() if name not in _LOG_OPTIONS}
    try:
        run_log.start(parser.prog, options)
        with _outcome_logged(run_log, result), cleanup():
            yield result
    finally:
        run_log.stop()
        if stream is None:
            root.setLevel(earlier_level)


@contextmanager
def _outcome_logged(run_log: RunLog, result: CommandResult) -> Iterator[None]:
    """Log how the command ended, only in the detailed log."""
    started = time.monotonic()
    try:
        yield
        run_log.write(logging.INFO, "Ended with exit code %d", result.exit_code)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else int(exc.code is not None)
        run_log.write(logging.INFO, "Ended with exit code %d", code)
        raise
    except KeyboardInterrupt:
        run_log.write(logging.ERROR, "Interrupted by the user")
        raise
    except BaseException as exc:
        run_log.write(logging.CRITICAL, "Stopped by an unexpected error: %s", exc, exc=exc)
        raise
    finally:
        run_log.write(logging.INFO, "Run time: %.1f seconds", time.monotonic() - started)


# --------------------------------------------------------------------------
# Worker processes
# --------------------------------------------------------------------------


def _active_handler() -> _RunLogHandler | None:
    for handler in logging.getLogger().handlers:
        if isinstance(handler, _RunLogHandler):
            return handler
    return None


def active_debug() -> bool | None:
    """Whether the detailed log is a debug log, or ``None`` without one."""
    handler = _active_handler()
    return None if handler is None else handler.debug


def run_in_worker(
    function: Callable[..., _T], debug: bool, on_screen: bool, *args: object
) -> tuple[_T, list[str]]:
    """Call a function in a worker process, keeping what it logs.

    A worker can't write to the main process's log. It returns its lines
    instead, for :func:`add_worker_lines`.

    Args:
        function: What to call.
        debug: From :func:`active_debug` in the main process.
        on_screen: Whether warnings also go to the screen from here.
        args: The function's arguments.
    """
    root = logging.getLogger()
    # A forked worker starts with a copy of the main process's handlers.
    for handler in list(root.handlers):
        if isinstance(handler, _RunLogHandler):
            root.removeHandler(handler)
    if on_screen and not root.handlers and logging.lastResort is not None:
        root.addHandler(logging.lastResort)
    collected = _ListHandler(debug)
    logging.getLogger("corrobora").setLevel(_level(debug))
    root.addHandler(collected)
    try:
        return function(*args), collected.lines
    finally:
        root.removeHandler(collected)


def logs_to_file() -> bool:
    """Whether the detailed log goes to a file, and not to the screen."""
    handler = _active_handler()
    return handler is not None and handler.stream is not sys.stderr


def add_worker_lines(lines: Sequence[str]) -> None:
    """Add what a worker logged to the detailed log."""
    handler = _active_handler()
    if handler is not None and lines:
        handler.write_lines(lines)


__all__ = [
    "CONSOLE_FORMAT",
    "RunLogFormatter",
    "active_debug",
    "add_logging_options",
    "add_worker_lines",
    "command_log",
    "logs_to_file",
    "run_in_worker",
]
