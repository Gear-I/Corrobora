"""What happened to each source file: read or not, and its SHA-256.

Shared by every report, so a file that could not be read, or only partly,
is listed in the output and not only in the log, and each result can be
traced to the hash of the file it came from.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path, PureWindowsPath

_module_logger = logging.getLogger(__name__)

INCOMPLETE_EXIT_CODE = 3
"""Exit code of a command that finished, but could not read everything or
had a rule fail. 1 means that it could not run, 2 a wrong command line."""

_NOT_COMPARED = (
    "Calculated by Corrobora just before reading the file; not compared with any recorded hash."
)

HASH_NOTES: dict[str, str] = {
    "files": f"SHA-256 of each file given. {_NOT_COMPARED}",
    "folder": f"SHA-256 of each file read from the case folder. {_NOT_COMPARED}",
    "zip": (
        "SHA-256 of each file read, as extracted from the zip archive. The archive itself was "
        f"not hashed. {_NOT_COMPARED} A zip archive usually leaves out alternate data streams, "
        "so Prefetch data stored in one can be missing."
    ),
    "disk_image": (
        "SHA-256 of each file read, as extracted from the disk image. The image itself was not "
        f"hashed. {_NOT_COMPARED}"
    ),
}
"""What the hashes are of, by :attr:`DiscoveredArtifacts.origin`."""


class ReadStatus(str, Enum):
    """How much of a source file was read."""

    READ = "read"
    INCOMPLETE = "incomplete"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class SourceFile:
    """One source file and what happened when it was read.

    Attributes:
        path: The file.
        kind: ``"evtx"``, ``"registry"``, ``"prefetch"``, ``"mft"`` or ``"zip"``.
        status: Whether it was read, read in part, or not read.
        sha256: SHA-256 of its bytes on disk, or ``None`` if it could not
            be hashed.
        reason: Why it is not :attr:`ReadStatus.READ`; ``None`` if it is.
    """

    path: str
    kind: str
    status: ReadStatus
    sha256: str | None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class RunCoverage:
    """What a run could and could not examine, for its report.

    Attributes:
        source_files: Every file that was parsed, or could not be.
        unread: ``(path, reason)`` for each file or folder that could not
            be listed, or copied out of a disk image.
        rule_errors: ``(rule, error)`` for each rule that failed.
        hash_note: What the hashes are of (see :data:`HASH_NOTES`).
        skipped: What was found but left out by the examiner's choice.
        rules_not_run: The rules left out by the examiner's choice.
        choice_note: What leaving something out means for the findings.
    """

    source_files: tuple[SourceFile, ...]
    unread: tuple[tuple[str, str], ...]
    rule_errors: tuple[tuple[str, str], ...]
    hash_note: str
    skipped: tuple[str, ...] = ()
    rules_not_run: tuple[str, ...] = ()
    choice_note: str = ""

    @property
    def complete(self) -> bool:
        """Whether everything was fully read and no rule failed."""
        return not (self.unread or self.rule_errors or not_fully_read(self.source_files))


def hash_file(path: str | Path) -> str:
    """Return the SHA-256 of a file's bytes on disk, as lowercase hex.

    Raises:
        OSError: If the file cannot be read.
    """
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


# What the first bytes of the files Corrobora reads look like.
_SIGNATURES = (
    (b"ElfFile\x00", "event log"),
    (b"regf", "registry hive"),
    (b"MAM", "compressed Prefetch"),
    (b"FILE", "MFT record"),
    (b"BAAD", "MFT record marked as damaged"),
)


def _describe_signature(head: bytes) -> str:
    """Name a file's format from its first eight bytes."""
    if head[4:8] == b"SCCA":
        return f"Prefetch version {int.from_bytes(head[:4], 'little')}"
    return next((name for start, name in _SIGNATURES if head.startswith(start)), "not recognized")


def _log_file_details(path: str | Path) -> None:
    """Log a file's size and format, which matter if it can't be parsed."""
    if not _module_logger.isEnabledFor(logging.DEBUG):
        return
    try:
        size = Path(path).stat().st_size
        with open(path, "rb") as handle:
            head = handle.read(8)
    except OSError as exc:
        _module_logger.debug("Could not look at '%s': %s", path, exc)
        return
    _module_logger.debug(
        "Reading '%s': %d bytes, format by its first bytes: %s",
        path,
        size,
        _describe_signature(head),
    )


def log_skipped_names(command_logger: logging.Logger, folder: Path, used: Iterable[Path]) -> None:
    """Log the entries of a folder that are not read, because of their name."""
    if not command_logger.isEnabledFor(logging.DEBUG):
        return
    try:
        skipped = sorted(set(folder.iterdir()) - set(used))
    except OSError as exc:
        command_logger.debug("Could not list '%s' again: %s", folder, exc)
        return
    for entry in skipped:
        command_logger.debug("Skipped, since it is not a file Corrobora looks for: %s", entry)


def try_hash_file(path: str | Path) -> tuple[str | None, str | None]:
    """Hash a file, returning ``(sha256, None)`` or ``(None, reason)``."""
    _log_file_details(path)
    try:
        return hash_file(path), None
    except OSError as exc:
        return None, f"could not be hashed: {exc.strerror or exc}"


# How many problems with a damaged file its reason describes.
_SHOWN_PROBLEMS = 3


def unread_parts_reason(what: str, failures: Sequence[tuple[str, str]]) -> str:
    """Describe the parts of a file that could not be read.

    Args:
        what: What could not be read (e.g. ``record(s)``).
        failures: ``(where, reason)`` for each part. Must not be empty.
    """
    where, why = failures[0]
    if what == "record(s)" and any(not place.startswith("record ") for place, _ in failures):
        # Not only single records that could not be read. What concerns more
        # than one record comes first, as only some problems are shown.
        single = ("record ", "part of record ")
        ordered = sorted(failures, key=lambda failure: failure[0].startswith(single))
        shown = "; ".join(f"{place}: {reason}" for place, reason in ordered[:_SHOWN_PROBLEMS])
        count = len(failures)
        first = f"first {_SHOWN_PROBLEMS}: " if count > _SHOWN_PROBLEMS else ""
        return (
            f"{count} problem(s) found: parts of the file are missing, damaged or could not "
            f"be read, so evidence in them may be missing or wrong; {first}{shown}"
        )
    return (
        f"{len(failures)} {what} could not be read, so evidence in them "
        f"may be missing; first: {where}: {why}"
    )


def read_result(
    path: str,
    kind: str,
    hashed: tuple[str | None, str | None],
    what: str,
    failures: Sequence[tuple[str, str]],
) -> SourceFile:
    """Build the entry for a file that was opened and parsed.

    Args:
        path: The file.
        kind: Its artifact kind.
        hashed: From :func:`try_hash_file`.
        what: What its parts are called (e.g. ``record(s)``).
        failures: ``(where, reason)`` for each part that was not read.
    """
    sha256, hash_error = hashed
    reasons = [unread_parts_reason(what, failures)] if failures else []
    if hash_error:
        reasons.append(hash_error)
    return SourceFile(
        path=path,
        kind=kind,
        status=ReadStatus.INCOMPLETE if reasons else ReadStatus.READ,
        sha256=sha256,
        reason="; ".join(reasons) or None,
    )


PARTIAL_COPY_REASON = (
    "only part of this file could be copied out of the disk image, so evidence may be "
    "missing; the hash is of the partial copy"
)


def mark_partial_copies(
    source_files: Iterable[SourceFile], partial_copies: Sequence[str]
) -> tuple[SourceFile, ...]:
    """Mark files as incomplete if only part of them was extracted.

    Such a file can parse without an error, so the parser can't tell.
    """
    marked = []
    for file in source_files:
        if file.path in partial_copies:
            status = ReadStatus.INCOMPLETE if file.status is ReadStatus.READ else file.status
            reasons = [PARTIAL_COPY_REASON] + ([file.reason] if file.reason else [])
            file = replace(file, status=status, reason="; ".join(reasons))
        marked.append(file)
    return tuple(marked)


def is_inside(source: str | Path, target: str | Path) -> bool:
    """Whether ``target`` is ``source`` itself, or anywhere below it.

    Compares the folders themselves, so links, letter case and ``..``
    don't matter. ``target`` does not have to exist.
    """
    resolved = Path(target).resolve()
    for candidate in (resolved, *resolved.parents):
        try:
            if candidate.samefile(source):
                return True
        except OSError:
            continue
    return False


_IMAGE_FILE = re.compile(
    r"\.(?:[els]\d\d|[el]x\d\d|a?vhdx?|vmdk|raw|img|dd|\d{3})", re.IGNORECASE
)
"""The extensions of disk images, and of the further files of split ones."""

_VMDK_DESCRIPTOR = b"# Disk DescriptorFile"
_VMDK_FILE = re.compile(
    rb'^\s*(?:(?:RW|RDONLY|NOACCESS)\s+\d+\s+\w+\s+|parentFileNameHint\s*=\s*)"([^"\r\n\0]+)"',
    re.MULTILINE | re.IGNORECASE,
)


def _is_image_file(path: Path) -> bool:
    """Whether a file has the name of a disk image, or of a part of one.

    The segments after ``.E99`` are ``.EAA`` to ``.ZZZ``, and those after
    ``.Ex99`` begin with ``.ExAA``. Such extensions also belong to other
    files, so they only count if there is an ``.E99`` or ``.Ex99``.
    """
    suffix = path.suffix.rstrip(" .")
    if _IMAGE_FILE.fullmatch(suffix):
        return True
    if re.fullmatch(r"\.[e-z][a-z]{2}", suffix, re.IGNORECASE):
        earlier = (".E99", ".e99")
    elif re.fullmatch(r"\.e[x-z][a-z]{2}", suffix, re.IGNORECASE):
        earlier = (".Ex99", ".ex99", ".EX99")
    else:
        return False
    return any(path.with_suffix(last).exists() for last in earlier)


def _files_named_by_vmdk(image: Path, folder: Path) -> Iterator[Path]:
    """The extents and the parent that a VMDK descriptor file names."""
    with open(image, "rb") as handle:
        text = handle.read(1024 * 1024)
    if not text.lstrip().startswith(_VMDK_DESCRIPTOR):
        return
    for raw in _VMDK_FILE.findall(text):
        name = raw.decode("utf-8", errors="replace")
        # The path may be from another computer, with folders written the
        # Windows way. The file is also looked for next to the descriptor.
        yield folder / name
        yield folder / PureWindowsPath(name).as_posix()
        yield folder / PureWindowsPath(name).name


def _image_folders(source: Path) -> list[Path]:
    """The folders with the parts of an image: its own, and behind a link."""
    if not _IMAGE_FILE.fullmatch(source.suffix) or not source.is_file():
        return []
    return list(dict.fromkeys((source.absolute().parent, source.resolve().parent)))


def _refusal(source: Path, target: Path) -> str | None:
    """Why a target can't be written while a source is read, or ``None``."""
    if is_inside(source, target):
        return f"is, or is inside, '{source}'"
    resolved = target.resolve()
    for folder in _image_folders(source):
        same_folder = resolved.parent.is_dir() and resolved.parent.samefile(folder)
        if same_folder and _is_image_file(resolved):
            return f"has the name of a disk image file, in the folder of '{source}'"
        for part in folder.iterdir():
            if _is_image_file(part) and part.is_file() and is_inside(part, target):
                return f"is '{part}', next to '{source}'"
        if source.suffix.lower() == ".vmdk":
            for part in _files_named_by_vmdk(source, folder):
                if is_inside(part, target):
                    return f"is '{part}', which '{source}' names"
    return None


def evidence_problem(
    what: str, target: str | Path, evidence: Iterable[str | Path]
) -> str | None:
    """Why an output file must not be written, as a sentence, or ``None``.

    Args:
        what: Begins the sentence: what names the output (e.g. ``--output``).
        target: The output file. It does not have to exist.
        evidence: The files and folders being read. A folder covers
            everything below it. A disk image covers the image files in its
            folder too, since it can consist of several. Any other file
            covers only itself.
    """
    if os.name == "nt" and ":" in Path(target).name:
        # "Disk.E01:x" is a stream: it is stored as a part of Disk.E01.
        return f"{what}: a file name can't contain ':': '{target}'"
    for source in evidence:
        try:
            refusal = _refusal(Path(source), Path(target))
        except OSError as exc:
            return f"{what}: can't check that '{target}' is not evidence: {exc}"
        if refusal:
            return f"{what} must not write into the evidence: '{target}' {refusal}"
    return None


def refuse_evidence_target(
    parser: argparse.ArgumentParser,
    option: str,
    target: str | Path,
    evidence: Iterable[str | Path],
) -> None:
    """Exit with a usage error if an output would be written into evidence.

    Args:
        parser: Reports the error, and exits with 2.
        option: The option that names the output (e.g. ``--output``).
        target: The output file.
        evidence: The files and folders being read (see :func:`evidence_problem`).
    """
    problem = evidence_problem(option, target, evidence)
    if problem:
        parser.error(problem)


def not_fully_read(source_files: Iterable[SourceFile]) -> list[SourceFile]:
    """The files that failed or were read only in part."""
    return [file for file in source_files if file.status is not ReadStatus.READ]


def log_source_files(
    logger: logging.Logger, source_files: Sequence[SourceFile], hash_note: str
) -> None:
    """Log each file's status and hash, then each problem with its reason.

    Args:
        logger: The logger of the command that read the files.
        source_files: The files, in display order.
        hash_note: What the hashes are of (see :data:`HASH_NOTES`).
    """
    for file in source_files:
        logger.info(
            "Source file: %s | %s | SHA-256 %s",
            file.path,
            file.status.value,
            file.sha256 or "not available",
        )
    logger.info("%s", hash_note)
    for file in not_fully_read(source_files):
        logger.warning("%s: %s: %s", file.status.value.capitalize(), file.path, file.reason)
