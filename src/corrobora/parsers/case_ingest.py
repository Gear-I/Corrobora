"""Corrobora Case Ingest -- single-file module.

Accepts a folder (e.g. a KAPE-style triage collection) or a ``.zip``
archive of one, recursively discovers the artifact files Corrobora
knows how to parse within it (EVTX, registry hives, Prefetch, MFT),
and hands them straight to the correlation engine's
``build_context()`` -- so an analyst can point Corrobora at "a case"
rather than manually locating and selecting four different kinds of
file.

This module has no third-party dependencies: archive extraction uses
only the standard library's ``zipfile``.

Artifact classification is filename/extension-based, matching the
conventions used by common collection tools (KAPE, ``wevtutil``
exports, etc.):

- EVTX: any file ending in ``.evtx``.
- Prefetch: any file ending in ``.pf``.
- MFT: a file named exactly ``$MFT`` or ``MFT``, or ending in
  ``_MFT`` (case-insensitive) -- the latter matches KAPE's
  drive-letter-prefixed naming convention (e.g. ``C_MFT``).
- Registry hive: a file whose name (case-insensitive, ignoring
  extension for ``NTUSER``/``UsrClass``) matches one of the well-known
  hive names: ``SYSTEM``, ``SOFTWARE``, ``SAM``, ``SECURITY``,
  ``DEFAULT``, ``NTUSER.DAT``, ``UsrClass.dat``.

This is a heuristic, not a guarantee -- a collection with unusually
named files won't be picked up automatically. Treat auto-discovered
results as a starting point; review them before treating an analysis
as complete.

Example:
    >>> from case_ingest import load_case
    >>> from correlation_engine import build_context, CorrelationEngine
    >>> artifacts = load_case("C:/triage/case001.zip")
    >>> context = build_context(
    ...     evtx_paths=list(artifacts.evtx_paths),
    ...     registry_paths=list(artifacts.registry_paths),
    ...     prefetch_paths=list(artifacts.prefetch_paths),
    ...     mft_paths=list(artifacts.mft_paths),
    ... )
    >>> findings = CorrelationEngine().run(context)

Command-line usage:
    python case_ingest.py <path-to-folder-or-zip> [--analyze]
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import stat
import sys
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

from .command_log import add_logging_options, command_log
from .data_streams import prefetch_streams
from .extracted_files import extraction_folder
from .output_file import (
    OutputFileError,
    add_force_option,
    check_output_file,
    open_output,
    write_json_to_stdout,
)
from .source_files import (
    HASH_NOTES,
    INCOMPLETE_EXIT_CODE,
    RunCoverage,
    mark_partial_copies,
)
from .zip_times import ZIP_SUFFIX

if TYPE_CHECKING:
    from ..rules.json_report import CaseRun
    from ..rules.selection import Selection

logger = logging.getLogger(__name__)

# The artifact types an examiner can choose: name on the command line and in the
# JSON -> field of DiscoveredArtifacts (also used in GUI profiles), name in the GUI.
ARTIFACT_TYPES: dict[str, tuple[str, str]] = {
    "evtx": ("evtx_paths", "Event Logs (EVTX)"),
    "registry": ("registry_paths", "Registry"),
    "prefetch": ("prefetch_paths", "Prefetch"),
    "mft": ("mft_paths", "MFT"),
}

_EVTX_SUFFIX = ".evtx"
_PREFETCH_SUFFIX = ".pf"

_MFT_EXACT_NAMES = frozenset({"$mft", "mft"})
_MFT_SUFFIX = "_mft"

_KNOWN_HIVE_NAMES = frozenset(
    {"system", "software", "sam", "security", "default", "ntuser.dat", "usrclass.dat"}
)

# Mirrors disk_image.IMAGE_SUFFIXES -- duplicated (not imported) so that
# recognizing "this path looks like a disk image" doesn't require
# importing disk_image.py (and therefore its pytsk3/pyewf/pyvhdi/pyvmdk
# dependencies) for ordinary folder/zip usage. Keep in sync if that set
# changes.
_IMAGE_SUFFIXES = frozenset(
    {".e01", ".ex01", ".vhd", ".vhdx", ".vmdk", ".raw", ".img", ".dd"}
)


# --------------------------------------------------------------------------
# Exceptions
# --------------------------------------------------------------------------


class CaseIngestError(Exception):
    """Base exception for all errors raised by the case ingest subsystem."""


class InvalidCasePathError(CaseIngestError):
    """Raised when the given case path doesn't exist or isn't usable.

    Examples include a path that doesn't exist, a zip archive that
    can't be opened, or a zip archive that fails safety validation
    (see :func:`_safe_extract_zip`).
    """


# --------------------------------------------------------------------------
# Data models
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DiscoveredArtifacts:  # pylint: disable=too-many-instance-attributes
    """The artifact files found within a case folder, grouped by type.

    Attributes:
        evtx_paths: Paths to discovered ``.evtx`` files.
        registry_paths: Paths to discovered registry hive files.
        prefetch_paths: Paths to discovered ``.pf`` files.
        mft_paths: Paths to discovered raw ``$MFT`` files.
        unclassified_count: The number of files scanned that did not
            match any known artifact pattern. Provided so a caller
            can gauge how much of the collection wasn't recognized,
            without needing the full (potentially large) list of
            every non-matching file.
        unread: ``(path, reason)`` for each file or folder that could not
            be listed, or copied out of a disk image. Any artifact in
            them is missing from the lists above.
        origin: Where the files are: ``"folder"``, ``"zip"`` or
            ``"disk_image"`` (the last two are extracted copies).
        partial_copies: The files above that were only partly copied out
            of a disk image. They may parse without an error, but are
            incomplete.
        stream_sources: ``(copy, source)`` for each file above that was
            copied out of an alternate data stream in a disk image.
        zip_paths: Paths to ZIP files, which may explain older creation
            times in the ``$MFT``. They are not searched for artifacts,
            and are still part of ``unclassified_count``. For a disk image,
            only those that could match, or could be copied only in part.
        zip_sources: ``(copy, source)`` for each ZIP file that was copied
            out of a disk image.
    """

    evtx_paths: tuple[str, ...]
    registry_paths: tuple[str, ...]
    prefetch_paths: tuple[str, ...]
    mft_paths: tuple[str, ...]
    unclassified_count: int
    unread: tuple[tuple[str, str], ...] = ()
    origin: str = "folder"
    partial_copies: tuple[str, ...] = ()
    stream_sources: tuple[tuple[str, str], ...] = ()
    zip_paths: tuple[str, ...] = ()
    zip_sources: tuple[tuple[str, str], ...] = ()

    @property
    def hash_note(self) -> str:
        """What the hashes of the files are of, for reports."""
        streams = [
            f"'{copy}' was copied from the alternate data stream '{source}'."
            for copy, source in self.stream_sources
        ]
        zips = [f"'{copy}' was copied from '{source}'." for copy, source in self.zip_sources]
        return " ".join([HASH_NOTES[self.origin], *streams, *zips])

    @property
    def total_count(self) -> int:
        """The total number of recognized artifact files discovered."""
        return (
            len(self.evtx_paths)
            + len(self.registry_paths)
            + len(self.prefetch_paths)
            + len(self.mft_paths)
        )


# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------


def classify_file(path: Path) -> str | None:
    """Classify a single file by its likely artifact type.

    Public (not module-private) since :mod:`corrobora.parsers.disk_image`
    also needs it, to apply the exact same filename-based classification
    rules while walking a disk image's filesystem instead of a real
    directory tree.

    Args:
        path: The file to classify.

    Returns:
        One of ``"evtx"``, ``"registry"``, ``"prefetch"``, ``"mft"``,
        or ``None`` if the file doesn't match any known pattern.
    """
    name_lower = path.name.lower()
    suffix_lower = path.suffix.lower()

    if suffix_lower == _EVTX_SUFFIX:
        return "evtx"
    if suffix_lower == _PREFETCH_SUFFIX:
        return "prefetch"
    if name_lower in _MFT_EXACT_NAMES or name_lower.endswith(_MFT_SUFFIX):
        return "mft"
    if name_lower in _KNOWN_HIVE_NAMES:
        return "registry"
    return None


def _is_folder_link(path: str) -> bool:
    """Whether a folder is a symbolic link or a Windows junction."""
    tag = getattr(os.lstat(path), "st_reparse_tag", 0)
    return os.path.islink(path) or tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)


def _files_below(folder: Path, on_unread: Callable[[str, str], None]) -> Iterator[Path]:
    """Yield every file below a folder, passing on what can't be listed.

    ``Path.rglob`` leaves out folders it can't open without saying so.
    Links to folders are not followed, since they can lead out of the
    case (a copied ``C:\\Documents and Settings`` points at this
    computer's own users), but they are passed on too.
    """

    def on_error(exc: OSError) -> None:
        on_unread(str(exc.filename or folder), exc.strerror or str(exc))

    def streams_of(path: Path) -> list[Path]:
        try:
            return prefetch_streams(path)
        except OSError as exc:
            on_unread(str(path), f"its data streams could not be listed: {exc.strerror or exc}")
            return []

    for parent, folders, names in os.walk(folder, onerror=on_error):
        yield from streams_of(Path(parent))
        for name in list(folders):
            path = os.path.join(parent, name)
            try:
                if _is_folder_link(path):
                    folders.remove(name)
                    on_unread(path, "a link to another folder, which was not followed")
            except OSError:
                pass  # os.walk reports it when it tries to open the folder.
        for name in names:
            entry = Path(parent, name)
            try:
                # Not Path.is_file(), which can return False when access is denied.
                if stat.S_ISREG(entry.stat().st_mode):
                    yield entry
                    yield from streams_of(entry)
                else:
                    on_unread(str(entry), "not a regular file")
            except OSError as exc:
                on_error(exc)


def discover_artifacts(folder: str | Path) -> DiscoveredArtifacts:
    """Recursively scan a folder and classify Corrobora-recognized artifacts.

    Files that can't be classified are silently skipped (counted in
    :attr:`DiscoveredArtifacts.unclassified_count`), not treated as
    errors -- a real collection folder typically contains many files
    Corrobora has no parser for.

    Args:
        folder: Path to the folder to scan.

    Returns:
        The classified artifact paths found.

    Raises:
        InvalidCasePathError: If ``folder`` does not exist or is not
            a directory.
    """
    folder_path = Path(folder)
    if not folder_path.exists():
        raise InvalidCasePathError(f"Case folder not found: {folder_path}")
    if not folder_path.is_dir():
        raise InvalidCasePathError(f"Case path is not a directory: {folder_path}")

    evtx: list[str] = []
    registry: list[str] = []
    prefetch: list[str] = []
    mft: list[str] = []
    zips: list[str] = []
    unclassified = 0
    unread: list[tuple[str, str]] = []

    def note_unread(path: str, reason: str) -> None:
        logger.warning("Skipping unreadable path '%s': %s", path, reason)
        unread.append((path, reason))

    for entry in _files_below(folder_path, note_unread):
        category = classify_file(entry)
        if category == "evtx":
            evtx.append(str(entry))
        elif category == "registry":
            registry.append(str(entry))
        elif category == "prefetch":
            prefetch.append(str(entry))
        elif category == "mft":
            mft.append(str(entry))
        else:
            unclassified += 1
            if entry.suffix.lower() == ZIP_SUFFIX:
                zips.append(str(entry))
                continue
            logger.debug("Skipped, since its name is not one Corrobora looks for: %s", entry)

    logger.info(
        "Case scan of '%s': %d EVTX, %d registry, %d Prefetch, %d MFT, "
        "%d unclassified file(s).",
        folder_path,
        len(evtx),
        len(registry),
        len(prefetch),
        len(mft),
        unclassified,
    )

    return DiscoveredArtifacts(
        evtx_paths=tuple(sorted(evtx)),
        registry_paths=tuple(sorted(registry)),
        prefetch_paths=tuple(sorted(prefetch)),
        mft_paths=tuple(sorted(mft)),
        unclassified_count=unclassified,
        unread=tuple(sorted(unread)),
        zip_paths=tuple(sorted(zips)),
    )


# --------------------------------------------------------------------------
# Zip archive handling
# --------------------------------------------------------------------------


def _safe_extract_zip(zip_path: Path, destination: Path) -> None:
    """Extract a zip archive, rejecting entries that would escape the destination.

    This guards against "zip slip": a maliciously crafted archive
    containing entries like ``../../etc/passwd`` or an absolute path,
    which would otherwise let extraction write files outside the
    intended destination directory.

    Args:
        zip_path: Path to the ``.zip`` file to extract.
        destination: Directory to extract into. Must already exist.

    Raises:
        InvalidCasePathError: If the archive can't be opened, or if
            any entry in it would extract outside ``destination``.
    """
    destination = destination.resolve()
    try:
        archive = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise InvalidCasePathError(f"Could not open zip archive '{zip_path}': {exc}") from exc

    with archive:
        for member in archive.namelist():
            member_path = (destination / member).resolve()
            if not str(member_path).startswith(str(destination)):
                raise InvalidCasePathError(
                    f"Refusing to extract unsafe archive entry (path traversal "
                    f"attempt) from '{zip_path}': {member!r}"
                )
        archive.extractall(destination)


def load_case(path: str | Path, *, with_zips: bool = True) -> DiscoveredArtifacts:
    """Discover artifacts from a case folder, a ``.zip``, or a disk image.

    If ``path`` points to a ``.zip`` file, it is safely extracted to
    a fresh temporary directory first, as are the artifacts of a disk
    image. That directory holds copies of evidence. It is deleted if
    this function fails. Otherwise the caller has to delete it when it
    no longer needs the files: see
    :func:`~corrobora.parsers.extracted_files.extracted_files_removed`.
    The commands and :mod:`corrobora.correlation.api` do so.

    If ``path`` looks like a disk image (E01/EWF, VHD/VHDX, VMDK, or
    raw/dd, by extension), artifact extraction is delegated to
    :mod:`corrobora.parsers.disk_image` -- imported lazily here, not
    at module level, so this module stays free of that capability's
    heavier C-extension dependencies for callers who only ever use
    folder/zip case ingest.

    Args:
        path: Path to a case folder, a ``.zip`` archive of one, or a
            disk image.
        with_zips: Whether to look in a disk image for ZIP files that may
            explain older creation times in its ``$MFT``. Only the rules
            use them.

    Returns:
        The classified artifact paths found.

    Raises:
        InvalidCasePathError: If ``path`` does not exist, isn't a
            recognized kind of case source, a zip fails to open or
            extract safely, a disk image fails to open, or (for a
            disk image) the optional ``images`` extra isn't installed.
    """
    case_path = Path(path)
    if not case_path.exists():
        raise InvalidCasePathError(f"Case path not found: {case_path}")

    if case_path.is_dir():
        return discover_artifacts(case_path)

    if case_path.is_file() and case_path.suffix.lower() == ".zip":
        with extraction_folder("corrobora_case_") as temp_dir:
            logger.info("Extracting '%s' to temporary directory '%s'", case_path, temp_dir)
            _safe_extract_zip(case_path, temp_dir)
            return replace(discover_artifacts(temp_dir), origin="zip")

    if case_path.is_file() and case_path.suffix.lower() in _IMAGE_SUFFIXES:
        try:
            # disk_image.py imports several names back from this module
            # (DiscoveredArtifacts, discover_artifacts, etc.) to avoid
            # duplicating discovery logic, which makes this a real edge
            # in the static import graph -- but it's runtime-safe: this
            # import only ever fires lazily, well after both modules
            # have already finished loading, never during either
            # module's own top-level execution.
            from . import disk_image  # pylint: disable=import-outside-toplevel,cyclic-import
        except ImportError as exc:
            raise InvalidCasePathError(
                "Disk image support requires the optional 'images' extra: "
                "pip install corrobora[images]"
            ) from exc
        return disk_image.load_disk_image(case_path, with_zips=with_zips)

    raise InvalidCasePathError(
        f"Case path must be a directory, a .zip file, or a disk image, got: {case_path}"
    )


# --------------------------------------------------------------------------
# Command-line entry point
# --------------------------------------------------------------------------


class _ListRules(argparse.Action):  # pylint: disable=too-few-public-methods
    """``--list-rules``: like ``--help``, prints and exits without a case."""

    def __call__(self, parser, namespace, values, option_string=None):  # type: ignore[no-untyped-def]
        from ..rules.selection import list_rules  # pylint: disable=import-outside-toplevel

        sys.stdout.write(list_rules())
        parser.exit()


def _add_choice_options(parser: argparse.ArgumentParser) -> None:
    """Add the options that choose rules and artifact types."""
    parser.add_argument(
        "--list-rules",
        action=_ListRules,
        nargs=0,
        help="List every rule with its group and what it reports, and exit.",
    )
    parser.add_argument(
        "--rule",
        action="append",
        metavar="NAME",
        help=(
            "With --analyze: run only this rule (see --list-rules). Can be repeated. "
            "Every rule runs without it."
        ),
    )
    parser.add_argument(
        "--artifact",
        action="append",
        choices=list(ARTIFACT_TYPES),
        help=(
            "With --analyze: read only this type of artifact. Can be repeated. All are "
            "read without it. The output lists what was left out."
        ),
    )
    parser.add_argument(
        "--profile",
        metavar="FILE",
        help=(
            "With --analyze: take the rules and artifact types from a module selection "
            "profile saved in the GUI or with --save-profile. Not with --rule or --artifact."
        ),
    )
    parser.add_argument(
        "--save-profile",
        metavar="FILE",
        help=(
            "With --analyze: save the chosen rules and artifact types to FILE, before the "
            "analysis starts. The GUI can load it. FILE can't be in the case folder."
        ),
    )


def _main(argv: list[str] | None = None) -> None:
    """Run case ingest as a script.

    Usage:
        python case_ingest.py <path-to-folder-or-zip> [--analyze]
            [--format {text,json,html}] [--relative-paths] [--record-times]
            [--case-data FILE] [--output FILE] [--force]
            [--rule NAME]... [--artifact {evtx,registry,prefetch,mft}]...
            [--profile FILE] [--save-profile FILE] [--applications]
        python case_ingest.py --list-rules

    Exits with 0 if everything was read, 1 if the case could not be
    loaded or the output not written, 2 for a wrong command line (including
    an ``--output`` that would write into the case, or that exists without
    ``--force``), and 3 if it finished but a file
    could not be (fully) read or a rule failed. The output is written
    either way.

    Args:
        argv: Arguments (without the program name); ``None`` uses
            ``sys.argv``.
    """
    parser = argparse.ArgumentParser(
        prog="case_ingest.py",
        description="Discover Corrobora-recognized artifacts in a case folder or zip archive.",
    )
    parser.add_argument("target", help="Path to a case folder or a .zip archive of one.")
    parser.add_argument(
        "--analyze",
        action="store_true",
        help="Also run the correlation engine against the discovered artifacts.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "html"],
        default="text",
        help=(
            "With --analyze: 'text' logs the findings (the default); 'json' writes "
            "them as a JSON document for other programs to read; 'html' writes the "
            "same report as the GUI, and requires --output."
        ),
    )
    parser.add_argument(
        "--relative-paths",
        action="store_true",
        help=(
            "With --format json: show paths relative to the case folder, with '/' "
            "separators, so the same case gives the same output anywhere."
        ),
    )
    parser.add_argument(
        "--record-times",
        action="store_true",
        help=(
            "With --format json and --output: add the times of each $MFT record that has "
            "a time more than 1 second older than its $FILE_NAME creation time, exactly "
            "as stored (in steps of 100 nanoseconds)."
        ),
    )
    parser.add_argument(
        "--case-data",
        metavar="FILE",
        help=(
            "With --format html: a JSON file with details for the report's header: "
            "examiner, case_number, evidence_number, notes. All are optional."
        ),
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help=(
            "With --format json or html: write to FILE (UTF-8, '\\n' line endings). JSON "
            "goes to stdout without it. FILE can't be in the case folder, or "
            "be part of a disk image."
        ),
    )
    parser.add_argument(
        "--applications",
        action="store_true",
        help=(
            "With --analyze and --format text or json: also show, for each program name "
            "in Prefetch and the $MFT, which artifact types have it. This does not show "
            "that a program ran."
        ),
    )
    _add_choice_options(parser)
    add_force_option(parser, "--output or --save-profile")
    add_logging_options(parser)
    args = parser.parse_args(argv)
    _check_options(parser, args)
    inputs = [args.target, *filter(None, (args.case_data, args.profile))]
    saved_profile = None
    if args.save_profile is not None:
        saved_profile = check_output_file(parser, "--save-profile", args, inputs)
    output = None
    if args.output or not saved_profile:  # Otherwise --force is for the profile.
        output = check_output_file(parser, "--output", args, inputs)
    if output and output == saved_profile:
        parser.error("--output and --save-profile must be different files")
    case_data = _read_case_data(parser, args.case_data)
    selection = _read_selection(parser, args)

    outputs = [path for path in (args.output, args.save_profile) if path]
    with command_log(parser, args, evidence=inputs, outputs=outputs):
        if saved_profile:
            _save_profile(selection, saved_profile, args.force)
        _run_command(args, output, case_data, selection)


def _check_options(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Exit with a usage error if the options don't fit together."""
    if args.format != "text" and not args.analyze:
        parser.error(f"--format {args.format} requires --analyze")
    for option in ("--rule", "--artifact", "--profile", "--save-profile", "--applications"):
        value = getattr(args, option[2:].replace("-", "_"))
        if value not in (None, False) and not args.analyze:
            parser.error(f"{option} requires --analyze")
        if value == "":
            parser.error(f"{option} requires the name of a file")
    if args.applications and args.format == "html":
        parser.error("--applications requires --format text or json")
    if args.profile and (args.rule or args.artifact):
        parser.error("--profile can't be combined with --rule or --artifact")
    if args.output and args.format == "text":
        parser.error("--output requires --format json or html")
    if args.relative_paths and args.format != "json":
        parser.error("--relative-paths requires --format json")
    if args.record_times and args.format != "json":
        parser.error("--record-times requires --format json")
    if args.case_data is not None and args.format != "html":
        parser.error("--case-data requires --format html")
    for option, used in (("--format html", args.format == "html"),
                         ("--record-times", args.record_times)):
        if used and not args.output:
            parser.error(f"{option} requires --output")


def _read_case_data(
    parser: argparse.ArgumentParser, path: str | None
) -> dict[str, str] | None:
    """Read the ``--case-data`` file, or exit with a usage error."""
    if path is None:
        return None
    # Imported here so that only this option needs the report's code.
    from ..rules.html_report import read_case_data  # pylint: disable=import-outside-toplevel

    case_data = None
    try:
        case_data = read_case_data(path)
    except (OSError, ValueError) as exc:
        parser.error(f"--case-data: '{path}' can't be used: {exc}")
    return case_data


def _read_selection(
    parser: argparse.ArgumentParser, args: argparse.Namespace
) -> Selection | None:
    """Return the chosen rules and artifact types, or exit with a usage error.

    ``None`` if no analysis was asked for.
    """
    if not args.analyze:
        return None
    # Imported here so that discovery alone doesn't load the rules.
    from ..rules.selection import (  # pylint: disable=import-outside-toplevel
        Selection,
        read_profile,
        select,
    )

    selection = Selection()
    try:
        if args.profile:
            selection = read_profile(args.profile)
        else:
            selection = select(args.rule or (), args.artifact or ())
    except (OSError, ValueError) as exc:
        where = f"--profile: '{args.profile}' can't be used" if args.profile else "--rule"
        parser.error(f"{where}: {exc}")
    return selection


def _save_profile(selection: Selection, path: Path, force: bool) -> None:
    """Write the selection as a profile that the GUI can load."""
    try:
        with open_output(path, replace=force) as handle:
            json.dump(selection.profile(), handle, indent=2)
    except OutputFileError as exc:
        logger.error("%s", exc)
        raise SystemExit(1) from exc
    logger.info("Saved the chosen rules and artifact types: %s", path)


def _run_command(
    args: argparse.Namespace,
    output: Path | None,
    case_data: dict[str, str] | None,
    selection: Selection | None,
) -> None:
    """Run the command with parsed arguments and a checked output file."""
    if output and (args.format == "html" or args.record_times):
        _write_report(args, output, case_data, selection)
        return
    if args.format == "json":
        _write_json(args, output, selection)
        return

    try:
        # ZIP files in a disk image are only looked for to explain $MFT times.
        with_zips = selection is not None and "mft" in selection.artifact_types
        artifacts = load_case(args.target, with_zips=with_zips)
    except InvalidCasePathError as exc:
        logger.error("Case ingest failed: %s", exc)
        raise SystemExit(1) from exc

    logger.info(
        "Discovered %d recognized artifact file(s): %d EVTX, %d registry, "
        "%d Prefetch, %d MFT (%d file(s) unclassified).",
        artifacts.total_count,
        len(artifacts.evtx_paths),
        len(artifacts.registry_paths),
        len(artifacts.prefetch_paths),
        len(artifacts.mft_paths),
        artifacts.unclassified_count,
    )
    if selection is None:
        if artifacts.unread:
            logger.warning("%d path(s) could not be read; see above.", len(artifacts.unread))
            raise SystemExit(INCOMPLETE_EXIT_CODE)
        return

    # Imported here rather than at module level so `case_ingest.py` can be
    # used purely for discovery (e.g. by the GUI) without requiring the
    # correlation engine's own dependency chain unless --analyze is used.
    from .correlation_engine import (  # pylint: disable=import-outside-toplevel
        CorrelationEngine,
        build_context,
        log_results,
    )

    found, artifacts = artifacts, selection.chosen(artifacts)
    context = build_context(
        evtx_paths=list(artifacts.evtx_paths),
        registry_paths=list(artifacts.registry_paths),
        prefetch_paths=list(artifacts.prefetch_paths),
        mft_paths=list(artifacts.mft_paths),
        zip_paths=artifacts.zip_paths,
    )
    engine = CorrelationEngine(rules=selection.rules())
    findings = engine.run(context)
    coverage = RunCoverage(
        source_files=mark_partial_copies(context.source_files, artifacts.partial_copies),
        unread=artifacts.unread,
        rule_errors=tuple(engine.rule_errors),
        hash_note=artifacts.hash_note,
    )
    log_results(
        findings, selection.note_in(coverage, found), context if args.applications else None
    )
    if not coverage.complete:
        raise SystemExit(INCOMPLETE_EXIT_CODE)


def _write_json(
    args: argparse.Namespace, output: Path | None, selection: Selection | None
) -> None:
    """Run the rules on a case and write the JSON document."""
    # pylint: disable=import-outside-toplevel
    from ..correlation.json_report import dump_json_document
    from ..rules.json_report import analyze_case_document, is_complete

    try:
        document = analyze_case_document(
            args.target,
            relative_paths=args.relative_paths,
            selection=selection,
            applications=args.applications,
        )
    except InvalidCasePathError as exc:
        logger.error("Case ingest failed: %s", exc)
        raise SystemExit(1) from exc
    text = dump_json_document(document)
    if output:
        try:
            with open_output(output, replace=args.force) as handle:
                handle.write(text)
        except OutputFileError as exc:
            logger.error("%s", exc)
            raise SystemExit(1) from exc
    else:
        write_json_to_stdout(text)
    if not is_complete(document):
        logger.warning("Not everything could be read, or a rule failed; see the output.")
        raise SystemExit(INCOMPLETE_EXIT_CODE)


def _write_report(
    args: argparse.Namespace,
    output: Path,
    case_data: dict[str, str] | None,
    selection: Selection | None,
) -> None:
    """Run the rules on a case, and write the HTML report or exact times."""
    # pylint: disable-next=import-outside-toplevel
    from ..rules.json_report import run_case

    try:
        run = run_case(
            args.target,
            relative_paths=args.relative_paths,
            selection=selection,
            applications=args.applications,
        )
    except InvalidCasePathError as exc:
        logger.error("Case ingest failed: %s", exc)
        raise SystemExit(1) from exc
    try:
        if args.format == "html":
            _save_html(run, output, case_data, args.force)
        else:
            _save_json_with_times(run, output, args.force)
    except OutputFileError as exc:
        logger.error("%s", exc)
        raise SystemExit(1) from exc
    if not run.coverage.complete:
        logger.warning("Not everything could be read, or a rule failed; see the output.")
        raise SystemExit(INCOMPLETE_EXIT_CODE)


def _save_html(
    run: CaseRun, output: Path, case_data: dict[str, str] | None, force: bool
) -> None:
    # pylint: disable-next=import-outside-toplevel
    from ..rules.html_report import REPORT_TITLE, findings_to_html, sort_for_review

    report = findings_to_html(
        sort_for_review(run.findings), REPORT_TITLE, case_data, run.coverage
    )
    with open_output(output, replace=force) as handle:
        handle.write(report)
    logger.info("Wrote an HTML report with %d finding(s): %s", len(run.findings), output)


def _save_json_with_times(run: CaseRun, output: Path, force: bool) -> None:
    # pylint: disable-next=import-outside-toplevel
    from ..rules.json_report import write_document_with_times

    with open_output(output, replace=force) as handle:
        count = write_document_with_times(
            handle, run.document(), run.older_times, run.display
        )
    logger.info("Wrote the exact times of %d $MFT record(s): %s", count, output)


if __name__ == "__main__":
    _main()
