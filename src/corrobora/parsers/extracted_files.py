"""Folders with files extracted from a ZIP or disk image, and their removal.

They hold copies of evidence, so they must not stay on the computer unnoticed.
The original ZIP or image is never changed.
"""

from __future__ import annotations

import logging
import shutil
import tempfile
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

logger = logging.getLogger(__name__)

# Another program, such as a virus scanner, can hold a new file for a moment.
_ATTEMPTS = 5
_PAUSE_SECONDS = 0.2

_recorded: ContextVar[list[Path] | None] = ContextVar("recorded", default=None)


@contextmanager
def extraction_folder(prefix: str) -> Iterator[Path]:
    """Create a temporary folder to extract into.

    It is deleted if extracting fails or is interrupted. Otherwise it stays,
    and :func:`folders_recorded` tells a caller about it.

    Args:
        prefix: The start of its name.

    Yields:
        The new folder.
    """
    folder = Path(tempfile.mkdtemp(prefix=prefix))
    recorded = _recorded.get()
    if recorded is not None:
        recorded.append(folder)
    try:
        yield folder
    except BaseException:  # Also when interrupted with Ctrl+C.
        remove_folders([folder])
        raise


@contextmanager
def folders_recorded() -> Iterator[list[Path]]:
    """List the folders that are created by :func:`extraction_folder` meanwhile.

    Yields:
        The list. The caller has to delete them with :func:`remove_folders`.
    """
    folders: list[Path] = []
    token = _recorded.set(folders)
    try:
        yield folders
    finally:
        _recorded.reset(token)


@contextmanager
def extracted_files_removed() -> Iterator[None]:
    """Delete everything that was extracted meanwhile, also after an error.

    Can be used as a decorator too.
    """
    with folders_recorded() as folders:
        try:
            yield
        finally:
            remove_folders(folders)


def remove_folders(folders: Iterable[Path]) -> None:
    """Delete folders that :func:`extraction_folder` created.

    What can't be deleted is reported as a warning. Ctrl+C during the deletion
    takes effect after it, and a second Ctrl+C stops at once, with the warning.
    """
    folders = list(folders)
    interrupted: KeyboardInterrupt | None = None
    while True:
        try:
            if interrupted:
                logger.warning(
                    "Interrupted. Deleting the extracted files first; press Ctrl+C "
                    "again to stop at once"
                )
            for folder in folders:
                _remove(folder)
            break
        except KeyboardInterrupt as error:
            if interrupted:
                for folder in folders:
                    if folder.exists():
                        _warn(folder)
                raise
            interrupted = error
    if interrupted:
        raise interrupted


def _remove(folder: Path) -> None:
    if not folder.exists():
        return
    for attempt in range(_ATTEMPTS):
        if attempt:
            time.sleep(_PAUSE_SECONDS)
        # Goes on after an error, so that as little as possible stays.
        shutil.rmtree(folder, ignore_errors=True)
        if not folder.exists():
            logger.info("Deleted the extracted files in '%s'", folder)
            return
    _warn(folder)


def _warn(folder: Path) -> None:
    logger.warning(
        "Extracted files could not be deleted. '%s' still holds copies of "
        "evidence; delete it yourself",
        folder,
    )
