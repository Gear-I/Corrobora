"""Case-relative display paths, shared by the CLI and the GUI.

Full paths reveal where a case was unpacked, which often includes the
examiner's user name (a zip or disk image is extracted under the user's
temporary folder). Showing paths relative to the case keeps that out of
output and screenshots, and makes output from the same case identical
wherever it is unpacked.
"""

from __future__ import annotations

import os
from pathlib import Path

from ..parsers.case_ingest import DiscoveredArtifacts


class CasePathDisplay:
    """Maps real file paths to case-relative, ``/``-separated display paths.

    Attributes:
        root: The folder paths are shown relative to.
    """

    def __init__(self, case: str | Path, artifacts: DiscoveredArtifacts) -> None:
        """Pick the case root: the case folder itself, or for a zip or disk
        image (extracted to a temporary folder) the folder all its
        artifacts share.

        Args:
            case: The case path as the user gave it.
            artifacts: What :func:`~corrobora.parsers.case_ingest.load_case`
                discovered in it.
        """
        case_path = Path(case)
        if case_path.is_dir():
            self.root = str(case_path)
        else:
            paths = [
                *artifacts.evtx_paths,
                *artifacts.registry_paths,
                *artifacts.prefetch_paths,
                *artifacts.mft_paths,
                *artifacts.zip_paths,
            ]
            parents = [str(Path(path).parent) for path in paths]
            self.root = os.path.commonpath(parents) if parents else str(case_path.parent)

    def __call__(self, path: str) -> str:
        """Return ``path`` relative to the case root, with ``/`` separators."""
        return Path(os.path.relpath(path, self.root)).as_posix()

    def unread(self, path: str) -> str:
        """Display an entry of :attr:`DiscoveredArtifacts.unread`, which can
        be a path inside a disk image instead of a file on this computer."""
        return self(path) if Path(path).is_relative_to(self.root) else path

    def scrub(self, text: str) -> str:
        """Remove the case root from free text such as reports and log lines.

        Paths inside the case keep their own separators; only the root
        is removed.
        """
        return text.replace(self.root + os.sep, "").replace(self.root, ".")
