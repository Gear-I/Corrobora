"""Keeps the colours and the text size for the next time, and nothing else."""

from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

from .theme import CHANGED, MODES, TEXT_SIZES, Theme

logger = logging.getLogger(__name__)


def look_file(system: str = sys.platform, places: Mapping[str, str] = os.environ) -> Path:
    """Where the settings of this user are kept."""
    if system == "win32":
        folder = places.get("APPDATA") or Path.home() / "AppData" / "Roaming"
    elif system == "darwin":
        folder = Path.home() / "Library" / "Application Support"
    else:
        folder = places.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(folder, "Corrobora", "window.json")


class SavedLook:
    """The settings in a file. Without it, or if it is damaged, the usual ones apply."""

    def __init__(self, file: Path, problem: Callable[[Path], str | None]) -> None:
        """``problem`` says why a file must not be written now, or returns None."""
        self.file = file
        self.mode, self.text_size = MODES[0], TEXT_SIZES[0]
        self._problem = problem
        self._failed = ""
        try:
            known = json.loads(file.read_text(encoding="utf-8"))
            mode, size = known["colours"], known["text_size"]
            if mode not in MODES or size not in TEXT_SIZES:
                raise ValueError("unknown colours or text size")
            self.mode, self.text_size = mode, int(size)
        except FileNotFoundError:  # nothing was ever changed
            pass
        except (OSError, ValueError, KeyError, TypeError) as error:
            logger.warning("The settings in '%s' can't be used: %s", file, error)

    def follow(self, theme: Theme) -> None:
        """Applies the text size, and from now on saves every change."""
        if theme.text_size != self.text_size:
            theme.set_text_size(self.text_size)
        theme.root.bind(CHANGED, lambda _: self._save(theme), add="+")

    def note(self) -> str:
        """What the examiner should know about the file."""
        if self._failed:
            return f"Not saved, so they end when Corrobora is closed: {self._failed}"
        return f"Changes are saved for the next time, in {self.file}"

    def _save(self, theme: Theme) -> None:
        now = (theme.mode, theme.text_size)
        if now == (self.mode, self.text_size):
            self._failed = ""  # The file has these values already.
            return
        new = self.file.with_name(f"{self.file.name}.{os.getpid()}.new")
        try:
            problem = self._problem(self.file)
            if problem:
                raise OSError(problem)
            self.file.parent.mkdir(parents=True, exist_ok=True)
            text = json.dumps({"colours": now[0], "text_size": now[1]})
            try:
                new.write_text(text, encoding="utf-8")
                new.replace(self.file)
            finally:
                new.unlink(missing_ok=True)
        except OSError as error:
            if str(error) != self._failed:
                logger.warning("The settings were not saved: %s", error)
            self._failed = str(error)
            return
        self._failed = ""
        self.mode, self.text_size = now
