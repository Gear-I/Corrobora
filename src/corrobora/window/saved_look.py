"""Keeps the colours and the text size for the next time, and nothing else.

Evidence is never changed for this. Only the thread of the window begins to load a case, and
only it saves. So it is enough that nothing is saved while the window works, and that the
open case is asked before.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import Callable, Mapping
from pathlib import Path

from .theme import CHANGED, MODES, TEXT_SIZES, WORK, Theme

logger = logging.getLogger(__name__)


def look_file(system: str = sys.platform, places: Mapping[str, str] = os.environ) -> Path | None:
    """Where the settings of this user are kept, or None if the user has no folder."""
    try:
        if system == "win32":
            folder = places.get("APPDATA") or Path.home() / "AppData" / "Roaming"
        elif system == "darwin":
            folder = Path.home() / "Library" / "Application Support"
        else:
            folder = places.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    except RuntimeError:  # such as in a container, for a user that the system does not know
        return None
    return Path(folder, "Corrobora", "window.json")


class SavedLook:
    """The settings in a file. Without it, or if it is damaged, the usual ones apply."""

    def __init__(self, file: Path | None, problem: Callable[[Path], str | None]) -> None:
        """``problem`` says why a file must not be written now, or returns None."""
        self.file = file
        self.mode, self.text_size = MODES[0], TEXT_SIZES[0]
        self._problem = problem
        self._busy: Callable[[], object] = lambda: False
        self._failed = ""
        if not file:
            return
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

    def follow(self, theme: Theme, busy: Callable[[], object]) -> None:
        """Applies the text size, and from now on saves every change.

        While the window is ``busy``, a change waits for the end of the work.
        """
        self._busy = busy
        if theme.text_size != self.text_size:
            theme.set_text_size(self.text_size)
        for event in (CHANGED, WORK):
            theme.root.bind(event, lambda _: self._save(theme), add="+")

    def note(self) -> str:
        """What the examiner should know about the file."""
        problem = self._refusal() or self._failed
        if problem:
            return f"Changes are not saved, and end when Corrobora is closed: {problem}"
        if self._busy():
            return "Corrobora is working. Changes are saved when this has ended."
        return f"Changes are saved for the next time, in {self.file}"

    def _refusal(self) -> str:
        if not self.file:
            return "this user has no folder for settings"
        try:
            return self._problem(self.file) or ""
        except OSError as error:  # Then nobody knows whether it is evidence.
            return str(error)

    def _save(self, theme: Theme) -> None:
        if self._busy():
            return
        now = (theme.mode, theme.text_size)
        if now == (self.mode, self.text_size):
            self._failed = ""  # The file has these values already.
            return
        try:
            problem = self._refusal()
            if problem or not self.file:
                raise OSError(problem)
            new = self.file.with_name(f"{self.file.name}.{os.getpid()}.new")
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
