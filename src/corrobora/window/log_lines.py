"""The log of the analysis as lines for a table. Needs no window toolkit."""

from __future__ import annotations

import logging
from typing import NamedTuple


class LogLine(NamedTuple):
    """One message."""

    time: str
    kind: str
    message: str


class LogLines(logging.Handler):
    """Collects messages from all threads. The window looks regularly for new ones."""

    def __init__(self) -> None:
        super().__init__(logging.INFO)
        self.lines: list[LogLine] = []
        self.warnings = 0  # with errors
        self._clock = logging.Formatter(datefmt="%Y-%m-%d %H:%M:%S")

    def emit(self, record: logging.LogRecord) -> None:
        """Called by ``logging``, for one record at a time."""
        try:
            line = LogLine(
                self._clock.formatTime(record, self._clock.datefmt),
                record.levelname.capitalize(), self.format(record),
            )
        except Exception:  # pylint: disable=broad-exception-caught
            self.handleError(record)  # A faulty message must not stop the analysis.
            return
        self.lines.append(line)
        self.warnings += record.levelno >= logging.WARNING
