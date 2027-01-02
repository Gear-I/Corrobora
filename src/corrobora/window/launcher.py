"""Entry point for ``corrobora-gui``.

Tkinter comes with Python, but on some Linux systems as a package of its own.
"""

from __future__ import annotations

import logging
import sys
import traceback
from types import TracebackType

_NO_TKINTER = (
    "The Corrobora window needs Tkinter, which this Python does not have.\n"
    "On Debian and Ubuntu, install it with:  sudo apt install python3-tk\n"
)
_NO_DISPLAY = "The Corrobora window could not be opened: {error}\n"

logger = logging.getLogger(__name__)


def main() -> int:  # pylint: disable=too-many-locals
    """Open the window, and wait until it is closed.

    Returns:
        0, or 1 if no window can be opened on this computer.
    """
    try:
        import tkinter as tk  # pylint: disable=import-outside-toplevel
    except ModuleNotFoundError as error:
        if error.name not in ("tkinter", "_tkinter"):
            raise
        sys.stderr.write(_NO_TKINTER)
        return 1
    # pylint: disable=import-outside-toplevel
    from .log_lines import LogLines
    from .main_window import MainWindow
    from .pictures import own_taskbar_button
    from .saved_look import SavedLook, look_file
    from .session import Session
    from .theme import sharp_text

    sharp_text()
    own_taskbar_button()
    try:
        root = tk.Tk()
    except tk.TclError as error:
        sys.stderr.write(_NO_DISPLAY.format(error=error))
        return 1
    log, main_logger = LogLines(), logging.getLogger()
    main_logger.addHandler(log)
    if main_logger.getEffectiveLevel() > logging.INFO:
        main_logger.setLevel(logging.INFO)
    session = Session()
    look = SavedLook(look_file(), session.in_evidence)
    window = MainWindow(root, session, look.mode, log)
    window.settings_note = look.note
    look.follow(window.theme, lambda: window.working)

    def unexpected(
        kind: type[BaseException], error: BaseException, trace: TracebackType | None
    ) -> None:
        logger.error(
            "Unexpected error\n%s", "".join(traceback.format_exception(kind, error, trace))
        )
        window.problem(
            "Unexpected error",
            f"{kind.__name__}: {error}\n\nThe log has the details. Results that were shown "
            "before can be incomplete.",
        )

    root.report_callback_exception = unexpected
    try:
        root.mainloop()
    finally:
        main_logger.removeHandler(log)
        window.end()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
