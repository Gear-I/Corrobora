"""Entry point for ``corrobora-gui``.

PyQt5 is an optional dependency (the ``gui`` extra), so the command-line
tools, the Chronoscope plugin, and other programs that use Corrobora as
a library do not need Qt. This launcher imports the GUI only when it is
run, and explains how to install PyQt5 if it is missing, instead of
failing with a traceback.
"""

from __future__ import annotations

import sys

_MISSING_PYQT5 = (
    "The Corrobora GUI needs PyQt5, which is not installed.\n"
    'Install it with:  pip install "corrobora[gui]"\n'
    '(from a source checkout:  pip install -e ".[gui]")\n'
)


def main() -> int:
    """Launch the GUI, or explain how to install PyQt5.

    Returns:
        1 if PyQt5 is not installed. Otherwise the GUI runs until it
        exits the process itself.

    Raises:
        ModuleNotFoundError: If a module other than PyQt5 is missing.
    """
    try:
        # pylint: disable-next=import-outside-toplevel
        from corrobora.parsers import corrobora_gui
    except ModuleNotFoundError as exc:
        missing = str(getattr(exc, "name", None) or "")
        if missing.partition(".")[0] != "PyQt5":
            raise
        sys.stderr.write(_MISSING_PYQT5)
        return 1
    corrobora_gui.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
