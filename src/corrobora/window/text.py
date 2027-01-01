"""Shows text that comes from evidence without letting it mislead the reader."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable

# Control characters, invisible format characters (also those that turn the text around them),
# halves of characters, line and paragraph separators. With them, a file name can look like
# another one.
_WRITTEN_OUT = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_LOOKS_WRITTEN_OUT = re.compile(r"<(?=U\+[0-9A-F]{4,6}>)")


def _write_out(text: str, chosen: Callable[[str], bool]) -> str:
    """Text that already looks like ``<U+202E>`` gets its ``<`` written out, to tell them apart."""
    text = _LOOKS_WRITTEN_OUT.sub("<U+003C>", text)
    return "".join(f"<U+{ord(c):04X}>" if chosen(c) else c for c in text)


def visible(value: object) -> str:
    """The value as text, with invisible and direction characters written as ``<U+202E>``.

    Only for display. What is copied or saved must be the original value.
    """
    text = "" if value is None else str(value)
    if text.isascii() and text.isprintable() and "<U+" not in text:
        return text
    return _write_out(text, lambda c: unicodedata.category(c) in _WRITTEN_OUT)


def copyable(value: object) -> str:
    """The value as text for the clipboard, unchanged unless it has halves of characters.

    NTFS allows them in names, but Tk would silently put other characters in their place. So
    they are written out, and text that already looks like that is told apart as on screen.
    """
    text = "" if value is None else str(value)
    if not any("\ud800" <= c <= "\udfff" for c in text):
        return text
    return _write_out(text, lambda c: "\ud800" <= c <= "\udfff")
