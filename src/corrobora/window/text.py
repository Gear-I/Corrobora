"""Shows text that comes from evidence without letting it mislead the reader."""

from __future__ import annotations

import unicodedata

# Control characters, invisible format characters (also those that turn the text around them),
# halves of characters, line and paragraph separators. With them, a file name can look like
# another one.
_WRITTEN_OUT = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))


def visible(value: object) -> str:
    """The value as text, with invisible and direction characters written as ``<U+202E>``.

    Only for display. What is copied or saved must be the original value.
    """
    text = "" if value is None else str(value)
    if text.isascii() and text.isprintable():
        return text
    return "".join(
        f"<U+{ord(c):04X}>" if unicodedata.category(c) in _WRITTEN_OUT else c for c in text
    )


def copyable(value: object) -> str:
    """The value as text for the clipboard, unchanged except for halves of characters.

    NTFS allows them in names, but Tk would silently put other characters in their place.
    """
    text = "" if value is None else str(value)
    return "".join(f"<U+{ord(c):04X}>" if "\ud800" <= c <= "\udfff" else c for c in text)
