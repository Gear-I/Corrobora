"""Shows text that comes from evidence without letting it mislead the reader."""

from __future__ import annotations

import unicodedata

# They change the direction of the text around them, so a file name can look like another one.
_DIRECTION = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
# Control characters, halves of characters, line and paragraph separators.
_WRITTEN_OUT = frozenset(("Cc", "Cs", "Zl", "Zp"))


def visible(value: object) -> str:
    """The value as text, with invisible and direction characters written as ``<U+202E>``.

    Only for display. What is copied or saved must be the original value.
    """
    text = "" if value is None else str(value)
    if text.isascii() and text.isprintable():
        return text
    return "".join(
        f"<U+{ord(c):04X}>"
        if c in _DIRECTION or unicodedata.category(c) in _WRITTEN_OUT else c
        for c in text
    )
