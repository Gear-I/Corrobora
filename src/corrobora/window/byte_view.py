"""The bytes of the evidence on the page for manual checks."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk
from typing import Any

from .job import Job
from .layout import Row, after_theme, wrapped
from .pages import Window
from .session import SessionError
from .source_bytes import (
    RECORD_SIZE, WIDTH, Place, SourceBytes, as_number, as_time, find_value, lines,
    own_number, touches_sector_end,
)

_LINES = 8
_POLL = 50  # milliseconds
_HEX, _TEXT = 12, 62  # the columns where the bytes and their text begin
_CAUTION = (
    "When it was opened here, the file had the same hash as in the analysis. The 8 bytes are read "
    "as a time at any position. At a wrong position, the time is wrong too."
)


class ByteView:  # pylint: disable=too-many-instance-attributes
    """Shows a file from any position. Only the bytes on screen are read.

    Args:
        parent: Where to put :attr:`frame`.
        window: The window.
    """

    def __init__(self, parent: tk.Misc, window: Window) -> None:
        self.window, self.px = window, window.theme.px
        self.frame = ttk.Frame(parent)
        self.source: SourceBytes | None = None
        self.at = 0
        self._top = 0  # the first line on screen
        self._usable = True
        self._job: Job | None = None
        self._ending: list[Job] = []  # They were told to stop.
        self._record: int | None = None
        self._value = ""
        self._places: list[Place] = []
        self._says: int | None = None  # which number the record gives itself
        self._moved = self._went_to_value = False
        self._build_controls()
        self._build_bytes()
        self.close("")

    def _build_controls(self) -> None:
        row = Row(self.frame, self.window.theme)
        row.frame.pack(fill="x")
        self.wanted = tk.StringVar(row.frame)
        self.field = ttk.Entry(row.frame, textvariable=self.wanted, width=12)
        self.field.bind("<Return>", lambda _: self.go())
        self.window.speech.name(self.field, "Position in the file, hexadecimal")
        self.go_button = ttk.Button(row.frame, text="Go", command=self.go)
        row.add(ttk.Label(row.frame, text="Position (hex)"), self.field, self.go_button)
        self.to_record = ttk.Button(
            row.frame, text="Start of the record", command=self.go_to_record
        )
        self.to_value = ttk.Button(
            row.frame, text="Go to this value", command=self.go_to_value
        )
        self.other_name = ttk.Button(
            row.frame, text="Show the other name", command=self.go_to_other
        )
        for button in (self.to_record, self.to_value, self.other_name):
            row.add(button)

    def _build_bytes(self) -> None:
        frame = ttk.Frame(self.frame)
        frame.pack(fill="x", pady=(self.px(6), 0))
        self.text = self.window.theme.text(
            frame, same_width=True, height=_LINES, width=78, wrap="none", state="disabled",
            takefocus=True, cursor="arrow",
        )
        self.scroll_bar = ttk.Scrollbar(frame, command=self._scroll)
        self.scroll_bar.pack(side="right", fill="y")
        self.across = ttk.Scrollbar(frame, orient="horizontal", command=self.text.xview)
        self.text.configure(xscrollcommand=self._across)
        self.text.pack(side="top", fill="both", expand=True)
        self.window.speech.name(self.text, "Bytes of the file", self.spoken)
        self._bind_keys()
        self.meaning = wrapped(self.frame)
        self.meaning.pack(fill="x", pady=(self.px(6), 0))
        self.message = wrapped(self.frame, "", "Quiet.TLabel")
        self.message.pack(fill="x", pady=(self.px(2), 0))
        after_theme(self.frame, self.window.theme, self._show)

    def _bind_keys(self) -> None:
        def bind(key: str, place: Callable[[], int]) -> None:
            self.text.bind(f"<{key}>", lambda _: self._move(place()))

        for key, step in (
            ("Left", -1), ("Right", 1), ("Up", -WIDTH), ("Down", WIDTH),
            ("Prior", -WIDTH * _LINES), ("Next", WIDTH * _LINES),
        ):
            bind(key, lambda step=step: self.at + step)
        bind("Home", lambda: self.at // WIDTH * WIDTH)
        bind("End", lambda: self.at // WIDTH * WIDTH + WIDTH - 1)
        bind("Control-Home", lambda: 0)
        bind("Control-End", lambda: self.source.size if self.source else 0)
        for key in ("Left", "Right", "Up", "Down", "Prior", "Next", "Home", "End"):
            # Otherwise a screen reader would be told about the text cursor.
            self.text.bind(f"<KeyRelease-{key}>", lambda _: self._say())
        for key, way in (
            ("<Tab>", self.text.tk_focusNext), ("<Shift-Tab>", self.text.tk_focusPrev)
        ):
            self.text.bind(key, lambda _, way=way: (way().focus_set(), "break")[1])
        self.text.bind("<Button-1>", self._clicked)
        self.text.bind("<B1-Motion>", lambda _: "break")
        for clicks in ("Double", "Triple"):
            self.text.bind(f"<{clicks}-Button-1>", lambda _: "break")
        self.text.bind(
            "<MouseWheel>",
            lambda event: self._scroll("scroll", "-3" if event.delta > 0 else "3", "units"),
        )
        self.text.bind("<<Copy>>", lambda _: self._copy())

    # -- which file -------------------------------------------------------------------------

    def open(self, source: SourceBytes, record: int | None, value_name: str) -> None:
        """Shows a file, after its hash was compared. This can take a while for a large one."""
        self._record, self._value = record, value_name
        if self.source and (source.path, source.sha256) == (
            self.source.path, self.source.sha256
        ):
            self._opened()
            return
        self.close("The hash of the file is compared with the one of the analysis…")
        self.source = source
        self._job = Job(source.verify)
        self.frame.after(_POLL, self._poll, self._job)

    def close(self, reason: str) -> None:
        """Shows no bytes, and says why."""
        if self.source:
            self.source.stop()
        job, self._job, self.source = self._job, None, None
        self._ending = [one for one in (*self._ending, job) if one and not one.ended]
        self._places = []
        self._says = None
        self._moved = self._went_to_value = False
        self.at = self._top = 0
        self.wanted.set("")
        self._tell(reason)
        self._show()

    def still_reading(self) -> list[Job]:
        """What was told to stop and still has a file open. It can't be deleted before."""
        return [job for job in self._ending if not job.ended]

    def switch(self, usable: bool) -> None:
        """While the program works, nothing can be changed."""
        self._usable = usable
        self._switch()

    def shown(self) -> dict[str, Any] | None:
        """What to save with a check: the 8 bytes, and how the examiner got there."""
        data = self._eight()
        if self.source is None or not data:
            return None
        return {
            "file": str(self.source.path), "position": self.at, "position_hex": f"{self.at:X}",
            "bytes": data.hex(" ").upper(), "read_as_time": as_time(as_number(data)) or None,
            "moved": self._moved,
            "went_to_value": self._went_to_value,
        }

    def _poll(self, job: Job) -> None:
        if job is not self._job or not self.frame.winfo_exists():
            return
        if not job.ended:
            self.frame.after(_POLL, self._poll, job)
            return
        self._job = None
        if job.error is not None:
            self.close(_reason(job.error))
            self.window.speech.announce(_reason(job.error))
            return
        self._opened()

    def _opened(self) -> None:
        if self._job:
            return
        self._places = []
        self._says = None
        self.move((self._record or 0) * RECORD_SIZE)
        self._moved = self._went_to_value = False

    # -- where in the file ------------------------------------------------------------------

    def move(self, position: int) -> None:
        """Shows this position. Outside of the file, the nearest one in it."""
        if self.source is None or self._job:
            return
        self.at = max(0, min(position, self.source.size - 1))
        line = self.at // WIDTH
        if line < self._top:
            self._top = line
        elif line >= self._top + _LINES:
            self._top = line - _LINES + 1
        self._moved = True
        self._tell(_CAUTION)
        self._show()
        row, column = divmod(self.at - self._top * WIDTH, WIDTH)
        column = _HEX + column * 3 + (column > 7)
        self.text.see(f"{row + 1}.{column + 2}")
        self.text.see(f"{row + 1}.{column}")

    def go(self) -> None:
        """To the position that was entered."""
        if self.source is None or self._job:
            return
        entered = self.wanted.get().strip().lower().removeprefix("0x").replace(" ", "")
        try:
            position = int(entered, 16)
        except ValueError:
            position = -1
        if not 0 <= position < self.source.size:
            self._tell(f"Enter a position from 0 to {self.source.size - 1:X} (hexadecimal).", True)
            return
        self._jump(position)

    def go_to_record(self) -> None:
        """To the start of the record that the finding is about."""
        if self._record is not None:
            self._jump(self._record * RECORD_SIZE)

    def go_to_value(self) -> None:
        """To the value, where the structure of the record has it."""
        if self.source is None or self._record is None or self._job:
            return
        start = self._record * RECORD_SIZE
        record = self._read(start, RECORD_SIZE)
        if self.source is None:  # The file changed, or can't be read any more.
            return
        try:
            self._places = find_value(record, start, self._value)
            self._says = own_number(record)
        except SessionError as error:
            self._tell(_reason(error), True)
            return
        self._jump(self._places[0].position)
        self._went_to_value = True

    def go_to_other(self) -> None:
        """To the same value of the next name."""
        now = next((n for n, one in enumerate(self._places) if one.position == self.at), -1)
        self._jump(self._places[(now + 1) % len(self._places)].position)

    def _jump(self, position: int) -> None:
        self._top = max(0, position // WIDTH - 2)
        self.move(position)
        self.text.focus_set()

    def _move(self, position: int) -> str:
        self.move(position)
        return "break"

    def _clicked(self, event: tk.Event) -> str:
        self.text.focus_set()
        line, column = map(int, self.text.index(f"@{event.x},{event.y}").split("."))
        if column >= _TEXT:
            byte = column - _TEXT
        else:
            column = max(0, column - _HEX)
            byte = (column - (column > 23)) // 3
        self.move((self._top + line - 1) * WIDTH + min(byte, WIDTH - 1))
        self._say()
        return "break"

    def _across(self, first: str, last: str) -> None:
        """With large text in a narrow window, the lines can be wider than the field."""
        self.across.set(first, last)
        needed = float(first) > 0 or float(last) < 1
        if needed and not self.across.winfo_manager():
            self.across.pack(side="bottom", fill="x", before=self.text)
        elif not needed and self.across.winfo_manager():
            self.across.pack_forget()

    def _scroll(self, action: str, amount: str, unit: str = "") -> str:
        if self.source:
            if action == "moveto":
                self._top = int(float(amount) * self._count())
            else:
                self._top += int(amount) * (_LINES if unit == "pages" else 1)
            self._show()
        return "break"

    # -- what is on screen ------------------------------------------------------------------

    def spoken(self) -> str:
        """What a screen reader says for the present position."""
        data = self._eight()
        if not data:
            return "no bytes shown"
        return ", ".join(filter(None, (
            f"position {self.at:X}", f"byte {data[:1].hex().upper()}",
            f"number {as_number(data)}" if len(data) == 8 else "", as_time(as_number(data)),
        )))

    def _say(self) -> str:
        self.window.speech.changed(self.text)
        return "break"

    def _copy(self) -> str:
        self.text.clipboard_clear()
        self.text.clipboard_append(self._eight().hex(" ").upper())
        return "break"

    def _count(self) -> int:
        """How many lines the file has."""
        return -(-self.source.size // WIDTH) if self.source else 0

    def _read(self, position: int, count: int) -> bytes:
        if self.source is None or self._job:
            return b""
        try:
            return self.source.read(position, count)
        except (SessionError, OSError) as error:
            self.close(_reason(error))
            self.window.speech.announce(_reason(error))
            return b""

    def _eight(self) -> bytes:
        return self._read(self.at, 8)

    def _show(self) -> None:
        self._top = max(0, min(self._top, self._count() - _LINES))
        first = self._top * WIDTH
        data = self._read(first, WIDTH * _LINES)
        self.text.configure(state="normal")
        aside = self.text.xview()[0]
        self.text.delete("1.0", "end")
        self.text.insert("1.0", "\n".join(lines(data, first)))
        colours = self.window.theme.colours
        self.text.tag_configure("eight", background=colours["hover"])
        self.text.tag_configure("first", background=colours["accent"], foreground=colours["on"])
        for byte in range(self.at, self.at + 8):
            line, column = divmod(byte - first, WIDTH)
            if 0 <= byte - first < len(data):
                column = _HEX + column * 3 + (column > 7)
                self.text.tag_add(
                    "first" if byte == self.at else "eight",
                    f"{line + 1}.{column}", f"{line + 1}.{column + 2}",
                )
        self.text.configure(state="disabled")
        self.text.xview_moveto(aside)
        whole = max(1, self._count())
        self.scroll_bar.set(self._top / whole, min(1.0, (self._top + _LINES) / whole))
        self._explain()
        self._switch()

    def _explain(self) -> None:
        data = self._eight()
        if not data:
            self.meaning.configure(text="")
            return
        number = as_number(data)
        told = [f"Position {self.at:X}. 8 bytes: {data.hex(' ').upper()}"]
        if number is None:
            told[0] = f"Position {self.at:X}. Fewer than 8 bytes are left."
        else:
            told.append(f"As a number: {number}")
            told.append(f"As a Windows time: {as_time(number) or 'not possible'}")
        place = next((one for one in self._places if one.position == self.at), None)
        if place and place.kind:
            told.append(
                f"This is the time of the {place.kind}" + (
                    "." if len(self._places) == 1 else
                    f", one of {len(self._places)} names in this record. The analysis uses the "
                    f"{self._places[0].kind}."
                )
            )
        if place and self._record and self._says == 0:
            told.append("The record leaves the field for its own number empty.")
        elif place and self._says not in (None, self._record):
            told.append(
                f"This is record {self._record:,} by its place in the file, as the analysis "
                f"counts. The record itself says that it is number {self._says:,}."
            )
        if self._in_record() and touches_sector_end(self.at):
            told.append(
                "These bytes touch the end of a sector. There, NTFS stores other bytes, and the "
                "real ones are at the start of the record."
            )
        self.meaning.configure(text="\n".join(told))

    def _in_record(self) -> bool:
        return self._record is not None and self.at // RECORD_SIZE == self._record

    def _tell(self, text: str, problem: bool = False) -> None:
        self.message.configure(text=text, style="Problem.TLabel" if problem else "Quiet.TLabel")
        if problem:
            self.window.speech.announce(text)

    def _switch(self) -> None:
        ready = self._usable and self.source is not None and self._job is None
        record = ready and self._record is not None
        for control, usable in (
            (self.field, ready), (self.go_button, ready), (self.to_record, record),
            (self.to_value, record and self._value.startswith(("$", "Older $"))),
            (self.other_name, len(self._places) > 1 and ready),
        ):
            control.state(["!disabled" if usable else "disabled"])


def _reason(error: BaseException) -> str:
    if isinstance(error, OSError):
        return f"The file can't be read: {error.strerror or error}. No bytes are shown."
    return str(error) if isinstance(error, SessionError) else f"{type(error).__name__}: {error}"
