"""A table for any number of rows, such as all findings of a large image."""

from __future__ import annotations

import tkinter as tk
from collections.abc import Callable, Sequence
from tkinter import ttk
from typing import Any, NamedTuple

from .text import copyable, visible
from .theme import CHANGED, Theme

Row = Sequence[Any]


class Column(NamedTuple):
    """One column. The width is in pixels at 96 dpi and a text size of 100 %."""

    name: str
    width: int


def sort_key(value: Any) -> tuple[bool, str, Any]:
    """Orders stored values, which must be comparable with others of their own type.

    Missing ones come last, and different types never mix.
    """
    if value is None:
        return True, "", 0
    if isinstance(value, (bool, int, float)):
        return False, "", value
    return False, type(value).__name__, value


class Table:  # pylint: disable=too-many-instance-attributes
    """Only the rows on screen exist in Tk, so 80,000 rows open as fast as 80.

    A value is never read back from Tk, which may turn ``0012`` into ``12``. What is copied
    or given to ``on_select`` is the row that was passed to :meth:`set_rows`.
    """

    def __init__(
        self, parent: tk.Misc, theme: Theme, columns: Sequence[Column], *,
        on_select: Callable[[Row], None] | None = None,
        mark: Callable[[Row], str] | None = None,
    ) -> None:
        """``mark`` names the colour of a row: ``ok``, ``check``, ``problem`` or nothing."""
        self.theme, self.columns = theme, tuple(columns)
        self.on_select, self.mark = on_select, mark
        self.rows: Sequence[Row] = ()
        self.sorted_by: tuple[int, bool] | None = None  # column, and whether the last is first
        self._order: Sequence[int] = ()
        self._top = 0
        self._position: int | None = None  # of the chosen row in the order on screen
        self.frame = ttk.Frame(parent)
        self.tree = self._build()
        self._across = theme.text_size
        # The theme changes the rows' height itself, so only this table's own parts are left.
        theme.root.bind(CHANGED, self._theme_changed, add="+")
        self._colour_rows()

    def _build(self) -> ttk.Treeview:
        names = [f"c{i}" for i in range(len(self.columns))]
        tree = ttk.Treeview(
            self.frame, columns=names, show="headings", selectmode="browse", height=4
        )
        for i, column in enumerate(self.columns):
            tree.heading(names[i], text=column.name, anchor="w", command=lambda i=i: self.sort(i))
            tree.column(
                names[i], anchor="w", stretch=i == len(names) - 1, minwidth=self.theme.px(40),
                width=self.theme.px(column.width * self.theme.text_size / 100),
            )
        self._down = ttk.Scrollbar(self.frame, orient="vertical", command=self._scroll)
        across = ttk.Scrollbar(self.frame, orient="horizontal", command=tree.xview)
        tree.configure(xscrollcommand=across.set)
        tree.grid(row=0, column=0, sticky="nsew")
        self._down.grid(row=0, column=1, sticky="ns")
        across.grid(row=1, column=0, sticky="ew")
        self.frame.rowconfigure(0, weight=1)
        self.frame.columnconfigure(0, weight=1)
        for keys, action in (
            ("<Up>", lambda: self._move(-1)),
            ("<Down>", lambda: self._move(1)),
            ("<Prior>", lambda: self._move(-self.visible_rows())),
            ("<Next>", lambda: self._move(self.visible_rows())),
            ("<Home>", lambda: self.select(0)),
            ("<End>", lambda: self.select(len(self._order) - 1)),
            ("<Control-c>", self.copy),
            ("<Button-4>", lambda: self._turn(-3)),  # the wheel on Linux
            ("<Button-5>", lambda: self._turn(3)),
        ):
            tree.bind(keys, lambda _, action=action: (action(), "break")[1])
        tree.bind("<Configure>", lambda _: self._resized())
        tree.bind("<<TreeviewSelect>>", lambda _: self._clicked())
        tree.bind("<MouseWheel>", lambda event: self._turn(-3 if event.delta > 0 else 3))
        return tree

    # -- what the window uses ---------------------------------------------------------------

    def set_rows(self, rows: Sequence[Row]) -> None:
        """Shows other rows in their own order. Nothing is chosen afterwards."""
        self.rows, self._order = rows, range(len(rows))
        self._top, self._position, self.sorted_by = 0, None, None
        self._name_columns()
        self._refresh()
        self.tree.event_generate("<<TreeviewSelect>>")

    def grow(self, rows: Sequence[Row]) -> None:
        """Adds rows. The chosen one stays where it is on screen.

        If none is chosen and the last row was on screen, it still is.
        """
        if not rows:
            return
        at_end = self._top + self.visible_rows() >= len(self._order)
        chosen = None if self._position is None else self._order[self._position]
        self.rows = [*self.rows, *rows]
        if self.sorted_by is None:
            self._order = range(len(self.rows))
        else:
            self._order = self._sorted(*self.sorted_by)
            if chosen is not None:
                before, self._position = self._position, self._order.index(chosen)
                if self._top <= before < self._top + self.visible_rows():
                    self._top += self._position - before
        if at_end and chosen is None:
            self._top = len(self._order)
        self._refresh()

    def replace_chosen(self, row: Row) -> None:
        """Shows the chosen row with other values. It stays where it is."""
        if self._position is not None:
            self.rows = list(self.rows)
            self.rows[self._order[self._position]] = row
            self._refresh()

    def to_end(self) -> None:
        """Scrolls to the last row without choosing it."""
        self._top = len(self._order)
        self._refresh()

    @property
    def chosen(self) -> Row | None:
        """The chosen row as it was passed in."""
        return None if self._position is None else self.rows[self._order[self._position]]

    def select(self, position: int) -> None:
        """Chooses a row by its place on screen and scrolls to it."""
        if not self._order:
            return
        self._position = max(0, min(position, len(self._order) - 1))
        self._scroll_to_chosen()
        self._refresh()
        self._tell()
        # Tk reports nothing if the table scrolls below a selection that stays in its place.
        self.tree.event_generate("<<TreeviewSelect>>")

    def sort(self, column: int) -> None:
        """Sorts by the stored values: first upwards, then downwards, then as passed in."""
        chosen = None if self._position is None else self._order[self._position]
        self.sorted_by = {
            (column, False): (column, True), (column, True): None,
        }.get(self.sorted_by, (column, False))
        if self.sorted_by is None:
            self._order = range(len(self.rows))
        else:
            self._order = self._sorted(*self.sorted_by)
        if chosen is not None:
            self._position = self._order.index(chosen)
            self._scroll_to_chosen()
        else:
            self._top = 0
        self._name_columns()
        self._refresh()

    def copy(self) -> None:
        """Copies the original values of the chosen row, separated by tabs.

        Only values with halves of characters are changed, see :func:`.copyable`.
        """
        if self.chosen is not None:
            self.tree.clipboard_clear()
            self.tree.clipboard_append(
                "\t".join(copyable(value) for value in self.chosen[:len(self.columns)])
            )

    def spoken(self) -> str:
        """The chosen row for a screen reader."""
        if self.chosen is None:
            return f"{len(self._order)} rows, none chosen"
        said = [
            f"{column.name} {visible(value)}"
            for column, value in zip(self.columns, self.chosen) if value not in (None, "")
        ]
        return "; ".join([*said, f"row {self._position + 1} of {len(self._order)}"])

    def visible_rows(self) -> int:
        """How many whole rows fit."""
        heading = self.theme.fonts["strong"].metrics("linespace") + self.theme.px(10)
        return max(1, (self.tree.winfo_height() - heading) // self.theme.row_height)

    # -- inside -----------------------------------------------------------------------------

    def _sorted(self, column: int, last_first: bool) -> list[int]:
        keys = [sort_key(row[column] if column < len(row) else None) for row in self.rows]
        order = sorted(range(len(keys)), key=keys.__getitem__, reverse=last_first)
        if last_first:  # Missing values stay at the end.
            order = [i for i in order if not keys[i][0]] + [i for i in order if keys[i][0]]
        return order

    def _name_columns(self) -> None:
        for i, column in enumerate(self.columns):
            sign = ""
            if self.sorted_by and self.sorted_by[0] == i:
                sign = " ▼" if self.sorted_by[1] else " ▲"
            self.tree.heading(f"c{i}", text=column.name + sign)

    def _refresh(self) -> None:
        room = self.visible_rows()
        self._top = max(0, min(self._top, len(self._order) - room))
        shown = self._order[self._top:self._top + room]
        items = self.tree.get_children()
        if len(items) > len(shown):
            self.tree.delete(*items[len(shown):])
        for place, number in enumerate(shown):
            row = self.rows[number]
            look = {
                "values": [visible(value) for value in row[:len(self.columns)]],
                "tags": (self.mark(row) if self.mark else "",),
            }
            if place < len(items):
                self.tree.item(items[place], **look)
            else:
                self.tree.insert("", "end", iid=f"r{place}", **look)
        self._show_chosen(len(shown))
        total = max(1, len(self._order))
        self._down.set(self._top / total, min(1.0, (self._top + room) / total))

    def _show_chosen(self, shown: int) -> None:
        place = -1 if self._position is None else self._position - self._top
        wanted = (f"r{place}",) if 0 <= place < shown else ()
        if self.tree.selection() != wanted:
            self.tree.selection_set(wanted)
        if wanted:
            self.tree.focus(wanted[0])

    def _scroll_to_chosen(self) -> None:
        room = self.visible_rows()
        self._top = min(max(self._top, self._position - room + 1), self._position)

    def _scroll(self, action: str, value: str, unit: str = "") -> None:
        if action == "moveto":
            self._top = int(float(value) * len(self._order))
            self._refresh()
        else:
            self._turn(int(value) * (self.visible_rows() if unit == "pages" else 1))

    def _turn(self, rows: int) -> str:
        self._top += rows
        self._refresh()
        return "break"

    def _move(self, step: int) -> None:
        self.select(0 if self._position is None else self._position + step)

    def _clicked(self) -> None:
        chosen = self.tree.selection()
        if chosen and self._top + int(chosen[0][1:]) != self._position:
            self._position = self._top + int(chosen[0][1:])
            self._tell()

    def _tell(self) -> None:
        if self.on_select:
            self.on_select(self.chosen)

    def _theme_changed(self, _event: tk.Event) -> None:
        if not self.tree.winfo_exists():
            return
        self._colour_rows()
        if self._across != self.theme.text_size:  # Widths that the user changed are kept.
            for name in self.tree["columns"]:
                width = self.tree.column(name, "width") * self.theme.text_size / self._across
                self.tree.column(name, width=round(width))
            self._across = self.theme.text_size
        self._resized()

    def _resized(self) -> None:
        """A chosen row that was on screen stays there, also if fewer rows fit."""
        if self._position is not None and self.tree.selection():
            self._scroll_to_chosen()
        self._refresh()

    def _colour_rows(self) -> None:
        for name in ("ok", "check", "problem"):
            self.tree.tag_configure(name, foreground=self.theme.colours[name])
