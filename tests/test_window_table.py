"""The table of the new window, with the findings of a public ``$MFT``.

It is ``Windows/NTFSArtifacts/MFT/Unknown/xw/$MFT`` of
https://github.com/AndrewRathbun/DFIRArtifactMuseum, saved as ``Unknown_xw_MFT`` in the folder
that the environment variable ``CORROBORA_TEST_IMAGES`` names. Its SHA-256 is checked.
"""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

import pytest

from corrobora.rules.selection import Selection
from corrobora.window.session import Session
from corrobora.window.text import visible

pytest.importorskip("tkinter")
table_module = pytest.importorskip("corrobora.window.table")
theme_module = pytest.importorskip("corrobora.window.theme")

Column = table_module.Column
_SHA256 = "2811d925d87be7e90cdc7943432a32b8c22f141c4eeb13ca708e0a67f12cfe08"
_COLUMNS = (Column("Severity", 90), Column("Weight", 70), Column("Description", 300))
# Characters that turn text around, break lines or are invisible.
_MISLEADING = "\u200b\u2060\ufeff\u00ad\u202e\u2066\u200f\n\r\t\x00\x1b\u2028\ud800"
# Characters with a meaning in Tcl, the language inside Tk.
_TCL = ('a b', '{', '}', '\\', '"', '[exit]', '$x', '#1', '', '0012', '1e3', '{a} b', 'c:\\new\\{x')


@pytest.fixture(name="findings", scope="module")
def _findings(tmp_path_factory):
    source = Path(os.environ.get("CORROBORA_TEST_IMAGES") or "", "Unknown_xw_MFT")
    if not os.environ.get("CORROBORA_TEST_IMAGES") or not source.is_file():
        pytest.skip("needs Unknown_xw_MFT in the folder CORROBORA_TEST_IMAGES")
    case = tmp_path_factory.mktemp("case")
    shutil.copyfile(source, case / "$MFT")
    assert hashlib.sha256((case / "$MFT").read_bytes()).hexdigest() == _SHA256
    session = Session()
    session.load(case)
    found = session.analyze(Selection()).findings
    session.close()
    assert len(found) == 32
    return [(f.severity.value, f.score, f.description) for f in found]


@pytest.fixture(name="table")
def _table(root):
    theme = theme_module.Theme(root, "light")
    table = table_module.Table(
        root, theme, _COLUMNS, mark=lambda row: "check" if row[0] == "medium" else ""
    )
    table.frame.pack(fill="both", expand=True)
    root.update()
    return table


def _press(table, *keys):
    table.tree.focus_force()
    for key in keys:
        table.tree.event_generate(key)
        table.tree.update()


def _on_screen(table):
    """The rows as Tk shows them."""
    tree = table.tree
    return [
        tuple(str(tree.tk.call(tree, "set", item, name)) for name in tree["columns"])
        for item in tree.get_children()
    ]


def test_every_row_is_reached_and_shown_as_it_is(table, findings):
    """From the first to the last row with the keyboard."""
    chosen = []
    table.on_select = chosen.append
    table.set_rows(findings)
    assert table.chosen is None and table.spoken() == "32 rows, none chosen"

    for number in range(32):
        _press(table, "<Down>")
        place = table.tree.index(table.tree.selection()[0])
        assert _on_screen(table)[place] == tuple(visible(value) for value in findings[number])
        assert table.spoken().endswith(f"row {number + 1} of 32")
    _press(table, "<Down>")

    assert chosen == [*findings, findings[-1]]
    assert all(given is row for given, row in zip(chosen, findings))


def test_only_rows_on_screen_exist_in_tk(table, findings):
    """A large image has more than 80,000 findings."""
    table.set_rows(findings)
    room = table.visible_rows()
    assert 1 <= room < 32 and len(table.tree.get_children()) == room

    _press(table, "<End>")
    assert table.chosen is findings[-1] and len(table.tree.get_children()) == room
    _press(table, "<Prior>")
    assert table.chosen is findings[31 - room]
    _press(table, "<Home>")
    assert table.chosen is findings[0]
    table.set_rows(findings[:2])
    assert len(table.tree.get_children()) == min(2, room)
    table.set_rows([])
    _press(table, "<Down>", "<End>", "<Control-c>")
    assert table.chosen is None and not table.tree.get_children()


def test_sorting_keeps_the_chosen_finding(table, findings):
    """Upwards, downwards, and back to the order of the report."""
    table.set_rows(findings)
    table.select(5)
    weights = [row[1] for row in findings]

    for expected in (sorted(weights), sorted(weights, reverse=True), weights):
        table.sort(1)
        assert table.chosen is findings[5]
        table.select(0)
        seen = [table.chosen[1]]
        for position in range(1, 32):
            table.select(position)
            seen.append(table.chosen[1])
        assert seen == expected
        table.select(seen.index(findings[5][1]))
        while table.chosen is not findings[5]:
            _press(table, "<Down>")
    assert table.sorted_by is None


def test_missing_values_come_last_in_both_directions(table):
    """A missing time is not the oldest one."""
    table.set_rows([("", None, ""), ("", 10, ""), ("", 9, ""), ("", None, "")])
    seen = []
    for _ in range(2):
        table.sort(1)
        for position in range(4):
            table.select(position)
            seen.append(table.chosen[1])
    assert seen == [9, 10, None, None, 10, 9, None, None]


def test_copy_gives_the_original_values(table, findings):
    """Not what Tk made of them, and not the text with signs written out."""
    table.set_rows(findings)
    table.select(3)
    _press(table, "<Control-c>")
    assert table.tree.clipboard_get() == "\t".join(str(value) for value in findings[3])


def test_copy_writes_out_what_tk_would_change(table):
    """Hidden characters are copied as they are, halves of characters as their number."""
    table.set_rows([("a\u200b\u202eb", 7, "x\ud800y\U0001f600")])
    table.select(0)
    table.copy()
    assert table.tree.clipboard_get() == "a\u200b\u202eb\t7\tx<U+D800>y\U0001f600"


def test_text_that_looks_written_out_is_told_apart(table):
    """A name can contain the eight signs ``<U+202E>`` themselves."""
    real, literal = "a\u202eb", "a<U+202E>b"
    assert (visible(real), visible(literal)) == ("a<U+202E>b", "a<U+003C>U+202E>b")
    assert visible("<U+>") == "<U+>"

    table.set_rows([(literal, 1, literal + "\ud800")])
    table.select(0)
    table.copy()
    assert table.tree.clipboard_get() == f"{literal}\t1\ta<U+003C>U+202E>b<U+D800>"


def test_short_rows_can_be_sorted(table):
    """Cells that a row does not have are missing values."""
    table.set_rows([("a",), ("b", 2, "x")])
    table.sort(2)
    table.select(0)
    assert table.chosen == ("b", 2, "x")


@pytest.mark.parametrize("value", _TCL)
def test_characters_with_a_meaning_in_tcl_are_only_text(table, value):
    """File names can have any of them."""
    table.set_rows([(value, value, value)])
    assert _on_screen(table) == [(value, value, value)]
    table.select(0)
    assert table.chosen == (value, value, value)


@pytest.mark.parametrize("character", _MISLEADING)
def test_misleading_characters_are_written_out(table, character):
    """So that a name cannot look like another one."""
    shown = f"a<U+{ord(character):04X}>b"
    assert visible(f"a{character}b") == shown
    table.set_rows([(f"a{character}b", 1, "")])
    table.select(0)
    assert _on_screen(table)[0][0] == shown and f"Severity {shown}" in table.spoken()
    assert table.chosen[0] == f"a{character}b"


def test_mouse_wheel_and_scroll_bar_leave_the_choice(table, findings):
    """Scrolling is only looking."""
    table.set_rows(findings)
    table.select(0)
    first = _on_screen(table)
    table.tree.event_generate("<MouseWheel>", delta=-120)
    table.tree.update()
    assert _on_screen(table) != first and table.chosen is findings[0]
    assert not table.tree.selection()
    table.tree.event_generate("<MouseWheel>", delta=120)
    table.tree.update()
    assert _on_screen(table) == first and table.tree.selection() == ("r0",)


def test_click_chooses_the_row_under_the_mouse(table, findings):
    """Also after scrolling."""
    table.set_rows(findings)
    table.select(31)
    left, top, _, high = table.tree.bbox("r0")
    for event in ("<Button-1>", "<ButtonRelease-1>"):
        table.tree.event_generate(event, x=left + 5, y=top + high // 2)
    table.tree.update()
    assert table.chosen is findings[32 - table.visible_rows()]


def test_table_follows_text_size_and_colours(table, findings):
    """Wider columns, fewer rows, and the colour of each kind of row."""
    table.set_rows(findings)
    room, width = table.visible_rows(), table.tree.column("c0", "width")
    table.select(room - 1)
    table.theme.set_text_size(200)
    table.tree.update()
    assert table.tree.selection() and table.chosen is findings[room - 1]
    assert table.visible_rows() < room and table.tree.column("c0", "width") == 2 * width
    assert len(table.tree.get_children()) == table.visible_rows()

    table.theme.apply("dark")
    assert str(table.tree.tag_configure("check", "foreground")) == theme_module.DARK["check"]
    table.theme.set_text_size(100)
    assert table.tree.column("c0", "width") == width

    table.frame.destroy()
    table.theme.apply("light")  # A table that is gone must not stop the others.


def test_rows_can_be_added(root):
    """As in a log: the chosen row stays, and the end stays in sight if it was."""
    shown = table_module.Table(root, theme_module.Theme(root, "light"), [Column("Line", 100)])
    shown.frame.pack(fill="both", expand=True)
    root.update()
    shown.grow([(number,) for number in range(50)])
    shown.to_end()
    shown.grow([(50,)])
    values = [shown.tree.item(item, "values")[0] for item in shown.tree.get_children()]
    assert str(values[-1]) == "50"

    shown.select(10)
    shown.sort(0)
    shown.sort(0)
    shown.grow([(51,), (52,)])
    assert shown.chosen == (10,) and shown.sorted_by == (0, True)
    assert shown.spoken().endswith("row 43 of 53")

    shown.grow([(number,) for number in range(100, 200)])  # All of them come before it.
    root.update()
    [item] = shown.tree.selection()
    assert str(shown.tree.item(item, "values")[0]) == "10"
