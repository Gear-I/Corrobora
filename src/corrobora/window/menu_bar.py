"""Dark colours for the menu bar of Windows.

Tk uses Windows' own menu bar, so the Alt key and screen readers work as in every
other program. But Windows paints that bar light, also in a dark window, and Tk has
no setting for it. Windows asks the window to paint the bar with two messages that
Microsoft names but does not document (WM_UAHDRAWMENU, WM_UAHDRAWMENUITEM). They are
answered here while the window is dark. If a version of Windows does not send them,
the bar stays light and works as before.

The menus that open from the bar are painted by Tk in the colours they were given.
Only their edge is painted here. Tk draws disabled entries with a light shadow, which is
hard to read on a dark menu and cannot be switched off, so such entries are better avoided.

The function that Windows calls must never call Tk: Tk may be in the middle of
something else at that moment.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from typing import NamedTuple

_WM_NCDESTROY, _WM_NCPAINT, _WM_NCACTIVATE = 0x0082, 0x0085, 0x0086
_WM_UAHDRAWMENU, _WM_UAHDRAWMENUITEM = 0x0091, 0x0092
_WM_INITMENUPOPUP, _WM_ENTERIDLE, _MSGF_MENU = 0x0117, 0x0121, 2
_ODS_SELECTED, _ODS_GRAYED, _ODS_DISABLED = 0x0001, 0x0002, 0x0004
_ODS_HOTLIGHT, _ODS_INACTIVE, _ODS_NOACCEL = 0x0040, 0x0080, 0x0100
_DT_CENTERED_LINE, _DT_HIDEPREFIX = 0x0025, 0x00100000
_MF_BYPOSITION = 0x0400
_OBJID_MENU = -3
_MIM_BACKGROUND = 0x0002
_REDRAW_FRAME = 0x0401  # RDW_INVALIDATE | RDW_FRAME
_REDRAW_MENU = 0x0105  # RDW_INVALIDATE | RDW_ERASE | RDW_UPDATENOW
_SUBCLASS_ID = 1


class MenuColours(NamedTuple):
    """The colours of the menu bar as ``#RRGGBB``."""

    back: str
    text: str
    quiet: str  # disabled entries, and all entries while another window is active
    chosen: str  # background of the entry under the mouse or chosen with the keyboard
    line: str  # between the menu bar and the window


class _DrawItem(ctypes.Structure):
    """DRAWITEMSTRUCT"""

    _fields_ = [
        ("kind", wintypes.UINT), ("control", wintypes.UINT), ("item", wintypes.UINT),
        ("action", wintypes.UINT), ("state", wintypes.UINT), ("window", wintypes.HWND),
        ("dc", wintypes.HDC), ("box", wintypes.RECT), ("data", ctypes.c_size_t),
    ]


class _Menu(ctypes.Structure):
    """What WM_UAHDRAWMENU points to."""

    _fields_ = [("menu", wintypes.HMENU), ("dc", wintypes.HDC), ("flags", wintypes.DWORD)]


class _MenuItem(ctypes.Structure):
    """The start of what WM_UAHDRAWMENUITEM points to. Sizes follow that are not needed."""

    _fields_ = [("draw", _DrawItem), ("menu", _Menu), ("position", ctypes.c_int)]


class _BarInfo(ctypes.Structure):
    """MENUBARINFO"""

    _fields_ = [
        ("size", wintypes.DWORD), ("box", wintypes.RECT), ("menu", wintypes.HMENU),
        ("window", wintypes.HWND), ("focus", wintypes.DWORD),
    ]


class _MenuInfo(ctypes.Structure):
    """MENUINFO"""

    _fields_ = [
        ("size", wintypes.DWORD), ("mask", wintypes.DWORD), ("style", wintypes.DWORD),
        ("height", wintypes.UINT), ("back", wintypes.HBRUSH), ("help", wintypes.DWORD),
        ("data", ctypes.c_size_t),
    ]


def colour_number(colour: str) -> int:
    """``#RRGGBB`` as the number Windows uses, which has blue first."""
    return int(colour[5:7] + colour[3:5] + colour[1:3], 16)


Box = tuple[int, int, int, int]  # left, top, right, bottom


def edges(size: tuple[int, int], inside: Box) -> list[Box]:
    """The four strips of a window around the part that belongs to its content."""
    (wide, high), (left, top, right, bottom) = size, inside
    return [
        (0, 0, wide, top), (0, bottom, wide, high),
        (0, top, left, bottom), (right, top, wide, bottom),
    ]


class _Painter:  # pylint: disable=too-few-public-methods,too-many-instance-attributes
    """Paints the menu bars of this program's dark windows."""

    def __init__(self) -> None:
        # Own copies of the libraries, so that no other module's settings are changed.
        self.user32 = ctypes.WinDLL("user32")
        self.gdi32 = ctypes.WinDLL("gdi32")
        self.comctl32 = ctypes.WinDLL("comctl32")
        self.colours: dict[int, MenuColours | None] = {}
        self.brushes: dict[str, int] = {}  # of open menus, which Windows goes on using
        self.opened = False
        self.from_title = False  # the menu that is open belongs to the title bar
        self._declare()

    def _declare(self) -> None:
        """Handles have 64 bits, so every function needs its types."""
        hwnd, hdc, rect = wintypes.HWND, wintypes.HDC, ctypes.POINTER(wintypes.RECT)
        number, pointer = ctypes.c_size_t, ctypes.c_ssize_t
        kind = ctypes.WINFUNCTYPE(
            pointer, hwnd, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM, number, number
        )
        # Kept as long as the program runs, because Windows holds on to it.
        self.callback = kind(self._message)
        user32, gdi32, comctl32 = self.user32, self.gdi32, self.comctl32
        for function, result, arguments in (
            (comctl32.SetWindowSubclass, wintypes.BOOL, [hwnd, kind, number, number]),
            (comctl32.RemoveWindowSubclass, wintypes.BOOL, [hwnd, kind, number]),
            (comctl32.DefSubclassProc, pointer,
             [hwnd, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]),
            (user32.GetMenuBarInfo, wintypes.BOOL,
             [hwnd, wintypes.LONG, wintypes.LONG, ctypes.POINTER(_BarInfo)]),
            (user32.GetWindowRect, wintypes.BOOL, [hwnd, rect]),
            (user32.GetClientRect, wintypes.BOOL, [hwnd, rect]),
            (user32.MapWindowPoints, ctypes.c_int, [hwnd, hwnd, rect, wintypes.UINT]),
            (user32.GetWindowDC, hdc, [hwnd]),
            (user32.ReleaseDC, ctypes.c_int, [hwnd, hdc]),
            (user32.FillRect, ctypes.c_int, [hdc, rect, wintypes.HBRUSH]),
            (user32.DrawTextW, ctypes.c_int,
             [hdc, wintypes.LPCWSTR, ctypes.c_int, rect, wintypes.UINT]),
            (user32.GetMenuStringW, ctypes.c_int,
             [wintypes.HMENU, wintypes.UINT, wintypes.LPWSTR, ctypes.c_int, wintypes.UINT]),
            (user32.RedrawWindow, wintypes.BOOL,
             [hwnd, rect, wintypes.HRGN, wintypes.UINT]),
            (user32.SetMenuInfo, wintypes.BOOL,
             [wintypes.HMENU, ctypes.POINTER(_MenuInfo)]),
            (gdi32.CreateSolidBrush, wintypes.HBRUSH, [wintypes.COLORREF]),
            (gdi32.DeleteObject, wintypes.BOOL, [wintypes.HGDIOBJ]),
            (gdi32.SetTextColor, wintypes.COLORREF, [hdc, wintypes.COLORREF]),
            (gdi32.SetBkMode, ctypes.c_int, [hdc, ctypes.c_int]),
        ):
            function.restype, function.argtypes = result, arguments

    def use(self, window: int, colours: MenuColours | None) -> None:
        """Sets the colours of one window. ``None`` gives the bar back to Windows."""
        if window not in self.colours:
            if not self.comctl32.SetWindowSubclass(window, self.callback, _SUBCLASS_ID, 0):
                return
        elif self.colours[window] == colours:
            return
        self.colours[window] = colours
        self.user32.RedrawWindow(window, None, None, _REDRAW_FRAME)

    def _message(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self, window: int, message: int, first: int, second: int, _name: int, _data: int
    ) -> int:
        """Windows calls this for every message to the window."""
        colours = self.colours.get(window)
        if message == _WM_NCDESTROY:
            self.colours.pop(window, None)
            self.comctl32.RemoveWindowSubclass(window, self.callback, _SUBCLASS_ID)
        elif colours and message == _WM_UAHDRAWMENU and second:
            if self._paint_bar(window, _Menu.from_address(second).dc, colours):
                return 1
        elif colours and message == _WM_UAHDRAWMENUITEM and second:
            self._paint_item(_MenuItem.from_address(second), colours)
            return 1
        result = self.comctl32.DefSubclassProc(window, message, first, second)
        if message == _WM_INITMENUPOPUP:
            self.from_title = bool(second >> 16)
            if not self.from_title:
                self._prepare_menu(first, colours)
                self.opened = True
        elif message == _WM_ENTERIDLE and first == _MSGF_MENU and not self.from_title:
            if self.opened:
                # Windows 11 was seen to draw only the chosen entry of a menu that Tk draws,
                # and to leave the others empty. So each menu is drawn once more.
                self.opened = False
                self.user32.RedrawWindow(second, None, None, _REDRAW_MENU)
            if colours:
                self._paint_edge(second, colours)
        if colours and message in (_WM_NCPAINT, _WM_NCACTIVATE):
            self._paint_line(window, colours)
        return result

    def _prepare_menu(self, menu: int, colours: MenuColours | None) -> None:
        """The edge of an opened menu, which Tk does not paint."""
        info = _MenuInfo(ctypes.sizeof(_MenuInfo), _MIM_BACKGROUND)
        if colours:
            if colours.back not in self.brushes:
                number = colour_number(colours.back)
                self.brushes[colours.back] = self.gdi32.CreateSolidBrush(number)
            info.back = self.brushes[colours.back]
        self.user32.SetMenuInfo(menu, ctypes.byref(info))

    def _fill(self, dc: int, box: wintypes.RECT, colour: str) -> None:
        brush = self.gdi32.CreateSolidBrush(colour_number(colour))
        self.user32.FillRect(dc, ctypes.byref(box), brush)
        self.gdi32.DeleteObject(brush)

    def _bar(self, window: int) -> wintypes.RECT | None:
        """The place of the menu bar inside the window, or None without a menu bar."""
        info, frame = _BarInfo(ctypes.sizeof(_BarInfo)), wintypes.RECT()
        if not self.user32.GetMenuBarInfo(window, _OBJID_MENU, 0, ctypes.byref(info)):
            return None
        if info.box.bottom <= info.box.top or not self.user32.GetWindowRect(
            window, ctypes.byref(frame)
        ):
            return None
        box = info.box
        return wintypes.RECT(box.left - frame.left, box.top - frame.top,
                             box.right - frame.left, box.bottom - frame.top)

    def _paint_bar(self, window: int, dc: int, colours: MenuColours) -> bool:
        box = self._bar(window)
        if box is None:
            return False
        # Where Windows enlarges a program, the place is rounded and a light row stays.
        box.top -= 1
        self._fill(dc, box, colours.back)
        return True

    def _paint_line(self, window: int, colours: MenuColours) -> None:
        """Windows draws a light line below the bar after the rest of the frame."""
        box = self._bar(window)
        dc = self.user32.GetWindowDC(window) if box else None
        if dc:
            box.top, box.bottom = box.bottom, box.bottom + 1
            self._fill(dc, box, colours.line)
            self.user32.ReleaseDC(window, dc)

    def _paint_edge(self, menu_window: int, colours: MenuColours) -> None:
        """Windows leaves a light edge around an opened menu."""
        frame, inside = wintypes.RECT(), wintypes.RECT()
        if not (self.user32.GetWindowRect(menu_window, ctypes.byref(frame))
                and self.user32.GetClientRect(menu_window, ctypes.byref(inside))):
            return
        self.user32.MapWindowPoints(menu_window, None, ctypes.byref(inside), 2)
        dc = self.user32.GetWindowDC(menu_window)
        if not dc:
            return
        for box in edges(
            (frame.right - frame.left, frame.bottom - frame.top),
            (inside.left - frame.left, inside.top - frame.top,
             inside.right - frame.left, inside.bottom - frame.top),
        ):
            self._fill(dc, wintypes.RECT(*box), colours.line)
        self.user32.ReleaseDC(menu_window, dc)

    def _paint_item(self, entry: _MenuItem, colours: MenuColours) -> None:
        state, dc, box = entry.draw.state, entry.menu.dc, entry.draw.box
        text = ctypes.create_unicode_buffer(256)
        self.user32.GetMenuStringW(entry.menu.menu, entry.position, text, 256, _MF_BYPOSITION)
        chosen = state & (_ODS_HOTLIGHT | _ODS_SELECTED)
        quiet = state & (_ODS_GRAYED | _ODS_DISABLED | _ODS_INACTIVE)
        self._fill(dc, box, colours.chosen if chosen else colours.back)
        self.gdi32.SetBkMode(dc, 1)  # only the letters
        self.gdi32.SetTextColor(dc, colour_number(colours.quiet if quiet else colours.text))
        # Windows shows the underlined letters only after Alt was pressed.
        how = _DT_CENTERED_LINE | (_DT_HIDEPREFIX if state & _ODS_NOACCEL else 0)
        self.user32.DrawTextW(dc, text, -1, ctypes.byref(box), how)


_PAINTERS: list[_Painter] = []


def paint_menu_bar(window: int, colours: MenuColours | None) -> None:
    """Paints the menu bar of a window, which is given by its handle (``wm_frame`` in Tk).

    ``None`` leaves the bar to Windows. On other systems nothing is done.
    """
    if sys.platform != "win32":
        return
    if not _PAINTERS:
        _PAINTERS.append(_Painter())
    _PAINTERS[0].use(window, colours)
