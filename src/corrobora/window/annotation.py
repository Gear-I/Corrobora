"""Names, roles and values of controls for Windows' interface to screen readers.

Tk 8.6 draws its controls itself and tells Windows nothing about them. Microsoft's "direct
annotation" (IAccPropServices) adds these facts from outside. It is part of Windows, so no
package is needed.
"""

from __future__ import annotations

import ctypes
import uuid
from ctypes import wintypes

EVENT_FOCUS, EVENT_STATE, EVENT_VALUE = 0x8005, 0x800A, 0x800E
STATE_CHECKED, STATE_FOCUSED, STATE_FOCUSABLE = 0x10, 0x04, 0x100000
STATE_UNAVAILABLE, STATE_COLLAPSED = 0x01, 0x400
_CLIENT = -4  # OBJID_CLIENT
_CLSID_ACC_PROP_SERVICES = "b5f8350b-0548-48b1-a6ee-88bd00b4a5e7"
_IID_ACC_PROP_SERVICES = "6e26e776-04f0-495d-80e4-3330352e3169"


class Guid(ctypes.Structure):
    """GUID"""

    _fields_ = [("raw", ctypes.c_ubyte * 16)]

    @classmethod
    def of(cls, text: str) -> Guid:
        """A GUID from its usual notation."""
        return cls((ctypes.c_ubyte * 16)(*uuid.UUID(text).bytes_le))


class Variant(ctypes.Structure):
    """VARIANT with a whole number"""

    _fields_ = [
        ("kind", ctypes.c_ushort), ("unused", ctypes.c_ushort * 3),
        ("value", ctypes.c_ssize_t), ("more", ctypes.c_ssize_t),
    ]


NAME = Guid.of("608d3df8-8128-4aa7-a428-f55e49267291")
VALUE = Guid.of("123fe443-211a-4615-9527-c45a7e93717a")
ROLE = Guid.of("cb905ff2-7bd1-4c05-b3c8-e6c241364d70")
STATE = Guid.of("a8d4d5b0-0a21-42d0-a5c0-514e984f457b")


class Annotator:
    """Writes the facts of a control, which is given by its window handle.

    Raises ``OSError`` if Windows does not offer the interface or refuses a fact.
    """

    def __init__(self) -> None:
        ole32 = ctypes.WinDLL("ole32")
        ole32.CoInitialize(None)
        create = ole32.CoCreateInstance
        create.restype = ctypes.HRESULT
        create.argtypes = [
            ctypes.POINTER(Guid), ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(Guid), ctypes.POINTER(ctypes.c_void_p),
        ]
        self._services = ctypes.c_void_p()
        in_this_process = 1
        create(
            Guid.of(_CLSID_ACC_PROP_SERVICES), None, in_this_process,
            Guid.of(_IID_ACC_PROP_SERVICES), self._services,
        )
        functions = ctypes.cast(
            self._services, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))
        ).contents
        start = (
            ctypes.HRESULT, ctypes.c_void_p, wintypes.HWND, wintypes.DWORD, wintypes.DWORD, Guid
        )
        self._set_number = ctypes.WINFUNCTYPE(*start, Variant)(functions[6])  # SetHwndProp
        self._set_text = ctypes.WINFUNCTYPE(*start, wintypes.LPCWSTR)(functions[7])  # ...PropStr
        self._notify = ctypes.WinDLL("user32").NotifyWinEvent
        self._notify.restype = None
        self._notify.argtypes = [wintypes.DWORD, wintypes.HWND, wintypes.LONG, wintypes.LONG]

    def text(self, window: int, fact: Guid, text: str) -> None:
        """Sets :data:`NAME` or :data:`VALUE`."""
        self._set_text(self._services, window, _CLIENT & 0xFFFFFFFF, 0, fact, text)

    def number(self, window: int, fact: Guid, number: int) -> None:
        """Sets :data:`ROLE` or :data:`STATE`."""
        whole_number = Variant(3, (0, 0, 0), number, 0)
        self._set_number(self._services, window, _CLIENT & 0xFFFFFFFF, 0, fact, whole_number)

    def report(self, event: int, window: int) -> None:
        """Tells screen readers that something changed."""
        self._notify(event, window, _CLIENT, 0)
