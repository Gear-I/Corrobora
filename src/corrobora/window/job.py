"""Work that takes long, on its own thread, so that the window stays usable."""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any


class Job:
    """Runs one function. The window asks regularly whether it has ended.

    The function must not touch the window: Tk works only on the thread that made it.
    """

    def __init__(self, work: Callable[[], Any]) -> None:
        self.result: Any = None
        self.error: BaseException | None = None
        self._work = work
        self._ended = threading.Event()
        # If the examiner does not want to wait, closing the window must end it.
        threading.Thread(target=self._run, daemon=True).start()

    @property
    def ended(self) -> bool:
        """Whether :attr:`result` or :attr:`error` is set."""
        return self._ended.is_set()

    def wait(self, seconds: float) -> None:
        """Until it has ended, but not longer than this. Only for work that ends soon."""
        self._ended.wait(seconds)

    def _run(self) -> None:
        try:
            self.result = self._work()
        except BaseException as error:  # pylint: disable=broad-exception-caught
            self.error = error  # Every failure must reach the examiner.
        finally:
            self._ended.set()
