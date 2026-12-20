"""Run slow work (loading logs, calling a model) off the UI thread."""

from __future__ import annotations

import logging
import traceback
from typing import Callable

from PyQt5.QtCore import QThread, pyqtSignal

log = logging.getLogger(__name__)


class Task(QThread):
    """Runs ``job(progress)`` in a background thread.

    ``job`` gets one argument, a ``progress(percent, message)`` function it may
    call. Its return value arrives in ``succeeded``; an exception arrives as a
    readable message in ``failed``. Signals cross back to the UI thread safely.
    """

    progress = pyqtSignal(int, str)
    succeeded = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, job: Callable, parent=None):
        super().__init__(parent)
        self._job = job

    def run(self) -> None:
        try:
            result = self._job(self.progress.emit)
        except Exception as exc:  # shown to the user instead of crashing the app
            log.debug("Background task failed:\n%s", traceback.format_exc())
            self.failed.emit(str(exc) or type(exc).__name__)
            return
        self.succeeded.emit(result)
