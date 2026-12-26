"""Task progress and cooperative cancellation context (ADR-037).

Background jobs and the operations they run share this context variable. A
handler publishes progress through ``report_progress`` and checks
``checkpoint`` between safe operations. Cancellation is cooperative and only
ever raises at a checkpoint: a write that has started is allowed to finish its
step, because interrupting a device write mid-flight would be less safe than
letting the journaled step complete. Outside a bound context both calls are
no-ops so synchronous CLI and service callers are unaffected.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

from cairn.core.errors import CairnError


class OperationCancelled(CairnError):
    """Raised at a safe checkpoint after an operator requested cancellation."""

    code = "OPERATION_CANCELLED"


@dataclass(slots=True)
class ProgressState:
    """Callback and cancellation flag bound for the duration of one job."""

    reporter: Callable[[int, str], None] | None = None
    event_reporter: Callable[[str, dict[str, object]], None] | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)

    def report(self, percent: int, message: str) -> None:
        if self.reporter is None:
            return
        bounded = max(0, min(int(percent), 100))
        self.reporter(bounded, str(message)[:500])

    def report_event(self, kind: str, payload: dict[str, object]) -> None:
        if self.event_reporter is None:
            return
        try:
            self.event_reporter(str(kind)[:64], payload)
        except Exception:
            # Event reporting is diagnostic and must never break a safety path.
            return

    def checkpoint(self) -> None:
        if self.cancel_event.is_set():
            raise OperationCancelled("cancelled by operator at a safe checkpoint")


_current: ContextVar[ProgressState | None] = ContextVar("cairn_progress", default=None)


def current_progress() -> ProgressState | None:
    return _current.get()


def report_progress(percent: int, message: str) -> None:
    """Publish coarse progress for the current job, if any."""
    state = _current.get()
    if state is not None:
        state.report(percent, message)


def report_event(kind: str, payload: dict[str, object]) -> None:
    """Publish a structured diagnostic event for the current job, if any."""
    state = _current.get()
    if state is not None:
        state.report_event(kind, payload)


def checkpoint() -> None:
    """Abort cooperatively if cancellation was requested before this point."""
    state = _current.get()
    if state is not None:
        state.checkpoint()


def cancel_requested() -> bool:
    state = _current.get()
    return state is not None and state.cancel_event.is_set()


@contextmanager
def bind_progress(state: ProgressState | None) -> Iterator[ProgressState | None]:
    """Bind a progress state for the current execution context."""
    token = _current.set(state)
    try:
        yield state
    finally:
        _current.reset(token)
