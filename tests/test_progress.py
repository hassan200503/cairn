"""Tests for progress reporting and cooperative cancellation context."""

from __future__ import annotations

import threading

import pytest

from cairn.core.progress import (
    OperationCancelled,
    ProgressState,
    bind_progress,
    cancel_requested,
    checkpoint,
    current_progress,
    report_progress,
)


def test_outside_context_progress_and_checkpoint_are_noops() -> None:
    assert current_progress() is None
    report_progress(50, "nothing is bound")
    checkpoint()
    assert cancel_requested() is False


def test_cancelled_error_has_stable_code() -> None:
    assert OperationCancelled.code == "OPERATION_CANCELLED"
    assert isinstance(OperationCancelled("stop"), Exception)


def test_report_bounds_progress_and_truncates_messages() -> None:
    seen: list[tuple[int, str]] = []
    state = ProgressState(reporter=lambda percent, message: seen.append((percent, message)))
    with bind_progress(state):
        assert current_progress() is state
        report_progress(150, "x" * 600)
        report_progress(-5, "below floor")
        report_progress(42, "mid")
    assert seen[0][0] == 100
    assert len(seen[0][1]) == 500
    assert seen[1] == (0, "below floor")
    assert seen[2] == (42, "mid")


def test_checkpoint_raises_only_after_cancel_flag_is_set() -> None:
    state = ProgressState()
    with bind_progress(state):
        assert not cancel_requested()
        checkpoint()
        state.cancel_event.set()
        assert cancel_requested()
        with pytest.raises(OperationCancelled, match="safe checkpoint"):
            checkpoint()


def test_bind_progress_restores_previous_context() -> None:
    outer = ProgressState()
    inner = ProgressState()
    with bind_progress(outer):
        assert current_progress() is outer
        with bind_progress(inner):
            assert current_progress() is inner
        assert current_progress() is outer
    assert current_progress() is None


def test_nested_checkpoint_uses_the_innermost_cancel_flag() -> None:
    outer = ProgressState(cancel_event=threading.Event())
    inner = ProgressState()
    with bind_progress(outer):
        outer.cancel_event.set()
        with bind_progress(inner):
            checkpoint()
            assert not cancel_requested()
        with pytest.raises(OperationCancelled):
            checkpoint()
