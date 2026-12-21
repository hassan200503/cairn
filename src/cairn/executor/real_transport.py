"""The real fastboot write transport.

ADR-032: this module is the only place where a real fastboot binary is wired to
write verbs, and it exists only behind the executor's full gate stack — plan
hash, structural executability, a TRUE pre-approval safety verdict, a verified
approval token, per-image hash re-verification, and the write-ahead journal.
It accepts only a *real* prepared fastboot; a simulated one is refused (the
simulator has its own transport). The per-step argv is built by the same
executor helper the simulator transcripts were recorded against, so a journal
from a real run is replayable by the simulator.
"""

from __future__ import annotations

from pathlib import Path

from cairn.adapters.prepare import PreparedFastboot
from cairn.executor.executor import ExecutorRefused, _build_step_argv
from cairn.plan.planner import PlanStep
from cairn.tools.runner import ToolResult, ToolRunner

_GETVAR_BAD_CHARS: tuple[str, ...] = (" ", ";", "&", "|", "$", "`", "\n")


class RealFastbootTransport:
    """Issue plan steps to a real fastboot binary through the executor seam."""

    simulated = False

    def __init__(
        self,
        *,
        fastboot: Path,
        serial: str | None = None,
        runner: ToolRunner | None = None,
    ) -> None:
        self._fastboot = fastboot
        self._serial = serial
        self._runner = runner if runner is not None else ToolRunner()

    @classmethod
    def from_prepared(cls, prepared: PreparedFastboot) -> RealFastbootTransport:
        if prepared.simulated or prepared.prefix is None:
            raise ExecutorRefused(
                "the real transport requires a resolved real fastboot binary; "
                "a simulated invocation belongs to the transcript simulator transport"
            )
        return cls(fastboot=Path(prepared.prefix[-1]))

    def _argv(self, args: tuple[str, ...]) -> tuple[str, ...]:
        argv: tuple[str, ...] = (str(self._fastboot),)
        if self._serial is not None:
            argv += ("-s", self._serial)
        return argv + args

    def run_write(
        self,
        step: PlanStep,
        *,
        image_path: Path | None,
        timeout_s: float,
    ) -> ToolResult:
        argv = self._argv(_build_step_argv(step, image_path))
        return self._runner.run(argv, timeout_s=timeout_s)

    def read_var(self, name: str, *, timeout_s: float) -> ToolResult:
        if any(ch in name for ch in _GETVAR_BAD_CHARS):
            raise ExecutorRefused(f"invalid getvar name {name!r}")
        return self._runner.run(self._argv(("getvar", name)), timeout_s=timeout_s)
