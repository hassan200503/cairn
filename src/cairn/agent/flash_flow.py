"""Simulation-first, self-healing flash orchestration.

The flow always runs the model-driven simulation phase first. A failed
simulation is recorded as an experience, the model receives the failure as
evidence, and the flow retries within a fixed attempt budget. A successful
simulation records a simulated success and triggers a learning update. The real
phase is attempted only after simulation succeeds and only through the caller's
gated real runner; the model never receives a real-write tool in this flow.

Model output stays advisory. Deterministic gates in the service layer decide
every real write, and every result is labelled with a verification level.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cairn.agent.learning.engine import LearningEngine, LearningReport
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.loop import AgentResult, AgentTraceEntry
from cairn.agent.mind import CairnMind

Emit = Callable[[str, dict[str, Any]], None]
Progress = Callable[[int, str], None]
CancelCheck = Callable[[], bool]

_SIMULATION_TOOLS = frozenset({"execute", "samsung_execute", "samsung_wipe"})
_REAL_WRITE_TOOLS = frozenset({"execute", "samsung_execute", "samsung_wipe"})


@dataclass(slots=True)
class SimulationOutcome:
    success: bool
    reason: str


@dataclass(slots=True)
class AttemptRecord:
    attempt: int
    success: bool
    reason: str
    steps: int
    stopped_reason: str
    final: str
    trace: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempt": self.attempt,
            "success": self.success,
            "reason": self.reason,
            "steps": self.steps,
            "stopped_reason": self.stopped_reason,
            "final": self.final,
        }


@dataclass(slots=True)
class FlashFlowResult:
    simulated_succeeded: bool
    attempts: list[AttemptRecord]
    max_attempts: int
    stopped_reason: str
    failure_reason: str | None
    learning: list[dict[str, Any]]
    real_attempted: bool
    real_succeeded: bool
    real: dict[str, Any] | None
    real_error: str | None
    final: str
    trace: list[dict[str, Any]]
    software_acquisition: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "simulated_succeeded": self.simulated_succeeded,
            "attempts": [record.to_dict() for record in self.attempts],
            "max_attempts": self.max_attempts,
            "stopped_reason": self.stopped_reason,
            "failure_reason": self.failure_reason,
            "learning": self.learning,
            "real_attempted": self.real_attempted,
            "real_succeeded": self.real_succeeded,
            "real": self.real,
            "real_error": self.real_error,
            "final": self.final,
            "trace": self.trace,
            "software_acquisition": self.software_acquisition,
        }


def simulation_outcome(
    result: AgentResult, *, required_tool: str | None = None
) -> SimulationOutcome:
    """Decide simulation success from deterministic tool evidence only.

    The model's final text is never trusted as proof. A success exists only
    when an ``execute``, ``samsung_execute``, or ``samsung_wipe`` tool result
    reports a completed simulated run with a success verdict. When the flow
    knows the one operation it rehearses, ``required_tool`` refuses evidence
    from any other write tool.
    """
    allowed = frozenset({required_tool}) if required_tool else _SIMULATION_TOOLS
    saw_simulation_tool = False
    provider_error = ""
    last_error = ""
    for entry in result.trace:
        if entry.kind == "provider_error":
            provider_error = str(entry.payload.get("error") or "model provider error")
            continue
        if entry.kind != "tool":
            continue
        payload = entry.payload
        name = str(payload.get("name", ""))
        if name not in allowed:
            if name in _SIMULATION_TOOLS and required_tool:
                last_error = (
                    f"the flow expected {required_tool} but the model called {name}; "
                    "the rehearsal did not cover the requested operation"
                )
            continue
        saw_simulation_tool = True
        status = int(payload.get("status", 0) or 0)
        raw = payload.get("result")
        body: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}
        if status >= 400:
            last_error = f"{name} returned status {status}: {body.get('error', 'unknown error')}"
            continue
        simulated = (
            body.get("simulated") is True or str(body.get("mode", "")).lower() == "simulated"
        )
        if not simulated:
            last_error = f"{name} did not return a simulated result"
            continue
        if name == "execute":
            if body.get("completed") is True and str(body.get("verdict", "")).upper() == "TRUE":
                return SimulationOutcome(True, "simulated fastboot execution completed")
            last_error = (
                f"execute did not complete: "
                f"{body.get('reason') or body.get('error') or 'unknown reason'}"
            )
            continue
        if body.get("ok") is True:
            label = "Samsung factory reset" if name == "samsung_wipe" else "Samsung execution"
            return SimulationOutcome(True, f"simulated {label} completed")
        last_error = (
            f"{name} did not complete: "
            f"{body.get('reason') or body.get('error') or 'unknown reason'}"
        )
    if not saw_simulation_tool:
        if provider_error:
            return SimulationOutcome(
                False,
                f"the model provider failed before any tool ran: {provider_error}",
            )
        expected = required_tool or "execute, samsung_execute, or samsung_wipe"
        return SimulationOutcome(
            False,
            f"the model did not run a simulated {expected} tool; end-to-end simulation "
            "requires a completed simulated write-tool call",
        )
    return SimulationOutcome(False, last_error or "the simulated execution did not complete")


def real_tool_evidence(
    result: AgentResult, *, required_tool: str | None = None
) -> tuple[int, dict[str, Any]]:
    """Return the last real-write tool result from the agent trace.

    The model's final text is never proof of a real write. When it never calls
    a write tool (or, when the flow pins one operation, calls a different one),
    the caller sees a refusal status and no write happened for this phase.
    """
    allowed = frozenset({required_tool}) if required_tool else _REAL_WRITE_TOOLS
    chosen: tuple[int, dict[str, Any]] | None = None
    for entry in result.trace:
        if entry.kind != "tool":
            continue
        payload = entry.payload
        name = str(payload.get("name", ""))
        if name not in allowed:
            continue
        status = int(payload.get("status", 0) or 0)
        raw = payload.get("result")
        body: dict[str, Any] = dict(raw) if isinstance(raw, Mapping) else {}
        chosen = (status, body)
    if chosen is None:
        expected = required_tool or "a write tool"
        return 409, {"error": f"the model did not call {expected}; no real write ran"}
    return chosen


def real_outcome(status: int, payload: Mapping[str, Any]) -> tuple[bool, str]:
    if status >= 400:
        return False, str(payload.get("error") or f"real execution failed with status {status}")
    error = payload.get("error")
    if isinstance(error, str) and error:
        return False, error
    if payload.get("simulated") is True or str(payload.get("mode", "")).lower() == "simulated":
        return False, "the tool returned a simulated result; a real write did not run"
    if payload.get("executed") is False:
        approval = payload.get("approval")
        detail = approval.get("reasons") if isinstance(approval, Mapping) else None
        return False, f"real execution was not approved: {detail or 'approval did not verify'}"
    if "ok" in payload and payload.get("ok") is False:
        return False, "real execution did not complete"
    if payload.get("executed") is not True and payload.get("ok") is not True:
        return False, "the real write tool did not report completion"
    return True, "real execution completed"


class FlashFlow:
    """Run simulation attempts until success, learn each time, then gate real."""

    def __init__(
        self,
        *,
        run_agent: Callable[[int, str, dict[str, Any]], AgentResult],
        real_runner: Callable[[dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
        deterministic_simulation: Callable[[dict[str, Any]], tuple[int, dict[str, Any]]]
        | None = None,
        experience_store: ExperienceStore | None = None,
        learning_engine: LearningEngine | None = None,
        model_path: Path | None = None,
        max_attempts: int = 3,
        epochs: int = 40,
        emit: Emit | None = None,
        progress: Progress | None = None,
        cancel_check: CancelCheck | None = None,
        strategy: str = "flash_flow",
        device_class: str | None = None,
        required_tool: str | None = None,
        mind: CairnMind | None = None,
        software_runner: Callable[[dict[str, Any]], tuple[int, dict[str, Any]]] | None = None,
        software_needed: Callable[[AttemptRecord, Mapping[str, Any]], bool] | None = None,
    ) -> None:
        self.run_agent = run_agent
        self.real_runner = real_runner
        self.deterministic_simulation = deterministic_simulation
        self.experience_store = experience_store
        self.learning_engine = learning_engine
        self.model_path = model_path
        self.max_attempts = max(1, min(int(max_attempts), 8))
        self.epochs = max(1, min(int(epochs), 400))
        self.emit = emit or (lambda _kind, _payload: None)
        self.progress = progress or (lambda _percent, _message: None)
        self.cancel_check = cancel_check or (lambda: False)
        self.strategy = strategy
        self.device_class = device_class
        self.required_tool = required_tool
        self.mind = mind if mind is not None else CairnMind()
        self.software_runner = software_runner
        self.software_needed = software_needed

    def _event(self, kind: str, payload: dict[str, Any]) -> None:
        if self.mind is not None:
            # Self-observation is diagnostic and must never break a safety path.
            with contextlib.suppress(Exception):
                self.mind.observe(kind, payload)
        try:
            self.emit(kind, payload)
        except Exception:
            # Diagnostics must never break a safety path.
            return

    def _learning(
        self, facts: dict[str, Any], outcome: str, attempt: int, *, error: str | None
    ) -> dict[str, Any] | None:
        if self.experience_store is None or self.learning_engine is None:
            return None
        try:
            self.learning_engine.observe(
                facts,
                outcome,
                simulated=True,
                strategy=self.strategy,
                device_class=self.device_class,
                errors=({"attempt": attempt, "reason": error} if error else None),
                fix=(
                    f"simulation attempt {attempt} succeeded after retry"
                    if outcome == "success"
                    else None
                ),
            )
            # Advisory flow learning keeps its history across attempts. Gate
            # evaluation stays fresh by default (ADR-071).
            report: LearningReport = self.learning_engine.fit_and_promote(
                epochs=self.epochs,
                model_path=self.model_path,
                max_training_rows=400,
                warm_start=True,
            )
        except Exception as exc:  # learning is advisory; never fail the flow on it
            payload = {"attempt": attempt, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
            self._event("flash_learning", payload)
            return payload
        payload = {"attempt": attempt, "ok": True, **report.to_dict()}
        self._event("flash_learning", payload)
        return payload

    def _record_real_outcome(
        self,
        facts: dict[str, Any],
        *,
        outcome: str,
        attempt: int,
        error: str | None,
    ) -> None:
        """Store a real-phase outcome as a real row without touching the gates.

        Recording does not train synchronously and never changes a verdict,
        approval, or write path. The row is picked up by the next learning
        update or deep-training run (AGENTS.md rule 8).
        """
        if self.experience_store is None or self.learning_engine is None:
            return
        fix: str | None = None
        if error and self.mind is not None and self.mind.active_blocker is not None:
            summary = self.mind.active_blocker.get("summary")
            if isinstance(summary, str) and summary.strip():
                fix = summary.strip()[:240]
        observed = dict(facts)
        observed["phase"] = "real"
        observed["real_attempted"] = True
        observed["real_succeeded"] = outcome == "success"
        try:
            self.learning_engine.observe(
                observed,
                outcome,
                simulated=False,
                strategy=self.strategy,
                device_class=self.device_class,
                errors=({"attempt": attempt, "reason": error} if error else None),
                fix=fix,
                source="flash_flow_real",
            )
        except Exception:
            # Learning is advisory and must never break a safety path.
            return

    def _recall(self, facts: dict[str, Any]) -> dict[str, Any]:
        cases: list[dict[str, Any]] = []
        if self.experience_store is not None:
            try:
                cases = self.experience_store.recall(facts, limit=5)
            except Exception:
                cases = []
        assessment: dict[str, Any] = {"model_loaded": False}
        if self.learning_engine is not None:
            try:
                assessment = self.learning_engine.assess(facts)
            except Exception:
                assessment = {"model_loaded": False}
        mind_block = self.mind.prompt_block() if self.mind is not None else ""
        return {"cases": cases, "assessment": assessment, "mind": mind_block}

    @staticmethod
    def _prompt(
        base_prompt: str,
        attempt: int,
        max_attempts: int,
        previous_failure: str | None,
        memory: Mapping[str, Any],
    ) -> str:
        lines = [base_prompt.strip(), "", f"Simulation attempt {attempt} of {max_attempts}."]
        if attempt > 1:
            lines.append(
                "The previous simulation attempt failed. Treat that failure as evidence: "
                "reason about the cause, choose a different safe action, and complete the "
                "simulation end to end."
            )
            if previous_failure:
                lines.append(f"Previous failure: {previous_failure}")
        cases = memory.get("cases") or []
        if cases:
            lines.append("Similar past attempts (scrubbed, advisory):")
            for case in cases[:5]:
                blocker = case.get("blocker")
                lines.append(
                    f"- experience:{case.get('id')} outcome={case.get('outcome')} "
                    f"simulated={case.get('simulated')} fix={case.get('fix')}"
                    + (f" blocker={blocker}" if blocker else "")
                )
        assessment = memory.get("assessment") or {}
        if assessment.get("model_loaded"):
            lines.append(
                "Learned model advisory success probability: "
                f"{assessment.get('success_probability')} "
                f"(weights {str(assessment.get('weights_sha256', ''))[:12]})."
            )
        mind = memory.get("mind")
        if isinstance(mind, str) and mind.strip():
            lines.append("")
            lines.append(mind.strip())
        lines.append(
            "You must finish with a successful simulated execute or samsung_execute tool result. "
            "Real writes are disabled in this phase. Report a verification level with every claim."
        )
        return "\n".join(lines)

    def run(
        self,
        *,
        base_prompt: str,
        context: Mapping[str, Any],
        device_facts: Mapping[str, Any],
        real_requested: bool = False,
        real_context: Mapping[str, Any] | None = None,
        prior_simulation: bool = False,
    ) -> FlashFlowResult:
        facts = dict(device_facts)
        attempts: list[AttemptRecord] = []
        learning: list[dict[str, Any]] = []
        previous_failure: str | None = None
        failure_reason: str | None = None
        stopped_reason = "attempt_budget_exhausted"
        simulated_succeeded = prior_simulation
        last_final = ""
        last_trace: list[dict[str, Any]] = []
        real_attempted = False
        real_succeeded = False
        real_payload: dict[str, Any] | None = None
        real_error: str | None = None
        working_context = dict(context)
        acquired_inputs: dict[str, Any] = {}
        software_acquisition: dict[str, Any] | None = None
        software_tried = False

        self._event(
            "flash_flow_started",
            {
                "max_attempts": self.max_attempts,
                "mode": "real" if prior_simulation else "simulation",
                "label": "Running real flash" if prior_simulation else "Running simulation flash",
                "prior_simulation": prior_simulation,
                "verification_level": "V0",
                "simulated": not prior_simulation,
            },
        )

        attempt = 0
        limit = 0 if prior_simulation else self.max_attempts
        while attempt < limit:
            attempt += 1
            if self.cancel_check():
                stopped_reason = "cancelled"
                break
            self.progress(8 + (attempt - 1) * 8, f"Running simulation flash · attempt {attempt}")
            self._event(
                "flash_phase",
                {
                    "phase": "simulate",
                    "label": "Running simulation flash",
                    "state": "running",
                    "attempt": attempt,
                    "max_attempts": self.max_attempts,
                    "mode": "simulation",
                    "verification_level": "SIMULATED",
                },
            )
            memory = self._recall(facts)
            prompt = self._prompt(base_prompt, attempt, self.max_attempts, previous_failure, memory)
            attempt_context = dict(working_context)
            attempt_context["flash_attempt"] = attempt
            attempt_context["previous_failure"] = previous_failure
            attempt_context["recall"] = memory
            try:
                result = self.run_agent(attempt, prompt, attempt_context)
            except Exception as exc:
                detail = f"{type(exc).__name__}: {exc}"[:500]
                result = AgentResult(
                    final_text=f"Model provider error: {detail}",
                    steps=0,
                    trace=[
                        AgentTraceEntry(
                            step=0,
                            kind="provider_error",
                            payload={"error": detail},
                        )
                    ],
                    stopped_reason="provider_error",
                )
            if (
                result.stopped_reason == "provider_error"
                and self.deterministic_simulation is not None
                and not self.cancel_check()
            ):
                # The model is advisory. A slow or unavailable provider must not
                # strand the operator before the approval gate, so run the same
                # registered write tool in its simulation-only context and use
                # its deterministic evidence (ADR-060).
                failure = next(
                    (
                        str(entry.payload.get("error") or "model provider error")
                        for entry in result.trace
                        if entry.kind == "provider_error"
                    ),
                    result.final_text or "model provider error",
                )
                self._event(
                    "flash_fallback",
                    {
                        "attempt": attempt,
                        "reason": failure[:500],
                        "label": (
                            "Model unavailable; running the deterministic simulation rehearsal"
                        ),
                        "mode": "simulation",
                        "verification_level": "SIMULATED",
                    },
                )
                try:
                    status, payload = self.deterministic_simulation(dict(attempt_context))
                except Exception as exc:
                    status, payload = 500, {"error": f"{type(exc).__name__}: {exc}"}
                tool_name = self.required_tool or "execute"
                result = AgentResult(
                    final_text=str(
                        payload.get("reason")
                        or payload.get("error")
                        or "Deterministic simulation completed."
                    ),
                    steps=1,
                    trace=[
                        *[
                            AgentTraceEntry(step=entry.step, kind=entry.kind, payload=entry.payload)
                            for entry in result.trace
                        ],
                        AgentTraceEntry(
                            step=1,
                            kind="tool",
                            payload={
                                "name": tool_name,
                                "arguments": {},
                                "status": int(status),
                                "result": payload,
                            },
                        ),
                    ],
                    stopped_reason="deterministic_fallback",
                )
            if self.mind is not None:
                # Observe the tool evidence even when a custom run_agent is used
                # without the agent loop's live events.
                for entry in result.trace:
                    if entry.kind != "tool":
                        continue
                    payload = entry.payload
                    raw_result = payload.get("result")
                    status_value = int(payload.get("status", 0) or 0)
                    self.mind.observe(
                        "tool_finished",
                        {
                            "name": str(payload.get("name", "")),
                            "step": entry.step,
                            "status": status_value,
                            "ok": status_value < 400,
                            "result": raw_result if isinstance(raw_result, Mapping) else {},
                        },
                    )
            last_final = result.final_text
            last_trace = [
                {"step": entry.step, "kind": entry.kind, "payload": entry.payload}
                for entry in result.trace
            ]
            outcome = simulation_outcome(result, required_tool=self.required_tool)
            record = AttemptRecord(
                attempt=attempt,
                success=outcome.success,
                reason=outcome.reason,
                steps=result.steps,
                stopped_reason=result.stopped_reason,
                final=result.final_text,
                trace=last_trace,
            )
            attempts.append(record)
            observed_facts = dict(facts)
            observed_facts["attempt"] = attempt
            if self.mind is not None:
                observed_facts.update(self.mind.learning_facts())
            outcome_name = "success" if outcome.success else "failure"

            report_payload = self._learning(
                observed_facts,
                outcome_name,
                attempt,
                error=(None if outcome.success else outcome.reason),
            )
            if report_payload is not None:
                learning.append(report_payload)

            if outcome.success:
                simulated_succeeded = True
                stopped_reason = "simulation_succeeded"
                previous_failure = None
                failure_reason = None
                self._event(
                    "flash_phase",
                    {
                        "phase": "simulate",
                        "label": "Simulation flash succeeded",
                        "state": "succeeded",
                        "attempt": attempt,
                        "max_attempts": self.max_attempts,
                        "mode": "simulation",
                        "verification_level": "SIMULATED",
                    },
                )
                break
            previous_failure = (
                f"{outcome.reason} (model stopped: {result.stopped_reason}, "
                f"final: {result.final_text[:240]})"
            )
            failure_reason = outcome.reason
            self._event(
                "flash_retry",
                {
                    "attempt": attempt,
                    "max_attempts": self.max_attempts,
                    "reason": outcome.reason,
                    "next_attempt": attempt + 1 if attempt < self.max_attempts else None,
                },
            )
            if result.stopped_reason == "cancelled" or self.cancel_check():
                stopped_reason = "cancelled"
                break
            software_runner = self.software_runner
            needs_software = (
                software_runner is not None
                and not software_tried
                and (self.software_needed is None or self.software_needed(record, working_context))
            )
            if needs_software and software_runner is not None:
                software_tried = True
                self.progress(30, "Searching and downloading the matching software")
                self._event(
                    "flash_phase",
                    {
                        "phase": "software",
                        "label": "Searching and downloading software",
                        "state": "running",
                        "attempt": attempt,
                        "max_attempts": self.max_attempts,
                        "mode": "simulation",
                        "verification_level": "V0",
                    },
                )
                try:
                    sw_status, sw_payload = software_runner(dict(facts))
                except Exception as exc:
                    sw_status, sw_payload = 500, {"error": f"{type(exc).__name__}: {exc}"}
                raw_inputs = sw_payload.get("inputs")
                if (
                    sw_status < 400
                    and sw_payload.get("ok") is True
                    and isinstance(raw_inputs, Mapping)
                ):
                    allowed_software_keys = frozenset(
                        {
                            "package",
                            "index",
                            "plan",
                            "pit",
                            "bl",
                            "ap",
                            "cp",
                            "csc",
                            "home_csc",
                            "md5",
                        }
                    )
                    merged_inputs: dict[str, Any] = {}
                    defaults = working_context.get("flow_defaults")
                    defaults_dict = dict(defaults) if isinstance(defaults, Mapping) else {}
                    for key in allowed_software_keys:
                        value = raw_inputs.get(key)
                        if value in (None, ""):
                            continue
                        merged_inputs[key] = value
                        if working_context.get(key) in (None, ""):
                            working_context[key] = value
                        if defaults_dict.get(key) in (None, ""):
                            defaults_dict[key] = value
                    working_context["flow_defaults"] = defaults_dict
                    acquired_inputs.update(merged_inputs)
                    if limit < attempt + 1:
                        # Software discovery adds one retry so max_attempts=1 can
                        # still rehearse the newly acquired software.
                        limit = attempt + 1
                        self.max_attempts = max(self.max_attempts, limit)
                    if isinstance(facts.get("has_package"), bool) and "package" in merged_inputs:
                        facts["has_package"] = True
                    if isinstance(facts.get("has_samsung_plan"), bool) and "plan" in merged_inputs:
                        facts["has_samsung_plan"] = True
                    if isinstance(facts.get("has_samsung_pit"), bool) and "pit" in merged_inputs:
                        facts["has_samsung_pit"] = True
                    software_acquisition = {
                        key: sw_payload.get(key)
                        for key in (
                            "candidate",
                            "citation",
                            "download_integrity",
                            "files",
                            "verification_level",
                        )
                        if key in sw_payload
                    } | {"inputs": merged_inputs}
                    self._event(
                        "flash_phase",
                        {
                            "phase": "software",
                            "label": "Software ready; retrying simulation",
                            "state": "succeeded",
                            "attempt": attempt,
                            "max_attempts": self.max_attempts,
                            "mode": "simulation",
                            "verification_level": "V0",
                        },
                    )
                else:
                    reason = str(sw_payload.get("error") or "software acquisition did not complete")
                    self._event(
                        "flash_phase",
                        {
                            "phase": "software",
                            "label": "Software acquisition blocked",
                            "state": "blocked",
                            "attempt": attempt,
                            "max_attempts": self.max_attempts,
                            "mode": "simulation",
                            "reason": reason,
                            "verification_level": "V0",
                        },
                    )
            if result.stopped_reason in {"time_budget_exhausted", "repeat_failure_limit"}:
                stopped_reason = result.stopped_reason
                break

        if not simulated_succeeded:
            if stopped_reason not in {"cancelled", "time_budget_exhausted", "repeat_failure_limit"}:
                stopped_reason = "attempt_budget_exhausted"
            self._event(
                "flash_phase",
                {
                    "phase": "blocked",
                    "label": "Simulation flash did not succeed",
                    "state": "blocked",
                    "attempt": len(attempts),
                    "max_attempts": self.max_attempts,
                    "mode": "simulation",
                    "reason": failure_reason or stopped_reason,
                    "verification_level": "V0",
                },
            )
        else:
            if real_requested and self.real_runner is not None:
                if self.cancel_check():
                    stopped_reason = "cancelled"
                else:
                    real_attempted = True
                    self.progress(78, "Running real flash")
                    display_attempt = len(attempts) or 1
                    self._event(
                        "flash_phase",
                        {
                            "phase": "real",
                            "label": "Running real flash",
                            "state": "running",
                            "attempt": display_attempt,
                            "mode": "real",
                            "verification_level": "V0",
                        },
                    )
                    try:
                        merged_real = dict(real_context or {})
                        for key, value in acquired_inputs.items():
                            if merged_real.get(key) in (None, ""):
                                merged_real[key] = value
                        status, payload = self.real_runner(merged_real)
                        real_payload = dict(payload)
                    except Exception as exc:
                        status, payload = 500, {"error": f"{type(exc).__name__}: {exc}"}
                        real_payload = dict(payload)
                    ok, reason = real_outcome(status, payload)
                    real_succeeded = ok
                    if ok:
                        stopped_reason = "real_succeeded"
                        self.progress(96, "Real flash completed")
                        self._event(
                            "flash_phase",
                            {
                                "phase": "real",
                                "label": "Real flash completed",
                                "state": "succeeded",
                                "attempt": display_attempt,
                                "mode": "real",
                                "verification_level": str(
                                    real_payload.get("verification_level", "V0")
                                ),
                            },
                        )
                        self._event(
                            "flash_real_result",
                            {"ok": True, **real_payload},
                        )
                    else:
                        real_error = reason
                        stopped_reason = "real_blocked"
                        self.progress(92, "Real flash blocked by a gate")
                        self._event(
                            "flash_phase",
                            {
                                "phase": "real",
                                "label": "Real flash blocked",
                                "state": "blocked",
                                "attempt": display_attempt,
                                "mode": "real",
                                "reason": reason,
                                "verification_level": "V0",
                            },
                        )
                        self._event(
                            "flash_real_result",
                            {"ok": False, "error": reason, **real_payload},
                        )
                    self._record_real_outcome(
                        dict(facts),
                        outcome="success" if ok else "failure",
                        attempt=display_attempt,
                        error=None if ok else reason,
                    )
            else:
                stopped_reason = "real_gate_waiting"
                self._event(
                    "flash_phase",
                    {
                        "phase": "real",
                        "label": "Ready for real flash",
                        "state": "waiting",
                        "attempt": len(attempts) or 1,
                        "mode": "real",
                        "reason": (
                            "simulation succeeded; a real write still needs policy, the exact "
                            "confirmation phrase, a READY/CLEARED session, a TRUE verdict, and "
                            "an approval token"
                        ),
                        "verification_level": "V0",
                    },
                )

        self.progress(100, "AI flash flow finished")
        return FlashFlowResult(
            simulated_succeeded=simulated_succeeded,
            attempts=attempts,
            max_attempts=self.max_attempts,
            stopped_reason=stopped_reason,
            failure_reason=failure_reason,
            learning=learning,
            real_attempted=real_attempted,
            real_succeeded=real_succeeded,
            real=real_payload,
            real_error=real_error,
            final=last_final,
            trace=last_trace,
            software_acquisition=software_acquisition,
        )
