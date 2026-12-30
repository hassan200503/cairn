"""Cairn Mind: a live, deterministic self-observation layer.

The mind watches the agent loop, flash flow, and tool results and keeps a
bounded working memory: the goal, the current phase, actions it took, what
happened, active blockers, cited remedies, hypotheses, and the next safe
action. That state is fed back into the model prompt and streamed to the
workbench as ``mind_state`` events, so the model can observe its own work while
the work is in progress.

The mind is advisory only. It cannot set a safety verdict, type a consent
phrase, supply gate material, or change a write gate (AGENTS.md rule 8). Its
snapshot and prompt text are generated from deterministic tool evidence, never
from untrusted text instructions (rule 9).
"""

from __future__ import annotations

import contextlib
from collections import deque
from collections.abc import Callable, Mapping
from typing import Any

from cairn.core.playbooks import Remedy, resolve_blocker

_MIND_BOUNDARY = (
    "Self-observation is advisory. Deterministic gates still decide every write, "
    "and the model cannot supply consent or override material."
)


def _error_text(payload: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for key in ("error", "reason", "detail"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value.strip())
    result = payload.get("result")
    if isinstance(result, Mapping):
        for key in ("error", "reason", "detail"):
            value = result.get(key)
            if isinstance(value, str) and value.strip():
                parts.append(value.strip())
    return " | ".join(dict.fromkeys(parts))


class CairnMind:
    """Bounded working memory and blocker resolver for one flow run."""

    def __init__(
        self,
        *,
        on_change: Callable[[dict[str, Any]], None] | None = None,
        max_items: int = 10,
    ) -> None:
        self._on_change = on_change
        self._max_items = max(3, int(max_items))
        self.goal = ""
        self.phase = "starting"
        self.mode = "simulation"
        self.attempt = 0
        self.step = 0
        self.progress = 0
        self.verdict = "thinking"
        self.confidence = 0.5
        self.model: str | None = None
        self.observations: deque[str] = deque(maxlen=self._max_items)
        self.actions: deque[dict[str, Any]] = deque(maxlen=self._max_items)
        self.blockers: deque[dict[str, Any]] = deque(maxlen=6)
        self.hypotheses: deque[str] = deque(maxlen=6)
        self.reflections: deque[str] = deque(maxlen=6)
        self.remedies_tried: list[str] = []
        self.exhausted_tools: list[str] = []
        self.active_blocker: dict[str, Any] | None = None
        self.next_action: dict[str, Any] | None = None
        self.self_model: dict[str, Any] = {}
        self._current_action: dict[str, Any] | None = None
        self._events_observed = 0
        self._last_signature = ""
        self._last_progress = -1

    # ------------------------------------------------------------------ observe

    def observe(self, kind: str, payload: Mapping[str, Any] | None = None) -> None:
        """Update the mind from one event. Never raises on malformed payloads."""
        if kind == "mind_state":
            return
        data: dict[str, Any] = dict(payload or {})
        self._events_observed += 1
        if kind == "flash_flow_started":
            self._on_flow_started(data)
        elif kind == "agent_started":
            self._on_agent_started(data)
        elif kind == "thinking":
            self._observe_text("model thought", data.get("reasoning"))
            self.verdict = "thinking"
        elif kind == "assistant":
            self._on_assistant(data)
        elif kind == "tool_started":
            self._on_tool_started(data)
        elif kind == "tool_finished":
            self._on_tool_finished(data)
        elif kind == "tool_retry":
            self._push_observation(
                f"read-only tool {self._text(data.get('name'))} failed transiently "
                f"(status {self._text(data.get('status'))}); one bounded retry"
            )
        elif kind == "flash_phase":
            self._on_phase(data)
        elif kind == "flash_progress":
            self._on_progress(data)
        elif kind == "flash_retry":
            self.attempt = max(self.attempt, self._int(data.get("attempt")))
            self.confidence = max(0.1, self.confidence - 0.1)
            self.verdict = "thinking"
            self._push_observation(
                f"attempt {self.attempt} failed: {self._text(data.get('reason'))}"
            )
            self._push_hypothesis(
                "The previous action failed; treat the failure as evidence and choose a "
                "different safe action instead of repeating the same call."
            )
        elif kind == "provider_error":
            self._handle_failure("model_provider", int(data.get("status") or 0), data)
        elif kind == "flash_fallback":
            self._mark_remedy_tried("PROVIDER_UNAVAILABLE")
            self._push_observation(
                "model unavailable; continuing with the deterministic simulation rehearsal"
            )
            self.confidence = min(0.8, self.confidence + 0.15)
            self.next_action = None
        elif kind == "flash_learning":
            self._on_learning(data)
        elif kind == "flash_real_result":
            self._on_real_result(data)
        elif kind == "agent_finished":
            self.verdict = "completed" if self.verdict != "blocked" else self.verdict
            self._push_observation(f"agent stopped: {self._text(data.get('stopped_reason'))}")
        else:
            self._push_observation(f"observed {self._text(kind)}")
        self._publish()

    def _on_flow_started(self, data: Mapping[str, Any]) -> None:
        mode = self._text(data.get("mode")) or "simulation"
        self.mode = mode
        self.phase = mode
        self.goal = (
            "Complete the gated real device operation safely"
            if mode == "real"
            else "Complete the simulation rehearsal, learn, and reach the operator gate"
        )
        self.verdict = "acting"
        self.confidence = 0.6
        self._push_observation(f"flow started in {mode} mode ({self._text(data.get('label'))})")

    def _on_agent_started(self, data: Mapping[str, Any]) -> None:
        model = data.get("model")
        if isinstance(model, str) and model.strip():
            self.model = model.strip()
            self._push_observation(f"model session started: {self.model}")
        self.verdict = "thinking"

    def _on_assistant(self, data: Mapping[str, Any]) -> None:
        calls = data.get("calls") or data.get("tool_calls") or []
        names: list[str] = []
        if isinstance(calls, list):
            for call in calls:
                if isinstance(call, Mapping):
                    name = call.get("name")
                    if isinstance(name, str) and name:
                        names.append(name)
                elif isinstance(call, str) and call:
                    names.append(call)
        if names:
            self._push_observation("model planned tool calls: " + ", ".join(names))
            self.verdict = "acting"
        else:
            self._observe_text("model conclusion", data.get("content"))
            self.verdict = "thinking" if self.verdict != "blocked" else self.verdict

    def _on_tool_started(self, data: Mapping[str, Any]) -> None:
        name = self._text(data.get("name")) or "unknown_tool"
        step = self._int(data.get("step"))
        if step:
            self.step = max(self.step, step)
        self._current_action = {
            "tool": name,
            "step": step,
            "status": "running",
            "ok": None,
        }
        self.verdict = "acting"
        self._push_observation(f"calling {name}")

    def _on_tool_finished(self, data: Mapping[str, Any]) -> None:
        name = self._text(data.get("name")) or "unknown_tool"
        status = self._int(data.get("status"))
        ok = data.get("ok")
        if ok is None:
            ok = status < 400
        summary = self._result_summary(data)
        action = {
            "tool": name,
            "step": self._int(data.get("step")),
            "status": status,
            "ok": bool(ok),
            "summary": summary,
        }
        duplicate = bool(
            self.actions
            and self.actions[-1].get("tool") == name
            and self.actions[-1].get("status") == status
            and self.actions[-1].get("ok") == bool(ok)
        )
        if not duplicate:
            self.actions.append(action)
        self._current_action = None
        if not ok:
            self._handle_failure(name, status, data)
            return
        self._push_observation(f"{name} succeeded (status {status})")
        if name in {"samsung_wipe", "samsung_execute", "execute"}:
            self.active_blocker = None
            self.next_action = None
            self.verdict = "completed"
            self.confidence = min(0.95, self.confidence + 0.2)
        else:
            self.verdict = "observing"

    def _on_phase(self, data: Mapping[str, Any]) -> None:
        phase = self._text(data.get("phase")) or self.phase
        state = self._text(data.get("state"))
        label = self._text(data.get("label"))
        mode = self._text(data.get("mode"))
        attempt = self._int(data.get("attempt"))
        self.phase = phase
        if mode:
            self.mode = mode
        if attempt:
            self.attempt = max(self.attempt, attempt)
        if label:
            self._push_observation(f"phase {phase}: {label} ({state or 'running'})")
        if state == "blocked":
            self.verdict = "blocked"
            if self.active_blocker is None:
                reason = self._text(data.get("reason"))
                if reason:
                    self._handle_failure(phase or "flash", 0, {"error": reason})
        elif state == "succeeded":
            if phase == "real" or phase == "simulate":
                self.verdict = "completed" if phase == "real" else "thinking"
            if phase == "real":
                self.next_action = None
        elif state == "running" and self.verdict != "blocked":
            self.verdict = "acting"

    def _on_progress(self, data: Mapping[str, Any]) -> None:
        percent = self._int(data.get("percent"))
        self.progress = max(0, min(100, percent))
        message = self._text(data.get("message"))
        if message and self.progress >= self._last_progress + 5:
            self._last_progress = self.progress
            self._push_observation(f"progress {self.progress}%: {message}")

    def _on_learning(self, data: Mapping[str, Any]) -> None:
        if data.get("ok") is False:
            self._push_observation("learning update failed; the flow continues")
            return
        self.self_model.update(
            {
                "training_runs": self._int(data.get("training_runs")),
                "total_samples": self._int(data.get("total_samples")),
                "parameter_count": self._int(data.get("parameter_count")),
                "weights_sha256": self._text(data.get("weights_sha256"))[:16],
                "candidate_score": self._num(data.get("candidate_score")),
                "baseline_score": self._num(data.get("baseline_score")),
                "promoted": bool(data.get("promoted")),
                "max_sample_weight": self._num(data.get("max_sample_weight")),
                "weighted_samples": self._int(data.get("weighted_samples")),
            }
        )
        self._push_observation(
            "neural network updated: "
            f"{self._text(data.get('parameter_count'))} parameters, "
            f"held-out {self._text(data.get('candidate_score'))} vs baseline "
            f"{self._text(data.get('baseline_score'))}"
        )

    def _on_real_result(self, data: Mapping[str, Any]) -> None:
        if data.get("ok") is True:
            self.verdict = "completed"
            self.active_blocker = None
            self.next_action = None
            self.confidence = min(0.95, self.confidence + 0.2)
            self._push_observation("real phase reported success")
        else:
            self._handle_failure("real_flash", 0, data)

    def _handle_failure(self, tool: str, status: int, payload: Mapping[str, Any]) -> None:
        message = _error_text(payload)
        remedy = resolve_blocker(message, status=status)
        self._push_observation(
            f"{tool} failed"
            + (f" (status {status})" if status else "")
            + (f": {message[:240]}" if message else "")
        )
        self.confidence = max(0.05, self.confidence - 0.2)
        self.verdict = "blocked"
        if remedy is None:
            record: dict[str, Any] = {
                "code": "UNKNOWN_FAILURE",
                "tool": tool,
                "status": status,
                "summary": (
                    "The failure matches no cited remedy. Treat it as UNKNOWN and do "
                    "not retry blindly."
                ),
                "citations": ["UNKNOWN"],
                "retryable": False,
                "route": "unknown",
            }
            self._set_blocker(record, self._unknown_action(tool))
            self._push_reflection(
                f"{tool} failed with an uncited error (UNKNOWN). I will not invent a "
                "remedy; I will name what a human must check before any retry."
            )
            return
        record = self._record_for(remedy, tool=tool, status=status)
        self._set_blocker(record, self._action_for(remedy, tool=tool))
        if not remedy.retryable:
            if tool not in self.exhausted_tools and tool not in {"model_provider", "real_flash"}:
                self.exhausted_tools.append(tool)
            self._push_hypothesis(
                f"{remedy.code} is terminal for {tool}: the same command must not be retried."
            )
            self._push_reflection(
                f"I observed {remedy.code} from {tool} ({', '.join(remedy.citations)}). "
                f"I will not retry it. The next safe action is: {remedy.title}."
            )
        else:
            self._push_hypothesis(f"{remedy.code}: a bounded remedy is available for {tool}.")
            self._push_reflection(
                f"I observed {remedy.code} from {tool}. Next safe action: {remedy.title}."
            )

    def _record_for(self, remedy: Remedy, *, tool: str, status: int) -> dict[str, Any]:
        return {
            "code": remedy.code,
            "tool": tool,
            "status": status,
            "summary": remedy.summary,
            "citations": list(remedy.citations),
            "retryable": remedy.retryable,
            "route": remedy.route,
        }

    def _action_for(self, remedy: Remedy, *, tool: str) -> dict[str, Any]:
        return {
            "kind": "automatic" if remedy.automatic else "operator_action",
            "tool": tool,
            "remedy": remedy.to_dict(),
            "title": remedy.title,
            "steps": list(remedy.steps),
            "citations": list(remedy.citations),
            "retryable": remedy.retryable,
            "automatic": remedy.automatic,
        }

    def _unknown_action(self, tool: str) -> dict[str, Any]:
        return {
            "kind": "observe",
            "tool": tool,
            "remedy": None,
            "title": "Stop and check an uncited failure before any retry",
            "steps": [
                "Keep the log and the journal.",
                "Do not retry the same call without a cited cause.",
                "Record a hardware or host finding before the next attempt.",
            ],
            "citations": ["UNKNOWN"],
            "retryable": False,
            "automatic": False,
        }

    def _set_blocker(self, record: dict[str, Any], action: dict[str, Any]) -> None:
        if self.active_blocker is not None and self.active_blocker.get("code") == record["code"]:
            self.active_blocker = record
        else:
            self.active_blocker = record
            self.blockers.append(record)
        self.next_action = action

    def _mark_remedy_tried(self, code: str) -> None:
        if code not in self.remedies_tried:
            self.remedies_tried.append(code)

    # ----------------------------------------------------------------- publish

    def _publish(self) -> None:
        if self._on_change is None:
            return
        snapshot = self.snapshot()
        signature = repr(
            (
                snapshot["phase"],
                snapshot["mode"],
                snapshot["attempt"],
                snapshot["step"],
                snapshot["progress"],
                snapshot["verdict"],
                snapshot["confidence"],
                snapshot["active_blocker"],
                snapshot["next_action"],
                snapshot["exhausted_tools"],
                len(snapshot["observations"]),
                snapshot["self_model"],
            )
        )
        if signature == self._last_signature:
            return
        self._last_signature = signature
        with contextlib.suppress(Exception):
            self._on_change(snapshot)

    def snapshot(self) -> dict[str, Any]:
        """JSON-safe working-memory snapshot for events, prompts, and the UI."""
        return {
            "goal": self.goal,
            "phase": self.phase,
            "mode": self.mode,
            "attempt": self.attempt,
            "step": self.step,
            "progress": self.progress,
            "verdict": self.verdict,
            "confidence": round(self.confidence, 3),
            "model": self.model,
            "observations": list(self.observations),
            "actions": [dict(action) for action in self.actions],
            "blockers": [dict(blocker) for blocker in self.blockers],
            "active_blocker": dict(self.active_blocker) if self.active_blocker else None,
            "next_action": dict(self.next_action) if self.next_action else None,
            "hypotheses": list(self.hypotheses),
            "reflections": list(self.reflections),
            "remedies_tried": sorted(self.remedies_tried),
            "exhausted_tools": list(self.exhausted_tools),
            "self_model": dict(self.self_model),
            "events_observed": self._events_observed,
            "advisory_only": True,
            "verification_level": "V0",
            "boundary": _MIND_BOUNDARY,
        }

    def prompt_block(self) -> str:
        """Compact self-state text injected into the model prompt or conversation."""
        lines = [
            "Cairn self-observation (generated from your own actions and tool results; "
            "advisory only):",
            f"- Goal: {self.goal or 'reach the operator gate safely'}",
            (
                f"- State: phase={self.phase} mode={self.mode} attempt={self.attempt} "
                f"verdict={self.verdict} confidence={self.confidence:.2f}"
            ),
        ]
        last_actions = list(self.actions)[-3:]
        if last_actions:
            lines.append(
                "- Recent actions: "
                + "; ".join(
                    f"{item.get('tool')}={'ok' if item.get('ok') else 'failed'}"
                    f"(status {item.get('status')})"
                    for item in last_actions
                )
            )
        if self.active_blocker:
            blocker = self.active_blocker
            lines.append(
                f"- Active blocker: {blocker.get('code')} — {blocker.get('summary')} "
                f"[citations: {', '.join(str(c) for c in blocker.get('citations', []))}]"
            )
        if self.next_action:
            action = self.next_action
            steps = action.get("steps")
            lines.append(f"- Next safe action: {action.get('title')}")
            if isinstance(steps, list) and steps:
                for index, step in enumerate(steps, 1):
                    lines.append(f"  {index}. {step}")
            if action.get("retryable") is False:
                lines.append("- Do not retry the failed call; use the next safe action above.")
        elif self.verdict == "completed":
            lines.append("- Next safe action: none; the operation completed.")
        else:
            lines.append(
                "- Next safe action: continue with the smallest registered tool call that "
                "advances the phase through the deterministic gates."
            )
        if self.exhausted_tools:
            lines.append("- Exhausted calls (never repeat): " + ", ".join(self.exhausted_tools))
        if self.self_model:
            model = self.self_model
            lines.append(
                "- Self-model: "
                f"parameters={model.get('parameter_count', 'unknown')} "
                f"weights={model.get('weights_sha256', '')} "
                f"training_runs={model.get('training_runs', 0)} "
                f"held_out={model.get('candidate_score', 'n/a')}"
            )
        return "\n".join(lines)

    def observation_message(self) -> str:
        return self.prompt_block()

    def has_observations(self) -> bool:
        return bool(self.actions or self.active_blocker or self.observations)

    def learning_facts(self) -> dict[str, Any]:
        """Scalars merged into experience facts so learning sees the mind state."""
        blocker_code = (
            str(self.active_blocker.get("code")) if self.active_blocker is not None else "none"
        )
        remedy_code = "none"
        if self.next_action is not None:
            remedy = self.next_action.get("remedy")
            if isinstance(remedy, Mapping):
                remedy_code = str(remedy.get("code") or "none")
        return {
            "mind_phase": self.phase,
            "mind_verdict": self.verdict,
            "mind_blocker": blocker_code,
            "mind_remedy": remedy_code,
            "mind_confidence": round(self.confidence, 3),
            "mind_exhausted": len(self.exhausted_tools),
        }

    # ----------------------------------------------------------------- helpers

    def _push_observation(self, text: str) -> None:
        cleaned = " ".join(str(text).split())[:300]
        if cleaned:
            self.observations.append(cleaned)

    def _push_hypothesis(self, text: str) -> None:
        cleaned = " ".join(str(text).split())[:300]
        if cleaned and (not self.hypotheses or self.hypotheses[-1] != cleaned):
            self.hypotheses.append(cleaned)

    def _push_reflection(self, text: str) -> None:
        cleaned = " ".join(str(text).split())[:400]
        if cleaned and (not self.reflections or self.reflections[-1] != cleaned):
            self.reflections.append(cleaned)

    def _observe_text(self, prefix: str, value: Any) -> None:
        if isinstance(value, str) and value.strip():
            self._push_observation(f"{prefix}: {value.strip()[:240]}")

    def _result_summary(self, data: Mapping[str, Any]) -> str:
        result = data.get("result")
        if isinstance(result, Mapping):
            for key in ("reason", "verdict", "mode", "error", "detail"):
                value = result.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()[:200]
        return ""

    @staticmethod
    def _text(value: Any) -> str:
        return value.strip() if isinstance(value, str) else ""

    @staticmethod
    def _int(value: Any) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _num(value: Any) -> float:
        try:
            return round(float(value), 4)
        except (TypeError, ValueError):
            return 0.0
