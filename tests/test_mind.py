"""Tests for the Cairn Mind self-observation layer and cited playbooks."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cairn.agent.learning.engine import LearningEngine
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.loop import AgentLoop
from cairn.agent.mind import CairnMind
from cairn.agent.providers.base import Completion, Message, ToolCall, ToolDefinition, Usage
from cairn.core.playbooks import remedy_by_code, resolve_blocker
from cairn.samsung.capabilities import (
    CapabilityMemory,
    known_capability_blocker,
)
from cairn.samsung.plan import SamsungFlashPlan


def test_resolve_blocker_maps_hf0006_and_unknown_stays_unknown() -> None:
    remedy = resolve_blocker(
        "heimdall erase-userdata was not confirmed (exit 1, ERASE_USERDATA_UNSUPPORTED); next: ..."
    )
    assert remedy is not None
    assert remedy.code == "ERASE_USERDATA_UNSUPPORTED"
    assert remedy.citations == ("HF-0006",)
    assert remedy.retryable is False
    assert remedy.route == "recovery-wipe"
    assert any("Volume Up" in step for step in remedy.steps)
    assert resolve_blocker("something completely new failed") is None
    assert remedy_by_code("ERASE_USERDATA_UNSUPPORTED") is remedy


def test_mind_observes_hf0006_failure_and_sets_cited_next_action() -> None:
    snapshots: list[dict[str, Any]] = []
    mind = CairnMind(on_change=snapshots.append)
    mind.observe("flash_flow_started", {"mode": "real", "label": "Running real flash"})
    mind.observe("tool_started", {"name": "samsung_wipe", "step": 1})
    mind.observe(
        "tool_finished",
        {
            "name": "samsung_wipe",
            "step": 1,
            "status": 409,
            "ok": False,
            "result": {
                "error": (
                    "heimdall erase-userdata was not confirmed by the device "
                    "(exit 1, ERASE_USERDATA_UNSUPPORTED)"
                )
            },
        },
    )
    snapshot = mind.snapshot()
    assert snapshot["verdict"] == "blocked"
    assert snapshot["advisory_only"] is True
    assert snapshot["active_blocker"]["code"] == "ERASE_USERDATA_UNSUPPORTED"  # type: ignore[index]
    assert snapshot["active_blocker"]["citations"] == ["HF-0006"]  # type: ignore[index]
    next_action = snapshot["next_action"]
    assert isinstance(next_action, dict)
    assert next_action["kind"] == "operator_action"
    assert next_action["retryable"] is False
    assert next_action["remedy"]["code"] == "ERASE_USERDATA_UNSUPPORTED"  # type: ignore[index]
    assert "samsung_wipe" in snapshot["exhausted_tools"]
    assert snapshot["blockers"]
    assert snapshots
    prompt = mind.prompt_block()
    assert "Active blocker: ERASE_USERDATA_UNSUPPORTED" in prompt
    assert "Do not retry" in prompt
    assert "HF-0006" in prompt
    assert "Volume Up" in prompt


def test_mind_keeps_uncited_failures_unknown() -> None:
    mind = CairnMind()
    mind.observe(
        "tool_finished",
        {"name": "samsung_wipe", "status": 409, "ok": False, "result": {"error": "mystery"}},
    )
    snapshot = mind.snapshot()
    assert snapshot["active_blocker"]["code"] == "UNKNOWN_FAILURE"  # type: ignore[index]
    assert snapshot["active_blocker"]["citations"] == ["UNKNOWN"]  # type: ignore[index]
    assert snapshot["next_action"]["kind"] == "observe"  # type: ignore[index]
    assert snapshot["next_action"]["automatic"] is False  # type: ignore[index]
    assert "will not invent" in " ".join(snapshot["reflections"]).lower()


def test_mind_self_model_and_learning_facts_track_learning_updates() -> None:
    snapshots: list[dict[str, Any]] = []
    mind = CairnMind(on_change=snapshots.append)
    mind.observe(
        "flash_learning",
        {
            "ok": True,
            "training_runs": 3,
            "total_samples": 90,
            "parameter_count": 18500,
            "weights_sha256": "abcdef0123456789",
            "candidate_score": 0.81,
            "baseline_score": 0.5,
            "promoted": True,
            "max_sample_weight": 4.0,
            "weighted_samples": 12,
        },
    )
    snapshot = mind.snapshot()
    assert snapshot["self_model"]["parameter_count"] == 18500  # type: ignore[index]
    assert snapshot["self_model"]["max_sample_weight"] == 4.0  # type: ignore[index]
    assert "Self-model" in mind.prompt_block()
    facts = mind.learning_facts()
    assert facts["mind_blocker"] == "none"
    assert facts["mind_phase"] == "starting"
    assert facts["mind_confidence"] == 0.5


def test_capability_blocker_and_memory_are_exact_and_persistent(tmp_path: Path) -> None:
    blocker = known_capability_blocker("SM-A065F", "A065FXXS7BYJ1", "wipe")
    assert blocker is not None
    assert blocker["code"] == "ERASE_USERDATA_UNSUPPORTED"
    assert blocker["citation"] == "HF-0006"
    assert blocker["remedy"]["citations"] == ["HF-0006"]  # type: ignore[index]
    # A different firmware is not blocked by the built-in finding.
    assert known_capability_blocker("SM-A065F", "A065FXXU8BYJ2", "wipe") is None
    assert known_capability_blocker("SM-A065F", "A065FXXS7BYJ1", "flash") is None

    memory = CapabilityMemory(tmp_path)
    assert memory.blocker_for(model="A065F", pda_version="A065FXXU8BYJ2", operation="wipe") is None
    recorded = memory.record(
        model="A065F",
        pda_version="A065FXXU8BYJ2",
        operation="wipe",
        code="ERASE_USERDATA_UNSUPPORTED",
        citation="HF-0006",
    )
    assert recorded["model"] == "A065F"
    reloaded = CapabilityMemory(tmp_path)
    observed = reloaded.blocker_for(
        model="SM-A065F", pda_version="A065FXXU8BYJ2", operation="erase-userdata"
    )
    assert observed is not None
    assert observed["code"] == "ERASE_USERDATA_UNSUPPORTED"
    assert observed["remedy"]["retryable"] is False  # type: ignore[index]


class _Provider:
    config = type("Config", (), {"provider": "openai", "model": "test-model"})()

    def __init__(self) -> None:
        self.calls = 0
        self.seen_messages: list[list[Message]] = []

    def complete(
        self,
        messages: Sequence[Message | dict[str, Any]],
        *,
        tools: Sequence[ToolDefinition] | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.0,
        timeout_s: float | None = None,
    ) -> Completion:
        del tools, max_tokens, temperature, timeout_s
        self.calls += 1
        normalized = [
            item if isinstance(item, Message) else Message(role=str(item.get("role", "user")))
            for item in messages
        ]
        self.seen_messages.append(normalized)
        if self.calls == 1:
            return Completion(
                content="Check state.",
                reasoning="Start with a read-only check.",
                tool_calls=(ToolCall(id="c1", name="state", arguments={}),),
                stop_reason="tool_calls",
                usage=Usage(1, 1, 2),
            )
        return Completion(
            content="Done.",
            reasoning="State checked.",
            stop_reason="end_turn",
            usage=Usage(1, 1, 2),
        )


def test_agent_loop_feeds_self_observation_back_to_the_model() -> None:
    from cairn.agent.tools import Tool, ToolRegistry

    def read_state(args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        del args, ctx
        return {"_status": 200, "ok": True}

    registry = ToolRegistry(tools=[Tool("state", "state", {}, "read", read_state)])
    provider = _Provider()
    mind = CairnMind()
    events: list[dict[str, Any]] = []
    loop = AgentLoop(provider, registry, on_event=events.append, mind=mind)
    result = loop.run("check state", context={})
    assert result.stopped_reason == "completed"
    assert len(provider.seen_messages) == 2
    second = provider.seen_messages[1]
    assert any(
        message.role == "user" and "Cairn self-observation" in (message.content or "")
        for message in second
    )
    assert any(event["type"] == "mind_state" for event in events) is False
    assert mind.snapshot()["actions"]


def test_flash_flow_prompt_carries_previous_mind_state() -> None:
    from cairn.agent.flash_flow import FlashFlow
    from cairn.agent.loop import AgentResult, AgentTraceEntry

    prompts: list[str] = []

    def run_agent(attempt: int, prompt: str, context: dict[str, Any]) -> AgentResult:
        del context
        prompts.append(prompt)
        if attempt == 1:
            return AgentResult(
                final_text="failed",
                steps=1,
                trace=[
                    AgentTraceEntry(
                        step=1,
                        kind="tool",
                        payload={
                            "name": "samsung_wipe",
                            "arguments": {},
                            "status": 409,
                            "result": {"error": "ERASE_USERDATA_UNSUPPORTED"},
                        },
                    )
                ],
                stopped_reason="completed",
            )
        return AgentResult(
            final_text="done",
            steps=1,
            trace=[
                AgentTraceEntry(
                    step=1,
                    kind="tool",
                    payload={
                        "name": "samsung_wipe",
                        "arguments": {},
                        "status": 200,
                        "result": {"ok": True, "simulated": True},
                    },
                )
            ],
            stopped_reason="completed",
        )

    flow = FlashFlow(run_agent=run_agent, max_attempts=2, required_tool="samsung_wipe")
    result = flow.run(
        base_prompt="simulate",
        context={},
        device_facts={"platform": "samsung", "operation": "wipe"},
    )
    assert result.simulated_succeeded is True
    assert len(prompts) == 2
    assert "Cairn self-observation" in prompts[0]
    assert "ERASE_USERDATA_UNSUPPORTED" not in prompts[0]
    assert "Cairn self-observation" in prompts[1]
    assert "ERASE_USERDATA_UNSUPPORTED" in prompts[1]
    assert "HF-0006" in prompts[1]


def test_learning_reports_priority_weights_for_blocker_failures(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        for index in range(12):
            store.add(
                device_facts={"product": "a06" if index % 2 else "b13", "blocker": "none"},
                outcome="success" if index % 3 else "failure",
                simulated=True,
                strategy="flash_flow",
                errors=None if index % 3 else {"reason": "ERASE_USERDATA_UNSUPPORTED"},
            )
        engine = LearningEngine(store, seed=5)
        report = engine.fit_and_promote(epochs=3, model_path=tmp_path / "model.json")
        assert report.weighted_samples >= 1
        assert report.max_sample_weight == 4.0
        payload = report.to_dict()
        assert payload["max_sample_weight"] == 4.0
        assert payload["weighted_samples"] == report.weighted_samples


def test_service_real_wipe_refuses_known_hf0006_before_transport(tmp_path: Path) -> None:
    from cairn.samsung.plan import write_plan
    from cairn.service.app import dispatch
    from cairn.service.policy import RealExecutionPolicy

    plan = SamsungFlashPlan(
        model="A065F",
        pda_version="A065FXXS7BYJ1",
        csc_version="A065FOJM7BYJ1",
        binary_version=7,
        wipe=True,
        entries=(),
        skipped=(),
        images_dir=tmp_path,
        heimdall_version="v2.1.0",
        pit_sha256="0" * 64,
    )
    plan_path = tmp_path / "plan.json"
    write_plan(plan, plan_path)
    status, payload = dispatch(
        "POST",
        "samsung",
        {
            "action": "wipe",
            "plan": str(plan_path),
            "real": True,
            "confirmation": "I ACCEPT A REAL DEVICE WRITE",
        },
        policy=RealExecutionPolicy(enabled=True),
    )
    assert status == 409
    error = str(payload.get("error"))
    assert "capability:ERASE_USERDATA_UNSUPPORTED" in error
    assert "HF-0006" in error
    assert "Do not retry the same command" in error
    # The refusal is read-only: no journal or capability observation was written.
    assert not (tmp_path / "samsung" / "capabilities.json").exists()
