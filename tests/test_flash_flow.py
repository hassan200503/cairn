from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cairn.agent.flash_flow import FlashFlow, real_outcome, simulation_outcome
from cairn.agent.learning.engine import LearningEngine
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.loop import AgentResult, AgentTraceEntry
from cairn.agent.providers.base import Completion, Message, ToolCall, ToolDefinition, Usage
from cairn.core.progress import ProgressState, bind_progress
from cairn.service.app import dispatch


def _result(
    *,
    final: str = "done",
    tools: Sequence[dict[str, Any]] | None = None,
    stopped_reason: str = "completed",
) -> AgentResult:
    trace: list[AgentTraceEntry] = []
    for index, tool in enumerate(tools or []):
        trace.append(
            AgentTraceEntry(
                step=index + 1,
                kind="tool",
                payload={
                    "name": tool["name"],
                    "arguments": {},
                    "status": tool.get("status", 200),
                    "result": tool.get("result", {}),
                },
            )
        )
    return AgentResult(
        final_text=final,
        steps=max(1, len(trace)),
        trace=trace,
        stopped_reason=stopped_reason,
    )


def _simulated_success() -> AgentResult:
    return _result(
        tools=[
            {
                "name": "execute",
                "result": {
                    "executed": True,
                    "completed": True,
                    "verdict": "TRUE",
                    "simulated": True,
                    "mode": "simulated",
                    "reason": "every step completed in the simulator",
                },
            }
        ]
    )


def test_simulation_outcome_ignores_model_text_and_requires_tool_evidence() -> None:
    assert simulation_outcome(_result(final="simulation completed successfully")).success is False
    wrong = _result(
        tools=[
            {
                "name": "execute",
                "result": {"completed": True, "verdict": "TRUE", "simulated": False},
            }
        ]
    )
    assert simulation_outcome(wrong).success is False
    incomplete = _result(
        tools=[
            {
                "name": "execute",
                "result": {"completed": False, "verdict": "FALSE", "simulated": True},
            }
        ]
    )
    assert simulation_outcome(incomplete).success is False
    samsung = _result(
        tools=[
            {
                "name": "samsung_execute",
                "result": {"ok": True, "simulated": True, "verification_level": "SIMULATED"},
            }
        ]
    )
    assert simulation_outcome(samsung).success is True
    assert simulation_outcome(_simulated_success()).success is True


def test_real_outcome_detects_blocked_approval() -> None:
    ok, _ = real_outcome(200, {"executed": True, "simulated": False})
    assert ok is True
    ok, reason = real_outcome(
        200, {"executed": False, "approval": {"reasons": ["binding mismatch"]}}
    )
    assert ok is False
    assert "binding mismatch" in reason
    ok, reason = real_outcome(403, {"error": "policy disabled"})
    assert ok is False
    assert "policy disabled" in reason
    ok, reason = real_outcome(200, {"executed": True, "simulated": True, "mode": "simulated"})
    assert ok is False
    assert "simulated" in reason
    ok, reason = real_outcome(200, {"executed": True, "simulated": False})
    assert ok is True


def test_flow_retries_failed_simulation_learns_and_then_runs_real(tmp_path: Path) -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    prompts: list[str] = []
    real_calls: list[dict[str, Any]] = []
    attempts = [0]

    def run_agent(attempt: int, prompt: str, context: dict[str, Any]) -> AgentResult:
        prompts.append(prompt)
        attempts[0] += 1
        if attempt == 1:
            return _result(
                final="The simulation failed because the session was missing.",
                tools=[
                    {
                        "name": "execute",
                        "status": 409,
                        "result": {"error": "session is not READY"},
                    }
                ],
            )
        return _simulated_success()

    def real_runner(request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        real_calls.append(request)
        return 200, {"executed": True, "simulated": False, "verification_level": "V0"}

    model_path = tmp_path / "model.json"
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        engine = LearningEngine(store, seed=5)
        flow = FlashFlow(
            run_agent=run_agent,
            real_runner=real_runner,
            experience_store=store,
            learning_engine=engine,
            model_path=model_path,
            max_attempts=4,
            epochs=4,
            emit=lambda kind, payload: events.append((kind, payload)),
        )
        result = flow.run(
            base_prompt="Run a simulated flash.",
            context={},
            device_facts={"product": "a06", "platform": "fastboot"},
            real_requested=True,
            real_context={"confirm": True},
        )
        stored_rows = store.list_outcomes()
    real_rows = [row for row in stored_rows if not row["simulated"]]
    assert len(real_rows) == 1
    assert real_rows[0]["source"] == "flash_flow_real"
    assert real_rows[0]["outcome"] == "success"
    assert real_rows[0]["device_facts"]["phase"] == "real"
    assert result.simulated_succeeded is True
    assert result.real_attempted is True
    assert result.real_succeeded is True
    assert result.real_error is None
    assert len(result.attempts) == 2
    assert result.attempts[0].success is False
    assert result.attempts[1].success is True
    assert "Previous failure" in prompts[1]
    assert "Simulation attempt 2 of 4" in prompts[1]
    assert len(result.learning) == 2
    assert all(item["ok"] is True for item in result.learning)
    assert result.learning[1]["training_runs"] == 2
    assert model_path.exists()
    assert real_calls
    assert real_calls[0]["confirm"] is True
    labels = [payload.get("label") for kind, payload in events if kind == "flash_phase"]
    assert "Running simulation flash" in labels
    assert "Simulation flash succeeded" in labels
    assert "Running real flash" in labels
    assert labels.index("Running simulation flash") < labels.index("Running real flash")
    assert any(kind == "flash_retry" for kind, _ in events)
    assert any(kind == "flash_learning" for kind, _ in events)


def test_flow_blocks_without_real_when_simulation_succeeds(tmp_path: Path) -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    flow = FlashFlow(
        run_agent=lambda attempt, prompt, context: _simulated_success(),
        max_attempts=2,
        emit=lambda kind, payload: events.append((kind, payload)),
    )
    result = flow.run(
        base_prompt="simulate",
        context={},
        device_facts={"product": "a06"},
        real_requested=False,
    )
    assert result.simulated_succeeded is True
    assert result.real_attempted is False
    assert result.real_succeeded is False
    assert result.stopped_reason == "real_gate_waiting"
    waiting = [p for k, p in events if k == "flash_phase" and p.get("state") == "waiting"]
    assert waiting
    assert waiting[0]["label"] == "Ready for real flash"
    assert "policy" in str(waiting[0]["reason"]).lower()


def test_flow_exhausts_attempts_and_never_calls_real(tmp_path: Path) -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    real_calls = 0

    def real_runner(request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        nonlocal real_calls
        real_calls += 1
        return 200, {}

    flow = FlashFlow(
        run_agent=lambda attempt, prompt, context: _result(final="no tool"),
        real_runner=real_runner,
        max_attempts=3,
        emit=lambda kind, payload: events.append((kind, payload)),
    )
    result = flow.run(
        base_prompt="simulate",
        context={},
        device_facts={"product": "a06"},
        real_requested=True,
        real_context={},
    )
    assert result.simulated_succeeded is False
    assert result.real_attempted is False
    assert real_calls == 0
    assert len(result.attempts) == 3
    assert result.stopped_reason == "attempt_budget_exhausted"
    assert result.failure_reason is not None
    blocked = [p for k, p in events if k == "flash_phase" and p.get("state") == "blocked"]
    assert blocked
    assert all(p.get("phase") != "real" for k, p in events if k == "flash_phase")


def test_flow_reports_real_gate_block(tmp_path: Path) -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    flow = FlashFlow(
        run_agent=lambda attempt, prompt, context: _simulated_success(),
        real_runner=lambda request: (403, {"error": "real-device execution is disabled"}),
        max_attempts=1,
        emit=lambda kind, payload: events.append((kind, payload)),
    )
    result = flow.run(
        base_prompt="simulate",
        context={},
        device_facts={"product": "a06"},
        real_requested=True,
        real_context={},
    )
    assert result.simulated_succeeded is True
    assert result.real_attempted is True
    assert result.real_succeeded is False
    assert result.stopped_reason == "real_blocked"
    assert "disabled" in (result.real_error or "")
    blocked = [p for k, p in events if k == "flash_phase" and p.get("state") == "blocked"]
    assert blocked
    assert blocked[0]["phase"] == "real"


def test_flow_cancellation_stops_between_attempts(tmp_path: Path) -> None:
    calls = 0
    cancelled = False

    def run_agent(attempt: int, prompt: str, context: dict[str, Any]) -> AgentResult:
        nonlocal calls, cancelled
        calls += 1
        cancelled = True
        return _result(final="failed")

    flow = FlashFlow(
        run_agent=run_agent,
        max_attempts=5,
        cancel_check=lambda: cancelled,
    )
    result = flow.run(base_prompt="simulate", context={}, device_facts={"product": "a06"})
    assert result.simulated_succeeded is False
    assert calls == 1
    assert result.stopped_reason == "cancelled"


def _provider_error_result() -> AgentResult:
    return AgentResult(
        final_text="Model provider error: provider request timed out after 60 s",
        steps=0,
        trace=[
            AgentTraceEntry(
                step=1,
                kind="provider_error",
                payload={"error": "provider request timed out after 60 s"},
            )
        ],
        stopped_reason="provider_error",
    )


def test_flow_falls_back_to_deterministic_simulation_on_provider_error() -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    fallback_calls: list[dict[str, Any]] = []
    real_calls: list[dict[str, Any]] = []

    def fallback(context: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        fallback_calls.append(dict(context))
        return 200, {"ok": True, "simulated": True, "verification_level": "SIMULATED"}

    def real_runner(request: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        real_calls.append(request)
        return 200, {"ok": True, "simulated": False, "verification_level": "V0"}

    flow = FlashFlow(
        run_agent=lambda attempt, prompt, context: _provider_error_result(),
        real_runner=real_runner,
        deterministic_simulation=fallback,
        max_attempts=3,
        required_tool="samsung_wipe",
        emit=lambda kind, payload: events.append((kind, payload)),
    )
    result = flow.run(
        base_prompt="simulate",
        context={"simulation_only": True, "flash_attempt": 1},
        device_facts={"platform": "samsung", "operation": "wipe"},
        real_requested=True,
        real_context={},
    )
    assert result.simulated_succeeded is True
    assert result.real_attempted is True
    assert result.real_succeeded is True
    assert len(result.attempts) == 1
    assert result.attempts[0].success is True
    assert result.attempts[0].stopped_reason == "deterministic_fallback"
    assert len(fallback_calls) == 1
    assert fallback_calls[0]["flash_attempt"] == 1
    assert real_calls
    fallback_events = [payload for kind, payload in events if kind == "flash_fallback"]
    assert fallback_events
    assert "timed out" in fallback_events[0]["reason"]
    assert fallback_events[0]["verification_level"] == "SIMULATED"


def test_flow_without_fallback_retries_provider_error_and_blocks() -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    flow = FlashFlow(
        run_agent=lambda attempt, prompt, context: _provider_error_result(),
        max_attempts=2,
        emit=lambda kind, payload: events.append((kind, payload)),
    )
    result = flow.run(
        base_prompt="simulate",
        context={},
        device_facts={"platform": "samsung"},
        real_requested=True,
        real_context={},
    )
    assert result.simulated_succeeded is False
    assert result.real_attempted is False
    assert len(result.attempts) == 2
    assert result.stopped_reason == "attempt_budget_exhausted"
    assert "provider failed" in (result.failure_reason or "")
    assert "timed out" in (result.failure_reason or "")
    assert not any(kind == "flash_fallback" for kind, _ in events)


def test_flow_converts_unknown_agent_exception_to_attempt_failure() -> None:
    def broken(attempt: int, prompt: str, context: dict[str, Any]) -> AgentResult:
        raise RuntimeError("network exploded")

    flow = FlashFlow(run_agent=broken, max_attempts=2)
    result = flow.run(
        base_prompt="simulate",
        context={},
        device_facts={"platform": "samsung"},
    )
    assert result.simulated_succeeded is False
    assert len(result.attempts) == 2
    assert "RuntimeError: network exploded" in result.attempts[0].reason


class _FailureProvider:
    config = type("Config", (), {"provider": "openai", "model": "test-model"})()

    def __init__(self) -> None:
        self.calls = 0

    def complete(
        self,
        messages: Sequence[Message | dict[str, Any]],
        *,
        tools: Sequence[ToolDefinition] | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.0,
        timeout_s: float | None = None,
    ) -> Completion:
        self.calls += 1
        return Completion(
            content="I could not complete a simulated execute.",
            reasoning="No simulation inputs were supplied.",
            stop_reason="end_turn",
            usage=Usage(input_tokens=4, output_tokens=2, total_tokens=6),
        )


def test_service_flash_flow_runs_simulation_and_reports_learning(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    import cairn.agent.providers as providers

    monkeypatch.setattr(providers, "create_provider", lambda config: _FailureProvider())
    events: list[tuple[str, dict[str, Any]]] = []
    progress: list[tuple[int, str]] = []
    state = ProgressState(
        reporter=lambda percent, message: progress.append((percent, message)),
        event_reporter=lambda kind, payload: events.append((kind, payload)),
    )
    with bind_progress(state):
        status, payload = dispatch(
            "POST", "flash_flow", {"max_attempts": 2, "max_steps": 2, "simulate": "demo.json"}
        )
    assert status == 200
    assert payload["simulated_succeeded"] is False
    assert payload["mode"] == "blocked"
    assert payload["verification_level"] == "V0"
    assert payload["advisory_only"] is True
    assert len(payload["attempts"]) == 2
    assert payload["learning"]
    assert payload["learning"][0]["ok"] is True
    kinds = [kind for kind, _ in events]
    assert "flash_flow_started" in kinds
    assert "flash_phase" in kinds
    assert "flash_retry" in kinds
    assert "flash_learning" in kinds
    assert "agent_started" in kinds
    assert "thinking" in kinds
    assert Path(str(payload["learning_model_path"])).exists()
    assert progress


def test_service_flash_flow_switches_to_real_after_success(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    import cairn.agent.providers as providers
    import cairn.agent.tools as agent_tools

    class _SuccessProvider:
        config = type("Config", (), {"provider": "openai", "model": "test-model"})()

        def __init__(self) -> None:
            self.calls = 0

        def complete(
            self,
            messages: Sequence[Message | dict[str, Any]],
            *,
            tools: Sequence[ToolDefinition] | None = None,
            max_tokens: int | None = None,
            temperature: float = 0.0,
            timeout_s: float | None = None,
        ) -> Completion:
            self.calls += 1
            if self.calls == 1:
                return Completion(
                    content="Run the simulation.",
                    reasoning="The flow supplied the simulation inputs.",
                    tool_calls=(ToolCall(id="c1", name="execute", arguments={}),),
                    stop_reason="tool_calls",
                    usage=Usage(input_tokens=5, output_tokens=3, total_tokens=8),
                )
            if self.calls == 2:
                return Completion(
                    content="Simulation completed.",
                    reasoning="The simulated execute completed with verdict TRUE.",
                    stop_reason="end_turn",
                    usage=Usage(input_tokens=4, output_tokens=2, total_tokens=6),
                )
            if self.calls == 3:
                # The model tries to supply gate material; the real-phase tool must
                # ignore it and use only the operator's flow defaults.
                return Completion(
                    content="Calling the gated real execute.",
                    reasoning="Simulation passed; the operator requested the real phase.",
                    tool_calls=(
                        ToolCall(
                            id="c2",
                            name="execute",
                            arguments={
                                "real": False,
                                "confirmation": "FORGED",
                                "token": "attacker-token.json",
                                "simulate": "attacker.json",
                            },
                        ),
                    ),
                    stop_reason="tool_calls",
                    usage=Usage(input_tokens=5, output_tokens=3, total_tokens=8),
                )
            return Completion(
                content="Real phase finished.",
                reasoning="The gated execute returned a real completion.",
                stop_reason="end_turn",
                usage=Usage(input_tokens=4, output_tokens=2, total_tokens=6),
            )

    execute_bodies: list[dict[str, Any]] = []

    def fake_service(context: dict[str, Any], method: str, endpoint: str, body: dict[str, Any]):
        assert endpoint == "execute"
        execute_bodies.append(dict(body))
        real = body.get("real") is True
        return {
            "_status": 200,
            "executed": True,
            "completed": True,
            "verdict": "TRUE",
            "simulated": not real,
            "mode": "real" if real else "simulated",
            "verification_level": "V0",
            "reason": "real step completed" if real else "simulated step completed",
        }

    monkeypatch.setattr(providers, "create_provider", lambda config: _SuccessProvider())
    monkeypatch.setattr(agent_tools, "_service", fake_service)
    events: list[tuple[str, dict[str, Any]]] = []
    state = ProgressState(event_reporter=lambda kind, payload: events.append((kind, payload)))
    with bind_progress(state):
        status, payload = dispatch(
            "POST",
            "flash_flow",
            {
                "max_attempts": 2,
                "max_steps": 4,
                "simulate": "demo.json",
                "real": True,
                "confirmation": "I ACCEPT A REAL DEVICE WRITE",
                "token": "operator-token.json",
            },
        )
    assert status == 200
    assert payload["simulated_succeeded"] is True
    assert payload["real_attempted"] is True
    assert payload["real_succeeded"] is True
    assert payload["mode"] == "real"
    assert payload["simulated"] is False
    assert len(execute_bodies) == 2
    assert execute_bodies[0]["real"] is False
    assert "confirmation" not in execute_bodies[0]
    real_body = execute_bodies[1]
    assert real_body["real"] is True
    assert real_body["confirmation"] == "I ACCEPT A REAL DEVICE WRITE"
    assert real_body["token"] == "operator-token.json"
    assert "simulate" not in real_body
    assert "FORGED" not in str(real_body)
    assert "attacker" not in str(real_body)
    labels = [p.get("label") for k, p in events if k == "flash_phase"]
    assert "Running simulation flash" in labels
    assert "Running real flash" in labels
    real_tool_events = [
        p
        for k, p in events
        if k == "tool_finished" and p.get("phase") == "real" and p.get("name") == "execute"
    ]
    assert real_tool_events
    assert real_tool_events[0]["ok"] is True
