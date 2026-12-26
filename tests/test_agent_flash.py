from collections.abc import Sequence
from typing import Any

from cairn.agent.providers.base import Completion, Message, ToolCall, ToolDefinition, Usage
from cairn.core.progress import ProgressState, bind_progress
from cairn.service.app import dispatch


class FakeProvider:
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
                content="I will read the host state first.",
                reasoning="No device evidence is present yet; start read-only.",
                tool_calls=(ToolCall(id="c1", name="state", arguments={}),),
                stop_reason="tool_calls",
                usage=Usage(input_tokens=5, output_tokens=3, total_tokens=8),
            )
        return Completion(
            content="Device evidence is incomplete. Stop and ask the operator.",
            reasoning="I cannot write without a verified plan and approval.",
            stop_reason="end_turn",
            usage=Usage(input_tokens=4, output_tokens=2, total_tokens=6),
        )


def test_flash_now_streams_agent_activity(monkeypatch) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    import cairn.agent.providers as providers

    monkeypatch.setattr(providers, "create_provider", lambda config: FakeProvider())
    events: list[tuple[str, dict[str, object]]] = []
    progress: list[tuple[int, str]] = []
    state = ProgressState(
        reporter=lambda percent, message: progress.append((percent, message)),
        event_reporter=lambda kind, payload: events.append((kind, payload)),
    )
    with bind_progress(state):
        status, payload = dispatch("POST", "flash_now", {"max_steps": 4})
    assert status == 200
    kinds = [kind for kind, _ in events]
    assert "agent_configured" in kinds
    assert "agent_started" in kinds
    assert "thinking" in kinds
    assert "assistant" in kinds
    assert "tool_started" in kinds
    assert "tool_finished" in kinds
    assert "agent_finished" in kinds
    assert payload["stopped_reason"] == "completed"
    assert payload["verification_level"] == "V0"
    assert payload["simulated"] is False
    assert progress
    assert payload["trace"]
