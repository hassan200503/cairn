from collections.abc import Sequence
from typing import Any

from cairn.agent.loop import AgentLoop
from cairn.agent.providers.base import Completion, Message, ToolCall, ToolDefinition, Usage
from cairn.agent.tools import build_tools


class FakeProvider:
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
                content="I will inspect Cairn state first.",
                reasoning="The operator wants a safe flash. Start with state and doctor.",
                tool_calls=(
                    ToolCall(id="c1", name="state", arguments={}),
                    ToolCall(id="c2", name="doctor", arguments={}),
                ),
                stop_reason="tool_calls",
                usage=Usage(input_tokens=10, output_tokens=5, total_tokens=15),
            )
        return Completion(
            content="Evidence is incomplete; stop for operator confirmation.",
            reasoning="No real write is allowed from the model.",
            stop_reason="end_turn",
            usage=Usage(input_tokens=8, output_tokens=4, total_tokens=12),
        )


def test_agent_loop_emits_thinking_and_tool_lifecycle() -> None:
    events: list[dict[str, Any]] = []
    loop = AgentLoop(FakeProvider(), build_tools({}), on_event=events.append)
    result = loop.run("check state", context={})
    kinds = [event["type"] for event in events]
    assert "agent_started" in kinds
    assert "thinking" in kinds
    assert "assistant" in kinds
    assert kinds.count("tool_started") == 2
    assert kinds.count("tool_finished") == 2
    assert kinds[-1] == "agent_finished"
    assert any(event.get("reasoning") for event in events if event["type"] == "thinking")
    assert result.steps == 2
    assert result.stopped_reason == "completed"
    assert result.final_text.startswith("Evidence is incomplete")
    assert result.usage_input_tokens == 18


def test_agent_loop_retries_transient_read_once_and_never_retries_write() -> None:
    attempts = {"read": 0, "write": 0}

    def flaky_read(args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        attempts["read"] += 1
        if attempts["read"] == 1:
            return {"_status": 409, "error": "probe timed out"}
        return {"_status": 200, "ok": True}

    def failing_write(args: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        attempts["write"] += 1
        return {"_status": 409, "error": "gate refused"}

    class OneCallProvider:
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
                    content="Run read then write.",
                    reasoning="Test the retry policy.",
                    tool_calls=(
                        ToolCall(id="r1", name="read_probe", arguments={}),
                        ToolCall(id="w1", name="write_probe", arguments={}),
                    ),
                    stop_reason="tool_calls",
                    usage=Usage(input_tokens=1, output_tokens=1, total_tokens=2),
                )
            return Completion(
                content="Done.",
                reasoning="Tools returned.",
                stop_reason="end_turn",
                usage=Usage(input_tokens=1, output_tokens=1, total_tokens=2),
            )

    from cairn.agent.tools import Tool, ToolRegistry

    registry = ToolRegistry(
        tools=[
            Tool("read_probe", "read", {}, "read", flaky_read),
            Tool("write_probe", "write", {}, "write", failing_write),
        ]
    )
    events: list[dict[str, Any]] = []
    loop = AgentLoop(OneCallProvider(), registry, on_event=events.append)
    result = loop.run("retry test")
    assert attempts["read"] == 2
    assert attempts["write"] == 1
    assert any(event["type"] == "tool_retry" for event in events)
    read_results = [
        entry.payload
        for entry in result.trace
        if entry.kind == "tool" and entry.payload["name"] == "read_probe"
    ]
    assert read_results[-1]["status"] == 200


def test_agent_loop_reports_provider_error_without_raising() -> None:
    from cairn.agent.providers.base import ProviderError

    class FailingProvider:
        config = type("Config", (), {"provider": "nvidia", "model": "test-model"})()

        def complete(
            self,
            messages: Sequence[Message | dict[str, Any]],
            *,
            tools: Sequence[ToolDefinition] | None = None,
            max_tokens: int | None = None,
            temperature: float = 0.0,
            timeout_s: float | None = None,
        ) -> Completion:
            raise ProviderError("provider request timed out after 60 s")

    events: list[dict[str, Any]] = []
    loop = AgentLoop(FailingProvider(), build_tools({}), on_event=events.append)
    result = loop.run("check state", context={})
    assert result.stopped_reason == "provider_error"
    assert "provider request timed out after 60 s" in result.final_text
    assert [entry.kind for entry in result.trace] == ["provider_error"]
    assert any(event["type"] == "provider_error" for event in events)
    assert events[-1]["type"] == "agent_finished"
    assert events[-1]["stopped_reason"] == "provider_error"
