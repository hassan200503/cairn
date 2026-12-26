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
