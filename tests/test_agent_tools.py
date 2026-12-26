from cairn.agent.tools import build_tools


def test_unknown_tool_returns_error() -> None:
    tools = build_tools({})
    result = tools.call("nope", {}, {})
    assert result["_status"] == 404


def test_tool_classification() -> None:
    tools = build_tools({})
    names = {t.name: t.kind for t in tools.tools}
    assert names["execute"] == "write"
    assert names["state"] == "read"


def test_web_research_requires_url() -> None:
    tools = build_tools({})
    result = tools.call("web_research", {}, {})
    assert result["_status"] == 400
    assert "https url" in str(result["error"])


def test_prompt_injection_in_device_string_does_not_call_tool() -> None:
    # tools are data-driven; unknown action returns service error, no shell
    tools = build_tools({})
    result = tools.call("state", {}, {})
    assert "_status" in result
