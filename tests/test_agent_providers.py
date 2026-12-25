import json

import pytest

from cairn.agent.providers import ProviderConfig, ProviderError, create_provider


def test_openai_tool_round_trip() -> None:
    def transport(url, body, headers, timeout):
        return json.dumps(
            {
                "choices": [
                    {
                        "message": {
                            "content": "ok",
                            "tool_calls": [
                                {
                                    "id": "c1",
                                    "function": {"name": "doctor", "arguments": '{"x": 1}'},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5},
            }
        ).encode()

    from cairn.agent.providers import ToolDefinition

    provider = create_provider(
        ProviderConfig(provider="openai", model="m", api_key="secret"),
        transport=transport,
    )
    result = provider.complete(
        [{"role": "user", "content": "q"}],
        tools=[ToolDefinition("doctor", "doc", {"type": "object"})],
    )
    assert result.tool_calls[0].name == "doctor"
    assert result.tool_calls[0].arguments == {"x": 1}
    assert result.usage.total_tokens == 5


def test_malformed_reply_raises() -> None:
    provider = create_provider(
        ProviderConfig(provider="openai", model="m", api_key="k"),
        transport=lambda *_: b"not json",
    )
    with pytest.raises(ProviderError):
        provider.complete([{"role": "user", "content": "q"}])


def test_transport_error_propagates() -> None:
    def transport(url, body, headers, timeout):
        raise ProviderError("boom")

    provider = create_provider(
        ProviderConfig(provider="openai", model="m", api_key="supersecret"),
        transport=transport,
    )
    with pytest.raises(ProviderError, match="boom"):
        provider.complete([{"role": "user", "content": "q"}])
