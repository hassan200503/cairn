import json
import urllib.error

import pytest

from cairn.agent.providers import ProviderConfig, ProviderError, create_provider
from cairn.agent.providers.base import _http_post_json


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


def test_openai_reasoning_content_is_parsed() -> None:
    def transport(url, body, headers, timeout):
        return json.dumps(
            {
                "choices": [
                    {
                        "message": {
                            "content": "",
                            "reasoning_content": "Check the device first.",
                            "tool_calls": [
                                {
                                    "id": "c1",
                                    "function": {"name": "state", "arguments": "{}"},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ]
            }
        ).encode()

    provider = create_provider(
        ProviderConfig(provider="deepseek", model="m", api_key="k"),
        transport=transport,
    )
    result = provider.complete([{"role": "user", "content": "q"}])
    assert result.reasoning == "Check the device first."
    assert result.tool_calls[0].name == "state"


def test_claude_thinking_block_is_parsed() -> None:
    def transport(url, body, headers, timeout):
        return json.dumps(
            {
                "content": [
                    {"type": "thinking", "thinking": "Plan the checks."},
                    {"type": "text", "text": "Done thinking."},
                ],
                "stop_reason": "end_turn",
            }
        ).encode()

    provider = create_provider(
        ProviderConfig(provider="claude", model="m", api_key="k"),
        transport=transport,
    )
    result = provider.complete([{"role": "user", "content": "q"}])
    assert result.reasoning == "Plan the checks."
    assert result.content == "Done thinking."


def test_transport_error_propagates() -> None:
    def transport(url, body, headers, timeout):
        raise ProviderError("boom")

    provider = create_provider(
        ProviderConfig(provider="openai", model="m", api_key="supersecret"),
        transport=transport,
    )
    with pytest.raises(ProviderError, match="boom"):
        provider.complete([{"role": "user", "content": "q"}])


@pytest.mark.parametrize(
    "raised",
    [
        TimeoutError("timed out"),
        urllib.error.URLError(TimeoutError("timed out")),
    ],
)
def test_http_timeout_reports_the_duration(monkeypatch, raised: Exception) -> None:
    def fake_urlopen(request, timeout):
        raise raised

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    with pytest.raises(ProviderError, match=r"provider request timed out after 45 s"):
        _http_post_json("https://example.test/v1", b"{}", {}, 45.0)
