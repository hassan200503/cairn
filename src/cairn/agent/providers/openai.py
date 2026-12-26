"""OpenAI chat-completions provider."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from cairn.agent.providers.base import (
    Completion,
    Message,
    ProviderConfig,
    ProviderError,
    ToolCall,
    ToolDefinition,
    Transport,
    Usage,
    _as_messages,
    _http_post_json,
    _parse_tool_arguments,
)


class OpenAIProvider:
    def __init__(self, config: ProviderConfig, *, transport: Transport | None = None) -> None:
        self.config = config
        self._transport = transport if transport is not None else _http_post_json
        if not config.enabled:
            raise ProviderError("agent model is not configured (CAIRN_AGENT_MODEL)")

    @property
    def base_url(self) -> str:
        return self.config.validated_base_url("https://api.openai.com/v1")

    def complete(
        self,
        messages: Sequence[Message | Mapping[str, Any]],
        *,
        tools: Sequence[ToolDefinition] | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.0,
        timeout_s: float | None = None,
    ) -> Completion:
        normalized = _as_messages(messages)
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": [self._message_to_payload(message) for message in normalized],
            "temperature": temperature,
            "max_tokens": max_tokens if max_tokens is not None else self.config.max_tokens,
        }
        if tools:
            payload["tools"] = [tool.to_openai() for tool in tools]
            payload["tool_choice"] = "auto"
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        url = f"{self.base_url}/chat/completions"
        timeout = timeout_s if timeout_s is not None else self.config.timeout_s
        raw = self._request_with_retries(url, body, headers, timeout)
        return self._parse(raw)

    def _request_with_retries(
        self, url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> bytes:
        last_error: ProviderError | None = None
        attempts = self.config.retries + 1
        for attempt in range(attempts):
            try:
                return self._transport(url, body, headers, timeout)
            except ProviderError as exc:
                last_error = exc
                if attempt + 1 >= attempts:
                    break
        assert last_error is not None
        raise last_error

    def _parse(self, raw: bytes) -> Completion:
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderError("provider returned invalid JSON") from exc
        if not isinstance(envelope, dict):
            raise ProviderError("provider response is not a JSON object")
        choices = envelope.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ProviderError("provider response has no choices")
        first = choices[0]
        if not isinstance(first, Mapping):
            raise ProviderError("provider choice is invalid")
        message = first.get("message")
        if not isinstance(message, Mapping):
            raise ProviderError("provider response has no message")
        content = message.get("content")
        content_text = "" if content is None else str(content)
        reasoning_raw = message.get("reasoning_content")
        if reasoning_raw is None:
            reasoning_raw = message.get("reasoning")
        reasoning_text = "" if reasoning_raw is None else str(reasoning_raw)
        tool_calls: list[ToolCall] = []
        raw_tool_calls = message.get("tool_calls")
        if isinstance(raw_tool_calls, list):
            for item in raw_tool_calls:
                if not isinstance(item, Mapping):
                    continue
                function = item.get("function")
                if not isinstance(function, Mapping):
                    continue
                name = function.get("name")
                if not isinstance(name, str) or not name:
                    continue
                arguments, raw_arguments = _parse_tool_arguments(function.get("arguments"))
                tool_calls.append(
                    ToolCall(
                        id=str(item.get("id", "")),
                        name=name,
                        arguments=arguments,
                        raw_arguments=raw_arguments,
                    )
                )
        finish_reason = first.get("finish_reason")
        stop_reason = str(finish_reason) if finish_reason is not None else "end_turn"
        usage_raw = envelope.get("usage")
        usage = Usage()
        if isinstance(usage_raw, Mapping):
            usage = Usage(
                input_tokens=int(usage_raw.get("prompt_tokens", 0) or 0),
                output_tokens=int(usage_raw.get("completion_tokens", 0) or 0),
                total_tokens=int(usage_raw.get("total_tokens", 0) or 0),
            )
        if usage.total_tokens == 0:
            usage = Usage(
                input_tokens=usage.input_tokens,
                output_tokens=usage.output_tokens,
                total_tokens=usage.input_tokens + usage.output_tokens,
            )
        return Completion(
            content=content_text,
            reasoning=reasoning_text,
            tool_calls=tuple(tool_calls),
            stop_reason=stop_reason,
            usage=usage,
            model=(
                envelope.get("model")
                if isinstance(envelope.get("model"), str)
                else self.config.model
            ),
            raw=envelope,
        )

    @staticmethod
    def _message_to_payload(message: Message) -> dict[str, Any]:
        payload: dict[str, Any] = {"role": message.role}
        if message.content is not None:
            payload["content"] = message.content
        if message.tool_call_id is not None:
            payload["tool_call_id"] = message.tool_call_id
        if message.tool_calls:
            payload["tool_calls"] = [
                {
                    "id": call.id,
                    "type": "function",
                    "function": {
                        "name": call.name,
                        "arguments": json.dumps(call.arguments, sort_keys=True),
                    },
                }
                for call in message.tool_calls
            ]
        if message.name is not None:
            payload["name"] = message.name
        return payload
