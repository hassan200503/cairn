"""Claude Messages API provider."""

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


class ClaudeProvider:
    def __init__(self, config: ProviderConfig, *, transport: Transport | None = None) -> None:
        self.config = config
        self._transport = transport if transport is not None else _http_post_json
        if not config.enabled:
            raise ProviderError("agent model is not configured (CAIRN_AGENT_MODEL)")

    @property
    def base_url(self) -> str:
        return self.config.validated_base_url("https://api.anthropic.com")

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
        system_parts: list[str] = []
        chat_messages: list[dict[str, Any]] = []
        for message in normalized:
            if message.role == "system":
                if message.content:
                    system_parts.append(message.content)
                continue
            chat_messages.append(self._message_to_payload(message))
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": chat_messages,
            "max_tokens": max_tokens if max_tokens is not None else self.config.max_tokens,
            "temperature": temperature,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        if tools:
            payload["tools"] = [tool.to_claude() for tool in tools]
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.config.api_key or "",
            "anthropic-version": "2023-06-01",
        }
        url = f"{self.base_url}/v1/messages"
        timeout = timeout_s if timeout_s is not None else self.config.timeout_s
        raw = self._transport(url, body, headers, timeout)
        return self._parse(raw)

    def _parse(self, raw: bytes) -> Completion:
        try:
            envelope = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProviderError("provider returned invalid JSON") from exc
        if not isinstance(envelope, dict):
            raise ProviderError("provider response is not a JSON object")
        content_blocks = envelope.get("content")
        content_text = ""
        reasoning_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        if isinstance(content_blocks, list):
            text_parts: list[str] = []
            for block in content_blocks:
                if not isinstance(block, Mapping):
                    continue
                block_type = block.get("type")
                if block_type == "text":
                    text = block.get("text")
                    if isinstance(text, str):
                        text_parts.append(text)
                elif block_type in {"thinking", "reasoning"}:
                    thinking = block.get("thinking", block.get("text"))
                    if isinstance(thinking, str) and thinking:
                        reasoning_parts.append(thinking)
                elif block_type == "tool_use":
                    name = block.get("name")
                    if not isinstance(name, str) or not name:
                        continue
                    arguments, raw_arguments = _parse_tool_arguments(block.get("input"))
                    if raw_arguments == "" and isinstance(block.get("input"), Mapping):
                        raw_arguments = json.dumps(block.get("input"), sort_keys=True)
                    tool_calls.append(
                        ToolCall(
                            id=str(block.get("id", "")),
                            name=name,
                            arguments=arguments,
                            raw_arguments=raw_arguments,
                        )
                    )
            content_text = "\n".join(text_parts)
        stop_reason = envelope.get("stop_reason")
        stop_text = str(stop_reason) if stop_reason is not None else "end_turn"
        usage_raw = envelope.get("usage")
        usage = Usage()
        if isinstance(usage_raw, Mapping):
            usage = Usage(
                input_tokens=int(usage_raw.get("input_tokens", 0) or 0),
                output_tokens=int(usage_raw.get("output_tokens", 0) or 0),
                total_tokens=int(usage_raw.get("input_tokens", 0) or 0)
                + int(usage_raw.get("output_tokens", 0) or 0),
            )
        return Completion(
            content=content_text,
            reasoning="\n".join(reasoning_parts),
            tool_calls=tuple(tool_calls),
            stop_reason=stop_text,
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
        if message.role == "assistant" and message.tool_calls:
            content: list[dict[str, Any]] = []
            if message.content:
                content.append({"type": "text", "text": message.content})
            for call in message.tool_calls:
                content.append(
                    {
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": call.arguments,
                    }
                )
            return {"role": "assistant", "content": content}
        if message.role == "tool":
            return {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": message.tool_call_id,
                        "content": message.content or "",
                    }
                ],
            }
        return {"role": message.role, "content": message.content or ""}


AnthropicProvider = ClaudeProvider
