"""Common provider interface for the Cairn agent."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Protocol

MAX_RESPONSE_BYTES: Final = 2_000_000
DEFAULT_TIMEOUT_S: Final = 60.0
MAX_TIMEOUT_S: Final = 300.0
MAX_RETRIES: Final = 3


class ProviderError(Exception):
    """A provider request, parse, or configuration failure."""


@dataclass(frozen=True, slots=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    cost_usd: float | None = None


TokenUsage = Usage


@dataclass(frozen=True, slots=True)
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    raw_arguments: str = ""


FunctionCall = ToolCall


@dataclass(frozen=True, slots=True)
class Completion:
    content: str = ""
    reasoning: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    stop_reason: str = "end_turn"
    usage: Usage = field(default_factory=Usage)
    model: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


ProviderResponse = Completion
ChatCompletion = Completion


@dataclass(frozen=True, slots=True)
class Message:
    role: str
    content: str | None = None
    name: str | None = None
    tool_call_id: str | None = None
    tool_calls: tuple[ToolCall, ...] = ()


ChatMessage = Message


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    name: str
    description: str
    parameters: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})

    def to_openai(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }

    def to_claude(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.parameters,
        }


Tool = ToolDefinition
ToolSpec = ToolDefinition


@dataclass(frozen=True, slots=True)
class ProviderConfig:
    provider: str = "openai"
    model: str | None = None
    api_key: str | None = None
    base_url: str | None = None
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_tokens: int = 2048
    max_cost_usd: float | None = None
    retries: int = 2

    @property
    def enabled(self) -> bool:
        return bool(self.model)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ProviderConfig:
        source = os.environ if env is None else env
        provider = (source.get("CAIRN_AGENT_PROVIDER") or "openai").strip().lower()
        model = (source.get("CAIRN_AGENT_MODEL") or "").strip() or None
        api_key = (source.get("CAIRN_AGENT_API_KEY") or "").strip() or None
        if api_key is None and provider == "nvidia":
            api_key = (source.get("NVIDIA_API_KEY") or "").strip() or None
        base_url = (source.get("CAIRN_AGENT_BASE_URL") or "").strip() or None
        timeout_s = DEFAULT_TIMEOUT_S
        raw_timeout = (source.get("CAIRN_AGENT_TIMEOUT_S") or "").strip()
        if raw_timeout:
            try:
                timeout_s = float(raw_timeout)
            except ValueError:
                timeout_s = DEFAULT_TIMEOUT_S
        if not (0 < timeout_s <= MAX_TIMEOUT_S):
            timeout_s = DEFAULT_TIMEOUT_S
        max_tokens = 2048
        raw_tokens = (source.get("CAIRN_AGENT_MAX_TOKENS") or "").strip()
        if raw_tokens:
            try:
                max_tokens = max(1, min(int(raw_tokens), 100_000))
            except ValueError:
                max_tokens = 2048
        max_cost: float | None = None
        raw_cost = (source.get("CAIRN_AGENT_MAX_COST_USD") or "").strip()
        if raw_cost:
            try:
                max_cost = float(raw_cost)
            except ValueError:
                max_cost = None
        retries = 2
        raw_retries = (source.get("CAIRN_AGENT_RETRIES") or "").strip()
        if raw_retries:
            try:
                retries = max(0, min(int(raw_retries), MAX_RETRIES))
            except ValueError:
                retries = 2
        return cls(
            provider=provider,
            model=model,
            api_key=api_key,
            base_url=base_url,
            timeout_s=timeout_s,
            max_tokens=max_tokens,
            max_cost_usd=max_cost,
            retries=retries,
        )

    def validated_base_url(self, default: str) -> str:
        base = (self.base_url or default).rstrip("/")
        parsed = urllib.parse.urlsplit(base)
        if parsed.scheme not in {"https", "http"}:
            raise ProviderError("provider base URL must use https, or http only for loopback")
        if not parsed.netloc or not parsed.hostname:
            raise ProviderError("provider base URL has no host")
        if parsed.username is not None or parsed.password is not None:
            raise ProviderError("provider base URL must not include credentials")
        if parsed.query or parsed.fragment:
            raise ProviderError("provider base URL must not include a query or fragment")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ProviderError("plain http is allowed only for a loopback provider endpoint")
        return base


AgentConfig = ProviderConfig


class Provider(Protocol):
    config: ProviderConfig

    def complete(
        self,
        messages: Sequence[Message | Mapping[str, Any]],
        *,
        tools: Sequence[ToolDefinition] | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.0,
        timeout_s: float | None = None,
    ) -> Completion: ...


AgentProvider = Provider
LLMProvider = Provider


Transport = Callable[[str, bytes, dict[str, str], float], bytes]


def _http_post_json(url: str, body: bytes, headers: dict[str, str], timeout: float) -> bytes:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            payload = bytes(response.read(MAX_RESPONSE_BYTES + 1))
    except urllib.error.HTTPError as exc:
        # Report the status so the admin connection test can say 401 vs 429
        # without echoing an untrusted provider body.
        reason = str(exc.reason or "").strip()[:80]
        raise ProviderError(f"provider request failed: HTTP {exc.code} {reason}".strip()) from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        # A socket timeout wraps differently across platforms: urllib may raise
        # TimeoutError directly or wrap it as URLError(reason=TimeoutError).
        cause = getattr(exc, "reason", None)
        if isinstance(exc, TimeoutError) or isinstance(cause, TimeoutError):
            raise ProviderError(f"provider request timed out after {timeout:g} s") from exc
        raise ProviderError(f"provider request failed: {type(exc).__name__}") from exc
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ProviderError("provider reply is above the response size limit")
    return payload


def _as_messages(messages: Sequence[Message | Mapping[str, Any]]) -> list[Message]:
    result: list[Message] = []
    for item in messages:
        if isinstance(item, Message):
            result.append(item)
        elif isinstance(item, Mapping):
            role = str(item.get("role", "user"))
            content = item.get("content")
            content_text = None if content is None else str(content)
            raw_tool_calls = item.get("tool_calls")
            tool_calls: tuple[ToolCall, ...] = ()
            if isinstance(raw_tool_calls, Sequence) and not isinstance(
                raw_tool_calls, (str, bytes, bytearray)
            ):
                parsed: list[ToolCall] = []
                for raw in raw_tool_calls:
                    if isinstance(raw, ToolCall):
                        parsed.append(raw)
                    elif isinstance(raw, Mapping):
                        parsed.append(
                            ToolCall(
                                id=str(raw.get("id", "")),
                                name=str(raw.get("name", "")),
                                arguments=(
                                    dict(raw.get("arguments", {}) or {})
                                    if isinstance(raw.get("arguments"), Mapping)
                                    else {}
                                ),
                                raw_arguments=str(raw.get("raw_arguments", "")),
                            )
                        )
                tool_calls = tuple(parsed)
            result.append(
                Message(
                    role=role,
                    content=content_text,
                    name=None if item.get("name") is None else str(item.get("name")),
                    tool_call_id=(
                        None if item.get("tool_call_id") is None else str(item.get("tool_call_id"))
                    ),
                    tool_calls=tool_calls,
                )
            )
        else:
            raise ProviderError("messages must be Message objects or mappings")
    return result


def _parse_tool_arguments(value: Any) -> tuple[dict[str, Any], str]:
    if isinstance(value, Mapping):
        return dict(value), json.dumps(value, sort_keys=True)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return {}, ""
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return {}, text
        if isinstance(parsed, Mapping):
            return dict(parsed), text
        return {}, text
    return {}, ""


def create_provider(
    config: ProviderConfig | None = None,
    *,
    transport: Transport | None = None,
) -> Provider:
    cfg = config if config is not None else ProviderConfig.from_env()
    provider_name = cfg.provider.strip().lower()
    if provider_name == "claude":
        from cairn.agent.providers.claude import ClaudeProvider

        return ClaudeProvider(cfg, transport=transport)
    if provider_name in {"openai", "openai-compatible"}:
        from cairn.agent.providers.openai import OpenAIProvider

        return OpenAIProvider(cfg, transport=transport)
    if provider_name == "deepseek":
        from cairn.agent.providers.deepseek import DeepSeekProvider

        return DeepSeekProvider(cfg, transport=transport)
    if provider_name in {"nvidia", "nim", "nvidia-nim"}:
        from cairn.agent.providers.nvidia import NvidiaProvider

        return NvidiaProvider(cfg, transport=transport)
    raise ProviderError(f"unknown agent provider {cfg.provider!r}")


def get_provider(
    config: ProviderConfig | None = None,
    *,
    transport: Transport | None = None,
) -> Provider:
    return create_provider(config, transport=transport)


def provider_from_env(
    env: Mapping[str, str] | None = None,
    *,
    transport: Transport | None = None,
) -> Provider:
    return create_provider(ProviderConfig.from_env(env), transport=transport)
