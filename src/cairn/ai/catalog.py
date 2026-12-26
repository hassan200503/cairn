"""Provider catalog and model-list retrieval for the AI administration page.

Provider metadata is static and source-cited. Model lists come from each
provider's own ``GET /models`` endpoint and are treated as untrusted input:
every field is bounded and reduced to a small typed record before it is stored
or shown (AGENTS.md rule 8).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final

MAX_MODELS: Final = 500
MAX_MODEL_ID_CHARS: Final = 200
MAX_RESPONSE_BYTES: Final = 1_000_000
DEFAULT_MODEL_LIST_TIMEOUT_S: Final = 20.0
NVIDIA_FREE_NOTE: Final = (
    "Free prototype tier via the NVIDIA API Catalog: no per-token billing, "
    "rate-limited (about 40 requests per minute for most models)."
)
NVIDIA_FREE_SOURCE: Final = "build.nvidia.com FAQ, read 2026-12-26"
NO_FREE_NOTE: Final = "This provider does not report a free tier in its model list."


class CatalogError(Exception):
    """Invalid provider selection or an unusable model-list response."""


@dataclass(frozen=True, slots=True)
class ProviderSpec:
    id: str
    label: str
    provider_names: tuple[str, ...]
    kind: str
    description: str
    default_base_url: str | None
    models_url_base: str | None
    api_key_env: str | None
    signup_url: str
    free_policy: str
    free_source: str
    chat_only_note: str = ""
    requires_base_url: bool = False


PROVIDER_SPECS: tuple[ProviderSpec, ...] = (
    ProviderSpec(
        id="nvidia",
        label="NVIDIA NIM",
        provider_names=("nvidia",),
        kind="openai-compatible",
        description=(
            "NVIDIA API Catalog (NIM). OpenAI-compatible chat completions with a "
            "free prototype tier for every catalog model."
        ),
        default_base_url="https://integrate.api.nvidia.com/v1",
        models_url_base="https://integrate.api.nvidia.com/v1",
        api_key_env="NVIDIA_API_KEY",
        signup_url="https://build.nvidia.com/settings",
        free_policy=(
            "All models on build.nvidia.com offer a free trial tier with an API key "
            "and no credit card."
        ),
        free_source=NVIDIA_FREE_SOURCE,
    ),
    ProviderSpec(
        id="openai",
        label="OpenAI",
        provider_names=("openai", "openai-compatible"),
        kind="openai-compatible",
        description="OpenAI chat completions API.",
        default_base_url="https://api.openai.com/v1",
        models_url_base="https://api.openai.com/v1",
        api_key_env="OPENAI_API_KEY",
        signup_url="https://platform.openai.com/api-keys",
        free_policy="No recurring free tier is listed in the OpenAI model API.",
        free_source="OpenAI API documentation, read 2026-12-26",
    ),
    ProviderSpec(
        id="claude",
        label="Anthropic Claude",
        provider_names=("claude",),
        kind="anthropic",
        description="Anthropic Messages API with tool use and thinking blocks.",
        default_base_url="https://api.anthropic.com",
        models_url_base="https://api.anthropic.com",
        api_key_env="ANTHROPIC_API_KEY",
        signup_url="https://console.anthropic.com/settings/keys",
        free_policy="No free tier is listed in the Anthropic models API.",
        free_source="Anthropic API documentation, read 2026-12-26",
    ),
    ProviderSpec(
        id="deepseek",
        label="DeepSeek",
        provider_names=("deepseek",),
        kind="openai-compatible",
        description="DeepSeek OpenAI-compatible chat completions API.",
        default_base_url="https://api.deepseek.com",
        models_url_base="https://api.deepseek.com",
        api_key_env="DEEPSEEK_API_KEY",
        signup_url="https://platform.deepseek.com/api_keys",
        free_policy="No free tier is listed in the DeepSeek models API.",
        free_source="DeepSeek API documentation, read 2026-12-26",
    ),
    ProviderSpec(
        id="custom",
        label="Custom (OpenAI-compatible)",
        provider_names=("openai-compatible", "openai"),
        kind="openai-compatible",
        description=(
            "Any OpenAI-compatible endpoint, for example a local NIM container or "
            "a gateway. HTTPS is required except for a loopback address."
        ),
        default_base_url=None,
        models_url_base=None,
        api_key_env=None,
        signup_url="",
        free_policy="Pricing is not reported by a custom endpoint.",
        free_source="Operator-supplied endpoint",
        requires_base_url=True,
    ),
)

_SPECS_BY_ID: Final[dict[str, ProviderSpec]] = {spec.id: spec for spec in PROVIDER_SPECS}

_NON_CHAT_MARKERS: Final = (
    "embed",
    "rerank",
    "nvclip",
    "gliner",
    "nemoguard",
    "safety-guard",
    "detector",
    "whisper",
    "tts",
    "dall-e",
    "moderation",
    "audio",
    "realtime",
    "transcribe",
    "ising-calibration",
)
_NON_CHAT_TYPES: Final = frozenset(
    {"embedding", "embeddings", "rerank", "reranker", "image", "audio", "tts", "asr", "speech"}
)


def get_spec(provider_id: str) -> ProviderSpec:
    spec = _SPECS_BY_ID.get(provider_id.strip().lower())
    if spec is None:
        raise CatalogError(f"unknown AI provider {provider_id!r}")
    return spec


def spec_by_provider_name(name: str) -> ProviderSpec | None:
    lowered = name.strip().lower()
    for spec in PROVIDER_SPECS:
        if lowered in spec.provider_names:
            return spec
    return None


def spec_dict(spec: ProviderSpec) -> dict[str, object]:
    return {
        "id": spec.id,
        "label": spec.label,
        "kind": spec.kind,
        "description": spec.description,
        "default_base_url": spec.default_base_url,
        "api_key_env": spec.api_key_env,
        "signup_url": spec.signup_url,
        "free_policy": spec.free_policy,
        "free_source": spec.free_source,
        "requires_base_url": spec.requires_base_url,
    }


def _bounded_text(value: object, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch for ch in value if ch.isprintable()).strip()
    return cleaned[:limit]


def _is_chat_capable(provider_id: str, model_id: str, raw: Mapping[str, object]) -> bool:
    endpoints = raw.get("supported_endpoints")
    if isinstance(endpoints, list) and endpoints:
        if not any(isinstance(item, str) for item in endpoints):
            return False
        return "/v1/chat/completions" in endpoints
    model_type = _bounded_text(
        raw.get("model_type") if raw.get("model_type") is not None else raw.get("type"), 40
    ).lower()
    if model_type in _NON_CHAT_TYPES or "embed" in model_type:
        return False
    if provider_id == "openai":
        lowered = model_id.lower()
        if any(
            marker in lowered
            for marker in ("embedding", "whisper", "tts", "dall-e", "moderation", "realtime")
        ):
            return False
    lowered = model_id.lower()
    return not any(marker in lowered for marker in _NON_CHAT_MARKERS)


def parse_models(provider_id: str, payload: bytes) -> list[dict[str, object]]:
    """Reduce a provider ``/models`` reply to bounded, typed model records."""
    spec = get_spec(provider_id)
    try:
        envelope = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CatalogError("the provider returned invalid JSON for its model list") from exc
    if not isinstance(envelope, Mapping):
        raise CatalogError("the provider model list is not a JSON object")
    data = envelope.get("data")
    if not isinstance(data, list):
        raise CatalogError("the provider model list has no data array")
    models: list[dict[str, object]] = []
    seen: set[str] = set()
    for item in data[:MAX_MODELS]:
        if not isinstance(item, Mapping):
            continue
        model_id = _bounded_text(item.get("id"), MAX_MODEL_ID_CHARS)
        if not model_id or model_id in seen:
            continue
        seen.add(model_id)
        context_window = item.get("context_window")
        if (
            not isinstance(context_window, int)
            or isinstance(context_window, bool)
            or context_window <= 0
            or context_window > 100_000_000
        ):
            context_window = None
        supported_endpoints: list[str] = []
        raw_endpoints = item.get("supported_endpoints")
        if isinstance(raw_endpoints, list):
            supported_endpoints = [
                text for text in (_bounded_text(entry, 80) for entry in raw_endpoints[:12]) if text
            ]
        is_free = provider_id == "nvidia"
        models.append(
            {
                "id": model_id,
                "owned_by": _bounded_text(item.get("owned_by"), 80),
                "free": is_free,
                "free_note": NVIDIA_FREE_NOTE if is_free else NO_FREE_NOTE,
                "chat_capable": _is_chat_capable(provider_id, model_id, item),
                "context_window": context_window,
                "model_type": _bounded_text(item.get("model_type"), 40),
                "supports_tools": item.get("supports_tools") is True,
                "supports_thinking": item.get("supports_thinking") is True,
                "supports_structured_output": item.get("supports_structured_output") is True,
                "supported_endpoints": supported_endpoints,
            }
        )
    models.sort(key=lambda record: str(record["id"]))
    if not models:
        raise CatalogError("the provider returned no models")
    _ = spec
    return models


HttpGet = Callable[[str, dict[str, str], float], bytes]


def _http_get(url: str, headers: dict[str, str], timeout: float) -> bytes:
    request = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            payload = bytes(response.read(MAX_RESPONSE_BYTES + 1))
    except urllib.error.HTTPError as exc:
        if exc.code in {401, 403}:
            raise CatalogError(f"the provider rejected the API key (HTTP {exc.code})") from exc
        if exc.code == 429:
            raise CatalogError("the provider rate-limited the model list (HTTP 429)") from exc
        raise CatalogError(f"the provider model list failed (HTTP {exc.code})") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise CatalogError(f"the provider model list request failed: {type(exc).__name__}") from exc
    if len(payload) > MAX_RESPONSE_BYTES:
        raise CatalogError("the provider model list is above the response size limit")
    return payload


def fetch_models(
    provider_id: str,
    *,
    api_key: str | None,
    base_url: str | None,
    transport: HttpGet | None = None,
    timeout_s: float = DEFAULT_MODEL_LIST_TIMEOUT_S,
) -> list[dict[str, object]]:
    """Fetch the provider's full model list using the stored configuration."""
    spec = get_spec(provider_id)
    base = (base_url or spec.default_base_url or "").rstrip("/")
    if not base:
        raise CatalogError("a base URL is required before models can be listed")
    headers = {"Accept": "application/json"}
    if spec.kind == "anthropic":
        if api_key:
            headers["x-api-key"] = api_key
        headers["anthropic-version"] = "2023-06-01"
    elif api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    url = f"{base}/models"
    getter = transport if transport is not None else _http_get
    raw = getter(url, headers, timeout_s)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise CatalogError("the provider model list is above the response size limit")
    return parse_models(provider_id, raw)


def model_counts(models: list[dict[str, object]]) -> dict[str, int]:
    return {
        "total": len(models),
        "free": sum(1 for model in models if model.get("free") is True),
        "chat_capable": sum(1 for model in models if model.get("chat_capable") is True),
        "free_chat_capable": sum(
            1 for model in models if model.get("free") is True and model.get("chat_capable") is True
        ),
    }


@dataclass(slots=True)
class ModelListCache:
    fetched_at: str | None = None
    base_url: str | None = None
    items: list[dict[str, object]] = field(default_factory=list)
