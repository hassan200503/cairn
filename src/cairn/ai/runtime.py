"""Resolve the active AI configuration for the agent and the advisor.

Precedence is explicit so an operator is never surprised:

1. Environment variables win when set (``CAIRN_AGENT_PROVIDER``/``CAIRN_AGENT_MODEL``
   for the agent; ``CAIRN_LLM_*`` for the advisor). This keeps every existing
   scripted deployment and test working unchanged.
2. Otherwise the active provider/model saved through the admin page is used,
   with its stored API key (or the provider's environment key when no stored key
   exists).

A corrupt settings file fails closed: callers see an unconfigured model rather
than a guessed one.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from cairn.advisor.engine import (
    ENV_BASE_URL as ADVISOR_ENV_BASE_URL,
)
from cairn.advisor.engine import (
    ENV_MODEL as ADVISOR_ENV_MODEL,
)
from cairn.advisor.engine import AdvisorConfig
from cairn.agent.providers.base import ProviderConfig, ProviderError
from cairn.ai.catalog import CatalogError, ProviderSpec, get_spec, spec_by_provider_name
from cairn.ai.store import AiSettings, AiSettingsStore, SettingsError


def default_state_dir() -> Path:
    configured = os.environ.get("CAIRN_STATE_DIR")
    return Path(configured) if configured else Path.home() / ".cairn"


def _agent_env_present(source: Mapping[str, str]) -> bool:
    return any(
        (source.get(name) or "").strip() for name in ("CAIRN_AGENT_PROVIDER", "CAIRN_AGENT_MODEL")
    )


def _advisor_env_present(source: Mapping[str, str]) -> bool:
    return any(
        (source.get(name) or "").strip() for name in (ADVISOR_ENV_BASE_URL, ADVISOR_ENV_MODEL)
    )


def _load_settings(
    state_dir: Path | None, source: Mapping[str, str]
) -> tuple[AiSettings | None, str | None]:
    directory = state_dir if state_dir is not None else default_state_dir()
    try:
        return AiSettingsStore(directory, env=source).load(), None
    except SettingsError as exc:
        return None, str(exc)


def _api_key_for(
    spec: ProviderSpec,
    settings: AiSettings,
    source: Mapping[str, str],
) -> str | None:
    state = settings.provider(spec.id)
    if state.api_key:
        return state.api_key
    if spec.api_key_env:
        candidate = (source.get(spec.api_key_env) or "").strip()
        if candidate:
            return candidate
    return None


def _base_url_for(
    spec: ProviderSpec,
    settings: AiSettings,
    source: Mapping[str, str],
) -> str | None:
    state = settings.provider(spec.id)
    if state.base_url:
        return state.base_url
    if spec.id == "custom":
        return (source.get("CAIRN_AGENT_BASE_URL") or "").strip() or None
    return None


def resolve_agent_config(
    state_dir: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> ProviderConfig:
    source = os.environ if env is None else env
    if _agent_env_present(source):
        return ProviderConfig.from_env(source)
    settings, _error = _load_settings(state_dir, source)
    base = ProviderConfig.from_env(source)
    if settings is None or settings.active is None:
        return replace(base, model=None)
    active = settings.active
    try:
        spec = get_spec(active.provider)
    except CatalogError:
        return replace(base, model=None)
    state = settings.provider(spec.id)
    available = state.api_key is not None or (spec.id == "custom" and state.base_url is not None)
    if not available:
        return replace(base, model=None)
    return replace(
        base,
        provider=spec.provider_names[0],
        model=active.model,
        api_key=_api_key_for(spec, settings, source),
        base_url=_base_url_for(spec, settings, source),
    )


def resolve_advisor_config(
    state_dir: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> AdvisorConfig:
    source = os.environ if env is None else env
    if _advisor_env_present(source):
        return AdvisorConfig.from_env(source)
    settings, _error = _load_settings(state_dir, source)
    if settings is None or settings.active is None:
        return AdvisorConfig()
    active = settings.active
    try:
        spec = get_spec(active.provider)
    except CatalogError:
        return AdvisorConfig()
    if spec.kind != "openai-compatible":
        # The advisor speaks only the OpenAI chat-completions shape. A Claude
        # active model leaves the advisor on deterministic guidance.
        return AdvisorConfig()
    state = settings.provider(spec.id)
    if state.api_key is None and not (spec.id == "custom" and state.base_url is not None):
        return AdvisorConfig()
    base_url = _base_url_for(spec, settings, source) or spec.default_base_url
    if not base_url:
        return AdvisorConfig()
    try:
        validated = ProviderConfig(base_url=base_url).validated_base_url(base_url)
    except ProviderError:
        return AdvisorConfig()
    return AdvisorConfig(
        base_url=validated,
        api_key=_api_key_for(spec, settings, source),
        model=active.model,
    )


def env_override_status(env: Mapping[str, str] | None = None) -> dict[str, object]:
    source = os.environ if env is None else env
    agent = _agent_env_present(source)
    advisor = _advisor_env_present(source)
    if agent or advisor:
        note = "Environment variables are set and take precedence: " + ", ".join(
            name
            for name in (
                "CAIRN_AGENT_PROVIDER",
                "CAIRN_AGENT_MODEL",
                "CAIRN_LLM_BASE_URL",
                "CAIRN_LLM_MODEL",
            )
            if (source.get(name) or "").strip()
        )
    else:
        note = "No override environment variables are set; the active model saved here is used."
    return {"agent_env": agent, "advisor_env": advisor, "note": note}


def active_provider_summary(
    state_dir: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Non-secret summary for the admin status endpoint and CLI."""
    source = os.environ if env is None else env
    settings, error = _load_settings(state_dir, source)
    override = env_override_status(source)
    if settings is None or settings.active is None:
        return {
            "configured": False,
            "active": None,
            "env_override": override,
            "settings_error": error,
        }
    active = settings.active
    try:
        spec = get_spec(active.provider)
    except CatalogError:
        return {
            "configured": False,
            "active": None,
            "env_override": override,
            "settings_error": error,
        }
    return {
        "configured": True,
        "active": {
            "provider": spec.id,
            "provider_label": spec.label,
            "model": active.model,
        },
        "env_override": override,
        "settings_error": error,
    }


def provider_name_for_id(provider_id: str) -> str | None:
    spec = spec_by_provider_name(provider_id)
    return spec.provider_names[0] if spec is not None else None
