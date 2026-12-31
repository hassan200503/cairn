"""Durable AI provider settings for the local workbench.

The store keeps operator-supplied API keys in a single JSON file in the
workbench state directory. Keys are never returned by the API: callers get a
set flag and a short hint only. Writes are atomic (temp file + replace) and
bounded. Schema 2 encrypts every stored key with Windows DPAPI or a
passphrase-derived envelope from ``cairn.ai.keyprotect`` (ADR-070); schema 1
plaintext files remain readable for migration and are flagged in status.
POSIX modes are tightened to 0700/0600 best-effort; on Windows the directory
ACL and DPAPI encryption, not ``chmod``, are the confidentiality boundary.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from cairn.agent.providers.base import ProviderConfig, ProviderError
from cairn.ai import keyprotect
from cairn.ai.catalog import (
    PROVIDER_SPECS,
    CatalogError,
    ProviderSpec,
    get_spec,
    model_counts,
)

SCHEMA_VERSION: Final = 2
SUPPORTED_SCHEMA_VERSIONS: Final = (1, 2)
SETTINGS_UNLOCK_ENV: Final = "CAIRN_AI_SETTINGS_PASSPHRASE"
MIN_API_KEY_CHARS: Final = 8
MAX_API_KEY_CHARS: Final = 512
MAX_BASE_URL_CHARS: Final = 400
MAX_MODEL_CHARS: Final = 200
MAX_STORED_MODELS: Final = 500


class SettingsError(Exception):
    """Invalid or unreadable AI settings."""


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _atomic_write(path: Path, payload: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    descriptor, temp_name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink(missing_ok=True)


def api_key_looks_like_url(value: str | None) -> bool:
    if not value:
        return False
    lowered = value.strip().lower()
    return lowered.startswith(("http://", "https://"))


def validate_api_key(value: str) -> str:
    if not isinstance(value, str):
        raise SettingsError("API key must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise SettingsError("API key is empty")
    if api_key_looks_like_url(cleaned):
        raise SettingsError(
            "API key looks like a URL; paste the provider API key here and put the "
            "endpoint URL in Base URL"
        )
    if len(cleaned) < MIN_API_KEY_CHARS:
        raise SettingsError(f"API key must be at least {MIN_API_KEY_CHARS} characters")
    if len(cleaned) > MAX_API_KEY_CHARS:
        raise SettingsError(f"API key must be at most {MAX_API_KEY_CHARS} characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise SettingsError("API key must not contain spaces or control characters")
    return cleaned


def validate_base_url(spec: ProviderSpec, value: str | None) -> str | None:
    if value is None or not value.strip():
        if spec.requires_base_url:
            raise SettingsError(f"{spec.label} requires a base URL")
        return None
    cleaned = value.strip()
    if len(cleaned) > MAX_BASE_URL_CHARS:
        raise SettingsError("base URL is too long")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise SettingsError("base URL must not contain spaces or control characters")
    try:
        validated = ProviderConfig(base_url=cleaned).validated_base_url("")
    except ProviderError as exc:
        raise SettingsError(str(exc)) from exc
    return validated or None


def key_hint(api_key: str | None) -> str | None:
    if not api_key:
        return None
    suffix = api_key[-4:] if len(api_key) >= 4 else ""
    return f"••••{suffix}"


@dataclass(slots=True)
class ProviderState:
    api_key: str | None = None
    base_url: str | None = None
    models_fetched_at: str | None = None
    models: list[dict[str, object]] = field(default_factory=list)
    updated_at: str | None = None
    key_scheme: str | None = None


@dataclass(slots=True)
class ActiveModel:
    provider: str
    model: str

    def to_dict(self) -> dict[str, str]:
        return {"provider": self.provider, "model": self.model}


@dataclass(slots=True)
class AiSettings:
    providers: dict[str, ProviderState] = field(default_factory=dict)
    active: ActiveModel | None = None

    def provider(self, provider_id: str) -> ProviderState:
        return self.providers.get(provider_id, ProviderState())


def _clean_models(raw: object) -> list[dict[str, object]]:
    if not isinstance(raw, list):
        return []
    cleaned: list[dict[str, object]] = []
    for item in raw[:MAX_STORED_MODELS]:
        if not isinstance(item, Mapping):
            continue
        model_id = item.get("id")
        if not isinstance(model_id, str) or not model_id.strip():
            continue
        cleaned.append(dict(item))
    return cleaned


class AiSettingsStore:
    def __init__(
        self,
        state_dir: Path,
        *,
        passphrase: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.state_dir = state_dir
        self.path = state_dir / "ai" / "providers.json"
        self._passphrase = passphrase
        self._env = env
        self._lock = threading.RLock()

    def _passphrase_value(self) -> str | None:
        if self._passphrase is not None:
            value = self._passphrase.strip()
        else:
            source = os.environ if self._env is None else self._env
            value = (source.get(SETTINGS_UNLOCK_ENV) or "").strip()
        return value or None

    def _protect(self, api_key: str) -> dict[str, object]:
        try:
            return keyprotect.protect_secret(api_key, passphrase=self._passphrase_value())
        except keyprotect.KeyProtectError as exc:
            raise SettingsError(str(exc)) from exc

    def load(self) -> AiSettings:
        with self._lock:
            if not self.path.exists():
                return AiSettings()
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SettingsError("the AI provider settings file is unreadable") from exc
            if not isinstance(raw, Mapping):
                raise SettingsError("the AI provider settings file is not a JSON object")
            schema_version = raw.get("schema_version")
            if (
                isinstance(schema_version, bool)
                or not isinstance(schema_version, int)
                or schema_version not in SUPPORTED_SCHEMA_VERSIONS
            ):
                raise SettingsError("unsupported AI provider settings schema version")
            settings = AiSettings()
            providers_raw = raw.get("providers")
            if isinstance(providers_raw, Mapping):
                for provider_id, entry in providers_raw.items():
                    if not isinstance(provider_id, str) or not isinstance(entry, Mapping):
                        continue
                    try:
                        spec = get_spec(provider_id)
                    except CatalogError:
                        continue
                    protected_raw = entry.get("api_key_protected")
                    legacy_raw = entry.get("api_key")
                    if protected_raw is not None and legacy_raw is not None:
                        raise SettingsError(
                            "the AI provider settings file has both plaintext and protected "
                            "fields for one key"
                        )
                    api_key: str | None = None
                    key_scheme: str | None = None
                    if protected_raw is not None:
                        try:
                            decrypted = keyprotect.unprotect_secret(
                                protected_raw, passphrase=self._passphrase_value()
                            )
                        except keyprotect.KeyProtectError as exc:
                            raise SettingsError(str(exc)) from exc
                        api_key = decrypted if decrypted else None
                        if isinstance(protected_raw, Mapping):
                            scheme_value = protected_raw.get("scheme")
                            key_scheme = scheme_value if isinstance(scheme_value, str) else None
                    elif isinstance(legacy_raw, str) and legacy_raw:
                        api_key = legacy_raw
                    base_url = entry.get("base_url")
                    fetched_at = entry.get("models_fetched_at")
                    updated_at = entry.get("updated_at")
                    settings.providers[spec.id] = ProviderState(
                        api_key=api_key,
                        key_scheme=key_scheme,
                        base_url=base_url if isinstance(base_url, str) and base_url else None,
                        models_fetched_at=(
                            fetched_at if isinstance(fetched_at, str) and fetched_at else None
                        ),
                        models=_clean_models(entry.get("models")),
                        updated_at=updated_at if isinstance(updated_at, str) else None,
                    )
            active_raw = raw.get("active")
            if isinstance(active_raw, Mapping):
                provider = active_raw.get("provider")
                model = active_raw.get("model")
                if (
                    isinstance(provider, str)
                    and isinstance(model, str)
                    and provider.strip()
                    and model.strip()
                ):
                    active_spec: ProviderSpec | None
                    try:
                        active_spec = get_spec(provider)
                    except CatalogError:
                        active_spec = None
                    if active_spec is not None:
                        settings.active = ActiveModel(
                            active_spec.id, model.strip()[:MAX_MODEL_CHARS]
                        )
            return settings

    def _save(self, settings: AiSettings) -> None:
        providers_payload: dict[str, object] = {}
        for spec in PROVIDER_SPECS:
            state = settings.providers.get(spec.id)
            if state is None or (
                state.api_key is None and state.base_url is None and not state.models
            ):
                continue
            entry: dict[str, object] = {
                "base_url": state.base_url,
                "models_fetched_at": state.models_fetched_at,
                "models": state.models,
                "updated_at": state.updated_at,
            }
            if state.api_key is not None:
                envelope = self._protect(state.api_key)
                entry["api_key_protected"] = envelope
                scheme_value = envelope.get("scheme")
                state.key_scheme = scheme_value if isinstance(scheme_value, str) else None
            providers_payload[spec.id] = entry
        payload: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "providers": providers_payload,
            "active": settings.active.to_dict() if settings.active is not None else None,
            "updated_at": utc_now(),
        }
        _atomic_write(self.path, payload)

    def _active_scheme(self) -> tuple[str, str]:
        passphrase = self._passphrase_value()
        if passphrase is not None:
            return (
                keyprotect.KDF_ENVELOPE_SCHEME,
                "New and re-saved API keys are encrypted at rest with PBKDF2-HMAC-SHA256 "
                "and HMAC-SHA256-CTR using CAIRN_AI_SETTINGS_PASSPHRASE; the plaintext "
                "key is not written to ai/providers.json.",
            )
        if keyprotect.dpapi_available():
            return (
                keyprotect.DPAPI_SCHEME,
                "New and re-saved API keys are encrypted at rest with Windows DPAPI "
                "(current-user scope); the plaintext key is not written to ai/providers.json.",
            )
        return (
            "none",
            "No at-rest key protector is available on this host. Saving a new API key "
            f"is refused until {SETTINGS_UNLOCK_ENV} is set to at least 12 characters.",
        )

    def protection_status(self, settings: AiSettings) -> dict[str, object]:
        active_scheme, capability = self._active_scheme()
        keys_total = 0
        keys_encrypted = 0
        stored_schemes: set[str] = set()
        for state in settings.providers.values():
            if state.api_key is None:
                continue
            keys_total += 1
            if state.key_scheme is not None:
                keys_encrypted += 1
                stored_schemes.add(state.key_scheme)
        legacy = keys_total - keys_encrypted
        if not stored_schemes:
            scheme = "none"
        elif len(stored_schemes) == 1:
            scheme = next(iter(stored_schemes))
        else:
            scheme = "mixed"
        at_rest = capability
        if keys_total == 0:
            at_rest += " No provider API keys are stored."
        elif legacy:
            at_rest += (
                f" {legacy} of {keys_total} stored key(s) are still legacy plaintext; "
                "run `cairn admin protect-keys` to encrypt them."
            )
        else:
            at_rest += f" {keys_encrypted} of {keys_total} stored key(s) are encrypted at rest."
        if stored_schemes and active_scheme not in stored_schemes and active_scheme != "none":
            at_rest += (
                f" Stored keys use {scheme}; new saves use {active_scheme}. Run "
                "`cairn admin protect-keys` to re-encrypt them with the configured protector."
            )
        return {
            "available": active_scheme != "none",
            "scheme": scheme,
            "new_key_scheme": active_scheme,
            "keys_total": keys_total,
            "keys_encrypted": keys_encrypted,
            "legacy_plaintext_keys": legacy,
            "at_rest": at_rest,
        }

    def migrate_legacy(self) -> dict[str, object]:
        """Encrypt legacy plaintext keys and re-encrypt stale schemes in place."""
        with self._lock:
            settings = self.load()
            active_scheme, _capability = self._active_scheme()
            before = self.protection_status(settings)
            legacy_raw = before["legacy_plaintext_keys"]
            assert isinstance(legacy_raw, int)
            migrated = legacy_raw
            reencrypted = sum(
                1
                for state in settings.providers.values()
                if state.api_key is not None
                and state.key_scheme is not None
                and state.key_scheme != active_scheme
                and active_scheme != "none"
            )
            if migrated or reencrypted:
                self._save(settings)
            after = self.protection_status(settings)
            changed = migrated + reencrypted
            return {
                "status": "migrated" if changed else "already_protected",
                "migrated": migrated,
                "reencrypted": reencrypted,
                "keys_total": after["keys_total"],
                "keys_encrypted": after["keys_encrypted"],
                "legacy_plaintext_keys": after["legacy_plaintext_keys"],
                "scheme": after["scheme"],
                "new_key_scheme": after["new_key_scheme"],
            }

    def save_provider(
        self,
        provider_id: str,
        *,
        api_key: str | None = None,
        set_key: bool = False,
        clear_key: bool = False,
        base_url: str | None = None,
        set_base_url: bool = False,
        clear_base_url: bool = False,
    ) -> AiSettings:
        spec = get_spec(provider_id)
        with self._lock:
            settings = self.load()
            state = settings.providers.setdefault(spec.id, ProviderState())
            if clear_key:
                state.api_key = None
                state.models = []
                state.models_fetched_at = None
                if settings.active is not None and settings.active.provider == spec.id:
                    settings.active = None
            elif set_key:
                assert api_key is not None
                state.api_key = validate_api_key(api_key)
                state.models = []
                state.models_fetched_at = None
            if clear_base_url:
                state.base_url = None
                state.models = []
                state.models_fetched_at = None
            elif set_base_url:
                state.base_url = validate_base_url(spec, base_url)
                state.models = []
                state.models_fetched_at = None
            elif spec.requires_base_url and not state.base_url:
                raise SettingsError(f"{spec.label} requires a base URL")
            state.updated_at = utc_now()
            self._save(settings)
            return settings

    def reset_provider(self, provider_id: str) -> AiSettings:
        spec = get_spec(provider_id)
        with self._lock:
            settings = self.load()
            settings.providers.pop(spec.id, None)
            if settings.active is not None and settings.active.provider == spec.id:
                settings.active = None
            self._save(settings)
            return settings

    def save_models(
        self, provider_id: str, models: list[dict[str, object]], fetched_at: str
    ) -> AiSettings:
        spec = get_spec(provider_id)
        with self._lock:
            settings = self.load()
            state = settings.providers.setdefault(spec.id, ProviderState())
            state.models = models[:MAX_STORED_MODELS]
            state.models_fetched_at = fetched_at
            state.updated_at = utc_now()
            self._save(settings)
            return settings

    def set_active(self, provider_id: str | None, model: str | None) -> AiSettings:
        with self._lock:
            settings = self.load()
            if provider_id is None or model is None:
                settings.active = None
                self._save(settings)
                return settings
            spec = get_spec(provider_id)
            cleaned = model.strip()
            if not cleaned:
                raise SettingsError("choose a model to activate")
            if len(cleaned) > MAX_MODEL_CHARS or any(ord(ch) < 32 for ch in cleaned):
                raise SettingsError("model name is invalid")
            state = settings.provider(spec.id)
            if state.api_key is None and not (spec.id == "custom" and state.base_url):
                raise SettingsError(f"save an API key for {spec.label} before activating a model")
            settings.active = ActiveModel(spec.id, cleaned)
            self._save(settings)
            return settings

    def provider_view(self, spec: ProviderSpec, settings: AiSettings) -> dict[str, object]:
        state = settings.provider(spec.id)
        effective_base = state.base_url or spec.default_base_url
        models = state.models
        counts = model_counts(models)
        return {
            **{
                "id": spec.id,
                "label": spec.label,
                "kind": spec.kind,
                "description": spec.description,
                "default_base_url": spec.default_base_url,
                "base_url": effective_base,
                "base_url_overridden": state.base_url is not None,
                "api_key_env": spec.api_key_env,
                "signup_url": spec.signup_url,
                "free_policy": spec.free_policy,
                "free_source": spec.free_source,
                "requires_base_url": spec.requires_base_url,
            },
            "api_key_set": state.api_key is not None,
            "api_key_hint": key_hint(state.api_key),
            "api_key_looks_like_url": api_key_looks_like_url(state.api_key),
            "configured": state.api_key is not None
            or (spec.requires_base_url and state.base_url is not None),
            "updated_at": state.updated_at,
            "models": {
                "fetched_at": state.models_fetched_at,
                "items": models,
                "counts": counts,
            },
            "active_model": (
                settings.active.model
                if settings.active is not None and settings.active.provider == spec.id
                else None
            ),
        }


def provider_payload(
    store: AiSettingsStore,
    settings: AiSettings | None = None,
    *,
    env_keys: Mapping[str, str] | None = None,
) -> dict[str, object]:
    source = os.environ if env_keys is None else env_keys
    loaded = settings if settings is not None else store.load()
    providers = [store.provider_view(spec, loaded) for spec in PROVIDER_SPECS]
    for view in providers:
        env_name = view.get("api_key_env")
        view["env_key_detected"] = bool(
            isinstance(env_name, str) and source.get(env_name, "").strip()
        )
    protection = store.protection_status(loaded)
    return {
        "providers": providers,
        "active": loaded.active.to_dict() if loaded.active is not None else None,
        "security": {
            "api_keys_returned": False,
            "at_rest": protection["at_rest"],
            "key_protection": protection,
            "override_note": (
                "CAIRN_AGENT_PROVIDER/CAIRN_AGENT_MODEL and CAIRN_LLM_* environment "
                "variables take precedence over the active model saved here."
            ),
        },
    }
