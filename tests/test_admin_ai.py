"""Tests for NVIDIA NIM, AI provider settings, and the locked admin surface."""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from cairn.admin import AdminError, AdminService, webauthn
from cairn.admin.auth import AdminAuthStore, generate_passcode, normalize_passcode
from cairn.agent.providers import Message, ProviderConfig, create_provider
from cairn.ai import keyprotect, runtime
from cairn.ai.catalog import CatalogError, fetch_models, get_spec, parse_models
from cairn.ai.store import AiSettings, AiSettingsStore, ProviderState, SettingsError
from cairn.cli import main
from cairn.ui.server import _Handler

_SETTINGS_PASSPHRASE = "cairn-test-settings-passphrase-2026"
_PASSPHRASE_ENV = "CAIRN_AI_SETTINGS_PASSPHRASE"


@pytest.fixture(autouse=True)
def _configure_settings_passphrase(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(_PASSPHRASE_ENV, _SETTINGS_PASSPHRASE)


# ---------------------------------------------------------------- P-256 signer

_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_PRIVATE_KEY = 0x519B423D715F8B581F4FA8EE59F4771A5B44C8130B4E3EACCA54A56DDA72B464


def _point_add(
    first: tuple[int, int] | None, second: tuple[int, int] | None
) -> tuple[int, int] | None:
    if first is None:
        return second
    if second is None:
        return first
    x1, y1 = first
    x2, y2 = second
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        slope = (3 * x1 * x1 + _A) * pow(2 * y1, -1, _P) % _P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % _P, -1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    return (x3, (slope * (x1 - x3) - y1) % _P)


def _point_mul(scalar: int, point: tuple[int, int]) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _der_int(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _sign(private_key: int, message: bytes) -> bytes:
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        point = _point_mul(k, (_GX, _GY))
        assert point is not None
        r = point[0] % _N
        if r == 0:
            continue
        s = pow(k, -1, _N) * (z + r * private_key) % _N
        if s == 0:
            continue
        body = _der_int(r) + _der_int(s)
        return b"\x30" + bytes([len(body)]) + body


def _cbor_head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 256:
        return bytes([(major << 5) | 24, value])
    if value < 65536:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")


def _cbor(value: object) -> bytes:
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return _cbor_head(3, len(encoded)) + encoded
    if isinstance(value, list):
        return _cbor_head(4, len(value)) + b"".join(_cbor(item) for item in value)
    if isinstance(value, dict):
        return _cbor_head(5, len(value)) + b"".join(
            _cbor(key) + _cbor(item) for key, item in value.items()
        )
    raise TypeError(type(value))


_CHALLENGE = "test-challenge-" + "a" * 24
_ORIGIN = "http://localhost:8722"
_RP_ID = "localhost"
_CREDENTIAL_ID = b"\x21" * 32


def _registration_credential(
    *,
    challenge: str = _CHALLENGE,
    origin: str = _ORIGIN,
    rp_id: str = _RP_ID,
    flags: int = webauthn.FLAG_UP | webauthn.FLAG_UV | webauthn.FLAG_AT,
    counter: int = 0,
    private_key: int = _PRIVATE_KEY,
    credential_id: bytes = _CREDENTIAL_ID,
) -> dict[str, object]:
    public = _point_mul(private_key, (_GX, _GY))
    assert public is not None
    cose = {
        1: 2,
        3: -7,
        -1: 1,
        -2: public[0].to_bytes(32, "big"),
        -3: public[1].to_bytes(32, "big"),
    }
    auth_data = (
        hashlib.sha256(rp_id.encode("utf-8")).digest()
        + bytes([flags])
        + counter.to_bytes(4, "big")
        + b"\x00" * 16
        + len(credential_id).to_bytes(2, "big")
        + credential_id
        + _cbor(cose)
    )
    client_data = json.dumps(
        {"type": "webauthn.create", "challenge": challenge, "origin": origin, "crossOrigin": False}
    ).encode("utf-8")
    attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    encoded_id = webauthn.b64url_encode(credential_id)
    return {
        "id": encoded_id,
        "rawId": encoded_id,
        "type": "public-key",
        "response": {
            "clientDataJSON": webauthn.b64url_encode(client_data),
            "attestationObject": webauthn.b64url_encode(attestation),
            "transports": ["internal"],
        },
    }


def _assertion_credential(
    *,
    challenge: str,
    origin: str = _ORIGIN,
    rp_id: str = _RP_ID,
    counter: int = 1,
    flags: int = webauthn.FLAG_UP | webauthn.FLAG_UV,
    private_key: int = _PRIVATE_KEY,
    credential_id: bytes = _CREDENTIAL_ID,
    user_handle: bytes | None = None,
) -> dict[str, object]:
    auth_data = (
        hashlib.sha256(rp_id.encode("utf-8")).digest() + bytes([flags]) + counter.to_bytes(4, "big")
    )
    client_data = json.dumps(
        {"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": False}
    ).encode("utf-8")
    signature = _sign(private_key, auth_data + hashlib.sha256(client_data).digest())
    encoded_id = webauthn.b64url_encode(credential_id)
    response: dict[str, object] = {
        "clientDataJSON": webauthn.b64url_encode(client_data),
        "authenticatorData": webauthn.b64url_encode(auth_data),
        "signature": webauthn.b64url_encode(signature),
        "userHandle": webauthn.b64url_encode(user_handle) if user_handle else None,
    }
    return {"id": encoded_id, "rawId": encoded_id, "type": "public-key", "response": response}


# ---------------------------------------------------------------- providers


def test_nvidia_provider_uses_openai_protocol_against_the_nim_endpoint() -> None:
    seen: list[tuple[str, dict[str, str]]] = []

    def transport(url: str, body: bytes, headers: dict[str, str], timeout: float) -> bytes:
        seen.append((url, headers))
        assert json.loads(body.decode())["model"] == "nvidia/nemotron-3.5-bolt-e4b"
        return json.dumps(
            {
                "model": "nvidia/nemotron-3.5-bolt-e4b",
                "choices": [
                    {"message": {"content": "ok"}, "finish_reason": "stop"},
                ],
                "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
            }
        ).encode()

    provider = create_provider(
        ProviderConfig(
            provider="nvidia",
            model="nvidia/nemotron-3.5-bolt-e4b",
            api_key="nvapi-test-key-123",
        ),
        transport=transport,
    )
    completion = provider.complete([Message(role="user", content="hello")])
    assert completion.content == "ok"
    assert seen[0][0] == "https://integrate.api.nvidia.com/v1/chat/completions"
    assert seen[0][1]["Authorization"] == "Bearer nvapi-test-key-123"


def test_nvidia_provider_reads_nvidia_api_key_from_environment() -> None:
    config = ProviderConfig.from_env(
        {
            "CAIRN_AGENT_PROVIDER": "nvidia",
            "CAIRN_AGENT_MODEL": "nvidia/nemotron-3.5-bolt-e4b",
            "NVIDIA_API_KEY": "nvapi-from-env-0000",
        }
    )
    assert config.api_key == "nvapi-from-env-0000"


def test_nvidia_model_list_marks_free_models_and_chat_capability() -> None:
    payload = json.dumps(
        {
            "object": "list",
            "data": [
                {
                    "id": "nvidia/nemotron-3.5-bolt-e4b",
                    "owned_by": "nvidia",
                    "context_window": 131072,
                    "supports_tools": True,
                    "supports_thinking": True,
                },
                {"id": "nvidia/embed-qa-4", "owned_by": "nvidia"},
                {"id": "moonshotai/kimi-k3.1-pro", "owned_by": "moonshotai"},
            ],
        }
    ).encode()
    models = parse_models("nvidia", payload)
    by_id = {str(model["id"]): model for model in models}
    assert len(models) == 3
    assert by_id["nvidia/nemotron-3.5-bolt-e4b"]["free"] is True
    assert by_id["nvidia/nemotron-3.5-bolt-e4b"]["chat_capable"] is True
    assert by_id["nvidia/nemotron-3.5-bolt-e4b"]["supports_tools"] is True
    assert by_id["nvidia/embed-qa-4"]["free"] is True
    assert by_id["nvidia/embed-qa-4"]["chat_capable"] is False
    assert by_id["moonshotai/kimi-k3.1-pro"]["free"] is True


def test_openai_models_are_not_claimed_as_free() -> None:
    payload = json.dumps({"data": [{"id": "gpt-4.1"}, {"id": "text-embedding-3-small"}]}).encode()
    models = parse_models("openai", payload)
    assert all(model["free"] is False for model in models)
    assert models[0]["chat_capable"] is True


def test_fetch_models_maps_auth_errors_and_uses_provider_headers() -> None:
    def unauthorized(url: str, headers: dict[str, str], timeout: float) -> bytes:
        raise CatalogError("the provider rejected the API key (HTTP 401)")

    with pytest.raises(CatalogError, match="rejected the API key"):
        fetch_models("openai", api_key="bad", base_url=None, transport=unauthorized)

    seen: list[tuple[str, dict[str, str]]] = []

    def capture(url: str, headers: dict[str, str], timeout: float) -> bytes:
        seen.append((url, headers))
        return json.dumps({"data": [{"id": "claude-sonnet-4-5"}]}).encode()

    fetch_models("claude", api_key="sk-ant-test", base_url=None, transport=capture)
    assert seen[0][0] == "https://api.anthropic.com/models"
    assert seen[0][1]["x-api-key"] == "sk-ant-test"
    assert seen[0][1]["anthropic-version"] == "2023-06-01"

    with pytest.raises(CatalogError, match="unknown AI provider"):
        fetch_models("not-a-provider", api_key=None, base_url=None)


# ---------------------------------------------------------------- store/runtime


def test_settings_store_roundtrip_redacts_keys_and_validates(tmp_path: Path) -> None:
    store = AiSettingsStore(tmp_path)
    store.save_provider("nvidia", api_key="nvapi-secret-value-1234", set_key=True)
    settings = store.load()
    assert settings.provider("nvidia").api_key == "nvapi-secret-value-1234"
    assert settings.provider("nvidia").key_scheme == keyprotect.KDF_ENVELOPE_SCHEME
    raw = (tmp_path / "ai" / "providers.json").read_text(encoding="utf-8")
    assert "nvapi-secret-value-1234" not in raw
    document = json.loads(raw)
    assert document["schema_version"] == 2
    assert document["providers"]["nvidia"]["api_key_protected"]["scheme"] == (
        keyprotect.KDF_ENVELOPE_SCHEME
    )
    assert "api_key" not in document["providers"]["nvidia"]
    view = store.provider_view(get_spec("nvidia"), settings)
    assert view["api_key_set"] is True
    assert view["api_key_hint"] == "••••1234"
    assert "nvapi-secret-value-1234" not in json.dumps(view)
    protection = store.protection_status(settings)
    assert protection["keys_total"] == 1
    assert protection["keys_encrypted"] == 1
    assert protection["legacy_plaintext_keys"] == 0
    assert protection["scheme"] == keyprotect.KDF_ENVELOPE_SCHEME
    assert protection["new_key_scheme"] == keyprotect.KDF_ENVELOPE_SCHEME
    assert "1 of 1 stored key(s) are encrypted at rest" in str(protection["at_rest"])

    with pytest.raises(SettingsError):
        store.save_provider("nvidia", api_key="https://integrate.api.nvidia.com/v1", set_key=True)
    legacy = AiSettings(
        providers={"nvidia": ProviderState(api_key="https://integrate.api.nvidia.com/v1")}
    )
    legacy_view = store.provider_view(get_spec("nvidia"), legacy)
    assert legacy_view["api_key_looks_like_url"] is True
    with pytest.raises(SettingsError):
        store.save_provider("openai", api_key="short", set_key=True)
    with pytest.raises(SettingsError):
        store.save_provider("custom", base_url="http://example.com/v1", set_base_url=True)
    with pytest.raises(SettingsError):
        store.save_provider("custom", set_base_url=True, base_url=None)
    assert not (tmp_path / "ai" / "providers.json").read_text(encoding="utf-8").endswith(" ")

    # Wrong passphrase and any ciphertext tampering fail closed.
    with pytest.raises(SettingsError):
        AiSettingsStore(tmp_path, passphrase="wrong-passphrase-for-this-file").load()
    tampered = json.loads(raw)
    envelope = tampered["providers"]["nvidia"]["api_key_protected"]
    envelope["ciphertext"] = ("A" if envelope["ciphertext"][0] != "A" else "B") + envelope[
        "ciphertext"
    ][1:]
    (tmp_path / "ai" / "providers.json").write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(SettingsError):
        store.load()


def test_runtime_resolution_uses_active_model_and_env_precedence(tmp_path: Path) -> None:
    store = AiSettingsStore(tmp_path)
    store.save_provider("nvidia", api_key="nvapi-runtime-key-9999", set_key=True)
    store.set_active("nvidia", "nvidia/nemotron-3.5-bolt-e4b")

    pass_env = {_PASSPHRASE_ENV: _SETTINGS_PASSPHRASE}
    config = runtime.resolve_agent_config(tmp_path, env=pass_env)
    assert config.enabled is True
    assert config.provider == "nvidia"
    assert config.model == "nvidia/nemotron-3.5-bolt-e4b"
    assert config.api_key == "nvapi-runtime-key-9999"

    advisor = runtime.resolve_advisor_config(tmp_path, env=pass_env)
    assert advisor.enabled is True
    assert advisor.base_url == "https://integrate.api.nvidia.com/v1"
    assert advisor.model == "nvidia/nemotron-3.5-bolt-e4b"

    env_config = runtime.resolve_agent_config(
        tmp_path,
        env={
            "CAIRN_AGENT_PROVIDER": "openai",
            "CAIRN_AGENT_MODEL": "gpt-4.1",
            "CAIRN_AGENT_API_KEY": "sk-env-override-123",
            "CAIRN_AGENT_BASE_URL": "https://example.test/v1",
        },
    )
    assert env_config.provider == "openai"
    assert env_config.model == "gpt-4.1"

    store.set_active(None, None)
    assert runtime.resolve_agent_config(tmp_path, env=pass_env).enabled is False


def test_runtime_fails_closed_on_corrupt_settings(tmp_path: Path) -> None:
    path = tmp_path / "ai" / "providers.json"
    path.parent.mkdir(parents=True)
    path.write_text("{broken", encoding="utf-8")
    config = runtime.resolve_agent_config(tmp_path, env={})
    assert config.enabled is False
    assert runtime.resolve_advisor_config(tmp_path, env={}).enabled is False


def _write_legacy_settings(path: Path, api_key: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "providers": {
                    "nvidia": {
                        "api_key": api_key,
                        "base_url": None,
                        "models": [],
                        "models_fetched_at": None,
                        "updated_at": None,
                    }
                },
                "active": None,
                "updated_at": "2026-12-27T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )


def test_settings_store_migrates_legacy_plaintext_keys(tmp_path: Path) -> None:
    path = tmp_path / "ai" / "providers.json"
    _write_legacy_settings(path, "nvapi-legacy-plaintext-9876")
    store = AiSettingsStore(tmp_path)
    loaded = store.load()
    assert loaded.provider("nvidia").api_key == "nvapi-legacy-plaintext-9876"
    assert loaded.provider("nvidia").key_scheme is None
    before = store.protection_status(loaded)
    assert before["legacy_plaintext_keys"] == 1
    assert before["keys_encrypted"] == 0
    assert before["scheme"] == "none"
    assert "legacy plaintext" in str(before["at_rest"])

    result = store.migrate_legacy()
    assert result["status"] == "migrated"
    assert result["migrated"] == 1
    assert result["keys_encrypted"] == 1
    assert result["legacy_plaintext_keys"] == 0
    raw = path.read_text(encoding="utf-8")
    assert "nvapi-legacy-plaintext-9876" not in raw
    reloaded = store.load()
    assert reloaded.provider("nvidia").api_key == "nvapi-legacy-plaintext-9876"
    assert reloaded.provider("nvidia").key_scheme == keyprotect.KDF_ENVELOPE_SCHEME
    again = store.migrate_legacy()
    assert again["status"] == "already_protected"
    assert again["migrated"] == 0
    assert again["reencrypted"] == 0


def test_cli_admin_protect_keys_and_status_never_print_the_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "ai" / "providers.json"
    secret = "nvapi-cli-protect-secret-2468"
    _write_legacy_settings(path, secret)
    code = main(["admin", "protect-keys", "--state-dir", str(tmp_path), "--json"])
    assert code == 0
    output = capsys.readouterr().out
    assert secret not in output
    payload = json.loads(output)
    assert payload["migrated"] == 1
    assert payload["keys_encrypted"] == 1
    assert payload["scheme"] == keyprotect.KDF_ENVELOPE_SCHEME
    assert secret not in path.read_text(encoding="utf-8")

    code = main(["admin", "status", "--state-dir", str(tmp_path), "--json"])
    assert code == 0
    status_output = capsys.readouterr().out
    assert secret not in status_output
    status = json.loads(status_output)
    assert status["provider_keys"]["keys_encrypted"] == 1
    assert status["provider_keys"]["legacy_plaintext_keys"] == 0


def test_cli_admin_protect_keys_fails_closed_without_a_protector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(keyprotect, "dpapi_available", lambda: False)
    monkeypatch.delenv(_PASSPHRASE_ENV, raising=False)
    path = tmp_path / "ai" / "providers.json"
    _write_legacy_settings(path, "nvapi-unprotectable-secret-1357")
    code = main(["admin", "protect-keys", "--state-dir", str(tmp_path), "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert "CAIRN_AI_SETTINGS_PASSPHRASE" in payload["error"]
    assert "nvapi-unprotectable-secret-1357" not in json.dumps(payload)
    assert "nvapi-unprotectable-secret-1357" in path.read_text(encoding="utf-8")


def test_key_protection_envelope_validation_and_non_windows_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "nvapi-keyprotect-unit-secret-7777"
    envelope = keyprotect.protect_secret(secret, passphrase=_SETTINGS_PASSPHRASE)
    assert envelope["scheme"] == keyprotect.KDF_ENVELOPE_SCHEME
    assert secret not in json.dumps(envelope)
    assert keyprotect.unprotect_secret(envelope, passphrase=_SETTINGS_PASSPHRASE) == secret

    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.protect_secret("", passphrase=_SETTINGS_PASSPHRASE)
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.protect_secret(secret, passphrase="too-short")
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.unprotect_secret(envelope, passphrase=None)
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.unprotect_secret(envelope, passphrase="wrong-passphrase-12345")
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.unprotect_secret({**envelope, "version": 2}, passphrase=_SETTINGS_PASSPHRASE)
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.unprotect_secret(
            {**envelope, "scheme": "rot13"}, passphrase=_SETTINGS_PASSPHRASE
        )
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.unprotect_secret({**envelope, "iterations": 1}, passphrase=_SETTINGS_PASSPHRASE)
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.unprotect_secret(
            {**envelope, "iterations": True}, passphrase=_SETTINGS_PASSPHRASE
        )
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.unprotect_secret(
            {**envelope, "salt": "not base64!"}, passphrase=_SETTINGS_PASSPHRASE
        )
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.unprotect_secret(
            {**envelope, "tag": envelope["tag"][:-2]}, passphrase=_SETTINGS_PASSPHRASE
        )
    tampered = {key: value for key, value in envelope.items() if key != "nonce"}
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.unprotect_secret(tampered, passphrase=_SETTINGS_PASSPHRASE)

    monkeypatch.setattr(keyprotect, "dpapi_available", lambda: False)
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect.protect_secret(secret, passphrase=None)
    with pytest.raises(keyprotect.KeyProtectError):
        keyprotect._dpapi(b"data", decrypt=False)


def test_settings_store_without_a_protector_refuses_new_keys_but_reads_legacy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(keyprotect, "dpapi_available", lambda: False)
    path = tmp_path / "ai" / "providers.json"
    _write_legacy_settings(path, "nvapi-legacy-readable-1111")
    store = AiSettingsStore(tmp_path, env={})
    loaded = store.load()
    assert loaded.provider("nvidia").api_key == "nvapi-legacy-readable-1111"
    status = store.protection_status(loaded)
    assert status["available"] is False
    assert status["legacy_plaintext_keys"] == 1
    with pytest.raises(SettingsError, match="CAIRN_AI_SETTINGS_PASSPHRASE"):
        store.save_provider("openai", api_key="sk-new-key-requires-protector", set_key=True)


@pytest.mark.skipif(not keyprotect.dpapi_available(), reason="Windows DPAPI only")
def test_settings_store_reencrypts_dpapi_keys_to_the_configured_passphrase(
    tmp_path: Path,
) -> None:
    store_dpapi = AiSettingsStore(tmp_path, env={})
    store_dpapi.save_provider("nvidia", api_key="nvapi-reencrypt-secret-2222", set_key=True)
    path = tmp_path / "ai" / "providers.json"
    assert "nvapi-reencrypt-secret-2222" not in path.read_text(encoding="utf-8")
    other = "different-settings-passphrase-2027"
    selected = AiSettingsStore(tmp_path, passphrase=other)
    loaded = selected.load()
    assert loaded.provider("nvidia").api_key == "nvapi-reencrypt-secret-2222"
    assert loaded.provider("nvidia").key_scheme == keyprotect.DPAPI_SCHEME
    status = selected.protection_status(loaded)
    assert status["scheme"] == keyprotect.DPAPI_SCHEME
    assert status["new_key_scheme"] == keyprotect.KDF_ENVELOPE_SCHEME
    assert "new saves use" in str(status["at_rest"])
    result = selected.migrate_legacy()
    assert result["migrated"] == 0
    assert result["reencrypted"] == 1
    assert result["status"] == "migrated"
    assert result["scheme"] == keyprotect.KDF_ENVELOPE_SCHEME
    assert selected.load().provider("nvidia").api_key == "nvapi-reencrypt-secret-2222"
    with pytest.raises(SettingsError):
        AiSettingsStore(tmp_path, env={}).load()


def test_settings_store_rejects_bool_schema_and_mixed_plaintext_protected_fields(
    tmp_path: Path,
) -> None:
    path = tmp_path / "ai" / "providers.json"
    _write_legacy_settings(path, "nvapi-schema-test-3333")
    document = json.loads(path.read_text(encoding="utf-8"))
    document["schema_version"] = True
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(SettingsError, match="schema version"):
        AiSettingsStore(tmp_path).load()

    document["schema_version"] = 2
    document["providers"]["nvidia"]["api_key_protected"] = keyprotect.protect_secret(
        "nvapi-second-key-4444", passphrase=_SETTINGS_PASSPHRASE
    )
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(SettingsError, match="both plaintext and protected"):
        AiSettingsStore(tmp_path).load()


@pytest.mark.skipif(not keyprotect.dpapi_available(), reason="Windows DPAPI only")
def test_settings_store_uses_windows_dpapi_without_a_passphrase(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(_PASSPHRASE_ENV, raising=False)
    store = AiSettingsStore(tmp_path, env={})
    secret = "nvapi-dpapi-secret-4321"
    store.save_provider("nvidia", api_key=secret, set_key=True)
    path = tmp_path / "ai" / "providers.json"
    raw = path.read_text(encoding="utf-8")
    assert secret not in raw
    document = json.loads(raw)
    assert document["providers"]["nvidia"]["api_key_protected"]["scheme"] == (
        keyprotect.DPAPI_SCHEME
    )
    assert store.load().provider("nvidia").api_key == secret
    protection = store.protection_status(store.load())
    assert protection["scheme"] == keyprotect.DPAPI_SCHEME
    assert protection["keys_encrypted"] == 1

    # A tampered DPAPI envelope is refused.
    data = document["providers"]["nvidia"]["api_key_protected"]["data"]
    document["providers"]["nvidia"]["api_key_protected"]["data"] = (
        "A" if data[0] != "A" else "B"
    ) + data[1:]
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(SettingsError):
        store.load()


# ---------------------------------------------------------------- admin service


@pytest.fixture
def clock() -> list[float]:
    return [10_000.0]


def _service(tmp_path: Path, clock: list[float], **kwargs: Any) -> AdminService:
    return AdminService(
        tmp_path,
        origin=_ORIGIN,
        clock=lambda: clock[0],
        env={_PASSPHRASE_ENV: _SETTINGS_PASSPHRASE},
        iterations=100_000,
        **kwargs,
    )


def _model_transport(url: str, headers: dict[str, str], timeout: float) -> bytes:
    return json.dumps(
        {
            "object": "list",
            "data": [
                {
                    "id": "nvidia/nemotron-3.5-bolt-e4b",
                    "owned_by": "nvidia",
                    "context_window": 131072,
                    "supports_tools": True,
                },
                {"id": "nvidia/embed-qa-4", "owned_by": "nvidia"},
            ],
        }
    ).encode()


def test_admin_requires_auth_and_never_returns_api_keys(tmp_path: Path, clock: list[float]) -> None:
    service = _service(tmp_path, clock, transport=_model_transport)
    passcode = service.auth.rotate_passcode()
    assert len(normalize_passcode(passcode)) == 16
    assert generate_passcode().count("-") == 3

    status = service.handle_get("status")[1]
    assert status["authenticated"] is False
    assert status["passcode_configured"] is True

    status_code, body = service.handle_post("providers", {})
    assert status_code == 401
    assert "authentication required" in str(body["error"])

    code, body = service.handle_post("auth/passcode", {"passcode": "WRONG-WRONG-WRONG-WRONG"})
    assert code == 401
    code, body = service.handle_post("auth/passcode", {"passcode": passcode})
    assert code == 200
    session = str(body["session"])

    code, payload = service.handle_post(
        "providers/save",
        {"provider": "nvidia", "api_key": "nvapi-secret-abcdef"},
        session_token=session,
    )
    assert code == 200
    text = json.dumps(payload)
    assert "nvapi-secret-abcdef" not in text
    nvidia = next(item for item in payload["providers"] if item["id"] == "nvidia")
    assert nvidia["api_key_set"] is True
    assert nvidia["api_key_hint"] == "••••cdef"
    assert nvidia["free_policy"]
    protection = payload["security"]["key_protection"]
    assert protection["keys_total"] == 1
    assert protection["keys_encrypted"] == 1
    assert protection["legacy_plaintext_keys"] == 0
    assert protection["scheme"] == keyprotect.KDF_ENVELOPE_SCHEME
    assert protection["new_key_scheme"] == keyprotect.KDF_ENVELOPE_SCHEME

    code, payload = service.handle_post(
        "providers/models", {"provider": "nvidia"}, session_token=session
    )
    assert code == 200
    nvidia = next(item for item in payload["providers"] if item["id"] == "nvidia")
    assert nvidia["models"]["counts"] == {
        "total": 2,
        "free": 2,
        "chat_capable": 1,
        "free_chat_capable": 1,
    }

    code, payload = service.handle_post(
        "active",
        {"provider": "nvidia", "model": "nvidia/nemotron-3.5-bolt-e4b"},
        session_token=session,
    )
    assert code == 200
    assert payload["active"] == {"provider": "nvidia", "model": "nvidia/nemotron-3.5-bolt-e4b"}
    assert (
        runtime.resolve_agent_config(tmp_path, env={_PASSPHRASE_ENV: _SETTINGS_PASSPHRASE}).model
        == "nvidia/nemotron-3.5-bolt-e4b"
    )

    code, payload = service.handle_post(
        "providers/save", {"provider": "openai", "api_key": "x"}, session_token=session
    )
    assert code == 400


def test_admin_provider_connection_test_uses_stored_key_and_hides_it(
    tmp_path: Path, clock: list[float], monkeypatch
) -> None:
    service = _service(tmp_path, clock, transport=_model_transport)
    passcode = service.auth.rotate_passcode()
    _, login = service.handle_post("auth/passcode", {"passcode": passcode})
    session = str(login["session"])
    service.handle_post(
        "providers/save",
        {"provider": "nvidia", "api_key": "nvapi-connection-test-1234"},
        session_token=session,
    )

    import cairn.agent.providers as providers
    from cairn.agent.providers.base import Completion, ProviderError, Usage

    captured: list[Any] = []

    class FakeProvider:
        def __init__(self) -> None:
            pass

        def complete(self, messages: Any, **kwargs: Any) -> Completion:
            captured.append((messages, kwargs))
            return Completion(
                content="ready",
                stop_reason="stop",
                usage=Usage(input_tokens=3, output_tokens=1, total_tokens=4),
            )

    def fake_create(config: Any) -> FakeProvider:
        captured.append(config)
        return FakeProvider()

    monkeypatch.setattr(providers, "create_provider", fake_create)
    code, payload = service.handle_post(
        "providers/test",
        {"provider": "nvidia", "model": "nvidia/nemotron-3.5-bolt-e4b"},
        session_token=session,
    )
    assert code == 200
    assert payload["ok"] is True
    assert payload["model"] == "nvidia/nemotron-3.5-bolt-e4b"
    assert payload["reply"] == "ready"
    assert payload["verification_level"] == "V0"
    assert payload["advisory_only"] is True
    assert "nvapi-connection-test-1234" not in json.dumps(payload)
    config = captured[0]
    assert config.provider == "nvidia"
    assert config.api_key == "nvapi-connection-test-1234"
    assert config.base_url is None
    assert captured[1][1]["max_tokens"] == 64

    class FailingProvider:
        def complete(self, messages: Any, **kwargs: Any) -> Completion:
            raise ProviderError("provider request failed: HTTP 401 Unauthorized")

    monkeypatch.setattr(providers, "create_provider", lambda config: FailingProvider())
    code, payload = service.handle_post(
        "providers/test",
        {"provider": "nvidia", "model": "nvidia/nemotron-3.5-bolt-e4b"},
        session_token=session,
    )
    assert code == 502
    assert "HTTP 401" in str(payload["error"])
    assert "nvapi-connection-test-1234" not in json.dumps(payload)

    class TimingOutProvider:
        def complete(self, messages: Any, **kwargs: Any) -> Completion:
            raise ProviderError("provider request timed out after 30 s")

    monkeypatch.setattr(providers, "create_provider", lambda config: TimingOutProvider())
    code, payload = service.handle_post(
        "providers/test",
        {"provider": "nvidia", "model": "moonshotai/kimi-k3.1-pro"},
        session_token=session,
    )
    assert code == 502
    error = str(payload["error"])
    assert "timed out after 30 s" in error
    assert "try another chat model" in error
    assert "moonshotai/kimi-k3.1-pro" in error
    assert "nvapi-connection-test-1234" not in json.dumps(payload)


def test_admin_provider_connection_test_rejects_a_legacy_url_shaped_key(
    tmp_path: Path, clock: list[float]
) -> None:
    service = _service(tmp_path, clock, transport=_model_transport)
    passcode = service.auth.rotate_passcode()
    _, login = service.handle_post("auth/passcode", {"passcode": passcode})
    session = str(login["session"])
    path = tmp_path / "ai" / "providers.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "providers": {
                    "nvidia": {
                        "api_key": "https://integrate.api.nvidia.com/v1",
                        "base_url": None,
                        "models": [],
                        "models_fetched_at": None,
                        "updated_at": None,
                    }
                },
                "active": {
                    "provider": "nvidia",
                    "model": "moonshotai/kimi-k3.1-pro",
                },
                "updated_at": "2026-12-27T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    for action in ("providers/test", "providers/models"):
        code, payload = service.handle_post(action, {"provider": "nvidia"}, session_token=session)
        assert code == 400
        assert "looks like a URL" in str(payload["error"])

    code, payload = service.handle_post("providers", {}, session_token=session)
    assert code == 200
    nvidia = next(item for item in payload["providers"] if item["id"] == "nvidia")
    assert nvidia["api_key_looks_like_url"] is True


def test_passcode_lockout_backs_off_and_recovers(tmp_path: Path, clock: list[float]) -> None:
    auth = AdminAuthStore(tmp_path, clock=lambda: clock[0], iterations=100_000)
    passcode = auth.rotate_passcode()
    for _ in range(5):
        with pytest.raises(AdminError) as caught:
            auth.verify_passcode("AAAA-BBBB-CCCC-DDDD")
        assert caught.value.status == 401
    with pytest.raises(AdminError) as locked:
        auth.verify_passcode(passcode)
    assert locked.value.status == 429
    clock[0] += 61
    auth.verify_passcode(passcode)


def test_passkey_failures_share_lockout_with_passcode(tmp_path: Path, clock: list[float]) -> None:
    service = _service(tmp_path, clock, transport=_model_transport)
    passcode = service.auth.rotate_passcode()
    _, login = service.handle_post("auth/passcode", {"passcode": passcode})
    session = str(login["session"])
    _, begin = service.handle_post(
        "passkeys/register/begin", {}, session_token=session, host="localhost:8722"
    )
    options = begin["publicKey"]
    assert isinstance(options, dict)
    code, finished = service.handle_post(
        "passkeys/register/finish",
        {"credential": _registration_credential(challenge=options["challenge"])},
        session_token=session,
        host="localhost:8722",
    )
    assert code == 200, finished

    for _ in range(5):
        _, begin_login = service.handle_post("auth/passkey/login/begin", {}, host="localhost:8722")
        login_options = begin_login["publicKey"]
        assert isinstance(login_options, dict)
        wrong = _assertion_credential(
            challenge=login_options["challenge"], private_key=_PRIVATE_KEY + 1
        )
        code, refused = service.handle_post(
            "auth/passkey/login/finish", {"credential": wrong}, host="localhost:8722"
        )
        assert code == 401
        assert "signature" in str(refused["error"])
    code, blocked = service.handle_post("auth/passkey/login/begin", {}, host="localhost:8722")
    assert code == 429
    assert "try again" in str(blocked["error"])
    code, _blocked = service.handle_post("auth/passcode", {"passcode": passcode})
    assert code == 429
    clock[0] += 61
    code, result = service.handle_post("auth/passcode", {"passcode": passcode})
    assert code == 200
    assert result["authenticated"] is True


def test_passkey_registration_and_login_roundtrip(tmp_path: Path, clock: list[float]) -> None:
    service = _service(tmp_path, clock, transport=_model_transport)
    passcode = service.auth.rotate_passcode()
    _, login = service.handle_post("auth/passcode", {"passcode": passcode})
    session = str(login["session"])

    code, begin = service.handle_post(
        "passkeys/register/begin", {}, session_token=session, host="localhost:8722"
    )
    assert code == 200
    options = begin["publicKey"]
    assert isinstance(options, dict)
    challenge = options["challenge"]
    assert options["rp"]["id"] == "localhost"
    assert options["authenticatorSelection"]["authenticatorAttachment"] == "platform"

    credential = _registration_credential(challenge=challenge)
    code, finished = service.handle_post(
        "passkeys/register/finish",
        {"credential": credential, "label": "Work laptop"},
        session_token=session,
        host="localhost:8722",
    )
    assert code == 200, finished
    assert finished["registered"] is True
    assert len(finished["passkeys"]) == 1

    service.handle_post("auth/logout", {}, session_token=session)
    assert service.handle_post("providers", {}, session_token=session)[0] == 401

    code, begin_login = service.handle_post("auth/passkey/login/begin", {}, host="localhost:8722")
    assert code == 200
    login_challenge = begin_login["publicKey"]["challenge"]
    assertion = _assertion_credential(challenge=login_challenge, counter=1)
    code, result = service.handle_post(
        "auth/passkey/login/finish", {"credential": assertion}, host="localhost:8722"
    )
    assert code == 200, result
    new_session = str(result["session"])
    assert service.handle_post("providers", {}, session_token=new_session)[0] == 200

    # The challenge is single-use.
    code, _ = service.handle_post(
        "auth/passkey/login/finish", {"credential": assertion}, host="localhost:8722"
    )
    assert code == 400

    # A signature-counter rollback is rejected as a possible clone.
    _, begin_login = service.handle_post("auth/passkey/login/begin", {}, host="localhost:8722")
    replayed = _assertion_credential(challenge=begin_login["publicKey"]["challenge"], counter=1)
    code, refused = service.handle_post(
        "auth/passkey/login/finish", {"credential": replayed}, host="localhost:8722"
    )
    assert code == 401
    assert "counter" in str(refused["error"])

    # Removing the passkey works with a valid session.
    passkey_id = finished["passkeys"][0]["id"]
    code, removed = service.handle_post(
        "passkeys/remove", {"id": passkey_id}, session_token=new_session
    )
    assert code == 200
    assert removed["passkeys"] == []
    assert service.handle_post("auth/passkey/login/begin", {}, host="localhost:8722")[0] == 400


def test_passkey_rejects_wrong_origin_challenge_and_requires_localhost(
    tmp_path: Path, clock: list[float]
) -> None:
    service = _service(tmp_path, clock, transport=_model_transport)
    passcode = service.auth.rotate_passcode()
    _, login = service.handle_post("auth/passcode", {"passcode": passcode})
    session = str(login["session"])

    code, payload = service.handle_post(
        "passkeys/register/begin", {}, session_token=session, host="127.0.0.1:8722"
    )
    assert code == 400
    assert "localhost" in str(payload["error"])

    code, begin = service.handle_post(
        "passkeys/register/begin", {}, session_token=session, host="localhost:8722"
    )
    challenge = begin["publicKey"]["challenge"]
    with pytest.raises(webauthn.WebAuthnError):
        webauthn.verify_registration(
            credential=_registration_credential(challenge=challenge, origin="http://evil.test"),
            expected_challenge=challenge,
            expected_origin=_ORIGIN,
            expected_rp_id=_RP_ID,
        )
    with pytest.raises(webauthn.WebAuthnError, match="challenge"):
        webauthn.verify_registration(
            credential=_registration_credential(challenge="wrong-challenge"),
            expected_challenge=challenge,
            expected_origin=_ORIGIN,
            expected_rp_id=_RP_ID,
        )
    with pytest.raises(webauthn.WebAuthnError, match="bound to a different RP ID"):
        webauthn.verify_registration(
            credential=_registration_credential(challenge=challenge, rp_id="example.test"),
            expected_challenge=challenge,
            expected_origin=_ORIGIN,
            expected_rp_id=_RP_ID,
        )


def test_packed_self_attestation_is_verified_and_bad_signature_refused() -> None:
    public = _point_mul(_PRIVATE_KEY, (_GX, _GY))
    assert public is not None
    cose = {
        1: 2,
        3: -7,
        -1: 1,
        -2: public[0].to_bytes(32, "big"),
        -3: public[1].to_bytes(32, "big"),
    }
    auth_data = (
        hashlib.sha256(_RP_ID.encode()).digest()
        + bytes([webauthn.FLAG_UP | webauthn.FLAG_UV | webauthn.FLAG_AT])
        + (0).to_bytes(4, "big")
        + b"\x00" * 16
        + len(_CREDENTIAL_ID).to_bytes(2, "big")
        + _CREDENTIAL_ID
        + _cbor(cose)
    )
    client_data = json.dumps(
        {"type": "webauthn.create", "challenge": _CHALLENGE, "origin": _ORIGIN}
    ).encode()
    signed = auth_data + hashlib.sha256(client_data).digest()
    encoded_id = webauthn.b64url_encode(_CREDENTIAL_ID)

    def make_credential(signature: bytes) -> dict[str, object]:
        attestation = _cbor(
            {"fmt": "packed", "attStmt": {"alg": -7, "sig": signature}, "authData": auth_data}
        )
        return {
            "id": encoded_id,
            "rawId": encoded_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": webauthn.b64url_encode(client_data),
                "attestationObject": webauthn.b64url_encode(attestation),
            },
        }

    good = webauthn.verify_registration(
        credential=make_credential(_sign(_PRIVATE_KEY, signed)),
        expected_challenge=_CHALLENGE,
        expected_origin=_ORIGIN,
        expected_rp_id=_RP_ID,
    )
    assert good.alg == -7
    with pytest.raises(webauthn.WebAuthnError, match="self-attestation signature"):
        webauthn.verify_registration(
            credential=make_credential(b"\x30" + bytes(70)),
            expected_challenge=_CHALLENGE,
            expected_origin=_ORIGIN,
            expected_rp_id=_RP_ID,
        )
    certified_attestation = _cbor(
        {
            "fmt": "packed",
            "attStmt": {"alg": -7, "sig": b"x", "x5c": [b"cert"]},
            "authData": auth_data,
        }
    )
    certified_credential = make_credential(b"x")
    certified_response = certified_credential["response"]
    assert isinstance(certified_response, dict)
    certified_response["attestationObject"] = webauthn.b64url_encode(certified_attestation)
    with pytest.raises(webauthn.WebAuthnError, match="certified attestation"):
        webauthn.verify_registration(
            credential=certified_credential,
            expected_challenge=_CHALLENGE,
            expected_origin=_ORIGIN,
            expected_rp_id=_RP_ID,
        )


def test_admin_http_endpoint_requires_ui_token_and_admin_session(tmp_path: Path) -> None:
    clock = [10_000.0]
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(server.server_address[1])
    admin = AdminService(
        tmp_path,
        origin=f"http://localhost:{port}",
        clock=lambda: clock[0],
        env={},
        iterations=100_000,
    )
    passcode = admin.auth.rotate_passcode()
    server.cairn_token = "test-ui-token"  # type: ignore[attr-defined]
    server.admin = admin  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"

        def request(
            method: str,
            path: str,
            body: dict[str, object] | None = None,
            headers: dict[str, str] | None = None,
        ) -> tuple[int, dict[str, object]]:
            payload = None if body is None else json.dumps(body).encode()
            req = urllib.request.Request(
                f"{base}{path}", data=payload, method=method, headers=headers or {}
            )
            if payload is not None:
                req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=10) as response:
                    return response.status, json.loads(response.read().decode())
            except urllib.error.HTTPError as exc:
                return exc.code, json.loads(exc.read().decode())

        code, _ = request("GET", "/api/admin/status")
        assert code == 403
        token = {"X-Cairn-Token": "test-ui-token"}
        code, status = request("GET", "/api/admin/status", headers=token)
        assert code == 200
        assert status["authenticated"] is False

        code, body = request(
            "POST", "/api/admin/auth/passcode", {"passcode": passcode}, headers=token
        )
        assert code == 200
        session = str(body["session"])
        auth_headers = token | {"X-Cairn-Admin": session}
        code, payload = request("POST", "/api/admin/providers", {}, headers=auth_headers)
        assert code == 200
        assert next(item["id"] for item in payload["providers"]) == "nvidia"

        # Admin session alone is not enough without the UI token.
        code, _ = request("POST", "/api/admin/providers", {}, headers={"X-Cairn-Admin": session})
        assert code == 403
    finally:
        server.shutdown()
        server.server_close()


def test_cli_admin_passcode_is_stable_only_as_a_hash(tmp_path: Path) -> None:
    auth = AdminAuthStore(tmp_path, iterations=100_000)
    passcode, created = auth.ensure_passcode()
    assert created is True
    assert passcode is not None
    again, created_again = auth.ensure_passcode()
    assert again is None
    assert created_again is False
    stored = (tmp_path / "admin" / "auth.json").read_text(encoding="utf-8")
    assert passcode not in stored
    assert "passcode" in stored
