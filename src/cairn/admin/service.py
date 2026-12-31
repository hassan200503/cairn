"""Admin API operations for authentication and AI provider configuration.

All operations return ``(status, payload)``. The HTTP server layers loopback,
Origin, and per-process token checks on top; this service additionally requires
a valid admin session for everything except status and sign-in.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from cairn.admin import webauthn
from cairn.admin.auth import PBKDF2_ITERATIONS, AdminAuthStore
from cairn.admin.errors import AdminError
from cairn.ai import runtime
from cairn.ai.catalog import (
    CatalogError,
    HttpGet,
    fetch_models,
    get_spec,
)
from cairn.ai.store import (
    AiSettingsStore,
    SettingsError,
    api_key_looks_like_url,
    provider_payload,
    utc_now,
)

MAX_PASSKEY_LABEL_CHARS = 80


def _hostname(host: str | None) -> str | None:
    if not host:
        return None
    value = host.strip().lower()
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return None
        return value[1:end]
    return value.rsplit(":", 1)[0]


@dataclass(frozen=True, slots=True)
class _RequestContext:
    session_token: str | None
    host: str | None


class AdminService:
    def __init__(
        self,
        state_dir: Path,
        *,
        origin: str = "http://localhost:8722",
        transport: HttpGet | None = None,
        clock: Callable[[], float] | None = None,
        env: Mapping[str, str] | None = None,
        iterations: int = PBKDF2_ITERATIONS,
    ) -> None:
        self.state_dir = state_dir
        self._env = env
        self.auth = AdminAuthStore(state_dir, clock=clock, iterations=iterations)
        self.store = AiSettingsStore(state_dir, env=self._env)
        self.origin = origin.rstrip("/")
        parsed = urlsplit(self.origin)
        self.rp_id = parsed.hostname or "localhost"
        self._transport = transport
        self._lock = threading.RLock()

    # ------------------------------------------------------------ helpers
    def _require_session(self, token: str | None) -> None:
        if not self.auth.validate_session(token):
            raise AdminError(
                "admin authentication required; unlock the admin page first", status=401
            )

    def _require_localhost(self, host: str | None) -> None:
        if self.rp_id != "localhost":
            raise AdminError(
                "PC passkeys require the workbench origin to be http://localhost:<port>/",
                status=400,
            )
        if host is not None and _hostname(host) != "localhost":
            raise AdminError(
                "PC passkeys are available only from http://localhost:<port>/; "
                "open that address in your browser",
                status=400,
            )

    def _session_payload(self, token: str) -> dict[str, object]:
        remaining = self.auth.session_remaining_s(token)
        return {
            "authenticated": True,
            "session": token,
            "expires_in_s": remaining,
        }

    def _providers_response(self) -> dict[str, object]:
        try:
            settings = self.store.load()
        except SettingsError as exc:
            raise AdminError(str(exc), status=500) from exc
        payload = provider_payload(self.store, settings, env_keys=self._env)
        payload["env_override"] = runtime.env_override_status(self._env)
        payload["active_runtime"] = runtime.active_provider_summary(self.state_dir, env=self._env)
        return payload

    def _status(self, context: _RequestContext) -> dict[str, object]:
        authenticated = self.auth.validate_session(context.session_token)
        try:
            passcode_configured = self.auth.has_passcode()
        except AdminError:
            passcode_configured = False
        try:
            passkeys = self.auth.list_credentials()
        except AdminError:
            passkeys = []
        expires_in = self.auth.session_remaining_s(context.session_token) if authenticated else None
        host_ok = self.rp_id == "localhost" and (
            context.host is None or _hostname(context.host) == "localhost"
        )
        return {
            "authenticated": authenticated,
            "expires_in_s": expires_in,
            "passcode_configured": passcode_configured,
            "passkeys": passkeys,
            "webauthn": {
                "available": host_ok,
                "rp_id": self.rp_id,
                "origin": self.origin,
                "localhost_url": self.origin + "/",
                "host_ok": host_ok,
            },
            "active_ai": runtime.active_provider_summary(self.state_dir, env=self._env),
            "security": {
                "passcode_storage": (
                    "Stored only as a salted PBKDF2-HMAC-SHA256 hash (600,000 iterations)."
                ),
                "passkey_storage": (
                    "Only public keys are stored; the private key stays in this PC's "
                    "platform authenticator (Windows Hello, Touch ID, or similar)."
                ),
                "sessions": (
                    "Admin sessions are in memory only, expire after 30 minutes idle "
                    "or 8 hours total, and reset when the server restarts."
                ),
            },
        }

    def _credential_challenge(self, credential: Mapping[str, object]) -> str:
        response = credential.get("response")
        if not isinstance(response, Mapping):
            raise AdminError("credential response is missing", status=400)
        try:
            client_bytes = webauthn.b64url_decode(
                response.get("clientDataJSON"), "clientDataJSON", max_bytes=8192
            )
            client = webauthn.parse_client_data(client_bytes)
        except webauthn.WebAuthnError as exc:
            raise AdminError(str(exc), status=400) from exc
        challenge = client.get("challenge")
        if not isinstance(challenge, str) or not challenge:
            raise AdminError("the WebAuthn challenge is missing", status=400)
        return challenge

    # ------------------------------------------------------------ entry points
    def handle_get(
        self,
        action: str,
        *,
        session_token: str | None = None,
        host: str | None = None,
    ) -> tuple[int, dict[str, object]]:
        context = _RequestContext(session_token=session_token, host=host)
        try:
            if action == "status":
                return 200, self._status(context)
            if action == "providers":
                self._require_session(session_token)
                return 200, self._providers_response()
            raise AdminError("no such admin endpoint", status=404)
        except AdminError as exc:
            return exc.status, {"error": str(exc)}
        except Exception as exc:  # fail closed with a stable message shape
            return 500, {"error": f"{type(exc).__name__}: {exc}"}

    def handle_post(
        self,
        action: str,
        body: Mapping[str, object],
        *,
        session_token: str | None = None,
        host: str | None = None,
    ) -> tuple[int, dict[str, object]]:
        context = _RequestContext(session_token=session_token, host=host)
        handlers: dict[str, Callable[[Mapping[str, object]], tuple[int, dict[str, object]]]] = {
            "auth/passcode": lambda data: self._auth_passcode(data),
            "auth/passkey/login/begin": lambda data: self._passkey_login_begin(context),
            "auth/passkey/login/finish": lambda data: self._passkey_login_finish(data, context),
            "auth/logout": lambda data: self._auth_logout(context),
            "passkeys/register/begin": lambda data: self._passkey_register_begin(context),
            "passkeys/register/finish": lambda data: self._passkey_register_finish(data, context),
            "passkeys/remove": lambda data: self._passkey_remove(data, context),
            "providers": lambda data: self._providers(context),
            "providers/save": lambda data: self._provider_save(data, context),
            "providers/reset": lambda data: self._provider_reset(data, context),
            "providers/models": lambda data: self._provider_models(data, context),
            "providers/test": lambda data: self._provider_test(data, context),
            "active": lambda data: self._set_active(data, context),
        }
        handler = handlers.get(action)
        if handler is None:
            return 404, {"error": "no such admin endpoint"}
        try:
            return handler(body)
        except AdminError as exc:
            return exc.status, {"error": str(exc)}
        except (SettingsError, CatalogError) as exc:
            return 400, {"error": str(exc)}
        except Exception as exc:
            return 500, {"error": f"{type(exc).__name__}: {exc}"}

    # ------------------------------------------------------------ authentication
    def _auth_passcode(self, body: Mapping[str, object]) -> tuple[int, dict[str, object]]:
        self.auth.verify_passcode(body.get("passcode"))
        token = self.auth.create_session()
        return 200, self._session_payload(token)

    def _auth_logout(self, context: _RequestContext) -> tuple[int, dict[str, object]]:
        self.auth.drop_session(context.session_token)
        return 200, {"authenticated": False}

    def _passkey_login_begin(self, context: _RequestContext) -> tuple[int, dict[str, object]]:
        self._require_localhost(context.host)
        self.auth.check_login_allowed()
        credentials = self.auth.list_credentials()
        if not credentials:
            raise AdminError(
                "no passkey is registered; sign in with the passcode and register "
                "this PC's passkey first",
                status=400,
            )
        challenge = self.auth.new_challenge("login")
        allow = [
            {
                "type": "public-key",
                "id": item["id"],
                "transports": item.get("transports", ["internal"]),
            }
            for item in credentials
        ]
        return 200, {
            "publicKey": {
                "challenge": challenge,
                "rpId": self.rp_id,
                "timeout": 60_000,
                "userVerification": "required",
                "allowCredentials": allow,
            }
        }

    def _passkey_login_finish(
        self, body: Mapping[str, object], context: _RequestContext
    ) -> tuple[int, dict[str, object]]:
        self._require_localhost(context.host)
        self.auth.check_login_allowed()
        credential = body.get("credential")
        if not isinstance(credential, Mapping):
            raise AdminError("credential is required", status=400)
        challenge = self._credential_challenge(credential)
        self.auth.consume_challenge("login", challenge)
        credential_id = credential.get("id")
        stored = self.auth.get_credential(credential_id)
        if stored is None or not isinstance(credential_id, str):
            self.auth.register_login_failure()
            raise AdminError("this passkey is not registered on this workbench", status=401)
        public_key = stored.get("public_key")
        sign_count = stored.get("sign_count")
        if not isinstance(public_key, Mapping) or not isinstance(sign_count, int):
            raise AdminError("the stored passkey is invalid", status=500)
        try:
            new_count = webauthn.verify_assertion(
                assertion=credential,
                stored_credential_id=credential_id,
                public_key=public_key,
                stored_sign_count=sign_count,
                expected_user_id=self.auth.user_id_bytes(),
                expected_challenge=challenge,
                expected_origin=self.origin,
                expected_rp_id=self.rp_id,
            )
        except webauthn.WebAuthnError as exc:
            self.auth.register_login_failure()
            raise AdminError(f"passkey sign-in failed: {exc}", status=401) from exc
        self.auth.reset_login_failures()
        self.auth.update_credential_login(
            credential_id, sign_count=new_count, last_used_at=utc_now()
        )
        token = self.auth.create_session()
        return 200, self._session_payload(token) | {
            "credential_id": credential_id,
            "sign_count": new_count,
        }

    def _passkey_register_begin(self, context: _RequestContext) -> tuple[int, dict[str, object]]:
        self._require_session(context.session_token)
        self._require_localhost(context.host)
        assert context.session_token is not None
        challenge = self.auth.new_challenge("register", session_token=context.session_token)
        credentials = self.auth.list_credentials()
        return 200, {
            "publicKey": {
                "challenge": challenge,
                "rp": {"name": "Cairn Workbench", "id": self.rp_id},
                "user": {
                    "id": self.auth.user_id_b64(),
                    "name": "cairn-admin",
                    "displayName": "Cairn Administrator",
                },
                "pubKeyCredParams": [
                    {"type": "public-key", "alg": webauthn.ALG_ES256},
                    {"type": "public-key", "alg": webauthn.ALG_RS256},
                ],
                "timeout": 60_000,
                "attestation": "none",
                "authenticatorSelection": {
                    "authenticatorAttachment": "platform",
                    "residentKey": "preferred",
                    "requireResidentKey": False,
                    "userVerification": "required",
                },
                "excludeCredentials": [
                    {
                        "type": "public-key",
                        "id": item["id"],
                        "transports": item.get("transports", ["internal"]),
                    }
                    for item in credentials
                ],
            }
        }

    def _passkey_register_finish(
        self, body: Mapping[str, object], context: _RequestContext
    ) -> tuple[int, dict[str, object]]:
        self._require_session(context.session_token)
        self._require_localhost(context.host)
        credential = body.get("credential")
        if not isinstance(credential, Mapping):
            raise AdminError("credential is required", status=400)
        challenge = self._credential_challenge(credential)
        self.auth.consume_challenge("register", challenge, session_token=context.session_token)
        label_raw = body.get("label")
        label = "PC passkey"
        if isinstance(label_raw, str) and label_raw.strip():
            cleaned = "".join(ch for ch in label_raw if ch.isprintable()).strip()
            if len(cleaned) > MAX_PASSKEY_LABEL_CHARS:
                raise AdminError("passkey label is too long", status=400)
            label = cleaned or "PC passkey"
        try:
            verified = webauthn.verify_registration(
                credential=credential,
                expected_challenge=challenge,
                expected_origin=self.origin,
                expected_rp_id=self.rp_id,
            )
        except webauthn.WebAuthnError as exc:
            raise AdminError(f"passkey registration failed: {exc}", status=400) from exc
        record: dict[str, object] = {
            "id": verified.credential_id,
            "public_key": verified.public_key,
            "alg": verified.alg,
            "sign_count": verified.sign_count,
            "label": label,
            "aaguid": verified.aaguid,
            "transports": list(verified.transports),
            "backup_eligible": verified.backup_eligible,
            "backup_state": verified.backup_state,
            "created_at": utc_now(),
            "last_used_at": None,
        }
        self.auth.add_credential(record)
        return 200, {
            "registered": True,
            "credential": {
                "id": verified.credential_id,
                "label": label,
                "alg": verified.alg,
                "created_at": record["created_at"],
                "last_used_at": None,
                "transports": record["transports"],
            },
            "passkeys": self.auth.list_credentials(),
        }

    def _passkey_remove(
        self, body: Mapping[str, object], context: _RequestContext
    ) -> tuple[int, dict[str, object]]:
        self._require_session(context.session_token)
        credential_id = body.get("id")
        if not isinstance(credential_id, str) or not credential_id:
            raise AdminError("passkey id is required", status=400)
        removed = self.auth.remove_credential(credential_id)
        if not removed:
            raise AdminError("passkey not found", status=404)
        return 200, {"removed": True, "passkeys": self.auth.list_credentials()}

    # ------------------------------------------------------------ AI configuration
    def _providers(self, context: _RequestContext) -> tuple[int, dict[str, object]]:
        self._require_session(context.session_token)
        return 200, self._providers_response()

    def _provider_save(
        self, body: Mapping[str, object], context: _RequestContext
    ) -> tuple[int, dict[str, object]]:
        self._require_session(context.session_token)
        provider = body.get("provider")
        if not isinstance(provider, str) or not provider.strip():
            raise AdminError("provider is required", status=400)
        spec = get_spec(provider)
        with self._lock:
            api_key_value = body.get("api_key")
            set_key = isinstance(api_key_value, str) and bool(api_key_value.strip())
            clear_key = body.get("clear_key") is True
            if set_key and clear_key:
                raise AdminError("cannot save and clear an API key in the same request", status=400)
            base_url_value = body.get("base_url")
            set_base_url = (
                "base_url" in body
                and isinstance(base_url_value, str)
                and (bool(base_url_value.strip()) or spec.requires_base_url)
            )
            clear_base_url = body.get("clear_base_url") is True
            if set_base_url and clear_base_url:
                raise AdminError("cannot save and clear a base URL in the same request", status=400)
            if set_key and api_key_value is not None and len(str(api_key_value)) > 1024:
                raise AdminError("API key is too long", status=400)
            self.store.save_provider(
                spec.id,
                api_key=str(api_key_value) if set_key else None,
                set_key=set_key,
                clear_key=clear_key,
                base_url=str(base_url_value) if set_base_url else None,
                set_base_url=set_base_url,
                clear_base_url=clear_base_url,
            )
        return 200, self._providers_response()

    def _provider_reset(
        self, body: Mapping[str, object], context: _RequestContext
    ) -> tuple[int, dict[str, object]]:
        self._require_session(context.session_token)
        provider = body.get("provider")
        if not isinstance(provider, str) or not provider.strip():
            raise AdminError("provider is required", status=400)
        spec = get_spec(provider)
        with self._lock:
            self.store.reset_provider(spec.id)
        return 200, self._providers_response()

    def _provider_models(
        self, body: Mapping[str, object], context: _RequestContext
    ) -> tuple[int, dict[str, object]]:
        self._require_session(context.session_token)
        provider = body.get("provider")
        if not isinstance(provider, str) or not provider.strip():
            raise AdminError("provider is required", status=400)
        spec = get_spec(provider)
        try:
            settings = self.store.load()
        except SettingsError as exc:
            raise AdminError(str(exc), status=500) from exc
        state = settings.provider(spec.id)
        base_url = state.base_url or spec.default_base_url
        if not base_url:
            raise AdminError(
                f"{spec.label} requires a base URL before models can be listed", status=400
            )
        api_key = state.api_key
        if api_key is None and spec.api_key_env:
            env_source = self._env if self._env is not None else None
            if env_source is None:
                import os

                env_source = os.environ
            candidate = (env_source.get(spec.api_key_env) or "").strip()
            if candidate:
                api_key = candidate
        if api_key_looks_like_url(api_key):
            raise AdminError(
                "the stored API key looks like a URL; replace it with the provider "
                "API key and put the endpoint URL in Base URL",
                status=400,
            )
        try:
            models = fetch_models(
                spec.id,
                api_key=api_key,
                base_url=base_url,
                transport=self._transport,
            )
        except CatalogError as exc:
            raise AdminError(str(exc), status=502) from exc
        fetched_at = utc_now()
        with self._lock:
            self.store.save_models(spec.id, models, fetched_at)
        _ = state
        return 200, self._providers_response()

    def _provider_test(
        self,
        body: Mapping[str, object],
        context: _RequestContext,
    ) -> tuple[int, dict[str, object]]:
        """Send one tiny chat completion to prove the credential and model work.

        The reply is treated as untrusted data and only echoed back truncated;
        the API key is never returned.
        """
        self._require_session(context.session_token)
        provider = body.get("provider")
        if not isinstance(provider, str) or not provider.strip():
            raise AdminError("provider is required", status=400)
        spec = get_spec(provider)
        try:
            settings = self.store.load()
        except SettingsError as exc:
            raise AdminError(str(exc), status=500) from exc
        state = settings.provider(spec.id)
        base_url = state.base_url or spec.default_base_url
        if not base_url:
            raise AdminError(
                f"{spec.label} requires a base URL before a connection test can run",
                status=400,
            )
        api_key = state.api_key
        if api_key is None and spec.api_key_env:
            env_source = self._env if self._env is not None else None
            if env_source is None:
                import os

                env_source = os.environ
            candidate = (env_source.get(spec.api_key_env) or "").strip()
            if candidate:
                api_key = candidate
        if api_key_looks_like_url(api_key):
            raise AdminError(
                "the stored API key looks like a URL; replace it with the provider "
                "API key and put the endpoint URL in Base URL",
                status=400,
            )
        if spec.id != "custom" and not api_key:
            raise AdminError(
                f"save an API key for {spec.label} before testing the connection",
                status=400,
            )
        model_value = body.get("model")
        model = model_value.strip() if isinstance(model_value, str) else ""
        if not model:
            if settings.active is not None and settings.active.provider == spec.id:
                model = settings.active.model
            else:
                for item in state.models:
                    candidate_id = item.get("id")
                    if (
                        item.get("chat_capable") is True
                        and isinstance(candidate_id, str)
                        and candidate_id.strip()
                    ):
                        model = candidate_id.strip()
                        break
        if not model:
            raise AdminError(
                "choose or fetch a chat model before testing the connection", status=400
            )

        from cairn.agent.providers import Message, ProviderConfig, create_provider
        from cairn.agent.providers.base import ProviderError

        config = ProviderConfig(
            provider=spec.provider_names[0],
            model=model[:200],
            api_key=api_key,
            base_url=state.base_url,
            timeout_s=30.0,
            max_tokens=64,
            retries=0,
        )
        try:
            client = create_provider(config)
            completion = client.complete(
                [Message(role="user", content="Reply with the single word: ready")],
                # Reasoning models spend tokens on reasoning_content before the reply,
                # so 16 tokens can yield an empty message even on a healthy model.
                max_tokens=64,
                timeout_s=30.0,
            )
        except ProviderError as exc:
            detail = str(exc)
            if "timed out" in detail:
                detail += (
                    f"; model {model[:200]} did not answer within 30 s, "
                    "try another chat model from the list"
                )
            raise AdminError(f"connection test failed: {detail}", status=502) from exc
        except Exception as exc:
            raise AdminError(f"connection test failed: {type(exc).__name__}", status=502) from exc
        return 200, {
            "ok": True,
            "provider": spec.id,
            "model": model[:200],
            "reply": (completion.content or "").strip()[:200],
            "verification_level": "V0",
            "advisory_only": True,
        }

    def _set_active(
        self, body: Mapping[str, object], context: _RequestContext
    ) -> tuple[int, dict[str, object]]:
        self._require_session(context.session_token)
        with self._lock:
            if body.get("clear") is True:
                self.store.set_active(None, None)
            else:
                provider = body.get("provider")
                model = body.get("model")
                if not isinstance(provider, str) or not provider.strip():
                    raise AdminError("provider is required", status=400)
                if not isinstance(model, str) or not model.strip():
                    raise AdminError("model is required", status=400)
                spec = get_spec(provider)
                self.store.set_active(spec.id, model)
        return 200, self._providers_response()
