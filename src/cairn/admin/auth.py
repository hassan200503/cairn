"""Passcode and PC-passkey authentication store for the local admin surface.

The passcode is generated once, shown once, and stored only as a salted
PBKDF2-HMAC-SHA256 hash (600,000 iterations, the same work factor as the
recovery vault format v2). Passkey credentials store public keys only.
Sessions and WebAuthn challenges live in process memory; a restart invalidates
them. Failed passcode attempts lock the passcode path with exponential backoff.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from cairn.admin.errors import AdminError
from cairn.ai.store import _atomic_write

PASSCODE_ALPHABET: Final = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
PASSCODE_LENGTH: Final = 16
PASSCODE_GROUPS: Final = 4
PBKDF2_ITERATIONS: Final = 600_000
PBKDF2_DKLEN: Final = 32
MAX_FAILED_ATTEMPTS: Final = 5
LOCKOUT_BASE_S: Final = 60
LOCKOUT_MAX_S: Final = 900
SESSION_IDLE_S: Final = 30 * 60
SESSION_ABSOLUTE_S: Final = 8 * 60 * 60
MAX_SESSIONS: Final = 32
CHALLENGE_TTL_S: Final = 5 * 60
MAX_CREDENTIALS: Final = 20
SCHEMA_VERSION: Final = 1
MAX_PASSCODE_INPUT: Final = 200
_CLEAN_PASSCODE_RE: Final = re.compile(r"[\s-]")


def _now_iso(clock: Callable[[], float]) -> str:
    return datetime.fromtimestamp(clock(), UTC).isoformat(timespec="seconds")


def generate_passcode() -> str:
    """Return a 16-character passcode in four hyphenated groups (80 bits)."""
    characters = "".join(secrets.choice(PASSCODE_ALPHABET) for _ in range(PASSCODE_LENGTH))
    size = PASSCODE_LENGTH // PASSCODE_GROUPS
    return "-".join(characters[index : index + size] for index in range(0, PASSCODE_LENGTH, size))


def normalize_passcode(value: str) -> str:
    return _CLEAN_PASSCODE_RE.sub("", value).upper()


def _hash_passcode(passcode: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", normalize_passcode(passcode).encode("ascii"), salt, iterations, PBKDF2_DKLEN
    )


@dataclass(frozen=True, slots=True)
class Challenge:
    kind: str
    expires_at: float
    session_hash: str | None


@dataclass(slots=True)
class _Session:
    created_at: float
    last_seen_at: float


class AdminAuthStore:
    def __init__(
        self,
        state_dir: Path,
        *,
        clock: Callable[[], float] | None = None,
        iterations: int = PBKDF2_ITERATIONS,
    ) -> None:
        self.state_dir = state_dir
        self.directory = state_dir / "admin"
        self.path = self.directory / "auth.json"
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._iterations = max(100_000, int(iterations))
        self._lock = threading.RLock()
        self._sessions: dict[str, _Session] = {}
        self._challenges: dict[str, Challenge] = {}
        self._failures = 0
        self._locked_until = 0.0

    # ------------------------------------------------------------ file helpers
    def _default_document(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "user_id": _b64url(secrets.token_bytes(16)),
            "passcode": None,
            "credentials": [],
        }

    def _load(self) -> dict[str, object]:
        if not self.path.exists():
            return self._default_document()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AdminError(
                "the admin authentication file is unreadable; restore it or reset access",
                status=500,
            ) from exc
        if not isinstance(raw, dict) or raw.get("schema_version") != SCHEMA_VERSION:
            raise AdminError(
                "the admin authentication file has an unsupported format",
                status=500,
            )
        default = self._default_document()
        if not isinstance(raw.get("user_id"), str) or not raw["user_id"]:
            raw["user_id"] = default["user_id"]
        if not isinstance(raw.get("credentials"), list):
            raw["credentials"] = []
        raw.setdefault("passcode", None)
        return raw

    def _save(self, document: dict[str, object]) -> None:
        document["schema_version"] = SCHEMA_VERSION
        document["updated_at"] = _now_iso(self._clock)
        _atomic_write(self.path, document)

    # ------------------------------------------------------------ passcode
    def has_passcode(self) -> bool:
        with self._lock:
            document = self._load()
            return isinstance(document.get("passcode"), dict)

    def ensure_passcode(self) -> tuple[str | None, bool]:
        """Create a passcode when none exists. Returns (passcode, created)."""
        with self._lock:
            document = self._load()
            if isinstance(document.get("passcode"), dict):
                return None, False
            passcode = generate_passcode()
            self._store_passcode(document, passcode)
            self._reset_failures()
            return passcode, True

    def rotate_passcode(self) -> str:
        with self._lock:
            document = self._load()
            passcode = generate_passcode()
            self._store_passcode(document, passcode)
            self._reset_failures()
            return passcode

    def _store_passcode(self, document: dict[str, object], passcode: str) -> None:
        salt = secrets.token_bytes(16)
        derived = _hash_passcode(passcode, salt, self._iterations)
        document["passcode"] = {
            "salt": _b64url(salt),
            "hash": _b64url(derived),
            "iterations": self._iterations,
            "created_at": _now_iso(self._clock),
        }
        self._save(document)

    def _reset_failures(self) -> None:
        self._failures = 0
        self._locked_until = 0.0

    def check_login_allowed(self) -> None:
        """Raise 429 while authentication is locked out after repeated failures."""
        with self._lock:
            now = self._clock()
            if self._locked_until > now:
                remaining = max(1, int(self._locked_until - now))
                raise AdminError(
                    f"too many failed sign-in attempts; try again in {remaining} seconds",
                    status=429,
                )

    def verify_passcode(self, supplied: object) -> None:
        """Verify a passcode or raise AdminError. Never reveals which part failed."""
        if not isinstance(supplied, str) or not supplied.strip():
            raise AdminError("enter the admin passcode", status=400)
        if len(supplied) > MAX_PASSCODE_INPUT:
            raise AdminError("the passcode is too long", status=400)
        with self._lock:
            self.check_login_allowed()
            now = self._clock()
            document = self._load()
            record = document.get("passcode")
            if not isinstance(record, dict):
                raise AdminError(
                    "no admin passcode is configured; run: cairn admin passcode --reset",
                    status=503,
                )
            try:
                salt = _b64url_decode(str(record.get("salt", "")))
                expected = _b64url_decode(str(record.get("hash", "")))
                iterations = int(record.get("iterations", self._iterations))
            except (ValueError, TypeError) as exc:
                raise AdminError("the stored admin passcode record is invalid", status=500) from exc
            if iterations < 100_000 or iterations > 10_000_000:
                raise AdminError("the stored admin passcode work factor is invalid", status=500)
            normalized = normalize_passcode(supplied)
            candidate = hashlib.pbkdf2_hmac(
                "sha256", normalized.encode("utf-8"), salt, iterations, len(expected)
            )
            if not hmac.compare_digest(candidate, expected):
                self._register_failure(now)
                raise AdminError("invalid passcode", status=401)
            self._reset_failures()

    def register_login_failure(self) -> None:
        """Record a failed passkey sign-in under the shared lockout policy."""
        with self._lock:
            self._register_failure(self._clock())

    def reset_login_failures(self) -> None:
        """Clear the shared authentication failure counter after a successful login."""
        with self._lock:
            self._reset_failures()

    def _register_failure(self, now: float) -> None:
        self._failures += 1
        if self._failures >= MAX_FAILED_ATTEMPTS:
            exponent = self._failures - MAX_FAILED_ATTEMPTS
            delay = min(LOCKOUT_BASE_S * (2**exponent), LOCKOUT_MAX_S)
            self._locked_until = now + delay

    # ------------------------------------------------------------ sessions
    def create_session(self) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = _token_hash(token)
        with self._lock:
            self._purge()
            self._sessions[token_hash] = _Session(
                created_at=self._clock(), last_seen_at=self._clock()
            )
            if len(self._sessions) > MAX_SESSIONS:
                oldest = sorted(self._sessions.items(), key=lambda item: item[1].last_seen_at)
                for key, _value in oldest[: len(self._sessions) - MAX_SESSIONS]:
                    self._sessions.pop(key, None)
        return token

    def validate_session(self, token: object) -> bool:
        if not isinstance(token, str) or not token:
            return False
        token_hash = _token_hash(token)
        with self._lock:
            self._purge()
            session = self._sessions.get(token_hash)
            if session is None:
                return False
            session.last_seen_at = self._clock()
            return True

    def session_remaining_s(self, token: object) -> int | None:
        if not isinstance(token, str) or not token:
            return None
        token_hash = _token_hash(token)
        with self._lock:
            self._purge()
            session = self._sessions.get(token_hash)
            if session is None:
                return None
            now = self._clock()
            idle_left = SESSION_IDLE_S - (now - session.last_seen_at)
            absolute_left = SESSION_ABSOLUTE_S - (now - session.created_at)
            return max(0, int(min(idle_left, absolute_left)))

    def drop_session(self, token: object) -> None:
        if isinstance(token, str) and token:
            with self._lock:
                self._sessions.pop(_token_hash(token), None)

    def _purge(self) -> None:
        now = self._clock()
        expired = [
            key
            for key, session in self._sessions.items()
            if now - session.last_seen_at > SESSION_IDLE_S
            or now - session.created_at > SESSION_ABSOLUTE_S
        ]
        for key in expired:
            self._sessions.pop(key, None)
        stale_challenges = [
            challenge for challenge, record in self._challenges.items() if record.expires_at <= now
        ]
        for challenge in stale_challenges:
            self._challenges.pop(challenge, None)

    # ------------------------------------------------------------ challenges
    def new_challenge(self, kind: str, *, session_token: str | None = None) -> str:
        if kind not in {"register", "login"}:
            raise AdminError("unknown challenge kind", status=500)
        challenge = secrets.token_urlsafe(32)
        with self._lock:
            self._purge()
            self._challenges[challenge] = Challenge(
                kind=kind,
                expires_at=self._clock() + CHALLENGE_TTL_S,
                session_hash=_token_hash(session_token) if session_token else None,
            )
        return challenge

    def consume_challenge(
        self, kind: str, challenge: object, *, session_token: str | None = None
    ) -> None:
        if not isinstance(challenge, str) or not challenge:
            raise AdminError("the WebAuthn challenge is missing", status=400)
        with self._lock:
            self._purge()
            record = self._challenges.pop(challenge, None)
            if record is None:
                raise AdminError(
                    "the WebAuthn challenge is missing, expired, or already used",
                    status=400,
                )
            if record.kind != kind:
                raise AdminError("the WebAuthn challenge does not match this request", status=400)
            if record.kind == "register":
                expected = _token_hash(session_token) if session_token else None
                if expected is None or record.session_hash is None:
                    raise AdminError("the passkey registration session is missing", status=401)
                if not hmac.compare_digest(expected, record.session_hash):
                    raise AdminError(
                        "the WebAuthn challenge belongs to a different admin session",
                        status=400,
                    )

    # ------------------------------------------------------------ credentials
    def user_id_bytes(self) -> bytes:
        with self._lock:
            document = self._load()
            raw = document.get("user_id")
            if not isinstance(raw, str) or not raw:
                raise AdminError("the admin user id is missing", status=500)
            try:
                return _b64url_decode(raw)
            except ValueError as exc:
                raise AdminError("the admin user id is invalid", status=500) from exc

    def user_id_b64(self) -> str:
        with self._lock:
            document = self._load()
            raw = document.get("user_id")
            return raw if isinstance(raw, str) and raw else ""

    def list_credentials(self) -> list[dict[str, object]]:
        with self._lock:
            document = self._load()
            result: list[dict[str, object]] = []
            raw_credentials = document.get("credentials")
            if not isinstance(raw_credentials, list):
                return result
            for item in raw_credentials:
                if not isinstance(item, dict):
                    continue
                credential_id = item.get("id")
                if not isinstance(credential_id, str) or not credential_id:
                    continue
                transports = item.get("transports")
                result.append(
                    {
                        "id": credential_id,
                        "label": str(item.get("label") or "PC passkey"),
                        "alg": item.get("alg"),
                        "created_at": item.get("created_at"),
                        "last_used_at": item.get("last_used_at"),
                        "transports": transports if isinstance(transports, list) else ["internal"],
                    }
                )
            return result

    def get_credential(self, credential_id: object) -> dict[str, object] | None:
        if not isinstance(credential_id, str) or not credential_id:
            return None
        with self._lock:
            document = self._load()
            raw_credentials = document.get("credentials")
            if not isinstance(raw_credentials, list):
                return None
            for item in raw_credentials:
                if isinstance(item, dict) and item.get("id") == credential_id:
                    return dict(item)
            return None

    def add_credential(self, record: dict[str, object]) -> None:
        credential_id = record.get("id")
        if not isinstance(credential_id, str) or not credential_id:
            raise AdminError("credential id is missing", status=500)
        with self._lock:
            document = self._load()
            credentials = document.get("credentials")
            if not isinstance(credentials, list):
                credentials = []
            if any(
                isinstance(item, dict) and item.get("id") == credential_id for item in credentials
            ):
                raise AdminError("this passkey is already registered", status=409)
            if len(credentials) >= MAX_CREDENTIALS:
                raise AdminError(
                    "the passkey limit is reached; remove an old passkey first", status=409
                )
            credentials.append(record)
            document["credentials"] = credentials
            self._save(document)

    def update_credential_login(
        self, credential_id: str, *, sign_count: int, last_used_at: str
    ) -> None:
        with self._lock:
            document = self._load()
            credentials = document.get("credentials")
            if not isinstance(credentials, list):
                return
            for item in credentials:
                if isinstance(item, dict) and item.get("id") == credential_id:
                    item["sign_count"] = sign_count
                    item["last_used_at"] = last_used_at
                    self._save(document)
                    return
            raise AdminError("the registered passkey disappeared", status=401)

    def remove_credential(self, credential_id: object) -> bool:
        if not isinstance(credential_id, str) or not credential_id:
            return False
        with self._lock:
            document = self._load()
            credentials = document.get("credentials")
            if not isinstance(credentials, list):
                return False
            remaining = [
                item
                for item in credentials
                if not (isinstance(item, dict) and item.get("id") == credential_id)
            ]
            removed = len(remaining) != len(credentials)
            if removed:
                document["credentials"] = remaining
                self._save(document)
            return removed


def delete_auth_file_if_exists(path: Path) -> None:
    if path.exists():
        os.remove(path)


def _b64url(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    import base64

    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
