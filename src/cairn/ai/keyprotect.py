"""At-rest protection for stored AI provider API keys.

Windows hosts use the operating system's Data Protection API (DPAPI) through
``ctypes`` with current-user scope and ``CRYPTPROTECT_UI_FORBIDDEN``. The
ciphertext is bound to the Windows account that saved it; copying
``providers.json`` to another account or an offline backup does not reveal the
key. A process already running as the same user can still ask the OS to
decrypt it, which is the stated local boundary in ``SECURITY.md``.

Other hosts, or an operator who sets ``CAIRN_AI_SETTINGS_PASSPHRASE``, use a
passphrase envelope so no new runtime dependency is required (ADR-028,
ADR-070). The construction is PBKDF2-HMAC-SHA256 with 600,000 iterations and
domain-separated keys feeding an HMAC-SHA256-CTR keystream plus an
encrypt-then-MAC HMAC-SHA256 tag, documented in the file format and pending
the external cryptography review tracked as KU-032/KU-038.

No plaintext key is ever returned by the admin API or written to a new
settings file. Legacy plaintext files stay readable so operators can migrate
with ``cairn admin protect-keys``; the admin status reports any remaining
legacy keys instead of hiding them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import sys
from collections.abc import Mapping
from typing import Any, Final

DPAPI_SCHEME: Final = "dpapi-user-v1"
KDF_ENVELOPE_SCHEME: Final = "pbkdf2-hmac-sha256-ctr-v1"
ENVELOPE_VERSION: Final = 1

KDF_ITERATIONS: Final = 600_000
MIN_KDF_ITERATIONS: Final = 100_000
MAX_KDF_ITERATIONS: Final = 10_000_000
MIN_PASSPHRASE_CHARS: Final = 12
MAX_PASSPHRASE_CHARS: Final = 1024
SALT_BYTES: Final = 16
NONCE_BYTES: Final = 16
TAG_BYTES: Final = 32
MAX_SECRET_BYTES: Final = 4096
MAX_DPAPI_BYTES: Final = 16_384

_CRYPTPROTECT_UI_FORBIDDEN: Final = 0x01
_DPAPI_ENTROPY: Final = b"cairn.ai.providers.v1"
_ENC_LABEL: Final = b"cairn.ai.providers.enc.v1"
_MAC_LABEL: Final = b"cairn.ai.providers.mac.v1"
_ENVELOPE_DOMAIN: Final = b"cairn-ai-provider-key-v1"


class KeyProtectError(Exception):
    """A stored key could not be protected or unprotected."""


def dpapi_available() -> bool:
    return sys.platform == "win32"


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(value: object, field: str, *, max_bytes: int) -> bytes:
    if not isinstance(value, str) or not value:
        raise KeyProtectError(f"stored key envelope is missing {field}")
    if len(value) > max_bytes * 2:
        raise KeyProtectError(f"stored key envelope {field} is too large")
    padded = value + "=" * (-len(value) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
        raise KeyProtectError(f"stored key envelope {field} is not valid base64url") from exc
    if len(decoded) > max_bytes:
        raise KeyProtectError(f"stored key envelope {field} is too large")
    if _b64encode(decoded) != value.rstrip("="):
        raise KeyProtectError(f"stored key envelope {field} is not canonical")
    return decoded


def _validate_passphrase(passphrase: object) -> str:
    if not isinstance(passphrase, str):
        raise KeyProtectError("the settings passphrase must be a string")
    if len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise KeyProtectError(
            f"CAIRN_AI_SETTINGS_PASSPHRASE must be at least {MIN_PASSPHRASE_CHARS} characters"
        )
    if len(passphrase) > MAX_PASSPHRASE_CHARS:
        raise KeyProtectError("CAIRN_AI_SETTINGS_PASSPHRASE is too long")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in passphrase):
        raise KeyProtectError("CAIRN_AI_SETTINGS_PASSPHRASE contains control characters")
    return passphrase


def _derive_keys(passphrase: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, 64)
    enc_key = hmac.new(material, _ENC_LABEL, hashlib.sha256).digest()
    mac_key = hmac.new(material, _MAC_LABEL, hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(
            hmac.new(enc_key, nonce + counter.to_bytes(8, "big"), hashlib.sha256).digest()
        )
        counter += 1
    return bytes(output[:length])


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(left ^ right for left, right in zip(data, stream, strict=True))


def _tag(mac_key: bytes, *, iterations: int, salt: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    header = (
        _ENVELOPE_DOMAIN
        + b"|"
        + KDF_ENVELOPE_SCHEME.encode("ascii")
        + b"|"
        + iterations.to_bytes(4, "big")
        + b"|"
        + salt
        + b"|"
        + nonce
        + b"|"
    )
    return hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()


def _dpapi(data: bytes, *, decrypt: bool) -> bytes:
    if not dpapi_available():
        raise KeyProtectError("Windows DPAPI is only available on Windows")
    import ctypes
    from ctypes import wintypes

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ]

    def _blob(raw: bytes) -> tuple[_DataBlob, Any]:
        buffer = ctypes.create_string_buffer(raw, len(raw))
        pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte))
        return _DataBlob(len(raw), pointer), buffer

    win_dll: Any = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise KeyProtectError("Windows DPAPI is not available in this Python runtime")
    crypt32: Any = win_dll("crypt32", use_last_error=True)
    kernel32: Any = win_dll("kernel32", use_last_error=True)

    in_blob, _in_buffer = _blob(data)
    entropy_blob, _entropy_buffer = _blob(_DPAPI_ENTROPY)
    out_blob = _DataBlob()
    blob_pointer = ctypes.POINTER(_DataBlob)
    if decrypt:
        function = crypt32.CryptUnprotectData
        function.argtypes = [
            blob_pointer,
            ctypes.c_void_p,
            blob_pointer,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            blob_pointer,
        ]
    else:
        function = crypt32.CryptProtectData
        function.argtypes = [
            blob_pointer,
            ctypes.c_wchar_p,
            blob_pointer,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
            blob_pointer,
        ]
    function.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    try:
        if decrypt:
            ok = function(
                ctypes.byref(in_blob),
                None,
                ctypes.byref(entropy_blob),
                None,
                None,
                _CRYPTPROTECT_UI_FORBIDDEN,
                ctypes.byref(out_blob),
            )
        else:
            ok = function(
                ctypes.byref(in_blob),
                "Cairn AI provider key",
                ctypes.byref(entropy_blob),
                None,
                None,
                _CRYPTPROTECT_UI_FORBIDDEN,
                ctypes.byref(out_blob),
            )
    except OSError as exc:
        raise KeyProtectError("Windows DPAPI call failed") from exc
    if not ok:
        # get_last_error/FormatError exist only on Windows builds of ctypes.
        last_error: Any = getattr(ctypes, "get_last_error", None)
        format_error: Any = getattr(ctypes, "FormatError", None)
        code = int(last_error()) if callable(last_error) else 0
        detail = str(format_error(code)) if code and callable(format_error) else "unknown error"
        raise KeyProtectError(f"Windows DPAPI failed: {detail} (error {code})")
    try:
        if out_blob.cbData > MAX_DPAPI_BYTES:
            raise KeyProtectError("Windows DPAPI output is unexpectedly large")
        return bytes(ctypes.string_at(out_blob.pbData, out_blob.cbData))
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def protect_secret(secret: str, *, passphrase: str | None) -> dict[str, object]:
    """Return an authenticated envelope for one API key."""
    if not isinstance(secret, str) or not secret:
        raise KeyProtectError("cannot protect an empty API key")
    raw = secret.encode("utf-8")
    if len(raw) > MAX_SECRET_BYTES:
        raise KeyProtectError("API key is too large to protect")
    if passphrase is not None:
        validated = _validate_passphrase(passphrase)
        salt = secrets.token_bytes(SALT_BYTES)
        nonce = secrets.token_bytes(NONCE_BYTES)
        iterations = KDF_ITERATIONS
        enc_key, mac_key = _derive_keys(validated, salt, iterations)
        ciphertext = _xor(raw, _keystream(enc_key, nonce, len(raw)))
        tag = _tag(mac_key, iterations=iterations, salt=salt, nonce=nonce, ciphertext=ciphertext)
        return {
            "version": ENVELOPE_VERSION,
            "scheme": KDF_ENVELOPE_SCHEME,
            "iterations": iterations,
            "salt": _b64encode(salt),
            "nonce": _b64encode(nonce),
            "ciphertext": _b64encode(ciphertext),
            "tag": _b64encode(tag),
        }
    if dpapi_available():
        protected = _dpapi(raw, decrypt=False)
        return {
            "version": ENVELOPE_VERSION,
            "scheme": DPAPI_SCHEME,
            "data": _b64encode(protected),
        }
    raise KeyProtectError(
        "no at-rest key protection is available on this host; set "
        "CAIRN_AI_SETTINGS_PASSPHRASE (at least 12 characters) before saving API keys"
    )


def unprotect_secret(envelope: object, *, passphrase: str | None) -> str:
    """Decrypt an envelope created by :func:`protect_secret`."""
    if not isinstance(envelope, Mapping):
        raise KeyProtectError("stored API key envelope is not an object")
    version = envelope.get("version")
    if isinstance(version, bool) or version != ENVELOPE_VERSION:
        raise KeyProtectError("stored API key envelope has an unsupported version")
    scheme = envelope.get("scheme")
    if scheme == DPAPI_SCHEME:
        data = _b64decode(envelope.get("data"), "data", max_bytes=MAX_DPAPI_BYTES)
        raw = _dpapi(data, decrypt=True)
    elif scheme == KDF_ENVELOPE_SCHEME:
        if passphrase is None:
            raise KeyProtectError(
                "a stored API key is encrypted; set CAIRN_AI_SETTINGS_PASSPHRASE to unlock it"
            )
        validated = _validate_passphrase(passphrase)
        iterations_raw = envelope.get("iterations")
        if (
            not isinstance(iterations_raw, int)
            or isinstance(iterations_raw, bool)
            or not (MIN_KDF_ITERATIONS <= iterations_raw <= MAX_KDF_ITERATIONS)
        ):
            raise KeyProtectError("stored API key envelope has an invalid work factor")
        salt = _b64decode(envelope.get("salt"), "salt", max_bytes=SALT_BYTES)
        nonce = _b64decode(envelope.get("nonce"), "nonce", max_bytes=NONCE_BYTES)
        if len(salt) != SALT_BYTES or len(nonce) != NONCE_BYTES:
            raise KeyProtectError("stored API key envelope has invalid salt or nonce length")
        ciphertext = _b64decode(
            envelope.get("ciphertext"), "ciphertext", max_bytes=MAX_SECRET_BYTES
        )
        tag = _b64decode(envelope.get("tag"), "tag", max_bytes=TAG_BYTES)
        if len(tag) != TAG_BYTES:
            raise KeyProtectError("stored API key envelope has an invalid tag length")
        enc_key, mac_key = _derive_keys(validated, salt, iterations_raw)
        expected = _tag(
            mac_key,
            iterations=iterations_raw,
            salt=salt,
            nonce=nonce,
            ciphertext=ciphertext,
        )
        if not hmac.compare_digest(expected, tag):
            raise KeyProtectError(
                "stored API key could not be decrypted with the configured passphrase"
            )
        raw = _xor(ciphertext, _keystream(enc_key, nonce, len(ciphertext)))
    else:
        raise KeyProtectError("stored API key envelope uses an unsupported protection scheme")
    if not raw:
        raise KeyProtectError("stored API key is empty")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KeyProtectError("stored API key is not valid UTF-8") from exc
