"""Minimal, strict WebAuthn (passkey) verification with no third-party modules.

Cairn keeps its runtime dependency list at zero, so this module implements the
parts a local platform-passkey flow needs:

* a bounded CBOR decoder (no indefinite lengths, no floats, depth/item limits);
* COSE public-key parsing for ES256 (P-256) and RS256;
* pure-Python ECDSA P-256 and RSA PKCS#1 v1.5 signature verification;
* registration (``webauthn.create``) and assertion (``webauthn.get``) checks
  including challenge, origin, RP ID hash, user-presence/verification flags,
  and signature counter rollback detection.

Attestation conveyance is "none". A self-attested "packed" statement without a
certificate chain is also accepted; certified attestation chains are rejected
rather than half-checked. Every input is treated as untrusted bytes.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

MAX_CBOR_BYTES: Final = 65_536
MAX_CBOR_ITEMS: Final = 4096
MAX_CBOR_DEPTH: Final = 12
MAX_CLIENT_DATA_BYTES: Final = 8_192
MAX_CREDENTIAL_ID_BYTES: Final = 1_023
MAX_ATTESTATION_BYTES: Final = 65_536
MAX_SIGNATURE_BYTES: Final = 1_024
MAX_USER_HANDLE_BYTES: Final = 64

FLAG_UP: Final = 0x01
FLAG_UV: Final = 0x04
FLAG_BE: Final = 0x08
FLAG_BS: Final = 0x10
FLAG_AT: Final = 0x40
FLAG_ED: Final = 0x80

ALG_ES256: Final = -7
ALG_RS256: Final = -257
SUPPORTED_ALGORITHMS: Final = (ALG_ES256, ALG_RS256)
_ALLOWED_TRANSPORTS: Final = frozenset({"internal", "hybrid", "usb", "nfc", "ble"})

# NIST P-256 (secp256r1) parameters, FIPS 186-4.
_P: Final = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A: Final = _P - 3
_B: Final = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_GX: Final = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY: Final = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_N: Final = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_SHA256_DIGEST_INFO: Final = bytes.fromhex("3031300d060960864801650304020105000420")


class WebAuthnError(Exception):
    """A malformed or unverifiable WebAuthn input."""


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: object, field: str, *, max_bytes: int = MAX_CBOR_BYTES) -> bytes:
    if not isinstance(value, str) or not value:
        raise WebAuthnError(f"{field} must be a non-empty base64url string")
    if len(value) > max_bytes * 2:
        raise WebAuthnError(f"{field} is too large")
    padded = value + "=" * (-len(value) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise WebAuthnError(f"{field} is not valid base64url") from exc
    if len(decoded) > max_bytes:
        raise WebAuthnError(f"{field} is too large")
    # Reject non-canonical encodings (stray padding or non-urlsafe characters).
    if b64url_encode(decoded) != value.rstrip("="):
        raise WebAuthnError(f"{field} is not canonical base64url")
    return decoded


class _CborDecoder:
    def __init__(self, data: bytes) -> None:
        if len(data) > MAX_CBOR_BYTES:
            raise WebAuthnError("CBOR payload is too large")
        self.data = data
        self.pos = 0
        self.items = 0

    def _take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise WebAuthnError("CBOR data is truncated")
        chunk = self.data[self.pos : self.pos + count]
        self.pos += count
        return chunk

    def _argument(self, additional: int) -> int:
        if additional < 24:
            return additional
        if additional == 24:
            return self._take(1)[0]
        if additional == 25:
            return int.from_bytes(self._take(2), "big")
        if additional == 26:
            return int.from_bytes(self._take(4), "big")
        if additional == 27:
            return int.from_bytes(self._take(8), "big")
        raise WebAuthnError("indefinite or reserved CBOR length is not supported")

    def decode(self, depth: int = 0) -> object:
        if depth > MAX_CBOR_DEPTH:
            raise WebAuthnError("CBOR nesting is too deep")
        self.items += 1
        if self.items > MAX_CBOR_ITEMS:
            raise WebAuthnError("CBOR payload has too many items")
        initial = self._take(1)[0]
        major = initial >> 5
        additional = initial & 0x1F
        if major == 0:
            return self._argument(additional)
        if major == 1:
            return -1 - self._argument(additional)
        if major == 2:
            length = self._argument(additional)
            if length > MAX_CBOR_BYTES:
                raise WebAuthnError("CBOR byte string is too large")
            return self._take(length)
        if major == 3:
            length = self._argument(additional)
            if length > MAX_CBOR_BYTES:
                raise WebAuthnError("CBOR text string is too large")
            try:
                return self._take(length).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise WebAuthnError("CBOR text is not UTF-8") from exc
        if major == 4:
            length = self._argument(additional)
            if length > MAX_CBOR_ITEMS:
                raise WebAuthnError("CBOR array is too large")
            return [self.decode(depth + 1) for _ in range(length)]
        if major == 5:
            length = self._argument(additional)
            if length > MAX_CBOR_ITEMS:
                raise WebAuthnError("CBOR map is too large")
            mapping: dict[object, object] = {}
            for _ in range(length):
                key = self.decode(depth + 1)
                if not isinstance(key, (int, str, bytes)):
                    raise WebAuthnError("CBOR map key has an unsupported type")
                if key in mapping:
                    raise WebAuthnError("CBOR map has a duplicate key")
                mapping[key] = self.decode(depth + 1)
            return mapping
        if major == 6:
            _ = self._argument(additional)
            return self.decode(depth + 1)
        if additional == 20:
            return False
        if additional == 21:
            return True
        if additional == 22:
            return None
        raise WebAuthnError("unsupported CBOR simple value")


def decode_cbor(data: bytes) -> object:
    decoder = _CborDecoder(data)
    value = decoder.decode()
    if decoder.pos != len(data):
        raise WebAuthnError("CBOR payload has trailing bytes")
    return value


@dataclass(frozen=True, slots=True)
class PublicKey:
    alg: int
    kty: str
    x: int = 0
    y: int = 0
    n: int = 0
    e: int = 0

    def to_dict(self) -> dict[str, object]:
        if self.kty == "EC2":
            return {
                "alg": self.alg,
                "kty": "EC2",
                "crv": "P-256",
                "x": b64url_encode(self.x.to_bytes(32, "big")),
                "y": b64url_encode(self.y.to_bytes(32, "big")),
            }
        n_bytes = self.n.to_bytes((self.n.bit_length() + 7) // 8, "big")
        e_bytes = self.e.to_bytes((self.e.bit_length() + 7) // 8, "big")
        return {
            "alg": self.alg,
            "kty": "RSA",
            "n": b64url_encode(n_bytes),
            "e": b64url_encode(e_bytes),
        }


def parse_public_key_dict(raw: Mapping[str, object]) -> PublicKey:
    alg = raw.get("alg")
    kty = raw.get("kty")
    if not isinstance(alg, int) or alg not in SUPPORTED_ALGORITHMS:
        raise WebAuthnError("stored passkey algorithm is not supported")
    if kty == "EC2" and alg == ALG_ES256:
        x = b64url_decode(raw.get("x"), "public key x", max_bytes=32)
        y = b64url_decode(raw.get("y"), "public key y", max_bytes=32)
        if len(x) != 32 or len(y) != 32:
            raise WebAuthnError("P-256 public key coordinates must be 32 bytes")
        point = (int.from_bytes(x, "big"), int.from_bytes(y, "big"))
        if not _on_curve(point):
            raise WebAuthnError("P-256 public key is not on the curve")
        return PublicKey(alg=alg, kty="EC2", x=point[0], y=point[1])
    if kty == "RSA" and alg == ALG_RS256:
        n_bytes = b64url_decode(raw.get("n"), "public key modulus", max_bytes=1024)
        e_bytes = b64url_decode(raw.get("e"), "public key exponent", max_bytes=8)
        modulus = int.from_bytes(n_bytes, "big")
        exponent = int.from_bytes(e_bytes, "big")
        if not (130 <= (modulus.bit_length() + 7) // 8 <= 1024) or modulus % 2 == 0:
            raise WebAuthnError("RSA public key modulus is invalid")
        if exponent < 3 or exponent % 2 == 0 or exponent > 2**32:
            raise WebAuthnError("RSA public key exponent is invalid")
        return PublicKey(alg=alg, kty="RSA", n=modulus, e=exponent)
    raise WebAuthnError("stored passkey key type does not match its algorithm")


def _parse_cose_key(value: object) -> PublicKey:
    if not isinstance(value, Mapping):
        raise WebAuthnError("credential public key is not a COSE map")
    alg = value.get(3)
    kty = value.get(1)
    if not isinstance(alg, int) or alg not in SUPPORTED_ALGORITHMS:
        raise WebAuthnError("credential uses an unsupported signature algorithm")
    if kty == 2:
        if alg != ALG_ES256:
            raise WebAuthnError("EC2 credential key must use ES256")
        curve = value.get(-1)
        if curve != 1:
            raise WebAuthnError("EC2 credential key must use curve P-256")
        x_raw = value.get(-2)
        y_raw = value.get(-3)
        if not isinstance(x_raw, bytes) or not isinstance(y_raw, bytes):
            raise WebAuthnError("EC2 credential key is missing coordinates")
        if len(x_raw) != 32 or len(y_raw) != 32:
            raise WebAuthnError("P-256 public key coordinates must be 32 bytes")
        point = (int.from_bytes(x_raw, "big"), int.from_bytes(y_raw, "big"))
        if not _on_curve(point):
            raise WebAuthnError("credential public key is not on the P-256 curve")
        return PublicKey(alg=alg, kty="EC2", x=point[0], y=point[1])
    if kty == 3:
        if alg != ALG_RS256:
            raise WebAuthnError("RSA credential key must use RS256")
        n_raw = value.get(-1)
        e_raw = value.get(-2)
        if not isinstance(n_raw, bytes) or not isinstance(e_raw, bytes):
            raise WebAuthnError("RSA credential key is missing modulus or exponent")
        modulus = int.from_bytes(n_raw, "big")
        exponent = int.from_bytes(e_raw, "big")
        key_bytes = (modulus.bit_length() + 7) // 8
        if not (130 <= key_bytes <= 1024) or modulus % 2 == 0:
            raise WebAuthnError("RSA credential key modulus is invalid")
        if exponent < 3 or exponent % 2 == 0 or exponent > 2**32:
            raise WebAuthnError("RSA credential key exponent is invalid")
        return PublicKey(alg=alg, kty="RSA", n=modulus, e=exponent)
    raise WebAuthnError("credential public key has an unsupported key type")


# ---------------------------------------------------------------- P-256 / RSA

Point = tuple[int, int]


def _on_curve(point: Point) -> bool:
    x, y = point
    if not (0 <= x < _P and 0 <= y < _P):
        return False
    return (y * y - (x * x * x + _A * x + _B)) % _P == 0


def _point_add(first: Point | None, second: Point | None) -> Point | None:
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


def _point_mul(scalar: int, point: Point) -> Point | None:
    if scalar % _N == 0:
        return None
    result: Point | None = None
    addend: Point | None = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _der_read_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise WebAuthnError("ECDSA signature is truncated")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    count = first & 0x7F
    if count == 0 or count > 2 or offset + count > len(data):
        raise WebAuthnError("ECDSA signature has an invalid length")
    return int.from_bytes(data[offset : offset + count], "big"), offset + count


def _der_read_integer(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data) or data[offset] != 0x02:
        raise WebAuthnError("ECDSA signature integer is malformed")
    length, offset = _der_read_length(data, offset + 1)
    if length == 0 or offset + length > len(data):
        raise WebAuthnError("ECDSA signature integer is truncated")
    raw = data[offset : offset + length]
    if raw[0] & 0x80:
        raise WebAuthnError("ECDSA signature integer is negative")
    if length > 1 and raw[0] == 0 and not (raw[1] & 0x80):
        raise WebAuthnError("ECDSA signature integer is not canonical")
    return int.from_bytes(raw, "big"), offset + length


def _parse_der_ecdsa(signature: bytes) -> tuple[int, int]:
    if len(signature) > MAX_SIGNATURE_BYTES or len(signature) < 8 or signature[0] != 0x30:
        raise WebAuthnError("ECDSA signature is not a DER sequence")
    length, offset = _der_read_length(signature, 1)
    if offset + length != len(signature):
        raise WebAuthnError("ECDSA signature length does not match its contents")
    r_value, offset = _der_read_integer(signature, offset)
    s_value, offset = _der_read_integer(signature, offset)
    if offset != len(signature):
        raise WebAuthnError("ECDSA signature has trailing bytes")
    if not (1 <= r_value < _N and 1 <= s_value < _N):
        raise WebAuthnError("ECDSA signature values are out of range")
    return r_value, s_value


def verify_es256(public_key: PublicKey, message: bytes, signature: bytes) -> bool:
    if public_key.kty != "EC2" or public_key.alg != ALG_ES256:
        return False
    try:
        r_value, s_value = _parse_der_ecdsa(signature)
    except WebAuthnError:
        return False
    digest = hashlib.sha256(message).digest()
    z_value = int.from_bytes(digest, "big")
    inverse = pow(s_value, -1, _N)
    u1 = z_value * inverse % _N
    u2 = r_value * inverse % _N
    point = _point_add(
        _point_mul(u1, (_GX, _GY)),
        _point_mul(u2, (public_key.x, public_key.y)),
    )
    if point is None:
        return False
    return point[0] % _N == r_value


def verify_rs256(public_key: PublicKey, message: bytes, signature: bytes) -> bool:
    if public_key.kty != "RSA" or public_key.alg != ALG_RS256:
        return False
    key_bytes = (public_key.n.bit_length() + 7) // 8
    if len(signature) != key_bytes or key_bytes < len(_SHA256_DIGEST_INFO) + 32 + 11:
        return False
    signature_value = int.from_bytes(signature, "big")
    if signature_value >= public_key.n:
        return False
    encoded = pow(signature_value, public_key.e, public_key.n).to_bytes(key_bytes, "big")
    digest_info = _SHA256_DIGEST_INFO + hashlib.sha256(message).digest()
    padding_length = key_bytes - len(digest_info) - 3
    expected = b"\x00\x01" + (b"\xff" * padding_length) + b"\x00" + digest_info
    return hmac.compare_digest(encoded, expected)


def verify_signature(public_key: PublicKey, message: bytes, signature: bytes) -> bool:
    if public_key.alg == ALG_ES256:
        return verify_es256(public_key, message, signature)
    if public_key.alg == ALG_RS256:
        return verify_rs256(public_key, message, signature)
    raise WebAuthnError("unsupported signature algorithm")


# ---------------------------------------------------------------- WebAuthn data


@dataclass(frozen=True, slots=True)
class AuthData:
    rp_id_hash: bytes
    flags: int
    sign_count: int
    aaguid: bytes
    credential_id: bytes
    credential_public_key: PublicKey | None


def parse_auth_data(data: bytes) -> AuthData:
    if len(data) < 37:
        raise WebAuthnError("authenticator data is too short")
    rp_id_hash = data[:32]
    flags = data[32]
    sign_count = int.from_bytes(data[33:37], "big")
    offset = 37
    aaguid = b""
    credential_id = b""
    public_key: PublicKey | None = None
    if flags & FLAG_AT:
        if len(data) < offset + 18:
            raise WebAuthnError("attested credential data is truncated")
        aaguid = data[offset : offset + 16]
        offset += 16
        credential_id_length = int.from_bytes(data[offset : offset + 2], "big")
        offset += 2
        if not (1 <= credential_id_length <= MAX_CREDENTIAL_ID_BYTES):
            raise WebAuthnError("credential id length is invalid")
        if len(data) < offset + credential_id_length:
            raise WebAuthnError("credential id is truncated")
        credential_id = data[offset : offset + credential_id_length]
        offset += credential_id_length
        decoder = _CborDecoder(data[offset:])
        key_value = decoder.decode()
        offset += decoder.pos
        public_key = _parse_cose_key(key_value)
    if flags & FLAG_ED:
        # Extensions are not used by Cairn; they must still be well-formed CBOR.
        if offset >= len(data):
            raise WebAuthnError("extension data is missing")
        decoder = _CborDecoder(data[offset:])
        _ = decoder.decode()
        offset += decoder.pos
    if offset != len(data):
        raise WebAuthnError("authenticator data has trailing bytes")
    return AuthData(
        rp_id_hash=rp_id_hash,
        flags=flags,
        sign_count=sign_count,
        aaguid=aaguid,
        credential_id=credential_id,
        credential_public_key=public_key,
    )


def parse_client_data(raw: bytes) -> dict[str, object]:
    if len(raw) > MAX_CLIENT_DATA_BYTES:
        raise WebAuthnError("client data is too large")
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WebAuthnError("client data is not valid JSON") from exc
    if not isinstance(decoded, dict):
        raise WebAuthnError("client data is not a JSON object")
    for field in ("type", "challenge", "origin"):
        if not isinstance(decoded.get(field), str) or not decoded[field]:
            raise WebAuthnError(f"client data is missing {field}")
    if decoded.get("crossOrigin") is True:
        raise WebAuthnError("cross-origin WebAuthn is not accepted")
    return decoded


def _expected_client_data(
    raw: bytes,
    *,
    expected_type: str,
    expected_challenge: str,
    expected_origin: str,
) -> dict[str, object]:
    client = parse_client_data(raw)
    if client.get("type") != expected_type:
        raise WebAuthnError(f"client data type must be {expected_type}")
    challenge = client.get("challenge")
    if not isinstance(challenge, str) or not hmac.compare_digest(challenge, expected_challenge):
        raise WebAuthnError("WebAuthn challenge does not match")
    origin = client.get("origin")
    if not isinstance(origin, str) or not hmac.compare_digest(
        origin.rstrip("/").lower(), expected_origin.rstrip("/").lower()
    ):
        raise WebAuthnError("WebAuthn origin does not match this workbench")
    return client


@dataclass(frozen=True, slots=True)
class VerifiedCredential:
    credential_id: str
    credential_id_bytes: bytes
    public_key: dict[str, object]
    alg: int
    sign_count: int
    aaguid: str
    transports: tuple[str, ...]
    backup_eligible: bool
    backup_state: bool


def _parse_transports(value: object) -> tuple[str, ...]:
    transports: list[str] = []
    if isinstance(value, list):
        for item in value[:4]:
            if isinstance(item, str) and item in _ALLOWED_TRANSPORTS and item not in transports:
                transports.append(item)
    if not transports:
        return ("internal",)
    return tuple(transports)


def _response_mapping(credential: Mapping[str, object]) -> Mapping[str, object]:
    if credential.get("type") != "public-key":
        raise WebAuthnError("credential type must be public-key")
    response = credential.get("response")
    if not isinstance(response, Mapping):
        raise WebAuthnError("credential response is missing")
    return response


def verify_registration(
    *,
    credential: Mapping[str, object],
    expected_challenge: str,
    expected_origin: str,
    expected_rp_id: str,
) -> VerifiedCredential:
    response = _response_mapping(credential)
    credential_id = credential.get("id")
    raw_id = credential.get("rawId")
    if not isinstance(credential_id, str) or not isinstance(raw_id, str):
        raise WebAuthnError("credential id is missing")
    id_bytes = b64url_decode(raw_id, "credential rawId", max_bytes=MAX_CREDENTIAL_ID_BYTES)
    if b64url_encode(id_bytes) != credential_id:
        raise WebAuthnError("credential id does not match its raw id")
    client_bytes = b64url_decode(
        response.get("clientDataJSON"), "clientDataJSON", max_bytes=MAX_CLIENT_DATA_BYTES
    )
    client_data = _expected_client_data(
        client_bytes,
        expected_type="webauthn.create",
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
    )
    _ = client_data
    attestation_bytes = b64url_decode(
        response.get("attestationObject"), "attestationObject", max_bytes=MAX_ATTESTATION_BYTES
    )
    attestation = decode_cbor(attestation_bytes)
    if not isinstance(attestation, Mapping):
        raise WebAuthnError("attestation object is not a CBOR map")
    fmt = attestation.get("fmt")
    statement = attestation.get("attStmt")
    auth_data_raw = attestation.get("authData")
    if not isinstance(fmt, str) or not isinstance(statement, Mapping):
        raise WebAuthnError("attestation object is missing format or statement")
    if not isinstance(auth_data_raw, bytes):
        raise WebAuthnError("attestation object is missing authenticator data")
    auth_data = parse_auth_data(auth_data_raw)
    if auth_data.rp_id_hash != hashlib.sha256(expected_rp_id.encode("utf-8")).digest():
        raise WebAuthnError("authenticator data is bound to a different RP ID")
    if not (auth_data.flags & FLAG_UP and auth_data.flags & FLAG_UV):
        raise WebAuthnError("user presence and verification are required for a passkey")
    if not auth_data.flags & FLAG_AT or auth_data.credential_public_key is None:
        raise WebAuthnError("registration did not include a credential public key")
    if auth_data.credential_id != id_bytes:
        raise WebAuthnError("credential id does not match authenticator data")
    public_key = auth_data.credential_public_key
    if fmt == "none":
        if statement:
            raise WebAuthnError("none attestation must have an empty statement")
    elif fmt == "packed":
        if "x5c" in statement:
            raise WebAuthnError(
                "certified attestation is not accepted; passkeys register with none attestation"
            )
        statement_alg = statement.get("alg")
        statement_sig = statement.get("sig")
        if statement_alg != public_key.alg or not isinstance(statement_sig, bytes):
            raise WebAuthnError("packed self-attestation is malformed")
        signed = auth_data_raw + hashlib.sha256(client_bytes).digest()
        if not verify_signature(public_key, signed, statement_sig):
            raise WebAuthnError("packed self-attestation signature is invalid")
    else:
        raise WebAuthnError(f"unsupported attestation format {fmt!r}")
    return VerifiedCredential(
        credential_id=credential_id,
        credential_id_bytes=id_bytes,
        public_key=public_key.to_dict(),
        alg=public_key.alg,
        sign_count=auth_data.sign_count,
        aaguid=auth_data.aaguid.hex(),
        transports=_parse_transports(response.get("transports")),
        backup_eligible=bool(auth_data.flags & FLAG_BE),
        backup_state=bool(auth_data.flags & FLAG_BS),
    )


def verify_assertion(
    *,
    assertion: Mapping[str, object],
    stored_credential_id: str,
    public_key: Mapping[str, object],
    stored_sign_count: int,
    expected_user_id: bytes,
    expected_challenge: str,
    expected_origin: str,
    expected_rp_id: str,
) -> int:
    response = _response_mapping(assertion)
    assertion_id = assertion.get("id")
    raw_id = assertion.get("rawId")
    if not isinstance(assertion_id, str) or not isinstance(raw_id, str):
        raise WebAuthnError("assertion is missing a credential id")
    id_bytes = b64url_decode(raw_id, "credential rawId", max_bytes=MAX_CREDENTIAL_ID_BYTES)
    if b64url_encode(id_bytes) != assertion_id or assertion_id != stored_credential_id:
        raise WebAuthnError("assertion credential id does not match the registered passkey")
    client_bytes = b64url_decode(
        response.get("clientDataJSON"), "clientDataJSON", max_bytes=MAX_CLIENT_DATA_BYTES
    )
    _expected_client_data(
        client_bytes,
        expected_type="webauthn.get",
        expected_challenge=expected_challenge,
        expected_origin=expected_origin,
    )
    auth_data_raw = b64url_decode(
        response.get("authenticatorData"), "authenticatorData", max_bytes=MAX_ATTESTATION_BYTES
    )
    auth_data = parse_auth_data(auth_data_raw)
    if auth_data.rp_id_hash != hashlib.sha256(expected_rp_id.encode("utf-8")).digest():
        raise WebAuthnError("authenticator data is bound to a different RP ID")
    if not (auth_data.flags & FLAG_UP and auth_data.flags & FLAG_UV):
        raise WebAuthnError("user presence and verification are required for a passkey")
    if auth_data.flags & FLAG_AT:
        raise WebAuthnError("assertion must not contain attested credential data")
    user_handle = response.get("userHandle")
    if user_handle not in (None, ""):
        handle = b64url_decode(user_handle, "userHandle", max_bytes=MAX_USER_HANDLE_BYTES)
        if not hmac.compare_digest(handle, expected_user_id):
            raise WebAuthnError("assertion user handle does not match this workbench")
    signature = b64url_decode(response.get("signature"), "signature", max_bytes=MAX_SIGNATURE_BYTES)
    parsed_key = parse_public_key_dict(public_key)
    signed = auth_data_raw + hashlib.sha256(client_bytes).digest()
    if not verify_signature(parsed_key, signed, signature):
        raise WebAuthnError("passkey signature is invalid")
    if auth_data.sign_count == 0:
        if stored_sign_count > 0:
            raise WebAuthnError("passkey signature counter was reset; the credential may be cloned")
        return 0
    if auth_data.sign_count <= stored_sign_count:
        raise WebAuthnError(
            "passkey signature counter did not increase; the credential may be cloned"
        )
    return auth_data.sign_count
