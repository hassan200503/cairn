"""Samsung Download-Mode approval tokens (KU-036, ADR-039).

A dedicated, strict HMAC-SHA256 token binds one Samsung flash plan: its plan
hash, PIT digest, every image hash, the normalized device model, the operator's
stated Knox binary floor, the pinned Heimdall version, and (for a wiping CSC
plan) the exact typed wipe-consent sentence. It is a consistency boundary, not
an authorization boundary: the executor still re-verifies images, the live PIT,
SR-001/SR-021/SR-022/SR-023, and the typed consent before any write.

It deliberately reuses the approval key format and key-id derivation from
``cairn.approval.token`` while using its own document kind and binding schema,
because a Samsung plan is not a fastboot package plan.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Final

from cairn.approval.binding import ApprovalError
from cairn.approval.token import (
    KEY_BYTES,
    MAX_TEXT_CHARS,
    MAX_TOKEN_BYTES,
    MIN_REASON_CHARS,
    key_id,
)
from cairn.core.tristate import Tri
from cairn.safety.engine import CheckState
from cairn.samsung.package import PROTECTED_PARTITIONS
from cairn.samsung.plan import SamsungFlashPlan, normalize_model, wipe_consent_sentence

SAMSUNG_APPROVAL_SCHEMA_VERSION: Final = 1
SAMSUNG_APPROVAL_KIND: Final = "cairn.samsung-approval"
SAMSUNG_TOKEN_SCHEMA_VERSION: Final = 1
SAMSUNG_DOCUMENT_KIND: Final = "cairn.samsung-approval-token"

_HEX64_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_RE: Final = re.compile(r"^[0-9a-f]{16}$")
_PARTITION_RE: Final = re.compile(r"^[a-z0-9_]{1,64}$")
_MODEL_RE: Final = re.compile(r"^[A-Z0-9_-]{1,64}$")
_VERSION_MAX: Final = 128


class SamsungApprovalError(ApprovalError):
    code = "SAMSUNG_APPROVAL_ERROR"


@dataclass(frozen=True, slots=True)
class SamsungApprovalEntry:
    """One bound Samsung partition image."""

    partition: str
    sha256: str
    size: int
    from_role: str
    member_name: str

    def __post_init__(self) -> None:
        if _PARTITION_RE.fullmatch(self.partition) is None:
            raise SamsungApprovalError("Samsung approval partition name is invalid")
        if self.partition.lower() in PROTECTED_PARTITIONS:
            raise SamsungApprovalError(
                f"protected partition {self.partition!r} cannot appear in a Samsung approval"
            )
        _require_hex64(self.sha256, "Samsung approval entry sha256")
        _require_nonnegative_int(self.size, "Samsung approval entry size")
        _require_text(self.from_role, "Samsung approval entry role")
        _require_text(self.member_name, "Samsung approval entry member name")

    def to_dict(self) -> dict[str, object]:
        return {
            "partition": self.partition,
            "sha256": self.sha256,
            "size": self.size,
            "from_role": self.from_role,
            "member_name": self.member_name,
        }


@dataclass(frozen=True, slots=True)
class SamsungApprovalInputs:
    """Every value a Samsung approval binds, in canonical form."""

    plan_sha256: str
    pit_sha256: str
    model: str | None
    pda_version: str | None
    csc_version: str | None
    binary_version: int | None
    wipe: bool
    heimdall_version: str
    device_model: str
    device_binary_floor: int
    wipe_consent_sha256: str | None
    entries: tuple[SamsungApprovalEntry, ...]

    def __post_init__(self) -> None:
        _require_hex64(self.plan_sha256, "Samsung approval plan_sha256")
        _require_hex64(self.pit_sha256, "Samsung approval pit_sha256")
        if self.model is not None:
            _require_text(self.model, "Samsung approval model")
            if normalize_model(self.model) is None:
                raise SamsungApprovalError("Samsung approval model is empty after normalization")
        _optional_text(self.pda_version, "Samsung approval PDA version")
        _optional_text(self.csc_version, "Samsung approval CSC version")
        if self.binary_version is not None:
            _require_nonnegative_int(self.binary_version, "Samsung approval binary version")
        if not isinstance(self.wipe, bool):
            raise SamsungApprovalError("Samsung approval wipe must be a boolean")
        _require_version(self.heimdall_version, "Samsung approval Heimdall version")
        if _MODEL_RE.fullmatch(self.device_model) is None:
            raise SamsungApprovalError("Samsung approval device_model is not normalized")
        _require_nonnegative_int(self.device_binary_floor, "Samsung approval device binary floor")
        if self.wipe:
            if self.wipe_consent_sha256 is None:
                raise SamsungApprovalError(
                    "a wiping Samsung approval must bind the typed wipe consent"
                )
            _require_hex64(self.wipe_consent_sha256, "Samsung approval wipe consent sha256")
        elif self.wipe_consent_sha256 is not None:
            raise SamsungApprovalError("a non-wiping Samsung approval cannot bind wipe consent")
        if not self.entries:
            raise SamsungApprovalError("Samsung approval must bind at least one image")
        names = [entry.partition for entry in self.entries]
        if names != sorted(names):
            raise SamsungApprovalError("Samsung approval entries must be sorted by partition")
        if len(names) != len(set(names)):
            raise SamsungApprovalError("duplicate partition in Samsung approval entries")

    @property
    def binding_sha256(self) -> str:
        encoded = json.dumps(
            self.binding_payload(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def binding_payload(self) -> dict[str, object]:
        return {
            "kind": SAMSUNG_APPROVAL_KIND,
            "schema_version": SAMSUNG_APPROVAL_SCHEMA_VERSION,
            "plan_sha256": self.plan_sha256,
            "pit_sha256": self.pit_sha256,
            "model": self.model,
            "pda_version": self.pda_version,
            "csc_version": self.csc_version,
            "binary_version": self.binary_version,
            "wipe": self.wipe,
            "heimdall_version": self.heimdall_version,
            "device_model": self.device_model,
            "device_binary_floor": self.device_binary_floor,
            "wipe_consent_sha256": self.wipe_consent_sha256,
            "entries": [entry.to_dict() for entry in self.entries],
        }

    def to_dict(self) -> dict[str, object]:
        return self.binding_payload() | {"binding_sha256": self.binding_sha256}


def samsung_approval_inputs(
    plan: SamsungFlashPlan,
    *,
    device_model: str | None,
    device_binary_floor: int | None,
    wipe_consent: str | None,
    heimdall_version: str | None = None,
) -> SamsungApprovalInputs:
    """Build the canonical Samsung binding from a loaded plan and operator inputs."""
    normalized_device = normalize_model(device_model)
    if normalized_device is None:
        raise SamsungApprovalError("Samsung approval requires --device-model from Download Mode")
    if device_binary_floor is None:
        raise SamsungApprovalError(
            "Samsung approval requires --device-binary-floor from Download Mode"
        )
    _require_nonnegative_int(device_binary_floor, "device binary floor")
    version = plan.heimdall_version if heimdall_version is None else heimdall_version
    _require_version(version, "Heimdall version")
    consent_sha: str | None = None
    if plan.wipe:
        if wipe_consent is None or wipe_consent.strip() != wipe_consent_sentence(
            plan.model, plan.csc_version
        ):
            raise SamsungApprovalError(
                "a wiping Samsung approval requires the exact wipe-consent sentence"
            )
        consent_sha = hashlib.sha256(wipe_consent.strip().encode("utf-8")).hexdigest()
    entries = tuple(
        sorted(
            (
                SamsungApprovalEntry(
                    partition=entry.partition,
                    sha256=entry.sha256,
                    size=entry.size,
                    from_role=entry.from_role,
                    member_name=entry.member_name,
                )
                for entry in plan.entries
            ),
            key=lambda item: item.partition,
        )
    )
    return SamsungApprovalInputs(
        plan_sha256=plan.plan_sha256,
        pit_sha256=plan.pit_sha256,
        model=plan.model,
        pda_version=plan.pda_version,
        csc_version=plan.csc_version,
        binary_version=plan.binary_version,
        wipe=plan.wipe,
        heimdall_version=version,
        device_model=normalized_device,
        device_binary_floor=device_binary_floor,
        wipe_consent_sha256=consent_sha,
        entries=entries,
    )


def validate_samsung_issue_context(
    plan: SamsungFlashPlan,
    *,
    device_model: str | None,
    device_binary_floor: int | None,
    wipe_consent: str | None,
) -> None:
    """Refuse to issue a token for a context the Samsung safety gate would deny."""
    normalized = normalize_model(device_model)
    plan_model = normalize_model(plan.model)
    if normalized is None or plan_model is None:
        raise SamsungApprovalError("the device or package model is missing or unparsable")
    if normalized != plan_model:
        raise SamsungApprovalError(
            f"device model {device_model!r} does not match package model {plan.model!r} (SR-001)"
        )
    if device_binary_floor is None:
        raise SamsungApprovalError("the device binary floor must be stated (SR-022)")
    _require_nonnegative_int(device_binary_floor, "device binary floor")
    if plan.binary_version is None:
        raise SamsungApprovalError("the package binary version is unknown (SR-022 UNKNOWN)")
    if plan.binary_version < device_binary_floor:
        raise SamsungApprovalError(
            f"package binary U{plan.binary_version} is below the device floor "
            f"U{device_binary_floor}; refusing to approve a downgrade (SR-022 FALSE)"
        )
    if plan.wipe and (
        wipe_consent is None
        or wipe_consent.strip() != wipe_consent_sentence(plan.model, plan.csc_version)
    ):
        raise SamsungApprovalError(
            "this plan wipes the device; issue requires the exact wipe-consent sentence"
        )
    for entry in plan.entries:
        if entry.partition.lower() in PROTECTED_PARTITIONS:
            raise SamsungApprovalError(
                f"plan targets protected partition {entry.partition!r} (SR-023 FALSE)"
            )


@dataclass(frozen=True, slots=True)
class SamsungApprovalToken:
    """A signed statement that a specific Samsung plan context was approved."""

    schema_version: int
    key_id: str
    issued_at: datetime
    operator: str
    reason: str
    inputs: SamsungApprovalInputs
    binding_sha256: str
    signature: str

    def __post_init__(self) -> None:
        if self.schema_version != SAMSUNG_TOKEN_SCHEMA_VERSION:
            raise SamsungApprovalError(
                f"unsupported Samsung approval token schema {self.schema_version}"
            )
        if _KEY_ID_RE.fullmatch(self.key_id) is None:
            raise SamsungApprovalError("Samsung approval key id must be 16 lowercase hex")
        if self.issued_at.tzinfo is None:
            raise SamsungApprovalError("Samsung approval issued_at must be timezone-aware")
        _require_text(self.operator, "Samsung approval operator")
        _require_text(self.reason, "Samsung approval reason")
        if len(self.reason.strip()) < MIN_REASON_CHARS:
            raise SamsungApprovalError(
                f"Samsung approval reason must be at least {MIN_REASON_CHARS} characters"
            )
        _require_hex64(self.binding_sha256, "Samsung approval binding_sha256")
        _require_hex64(self.signature, "Samsung approval signature")
        if self.binding_sha256 != self.inputs.binding_sha256:
            raise SamsungApprovalError(
                "Samsung approval binding hash does not match the bound inputs"
            )

    def payload(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "kind": SAMSUNG_DOCUMENT_KIND,
            "key_id": self.key_id,
            "issued_at": _canonical_timestamp(self.issued_at),
            "operator": self.operator,
            "reason": self.reason,
            "binding": self.inputs.binding_payload(),
            "binding_sha256": self.binding_sha256,
        }

    def to_dict(self) -> dict[str, object]:
        return self.payload() | {"signature": self.signature}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"


@dataclass(frozen=True, slots=True)
class SamsungApprovalVerdict:
    """The result of comparing a signed Samsung token with current inputs."""

    state: Tri
    reasons: tuple[str, ...]
    mismatches: tuple[str, ...] = ()
    token_sha256: str | None = None
    binding_sha256: str | None = None
    key_id: str | None = None
    issued_at: str | None = None
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.reasons:
            raise SamsungApprovalError("Samsung approval verdict must carry a reason")
        for reason in self.reasons:
            if not reason.strip():
                raise SamsungApprovalError("Samsung approval verdict reasons must not be empty")
        for warning in self.warnings:
            if not warning.strip():
                raise SamsungApprovalError("Samsung approval verdict warnings must not be empty")
        if self.state is Tri.TRUE and self.mismatches:
            raise SamsungApprovalError("a TRUE Samsung verdict cannot carry mismatches")
        if self.state is Tri.TRUE and self.token_sha256 is None:
            raise SamsungApprovalError("a TRUE Samsung verdict must cite the token hash")
        if self.state is Tri.FALSE and not self.mismatches:
            raise SamsungApprovalError("a FALSE Samsung verdict must name a mismatch")
        if self.token_sha256 is not None:
            _require_hex64(self.token_sha256, "Samsung approval token_sha256")
        if self.binding_sha256 is not None:
            _require_hex64(self.binding_sha256, "Samsung approval binding_sha256")
        if self.key_id is not None and _KEY_ID_RE.fullmatch(self.key_id) is None:
            raise SamsungApprovalError("Samsung approval key id must be 16 lowercase hex")

    def to_check_state(self) -> CheckState:
        evidence_ids = (f"samsung-approval:{self.token_sha256}",) if self.token_sha256 else ()
        return CheckState(
            state=self.state,
            detail="; ".join(self.reasons),
            evidence_ids=evidence_ids,
            warnings=self.warnings,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "state": self.state.name,
            "reasons": list(self.reasons),
            "mismatches": list(self.mismatches),
            "warnings": list(self.warnings),
            "token_sha256": self.token_sha256,
            "binding_sha256": self.binding_sha256,
            "key_id": self.key_id,
            "issued_at": self.issued_at,
        }


def issue_samsung_approval(
    inputs: SamsungApprovalInputs,
    key: bytes,
    *,
    operator: str,
    reason: str,
    issued_at: datetime | None = None,
) -> SamsungApprovalToken:
    """Sign one Samsung approval binding (callers validate context first)."""
    _validate_key(key)
    operator = operator.strip()
    reason = reason.strip()
    _require_text(operator, "Samsung approval operator")
    _require_text(reason, "Samsung approval reason")
    if len(reason) < MIN_REASON_CHARS:
        raise SamsungApprovalError(
            f"Samsung approval reason must be at least {MIN_REASON_CHARS} characters"
        )
    timestamp = issued_at if issued_at is not None else datetime.now(UTC)
    token = SamsungApprovalToken(
        schema_version=SAMSUNG_TOKEN_SCHEMA_VERSION,
        key_id=key_id(key),
        issued_at=timestamp,
        operator=operator,
        reason=reason,
        inputs=inputs,
        binding_sha256=inputs.binding_sha256,
        signature="0" * 64,
    )
    return replace(token, signature=_sign(key, _payload_bytes(token)))


def parse_samsung_approval_token(text: str, key: bytes) -> SamsungApprovalToken:
    _validate_key(key)
    if len(text) > MAX_TOKEN_BYTES:
        raise SamsungApprovalError(
            f"Samsung approval token is above the {MAX_TOKEN_BYTES}-character limit"
        )
    try:
        raw: object = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise SamsungApprovalError(f"Samsung approval token is not valid JSON: {exc}") from exc
    except RecursionError as exc:
        raise SamsungApprovalError("Samsung approval token is nested too deeply") from exc
    if not isinstance(raw, dict):
        raise SamsungApprovalError("Samsung approval token must be a JSON object")
    document: dict[str, Any] = raw
    _require_exact_keys(
        document,
        {
            "schema_version",
            "kind",
            "key_id",
            "issued_at",
            "operator",
            "reason",
            "binding",
            "binding_sha256",
            "signature",
        },
        "Samsung approval token",
    )
    if document["kind"] != SAMSUNG_DOCUMENT_KIND:
        raise SamsungApprovalError(
            "Samsung approval token kind is not cairn.samsung-approval-token"
        )
    schema_version = _expect_int(document["schema_version"], "token schema_version")
    if schema_version != SAMSUNG_TOKEN_SCHEMA_VERSION:
        raise SamsungApprovalError(f"unsupported Samsung approval token schema {schema_version}")
    recorded_key_id = _expect_str(document["key_id"], "token key_id")
    if _KEY_ID_RE.fullmatch(recorded_key_id) is None:
        raise SamsungApprovalError("Samsung approval key id must be 16 lowercase hex")
    if recorded_key_id != key_id(key):
        raise SamsungApprovalError("Samsung approval token was signed by a different key")
    issued_at = _parse_timestamp(_expect_str(document["issued_at"], "token issued_at"))
    operator = _expect_text(document["operator"], "token operator")
    reason = _expect_text(document["reason"], "token reason")
    if len(reason.strip()) < MIN_REASON_CHARS:
        raise SamsungApprovalError(
            f"Samsung approval reason must be at least {MIN_REASON_CHARS} characters"
        )
    binding_raw = document["binding"]
    if not isinstance(binding_raw, dict):
        raise SamsungApprovalError("Samsung approval binding must be a JSON object")
    inputs = _parse_inputs(binding_raw)
    recorded_binding = _expect_hex64(document["binding_sha256"], "token binding_sha256")
    if recorded_binding != inputs.binding_sha256:
        raise SamsungApprovalError("Samsung approval binding hash does not match the bound inputs")
    signature = _expect_hex64(document["signature"], "token signature")
    token = SamsungApprovalToken(
        schema_version=schema_version,
        key_id=recorded_key_id,
        issued_at=issued_at,
        operator=operator,
        reason=reason,
        inputs=inputs,
        binding_sha256=recorded_binding,
        signature=signature,
    )
    expected = _sign(key, _payload_bytes(token))
    if not hmac.compare_digest(signature, expected):
        raise SamsungApprovalError("Samsung approval signature is invalid")
    return token


def verify_samsung_approval(
    token_text: str,
    key: bytes,
    current: SamsungApprovalInputs,
) -> SamsungApprovalVerdict:
    """Compare a signed Samsung token with the current plan and operator inputs."""
    _validate_key(key)
    token_sha = hashlib.sha256(token_text.encode("utf-8")).hexdigest()
    try:
        token = parse_samsung_approval_token(token_text, key)
    except SamsungApprovalError as exc:
        return SamsungApprovalVerdict(
            state=Tri.FALSE,
            reasons=(str(exc),),
            mismatches=("token",),
            token_sha256=token_sha,
        )
    recorded = token.inputs
    mismatches: list[str] = []
    reasons: list[str] = []
    for label in (
        "plan_sha256",
        "pit_sha256",
        "model",
        "pda_version",
        "csc_version",
        "binary_version",
        "wipe",
        "heimdall_version",
        "device_model",
        "device_binary_floor",
        "wipe_consent_sha256",
    ):
        expected = getattr(recorded, label)
        actual = getattr(current, label)
        if expected != actual:
            mismatches.append(label)
            reasons.append(f"{label} differs: approval {expected!r} != current {actual!r}")
    _compare_entries(recorded.entries, current.entries, mismatches, reasons)
    issued_at = _canonical_timestamp(token.issued_at)
    if mismatches:
        return SamsungApprovalVerdict(
            state=Tri.FALSE,
            reasons=tuple(reasons),
            mismatches=tuple(mismatches),
            token_sha256=token_sha,
            binding_sha256=token.binding_sha256,
            key_id=token.key_id,
            issued_at=issued_at,
        )
    return SamsungApprovalVerdict(
        state=Tri.TRUE,
        reasons=(
            "Samsung approval binding matches the current plan, images, PIT, "
            "device readings, consent, and Heimdall version",
        ),
        token_sha256=token_sha,
        binding_sha256=token.binding_sha256,
        key_id=token.key_id,
        issued_at=issued_at,
        warnings=(
            "device model and binary floor are operator-supplied Download-Mode "
            "readings, not independently probed evidence",
        ),
    )


def _compare_entries(
    expected: tuple[SamsungApprovalEntry, ...],
    actual: tuple[SamsungApprovalEntry, ...],
    mismatches: list[str],
    reasons: list[str],
) -> None:
    expected_map = {entry.partition: entry for entry in expected}
    actual_map = {entry.partition: entry for entry in actual}
    changed = sorted(
        name
        for name in expected_map.keys() & actual_map.keys()
        if expected_map[name] != actual_map[name]
    )
    removed = sorted(expected_map.keys() - actual_map.keys())
    added = sorted(actual_map.keys() - expected_map.keys())
    if changed:
        mismatches.append("entries")
        reasons.append("Samsung partition images changed: " + _summarize(changed))
    if removed:
        mismatches.append("entries")
        reasons.append("Samsung partitions removed since approval: " + _summarize(removed))
    if added:
        mismatches.append("entries")
        reasons.append("Samsung partitions added since approval: " + _summarize(added))


def _summarize(names: list[str]) -> str:
    if len(names) <= 10:
        return ", ".join(names)
    return ", ".join(names[:10]) + f", ... ({len(names)} total)"


def _parse_inputs(raw: Mapping[str, Any]) -> SamsungApprovalInputs:
    _require_exact_keys(
        raw,
        {
            "kind",
            "schema_version",
            "plan_sha256",
            "pit_sha256",
            "model",
            "pda_version",
            "csc_version",
            "binary_version",
            "wipe",
            "heimdall_version",
            "device_model",
            "device_binary_floor",
            "wipe_consent_sha256",
            "entries",
        },
        "Samsung approval binding",
    )
    if raw["kind"] != SAMSUNG_APPROVAL_KIND:
        raise SamsungApprovalError("Samsung approval binding kind is not cairn.samsung-approval")
    schema_version = _expect_int(raw["schema_version"], "binding schema_version")
    if schema_version != SAMSUNG_APPROVAL_SCHEMA_VERSION:
        raise SamsungApprovalError(f"unsupported Samsung approval binding schema {schema_version}")
    raw_entries = raw["entries"]
    if not isinstance(raw_entries, list):
        raise SamsungApprovalError("Samsung approval entries must be a JSON array")
    entries: list[SamsungApprovalEntry] = []
    for item in raw_entries:
        if not isinstance(item, dict):
            raise SamsungApprovalError("each Samsung approval entry must be a JSON object")
        _require_exact_keys(
            item,
            {"partition", "sha256", "size", "from_role", "member_name"},
            "Samsung approval entry",
        )
        entries.append(
            SamsungApprovalEntry(
                partition=_expect_str(item["partition"], "entry partition"),
                sha256=_expect_hex64(item["sha256"], "entry sha256"),
                size=_expect_int(item["size"], "entry size"),
                from_role=_expect_text(item["from_role"], "entry from_role"),
                member_name=_expect_text(item["member_name"], "entry member_name"),
            )
        )
    return SamsungApprovalInputs(
        plan_sha256=_expect_hex64(raw["plan_sha256"], "plan_sha256"),
        pit_sha256=_expect_hex64(raw["pit_sha256"], "pit_sha256"),
        model=_optional_text(raw["model"], "model"),
        pda_version=_optional_text(raw["pda_version"], "pda_version"),
        csc_version=_optional_text(raw["csc_version"], "csc_version"),
        binary_version=_optional_int(raw["binary_version"], "binary_version"),
        wipe=_expect_bool(raw["wipe"], "wipe"),
        heimdall_version=_expect_version(raw["heimdall_version"], "heimdall_version"),
        device_model=_expect_str(raw["device_model"], "device_model"),
        device_binary_floor=_expect_int(raw["device_binary_floor"], "device_binary_floor"),
        wipe_consent_sha256=(
            None
            if raw["wipe_consent_sha256"] is None
            else _expect_hex64(raw["wipe_consent_sha256"], "wipe_consent_sha256")
        ),
        entries=tuple(entries),
    )


def _require_exact_keys(raw: Mapping[str, Any], expected: set[str], what: str) -> None:
    keys = set(raw)
    missing = expected - keys
    extra = keys - expected
    if missing:
        raise SamsungApprovalError(f"{what} is missing keys: {', '.join(sorted(missing))}")
    if extra:
        raise SamsungApprovalError(f"{what} has unknown keys: {', '.join(sorted(extra))}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SamsungApprovalError(f"duplicate JSON key {key!r} in Samsung approval token")
        result[key] = value
    return result


def _expect_int(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SamsungApprovalError(f"{what} must be an integer")
    return value


def _optional_int(value: object, what: str) -> int | None:
    if value is None:
        return None
    return _expect_int(value, what)


def _expect_bool(value: object, what: str) -> bool:
    if not isinstance(value, bool):
        raise SamsungApprovalError(f"{what} must be a boolean")
    return value


def _expect_str(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise SamsungApprovalError(f"{what} must be a string")
    return value


def _optional_text(value: object, what: str) -> str | None:
    if value is None:
        return None
    text = _expect_str(value, what)
    _require_text(text, what)
    return text


def _expect_text(value: object, what: str) -> str:
    text = _expect_str(value, what)
    _require_text(text, what)
    return text


def _expect_hex64(value: object, what: str) -> str:
    text = _expect_str(value, what)
    _require_hex64(text, what)
    return text


def _expect_version(value: object, what: str) -> str:
    text = _expect_str(value, what)
    _require_version(text, what)
    return text


def _require_text(value: str, what: str) -> None:
    if not value.strip():
        raise SamsungApprovalError(f"{what} must not be empty")
    if len(value) > MAX_TEXT_CHARS:
        raise SamsungApprovalError(f"{what} is above the {MAX_TEXT_CHARS}-character limit")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise SamsungApprovalError(f"{what} contains control characters")


def _require_version(value: str, what: str) -> None:
    _require_text(value, what)
    if len(value) > _VERSION_MAX:
        raise SamsungApprovalError(f"{what} is above the {_VERSION_MAX}-character limit")


def _require_hex64(value: str, what: str) -> None:
    if _HEX64_RE.fullmatch(value) is None:
        raise SamsungApprovalError(f"{what} must be 64 lowercase hex characters")


def _require_nonnegative_int(value: int, what: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise SamsungApprovalError(f"{what} must be a non-negative integer")


def _validate_key(key: bytes) -> None:
    if not isinstance(key, bytes):
        raise SamsungApprovalError("Samsung approval key must be bytes")
    if len(key) != KEY_BYTES:
        raise SamsungApprovalError(f"Samsung approval key must be exactly {KEY_BYTES} bytes")


def _canonical_timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise SamsungApprovalError("Samsung approval timestamp must be timezone-aware")
    return value.astimezone(UTC).isoformat()


def _parse_timestamp(value: str) -> datetime:
    normalized = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise SamsungApprovalError(f"invalid Samsung approval timestamp {value!r}") from exc
    if parsed.tzinfo is None:
        raise SamsungApprovalError("Samsung approval timestamp must include a timezone")
    return parsed.astimezone(UTC)


def _payload_bytes(token: SamsungApprovalToken) -> bytes:
    return json.dumps(
        token.payload(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _sign(key: bytes, payload: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()
