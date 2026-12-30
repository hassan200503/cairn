"""Operator-configured Samsung Download-Mode auto-flash profile.

The profile holds the input paths for a repeatable plug-and-flash run. It never
holds consent or the confirmation phrase: those are typed in the workbench
confirmation dialog immediately before the real phase and are checked by the
deterministic gates. A saved profile is a convenience for the operator's own
machine, not an authorization.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cairn.approval.token import load_approval_key
from cairn.core.errors import CairnError
from cairn.samsung.approval import (
    SamsungApprovalError,
    samsung_approval_inputs,
    verify_samsung_approval,
)
from cairn.samsung.capabilities import CapabilityMemory
from cairn.samsung.heimdall import HeimdallTool
from cairn.samsung.pit import parse_pit_text
from cairn.samsung.plan import (
    SamsungFlashPlan,
    load_plan,
    normalize_model,
    wipe_consent_sentence,
)

PROFILE_SCHEMA_VERSION: Final = 1
MAX_FIELD_CHARS: Final = 1024
_ALLOWED_OPERATIONS: Final = ("wipe", "flash")


class FlashProfileError(CairnError):
    code = "FLASH_PROFILE_ERROR"


@dataclass(frozen=True, slots=True)
class FlashProfile:
    enabled: bool = True
    platform: str = "samsung"
    operation: str = "wipe"
    heimdall: str = ""
    plan: str = ""
    pit: str = ""
    device_model: str = ""
    device_binary_floor: int = 0
    token: str = ""
    key: str = ""
    updated_at: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": PROFILE_SCHEMA_VERSION,
            "enabled": self.enabled,
            "platform": self.platform,
            "operation": self.operation,
            "heimdall": self.heimdall,
            "plan": self.plan,
            "pit": self.pit,
            "device_model": self.device_model,
            "device_binary_floor": self.device_binary_floor,
            "token": self.token,
            "key": self.key,
            "updated_at": self.updated_at,
        }

    def request_fields(self) -> dict[str, object]:
        """The fields the flash flow consumes; consent and confirmation stay out."""
        return {
            "platform": self.platform,
            "operation": self.operation,
            "heimdall": self.heimdall,
            "plan": self.plan,
            "pit": self.pit,
            "device_model": self.device_model,
            "device_binary_floor": self.device_binary_floor,
            "token": self.token,
            "key": self.key,
        }


def _clean_text(value: object, name: str, *, required: bool) -> str:
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value.strip()
    else:
        raise FlashProfileError(f"{name} must be a string")
    if len(text) > MAX_FIELD_CHARS:
        raise FlashProfileError(f"{name} is longer than {MAX_FIELD_CHARS} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise FlashProfileError(f"{name} must not contain control characters")
    if required and not text:
        raise FlashProfileError(f"{name} is required")
    return text


def profile_from_mapping(raw: Mapping[str, object]) -> FlashProfile:
    if not isinstance(raw, Mapping):
        raise FlashProfileError("flash profile must be a JSON object")
    allowed = {
        "schema_version",
        "enabled",
        "platform",
        "operation",
        "heimdall",
        "plan",
        "pit",
        "device_model",
        "device_binary_floor",
        "token",
        "key",
        "updated_at",
    }
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise FlashProfileError("unknown flash profile fields: " + ", ".join(unknown))
    schema = raw.get("schema_version", PROFILE_SCHEMA_VERSION)
    if schema != PROFILE_SCHEMA_VERSION:
        raise FlashProfileError(
            f"unsupported flash profile schema version {schema!r}; expected "
            f"{PROFILE_SCHEMA_VERSION}"
        )
    enabled_raw = raw.get("enabled", True)
    if not isinstance(enabled_raw, bool):
        raise FlashProfileError("enabled must be a boolean")
    enabled = enabled_raw
    platform = _clean_text(raw.get("platform", "samsung"), "platform", required=True).lower()
    if platform != "samsung":
        raise FlashProfileError("only the samsung platform is supported by the auto profile")
    operation = _clean_text(raw.get("operation", "wipe"), "operation", required=True).lower()
    if operation not in _ALLOWED_OPERATIONS:
        raise FlashProfileError("operation must be one of: " + ", ".join(_ALLOWED_OPERATIONS))
    floor_raw = raw.get("device_binary_floor", 0)
    if isinstance(floor_raw, bool) or not isinstance(floor_raw, int):
        raise FlashProfileError("device_binary_floor must be an integer")
    if floor_raw < 0 or floor_raw > 10_000:
        raise FlashProfileError("device_binary_floor is out of range")
    updated_at = raw.get("updated_at")
    if updated_at is not None and not isinstance(updated_at, str):
        raise FlashProfileError("updated_at must be a string")
    required = enabled
    profile = FlashProfile(
        enabled=enabled,
        platform=platform,
        operation=operation,
        heimdall=_clean_text(raw.get("heimdall"), "heimdall", required=required),
        plan=_clean_text(raw.get("plan"), "plan", required=required),
        pit=_clean_text(raw.get("pit"), "pit", required=required),
        device_model=_clean_text(raw.get("device_model"), "device_model", required=required),
        device_binary_floor=floor_raw,
        token=_clean_text(raw.get("token"), "token", required=required),
        key=_clean_text(raw.get("key"), "key", required=required),
        updated_at=updated_at,
    )
    if required and profile.device_binary_floor <= 0:
        raise FlashProfileError("device_binary_floor is required and must be at least 1")
    return profile


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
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


class FlashProfileStore:
    """Strict JSON profile store under the workbench state directory."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.path = self.state_dir / "flash" / "profile.json"

    def load(self) -> FlashProfile | None:
        if not self.path.exists():
            return None
        try:
            raw: object = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise FlashProfileError(f"cannot read flash profile: {exc}") from exc
        if not isinstance(raw, Mapping):
            raise FlashProfileError("flash profile is not a JSON object")
        try:
            return profile_from_mapping(raw)
        except FlashProfileError as exc:
            raise FlashProfileError(f"invalid flash profile: {exc}") from exc

    def save(self, profile: FlashProfile) -> FlashProfile:
        now = _utc_now()
        stored = FlashProfile(
            enabled=profile.enabled,
            platform=profile.platform,
            operation=profile.operation,
            heimdall=profile.heimdall,
            plan=profile.plan,
            pit=profile.pit,
            device_model=profile.device_model,
            device_binary_floor=profile.device_binary_floor,
            token=profile.token,
            key=profile.key,
            updated_at=now,
        )
        payload = stored.to_dict()
        _atomic_write(self.path, json.dumps(payload, indent=2, sort_keys=True) + "\n")
        return stored

    def clear(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()


def _utc_now() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat(timespec="seconds")


def _check(checks: list[dict[str, object]], name: str, ok: bool, detail: str) -> None:
    checks.append({"name": name, "ok": ok, "detail": detail})


def evaluate_profile(profile: FlashProfile, *, state_dir: Path | None = None) -> dict[str, object]:
    """Validate the profile's inputs read-only and return its readiness.

    This function never writes and never touches a device transport. It parses
    the plan and PIT, verifies the approval token binding, and checks the pinned
    Heimdall version. Every failed check is a blocker for the automatic flow.
    """
    checks: list[dict[str, object]] = []
    heimdall_version: str | None = None
    plan: SamsungFlashPlan | None = None
    plan_sha256: str | None = None
    pit_digest: str | None = None
    consent_sentence: str | None = None
    approval_state = "NOT_CHECKED"
    approval_reasons: list[str] = []

    heimdall_path = Path(profile.heimdall) if profile.heimdall else None
    if heimdall_path is None or not heimdall_path.is_file():
        _check(checks, "heimdall", False, "the Heimdall binary path is missing or not a file")
    else:
        try:
            heimdall_version = HeimdallTool(heimdall_path).require_pinned_version()
            _check(checks, "heimdall", True, f"pinned Heimdall {heimdall_version}")
        except Exception as exc:
            _check(checks, "heimdall", False, f"Heimdall check failed: {exc}")

    plan_path = Path(profile.plan) if profile.plan else None
    if plan_path is None or not plan_path.is_file():
        _check(checks, "plan", False, "the Samsung plan path is missing or not a file")
    else:
        try:
            plan = load_plan(plan_path)
            plan_sha256 = plan.plan_sha256
            consent_sentence = wipe_consent_sentence(plan.model, plan.csc_version)
            _check(
                checks,
                "plan",
                True,
                f"plan for {plan.model or 'UNKNOWN'} / {plan.csc_version or 'UNKNOWN'} "
                f"({len(plan.entries)} entries, wipe={plan.wipe})",
            )
        except Exception as exc:
            _check(checks, "plan", False, f"plan check failed: {exc}")

    pit_path = Path(profile.pit) if profile.pit else None
    if pit_path is None or not pit_path.is_file():
        _check(checks, "pit", False, "the PIT dump path is missing or not a file")
    else:
        try:
            pit_text = pit_path.read_text(encoding="utf-8")
            pit = parse_pit_text(pit_text)
            pit_digest = pit.digest()
            _check(checks, "pit", True, f"PIT with {pit.entry_count} entries parsed")
        except Exception as exc:
            _check(checks, "pit", False, f"PIT check failed: {exc}")

    if plan is not None and pit_digest is not None:
        match = pit_digest == plan.pit_sha256
        _check(
            checks,
            "pit_matches_plan",
            match,
            "PIT digest matches the plan" if match else "PIT digest does not match the plan",
        )

    model_ok = False
    if plan is None:
        _check(checks, "device_model", False, "device model cannot be checked without a plan")
    elif not profile.device_model:
        _check(
            checks, "device_model", False, "device_model is required (read it from Download Mode)"
        )
    else:
        model_ok = normalize_model(profile.device_model) == normalize_model(plan.model)
        _check(
            checks,
            "device_model",
            model_ok,
            (
                f"device model {profile.device_model} matches the plan"
                if model_ok
                else f"device model {profile.device_model} does not match plan model "
                f"{plan.model or 'UNKNOWN'}"
            ),
        )

    floor_ok = False
    if plan is None:
        _check(
            checks,
            "binary_floor",
            False,
            "the Knox binary floor cannot be checked without a plan",
        )
    elif profile.device_binary_floor <= 0:
        _check(
            checks,
            "binary_floor",
            False,
            "device_binary_floor is required (read the binary floor from Download Mode)",
        )
    elif plan.binary_version is None:
        _check(checks, "binary_floor", False, "plan has no binary version to compare")
    else:
        floor_ok = plan.binary_version >= profile.device_binary_floor
        _check(
            checks,
            "binary_floor",
            floor_ok,
            (
                f"package binary {plan.binary_version} is at or above the device floor "
                f"{profile.device_binary_floor}"
                if floor_ok
                else f"package binary {plan.binary_version} is below the device floor "
                f"{profile.device_binary_floor} (SR-022)"
            ),
        )

    if (
        plan is not None
        and consent_sentence is not None
        and model_ok
        and profile.token
        and profile.key
    ):
        token_path = Path(profile.token)
        key_path = Path(profile.key)
        try:
            key = load_approval_key(key_path)
            token_text = token_path.read_text(encoding="utf-8")
            current = samsung_approval_inputs(
                plan,
                device_model=profile.device_model,
                device_binary_floor=profile.device_binary_floor,
                wipe_consent=consent_sentence,
                heimdall_version=heimdall_version or plan.heimdall_version,
            )
            verdict = verify_samsung_approval(token_text, key, current)
            approval_state = verdict.state.name
            approval_reasons = list(verdict.reasons)
            approved = verdict.state.is_true
            _check(
                checks,
                "approval",
                approved,
                "approval binding matches the plan, PIT, device readings, and consent"
                if approved
                else "; ".join(verdict.reasons) or "approval binding did not verify",
            )
        except (SamsungApprovalError, OSError, ValueError) as exc:
            approval_state = "FALSE"
            approval_reasons = [str(exc)]
            _check(checks, "approval", False, f"approval check failed: {exc}")
    else:
        missing_approval = not (profile.token and profile.key)
        _check(
            checks,
            "approval",
            False,
            "approval token and key are required for the real phase"
            if missing_approval
            else "approval cannot be checked until plan and device readings are valid",
        )

    simulation_ready = all(bool(item["ok"]) for item in checks)
    blocking = [str(item["name"]) + ": " + str(item["detail"]) for item in checks if not item["ok"]]
    capability_blocker: dict[str, object] | None = None
    if plan is not None:
        capability_blocker = CapabilityMemory(state_dir).blocker_for(
            model=plan.model,
            pda_version=plan.pda_version,
            operation=profile.operation,
        )
        if capability_blocker is not None:
            remedy = capability_blocker.get("remedy")
            title = remedy.get("title") if isinstance(remedy, Mapping) else "use the cited remedy"
            citations = capability_blocker.get("citation") or "UNKNOWN"
            blocking.append(
                f"capability:{capability_blocker.get('code')}: "
                f"{capability_blocker.get('summary')} {title} "
                f"(citations: {citations})"
            )
    return {
        "simulation_ready": simulation_ready,
        "real_ready": simulation_ready and capability_blocker is None,
        "capability_blocker": capability_blocker,
        "remedy": (capability_blocker.get("remedy") if capability_blocker is not None else None),
        "operation": profile.operation,
        "platform": profile.platform,
        "plan_model": plan.model if plan is not None else None,
        "pda_version": plan.pda_version if plan is not None else None,
        "csc_version": plan.csc_version if plan is not None else None,
        "plan_wipe": plan.wipe if plan is not None else None,
        "plan_sha256": plan_sha256,
        "pit_sha256": pit_digest,
        "heimdall_version": heimdall_version,
        "consent_sentence": consent_sentence,
        "approval_state": approval_state,
        "approval_reasons": approval_reasons,
        "checks": checks,
        "blocking": blocking,
    }
