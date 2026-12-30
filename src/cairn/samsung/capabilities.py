"""Samsung Download-Mode capability blockers and local observation memory.

HF-0006 observed that the Galaxy A06 firmware ``A065FXXS7BYJ1`` NACKs the
Odin erase-userdata command (``0x64/0x07``) for every probed shape. Retrying
the same command cannot make the firmware support it, so Cairn turns this
finding into a cited preflight blocker with a recovery-handoff playbook.

A real NACK observed on another firmware/model is recorded under the state
directory; future preflights for the same model and firmware then show the same
cited blocker. The memory can only add caution (a blocker), never remove a
gate or enable a write.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cairn.core.playbooks import Remedy, remedy_by_code


def _normalize_model(model: str | None) -> str:
    text = str(model or "").strip().upper()
    if text.startswith("SM-"):
        text = text[3:]
    return text


def _normalize_operation(operation: str | None) -> str:
    text = str(operation or "").strip().lower()
    if text in {"wipe", "erase-userdata", "erase_userdata"}:
        return "erase-userdata"
    return text


@dataclass(frozen=True, slots=True)
class KnownCapabilityBlocker:
    """A hardware/firmware capability mismatch with a cited source."""

    code: str
    model: str
    firmware: str
    operation: str
    citation: str
    summary: str
    remedy_code: str

    def to_dict(self) -> dict[str, Any]:
        remedy = remedy_by_code(self.remedy_code)
        return {
            "code": self.code,
            "model": self.model,
            "firmware": self.firmware,
            "operation": self.operation,
            "citation": self.citation,
            "summary": self.summary,
            "remedy": remedy.to_dict() if remedy is not None else None,
        }


# Built-in cited findings. Match is exact on model and firmware so a newer
# firmware that might support the command is not blocked without evidence.
KNOWN_BLOCKERS: tuple[KnownCapabilityBlocker, ...] = (
    KnownCapabilityBlocker(
        code="ERASE_USERDATA_UNSUPPORTED",
        model="A065F",
        firmware="A065FXXS7BYJ1",
        operation="erase-userdata",
        citation="HF-0006",
        summary=(
            "The firmware rejects the Download-Mode erase-userdata command (0x64/0x07) "
            "with a NACK. The erase did not run."
        ),
        remedy_code="ERASE_USERDATA_UNSUPPORTED",
    ),
)


def known_capability_blocker(
    model: str | None,
    pda_version: str | None,
    operation: str | None,
) -> dict[str, Any] | None:
    """Return a built-in cited blocker for this model, firmware, and operation."""
    normalized_model = _normalize_model(model)
    normalized_firmware = str(pda_version or "").strip().upper()
    normalized_operation = _normalize_operation(operation)
    if not normalized_model or not normalized_firmware or not normalized_operation:
        return None
    for item in KNOWN_BLOCKERS:
        if (
            item.model == normalized_model
            and item.firmware == normalized_firmware
            and item.operation == normalized_operation
        ):
            return item.to_dict()
    return None


class CapabilityMemory:
    """Persistent local observations of real hardware capability blockers."""

    def __init__(self, state_dir: Path | None = None, *, max_entries: int = 200) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self.path = (
            self.state_dir / "samsung" / "capabilities.json" if self.state_dir is not None else None
        )
        self.max_entries = max(1, int(max_entries))

    def load(self) -> list[dict[str, Any]]:
        if self.path is None or not self.path.exists():
            return []
        try:
            raw: object = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        if isinstance(raw, Mapping) and isinstance(raw.get("observations"), list):
            items = raw["observations"]
        elif isinstance(raw, list):
            items = raw
        else:
            return []
        return [dict(item) for item in items if isinstance(item, Mapping)][: self.max_entries]

    def record(
        self,
        *,
        model: str | None,
        pda_version: str | None,
        operation: str | None,
        code: str,
        citation: str,
    ) -> dict[str, Any]:
        entry = {
            "code": code,
            "model": _normalize_model(model),
            "firmware": str(pda_version or "").strip().upper(),
            "operation": _normalize_operation(operation),
            "citation": citation,
            "observed_at": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        if self.path is None:
            return entry
        observations = self.load()
        key = (entry["code"], entry["model"], entry["firmware"], entry["operation"])
        observations = [
            item
            for item in observations
            if (
                str(item.get("code") or ""),
                str(item.get("model") or ""),
                str(item.get("firmware") or ""),
                str(item.get("operation") or ""),
            )
            != key
        ]
        observations.append(entry)
        observations = observations[-self.max_entries :]
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_name(self.path.name + ".tmp")
            temporary.write_text(
                json.dumps({"observations": observations}, sort_keys=True, indent=2),
                encoding="utf-8",
            )
            temporary.replace(self.path)
        except OSError:
            return entry
        return entry

    def blocker_for(
        self,
        *,
        model: str | None,
        pda_version: str | None,
        operation: str | None,
    ) -> dict[str, Any] | None:
        """Check built-in findings, then local observations for a blocker."""
        built_in = known_capability_blocker(model, pda_version, operation)
        if built_in is not None:
            return built_in
        normalized_model = _normalize_model(model)
        normalized_firmware = str(pda_version or "").strip().upper()
        normalized_operation = _normalize_operation(operation)
        if not normalized_model or not normalized_firmware or not normalized_operation:
            return None
        for item in reversed(self.load()):
            if (
                str(item.get("model") or "").upper() == normalized_model
                and str(item.get("firmware") or "").upper() == normalized_firmware
                and str(item.get("operation") or "").lower() == normalized_operation
            ):
                code = str(item.get("code") or "UNKNOWN_FAILURE")
                cite = str(item.get("citation") or "UNKNOWN")
                remedy: Remedy | None = remedy_by_code(code)
                return {
                    "code": code,
                    "model": normalized_model,
                    "firmware": normalized_firmware,
                    "operation": normalized_operation,
                    "citation": cite,
                    "summary": (
                        remedy.summary if remedy is not None else "Observed capability blocker."
                    ),
                    "remedy": remedy.to_dict() if remedy is not None else None,
                }
        return None
