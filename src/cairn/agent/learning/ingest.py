"""Cited real-incident, real-journal, and curriculum ingestion for learning.

Real rows come only from documented hardware findings, documented host
incidents, and real (non-simulated) journals already on the operator's machine.
Simulated and curriculum rows stay marked ``simulated=True`` so they can never
satisfy the held-out real-sample promotion gate. Ingestion is idempotent through
a provenance key, whitelists journal fields, and scrubs identifiers through
``ExperienceStore`` before anything is persisted. Learning remains advisory
(AGENTS.md rule 8).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cairn.agent.learning.curriculum import curriculum_rows
from cairn.agent.learning.experience import ExperienceStore


@dataclass(frozen=True, slots=True)
class ExperienceSeed:
    source_key: str
    source: str
    facts: Mapping[str, Any]
    outcome: str
    simulated: bool
    errors: Mapping[str, Any] | None = None
    fix: str | None = None
    strategy: str | None = None
    device_class: str | None = None
    created_at: float | None = None

    def to_add_kwargs(self) -> dict[str, Any]:
        return {
            "source_key": self.source_key,
            "source": self.source,
            "device_facts": dict(self.facts),
            "outcome": self.outcome,
            "simulated": self.simulated,
            "errors": dict(self.errors) if self.errors is not None else None,
            "fix": self.fix,
            "strategy": self.strategy,
            "device_class": self.device_class,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class IngestReport:
    hardware_findings_added: int = 0
    incidents_added: int = 0
    journals_added: int = 0
    curriculum_added: int = 0
    skipped_existing: int = 0

    @property
    def total_added(self) -> int:
        return (
            self.hardware_findings_added
            + self.incidents_added
            + self.journals_added
            + self.curriculum_added
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "hardware_findings_added": self.hardware_findings_added,
            "incidents_added": self.incidents_added,
            "journals_added": self.journals_added,
            "curriculum_added": self.curriculum_added,
            "skipped_existing": self.skipped_existing,
            "total_added": self.total_added,
        }


def _utc(year: int, month: int, day: int, *, hour: int = 0, minute: int = 0) -> float:
    return datetime(year, month, day, hour, minute, tzinfo=UTC).timestamp()


def _seed(
    source_key: str,
    *,
    source: str,
    created_at: float,
    citations: tuple[str, ...],
    outcome: str,
    facts: Mapping[str, Any],
    code: str | None = None,
    error_detail: str | None = None,
    retryable: bool = False,
    fix: str | None = None,
    simulated: bool = False,
) -> ExperienceSeed:
    merged = dict(facts)
    merged["citations"] = ",".join(citations)
    merged["source_kind"] = source
    errors: dict[str, Any] | None = None
    if code is not None:
        errors = {
            "reason": code,
            "citations": ",".join(citations),
            "retryable": retryable,
        }
        if error_detail:
            errors["error"] = error_detail[:240]
    strategy = str(
        merged.get("strategy") or ("samsung" if merged.get("platform") == "samsung" else "fastboot")
    )
    device_class = str(merged["device_class"]) if merged.get("device_class") is not None else None
    return ExperienceSeed(
        source_key=source_key,
        source=source,
        facts=merged,
        outcome=outcome,
        simulated=simulated,
        errors=errors,
        fix=fix,
        strategy=strategy,
        device_class=device_class,
        created_at=created_at,
    )


def real_seed_rows() -> tuple[ExperienceSeed, ...]:
    """Return cited real-device findings and documented real host incidents."""
    return (
        _seed(
            "hf:HF-0001:no-fastboot",
            source="hardware_finding",
            created_at=_utc(2026, 11, 28),
            citations=("HF-0001",),
            outcome="failure",
            code="SAMSUNG_FASTBOOT_INTERFACE_ABSENT",
            error_detail="Download Mode exposes only CDC/Modem serial; fastboot probe timed out",
            fix=(
                "use the Samsung Download-Mode Heimdall path; the fastboot probe cannot "
                "reach this device (HF-0001)"
            ),
            facts={
                "platform": "samsung",
                "operation": "probe",
                "device_class": "a06",
                "transport": "usb-cdc",
                "interface": "odin",
                "bootloader": "locked",
                "failure_class": "interface_missing",
                "max_verification_level": "V0",
                "writes_performed": False,
            },
        ),
        _seed(
            "hf:HF-0002:archive-digest-layout",
            source="hardware_finding",
            created_at=_utc(2026, 11, 28, hour=2),
            citations=("HF-0002",),
            outcome="failure",
            code="PACKAGE_PER_MEMBER_DIGEST_MISSING",
            error_detail=(
                "inspector assumed per-member digests; real tar.md5 has a whole-archive line"
            ),
            fix=(
                "verify the appended whole-archive md5sum line and refuse an archive with no "
                "digest unless the publisher whole-file MD5 is supplied (HF-0002)"
            ),
            facts={
                "platform": "samsung",
                "operation": "inspect_package",
                "device_class": "a06",
                "format": "tar.md5",
                "publisher": "official-samsung-archive",
                "failure_class": "format_quirk",
                "writes_performed": False,
            },
        ),
        _seed(
            "hf:HF-0003:transfer-budget",
            source="hardware_finding",
            created_at=_utc(2026, 11, 30),
            citations=("HF-0003",),
            outcome="failure",
            code="TRANSFER_BUDGET_EXCEEDED",
            error_detail="sequence 4 USB-NAKed; session accepts about three sequences (~90 MiB)",
            retryable=False,
            fix=(
                "keep one partition per Download-Mode entry and route oversized images to the "
                "vendor tool or recovery factory reset; never retry the oversized transfer "
                "(HF-0003)"
            ),
            facts={
                "platform": "samsung",
                "operation": "flash",
                "device_class": "a06",
                "transport": "heimdall",
                "partition": "super",
                "failure_class": "transfer_budget",
                "max_verification_level": "V0",
            },
        ),
        _seed(
            "hf:HF-0003:partition-per-entry-success",
            source="hardware_finding",
            created_at=_utc(2026, 11, 30, hour=6),
            citations=("HF-0003",),
            outcome="success",
            fix=(
                "22 of 23 partitions flashed partition-per-entry across power-cycles and the "
                "device booted normally (HF-0003)"
            ),
            facts={
                "platform": "samsung",
                "operation": "flash",
                "device_class": "a06",
                "transport": "heimdall",
                "partition": "boot",
                "mode": "partition-per-entry",
                "failure_class": "safe_write",
                "max_verification_level": "V0",
            },
        ),
        _seed(
            "hf:HF-0004:a05-adb-only",
            source="hardware_finding",
            created_at=_utc(2026, 12, 22),
            citations=("HF-0004",),
            outcome="failure",
            code="SAMSUNG_FASTBOOT_INTERFACE_ABSENT",
            error_detail="A05 answers ADB getprop only; fastboot devices is empty",
            fix=(
                "use the Samsung Download Mode path once PIT evidence exists; ADB remains "
                "read-only for this device (HF-0004)"
            ),
            facts={
                "platform": "samsung",
                "operation": "probe",
                "device_class": "a05",
                "device_model": "SM-A055F",
                "transport": "adb",
                "bootloader": "locked",
                "slot_count": 1,
                "dynamic_partitions": True,
                "boot_state": "green",
                "failure_class": "interface_missing",
                "writes_performed": False,
            },
        ),
        _seed(
            "hf:HF-0005:driver-libusb-12",
            source="hardware_finding",
            created_at=_utc(2026, 12, 22, hour=2),
            citations=("HF-0005",),
            outcome="failure",
            code="LIBUSB_ERROR_MINUS_12",
            error_detail=(
                "detect succeeded under dg_ssudbus; print-pit failed with libusb error -12"
            ),
            retryable=True,
            fix=(
                "rebind the composite SAMSUNG USB node (04E8:685D) to WinUSB before Heimdall "
                "print-pit (HF-0005)"
            ),
            facts={
                "platform": "samsung",
                "operation": "print_pit",
                "device_class": "a06",
                "transport": "heimdall",
                "driver": "dg_ssudbus",
                "failure_class": "host_driver",
                "writes_performed": False,
            },
        ),
        _seed(
            "hf:HF-0005:winusb-pit-ok",
            source="hardware_finding",
            created_at=_utc(2026, 12, 22, hour=3),
            citations=("HF-0005",),
            outcome="success",
            fix=(
                "after the WinUSB swap, print-pit returned 57 partitions and the digest "
                "matched the committed fixture (HF-0005)"
            ),
            facts={
                "platform": "samsung",
                "operation": "print_pit",
                "device_class": "a06",
                "transport": "heimdall",
                "driver": "winusb",
                "partition_count": 57,
                "failure_class": "safe_read",
                "writes_performed": False,
            },
        ),
        _seed(
            "hf:HF-0006:wipe-refused",
            source="hardware_finding",
            created_at=_utc(2026, 12, 25),
            citations=("HF-0006",),
            outcome="failure",
            code="ERASE_USERDATA_UNSUPPORTED",
            error_detail="device replied NACK FF FF FF FF 00 00 00 00 to Odin command 0x64/0x07",
            retryable=False,
            fix=(
                "do not retry the erase; use the device recovery factory reset and never "
                "bypass FRP (HF-0006)"
            ),
            facts={
                "platform": "samsung",
                "operation": "wipe",
                "required_tool": "samsung_wipe",
                "device_class": "a065f",
                "device_model": "SM-A065F",
                "firmware_build": "A065FXXS7BYJ1",
                "transport": "heimdall",
                "failure_class": "firmware_limit",
                "writes_performed": False,
            },
        ),
        _seed(
            "hf:HF-0007:driver-repair-ok",
            source="hardware_finding",
            created_at=_utc(2026, 12, 30, hour=11),
            citations=("HF-0007",),
            outcome="success",
            fix=(
                "the elevated WinUSB repair completed with ok true and bound the composite "
                "Download-Mode node (HF-0007)"
            ),
            facts={
                "platform": "samsung",
                "operation": "driver_repair",
                "device_class": "a065f",
                "transport": "windows",
                "driver": "winusb",
                "failure_class": "host_driver",
                "writes_performed": False,
            },
        ),
        _seed(
            "hf:HF-0007:wipe-refused-after-repair",
            source="hardware_finding",
            created_at=_utc(2026, 12, 30, hour=12, minute=30),
            citations=("HF-0007", "HF-0006"),
            outcome="failure",
            code="ERASE_USERDATA_UNSUPPORTED",
            error_detail=(
                "gated real wipe exited 1 with ERASE_USERDATA_UNSUPPORTED after driver repair"
            ),
            retryable=False,
            fix=(
                "driver repair succeeded; stop the unsupported erase and use the cited "
                "recovery route; FRP is never bypassed (HF-0007)"
            ),
            facts={
                "platform": "samsung",
                "operation": "wipe",
                "required_tool": "samsung_wipe",
                "device_class": "a065f",
                "device_model": "SM-A065F",
                "firmware_build": "A065FXXS7BYJ1",
                "transport": "heimdall",
                "driver": "winusb",
                "failure_class": "firmware_limit",
                "writes_performed": False,
            },
        ),
        _seed(
            "adr:ADR-062:inf-hardware-id-mismatch",
            source="incident",
            created_at=_utc(2026, 12, 29, hour=8),
            citations=("ADR-062",),
            outcome="failure",
            code="WINUSB_INF_HARDWARE_ID_MISMATCH",
            error_detail=(
                "oem19.inf mapped only the &ADB child; UpdateDriverForPlugAndPlayDevicesW "
                "returned Win32 259"
            ),
            retryable=False,
            fix=(
                "accept only an INF model line for the exact composite hardware ID and "
                "generate an inbox WinUSB INF when none is installed (ADR-062)"
            ),
            facts={
                "platform": "samsung",
                "operation": "driver_repair",
                "device_class": "a065f",
                "transport": "windows",
                "driver": "dg_ssudbus",
                "win32_error": "259",
                "failure_class": "host_driver",
            },
        ),
        _seed(
            "adr:ADR-062:uac-launcher-exit",
            source="incident",
            created_at=_utc(2026, 12, 29, hour=9),
            citations=("ADR-062",),
            outcome="failure",
            code="UAC_ELEVATION_CANCELLED",
            error_detail=(
                "launcher returned no result when UAC was cancelled; result was written "
                "only on success"
            ),
            retryable=True,
            fix=(
                "propagate launcher exit codes with -PassThru and write the helper result from "
                "a finally block (ADR-062)"
            ),
            facts={
                "platform": "samsung",
                "operation": "driver_repair",
                "device_class": "a065f",
                "transport": "windows",
                "failure_class": "host_driver",
            },
        ),
        _seed(
            "adr:ADR-064:unsigned-inf-rejected",
            source="incident",
            created_at=_utc(2026, 12, 29, hour=10),
            citations=("ADR-064",),
            outcome="failure",
            code="WINUSB_INF_UNSIGNED",
            error_detail=(
                "Win32 -536870353 / 0xE000022F; package has no catalog and no digital signature"
            ),
            retryable=False,
            fix=(
                "package the generated INF with a version 2.0 catalog signed by a trusted "
                "local code-signing certificate before driver install (ADR-064)"
            ),
            facts={
                "platform": "samsung",
                "operation": "driver_repair",
                "device_class": "a065f",
                "transport": "windows",
                "win32_error": "0xE000022F",
                "failure_class": "host_driver",
            },
        ),
    )


def _is_real_transport(transport: str) -> bool:
    return transport.strip().lower() in {"heimdall-real", "fastboot-real"}


def _journal_timestamp(record: Mapping[str, Any]) -> float | None:
    at = record.get("at")
    if not isinstance(at, str) or not at.strip():
        return None
    try:
        parsed = datetime.fromisoformat(at.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.timestamp()


def _journal_verification_level(records: list[dict[str, Any]]) -> str:
    for record in reversed(records):
        payload = record.get("payload")
        if not isinstance(payload, Mapping):
            continue
        level = payload.get("verification_level")
        if isinstance(level, str) and level in {"V0", "V1", "V2", "V3"}:
            return level
    return "V0"


def _journal_failure_class(code: str) -> str:
    if code == "ERASE_USERDATA_UNSUPPORTED":
        return "firmware_limit"
    if code == "TRANSFER_BUDGET_EXCEEDED":
        return "transfer_budget"
    if code.startswith("PROVIDER_") or code == "PROVIDER_UNAVAILABLE":
        return "provider_network"
    if code.startswith("LIBUSB_") or code.startswith("WINUSB_"):
        return "host_driver"
    return "real_failure"


def parse_real_journal(path: Path) -> dict[str, Any] | None:
    """Convert one real (non-simulated) journal into scrubbed row kwargs.

    Only whitelisted session fields and the structured failure diagnosis are
    copied. Raw tool output, hashes, tokens, bindings, and paths are excluded.
    Simulated journals and malformed files yield ``None``.
    """
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    records: list[dict[str, Any]] = []
    for line in lines:
        text = line.strip()
        if not text:
            continue
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return None
        if isinstance(parsed, dict):
            records.append(parsed)
    session = next(
        (
            record
            for record in records
            if record.get("kind") == "session" and isinstance(record.get("payload"), Mapping)
        ),
        None,
    )
    if session is None:
        return None
    session_payload = session["payload"]
    if not isinstance(session_payload, Mapping):
        return None
    transport = str(session_payload.get("transport") or "").strip()
    if not _is_real_transport(transport):
        return None
    family = "samsung" if transport == "heimdall-real" else "fastboot"
    raw_operation = str(session_payload.get("operation") or "flash").strip()
    operation = "wipe" if raw_operation == "erase-userdata" else raw_operation
    model = str(session_payload.get("model") or "").strip().lower()
    facts: dict[str, Any] = {
        "platform": family,
        "strategy": family,
        "operation": operation,
        "transport": transport,
        "phase": "real",
        "source_kind": "real_journal",
        "writes_performed": False,
    }
    if model:
        facts["device_class"] = model
        facts["device_model"] = model.upper()
    if family == "samsung":
        facts["required_tool"] = "samsung_wipe" if operation == "wipe" else "samsung_execute"
    pda_version = session_payload.get("pda_version")
    if isinstance(pda_version, str) and pda_version.strip():
        facts["firmware_build"] = pda_version.strip()
    heimdall_version = session_payload.get("heimdall_version")
    if isinstance(heimdall_version, str) and heimdall_version.strip():
        facts["tool_version"] = heimdall_version.strip()
    facts["citations"] = "real-journal"

    failed_record = next(
        (record for record in reversed(records) if record.get("kind") == "step_failed"),
        None,
    )
    aborted_record = next(
        (record for record in reversed(records) if record.get("kind") == "aborted"),
        None,
    )
    completed_record = next(
        (record for record in reversed(records) if record.get("kind") == "completed"),
        None,
    )
    step_done = any(record.get("kind") == "step_done" for record in records)
    errors: dict[str, Any] | None = None
    fix: str | None = None
    outcome = "failure"
    if failed_record is not None:
        failed_payload = failed_record.get("payload")
        payload_map: Mapping[str, Any] = (
            failed_payload if isinstance(failed_payload, Mapping) else {}
        )
        diagnosis = payload_map.get("diagnosis")
        diagnosis_map: Mapping[str, Any] = diagnosis if isinstance(diagnosis, Mapping) else {}
        code = str(
            diagnosis_map.get("code") or payload_map.get("error") or "REAL_JOURNAL_STEP_FAILED"
        )[:80]
        summary = str(diagnosis_map.get("summary") or code)[:240]
        raw_citations = diagnosis_map.get("citations")
        citations = ""
        if isinstance(raw_citations, list):
            citations = ",".join(str(item) for item in raw_citations if isinstance(item, str))
        errors = {
            "reason": code,
            "error": summary,
            "citations": citations or "real-journal",
        }
        exit_code = payload_map.get("exit_code")
        if isinstance(exit_code, int):
            errors["exit_code"] = exit_code
        remediation = diagnosis_map.get("remediation")
        if isinstance(remediation, str) and remediation.strip():
            fix = remediation.strip()[:300]
        facts["failure_class"] = _journal_failure_class(code)
        facts["max_verification_level"] = _journal_verification_level(records)
    elif completed_record is not None or (step_done and aborted_record is None):
        outcome = "success"
        level = _journal_verification_level(records)
        facts["failure_class"] = "safe_write"
        facts["max_verification_level"] = level
        facts["writes_performed"] = operation in {"flash", "erase-userdata"}
        fix = f"real journaled {operation} completed; verification level {level}"
    elif aborted_record is not None:
        aborted_payload = aborted_record.get("payload")
        aborted_map: Mapping[str, Any] = (
            aborted_payload if isinstance(aborted_payload, Mapping) else {}
        )
        reason = str(aborted_map.get("reason") or "REAL_JOURNAL_ABORTED")[:200]
        code = "REAL_JOURNAL_ABORTED"
        errors = {"reason": code, "error": reason, "citations": "real-journal"}
        facts["failure_class"] = "real_failure"
        facts["max_verification_level"] = "V0"
    else:
        return None
    digest = hashlib.sha256(path.name.encode("utf-8")).hexdigest()[:24]
    return {
        "source_key": f"real_journal:{digest}",
        "source": "real_journal",
        "device_facts": facts,
        "outcome": outcome,
        "simulated": False,
        "errors": errors,
        "fix": fix,
        "strategy": family,
        "device_class": facts.get("device_class"),
        "created_at": _journal_timestamp(session),
    }


def ingest_real_journals(store: ExperienceStore, state_dir: Path) -> int:
    journal_dir = state_dir / "samsung-journals"
    if not journal_dir.is_dir():
        return 0
    added = 0
    for path in sorted(journal_dir.glob("*.jsonl")):
        kwargs = parse_real_journal(path)
        if kwargs is None:
            continue
        _, created = store.add_if_new(**kwargs)
        if created:
            added += 1
    return added


def ingest_all(
    store: ExperienceStore, *, state_dir: Path | None = None, include_curriculum: bool = True
) -> IngestReport:
    report = IngestReport()
    for seed in real_seed_rows():
        _, created = store.add_if_new(**seed.to_add_kwargs())
        if created:
            if seed.source == "hardware_finding":
                report.hardware_findings_added += 1
            else:
                report.incidents_added += 1
        else:
            report.skipped_existing += 1
    if state_dir is not None:
        report.journals_added = ingest_real_journals(store, state_dir)
    if include_curriculum:
        curriculum_base = _utc(2026, 1, 1)
        for index, row in enumerate(curriculum_rows()):
            _, created = store.add_if_new(
                **row,
                created_at=curriculum_base + float(index),
            )
            if created:
                report.curriculum_added += 1
            else:
                report.skipped_existing += 1
    return report


__all__ = [
    "ExperienceSeed",
    "IngestReport",
    "ingest_all",
    "ingest_real_journals",
    "parse_real_journal",
    "real_seed_rows",
]
