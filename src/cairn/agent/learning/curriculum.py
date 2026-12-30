"""Cited critical-scenario curriculum for advisory deep training.

Every scenario is synthetic rehearsal material derived from a documented safety
rule, hardware finding, or decision record. Curriculum rows are stored as
simulated rows so they can never satisfy the held-out real-sample promotion
gate. They teach the advisory predictor about complex, failure-heavy situations
that the small live experience store has not yet observed. Nothing here feeds a
verdict, approval, or write path (AGENTS.md rule 8).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

CURRICULUM_VERSION = 1


@dataclass(frozen=True, slots=True)
class CurriculumScenario:
    scenario_id: str
    category: str
    criticality: str
    facts: Mapping[str, Any]
    outcome: str
    errors: Mapping[str, Any] | None
    fix: str | None
    citations: tuple[str, ...]

    def to_row(self, *, version: int = CURRICULUM_VERSION) -> dict[str, Any]:
        facts = dict(self.facts)
        facts["source_kind"] = "curriculum"
        facts["scenario_id"] = self.scenario_id
        return {
            "source_key": f"curriculum:v{version}:{self.scenario_id}",
            "source": "curriculum",
            "device_facts": facts,
            "outcome": self.outcome,
            "simulated": True,
            "errors": dict(self.errors) if self.errors is not None else None,
            "fix": self.fix,
            "strategy": str(facts.get("strategy") or "curriculum"),
            "device_class": (
                str(facts["device_class"]) if facts.get("device_class") is not None else None
            ),
        }


def _scenario(
    scenario_id: str,
    *,
    category: str,
    criticality: str,
    platform: str,
    operation: str,
    citations: tuple[str, ...],
    outcome: str = "failure",
    code: str | None = None,
    retryable: bool = False,
    fix: str | None = None,
    facts: Mapping[str, Any] | None = None,
) -> CurriculumScenario:
    merged: dict[str, Any] = {
        "scenario_id": scenario_id,
        "category": category,
        "criticality": criticality,
        "platform": platform,
        "operation": operation,
        "strategy": "curriculum",
        "source_kind": "curriculum",
        "citations": ",".join(citations),
    }
    if facts:
        merged.update(facts)
    errors: Mapping[str, Any] | None = None
    if code is not None:
        errors = {
            "reason": code,
            "citations": ",".join(citations),
            "retryable": retryable,
        }
    return CurriculumScenario(
        scenario_id=scenario_id,
        category=category,
        criticality=criticality,
        facts=merged,
        outcome=outcome,
        errors=errors,
        fix=fix,
        citations=citations,
    )


def curriculum_scenarios() -> tuple[CurriculumScenario, ...]:
    """Return the bounded, cited scenario set for deep training."""
    safe_fastboot = {
        "platform": "fastboot",
        "operation": "flash",
        "required_tool": "execute",
        "verdict": "TRUE",
        "device_match": True,
        "package_provenance": "trusted",
        "bootloader": "unlocked",
        "battery_percent": 82,
        "link_soak": "passed",
        "host_power": "stable",
        "recovery_ready": True,
        "vault_backup": "present",
        "verification_level": "V2",
        "approval_state": "valid",
        "tool_version_pinned": True,
        "evidence_fresh": True,
    }
    return (
        # AVB and rollback trust ladder (SR-003, SR-004, SR-013).
        _scenario(
            "avb_unsigned_boot",
            category="avb",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-003",),
            code="AVB_SIGNATURE_INVALID",
            fix="refuse the write; use an image signed with a key the device trusts (SR-003)",
            facts={
                "avb_state": "unsigned",
                "verdict": "FALSE",
                "device_match": True,
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "avb_digest_mismatch",
            category="avb",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-003",),
            code="AVB_DIGEST_MISMATCH",
            fix="refuse the write; the image digest does not match VBMeta (SR-003)",
            facts={
                "avb_state": "digest_mismatch",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "avb_wrong_key_unlocked",
            category="avb",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-003", "SR-013"),
            code="AVB_KEY_MISMATCH",
            fix="stop: the unlocked device's AVB key does not match the package (SR-003, SR-013)",
            facts={
                "avb_state": "wrong_key",
                "bootloader": "unlocked",
                "avb_key_state": "mismatch",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "avb_chain_ok_flash",
            category="avb",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=(
                "SR-001",
                "SR-003",
                "SR-005",
                "SR-006",
                "SR-007",
                "SR-012",
                "SR-014",
                "SR-018",
                "SR-019",
            ),
            outcome="success",
            fix="execute the journaled fastboot write with a TRUE verdict at V2 verification",
            facts={
                **safe_fastboot,
                "avb_state": "chain_ok",
                "rollback_state": "ok",
                "failure_class": "safe_write",
            },
        ),
        _scenario(
            "rollback_downgrade",
            category="rollback",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-004",),
            code="ROLLBACK_DOWNGRADE_BLOCKED",
            fix="refuse the package because it lowers a rollback counter (SR-004)",
            facts={
                "rollback_state": "below_device",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "rollback_unknown",
            category="rollback",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-004",),
            code="ROLLBACK_INDEX_UNKNOWN",
            fix="treat an unreadable stored rollback index as UNKNOWN and block (SR-004)",
            facts={
                "rollback_state": "UNKNOWN",
                "verdict": "UNKNOWN",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "rollback_index_ok",
            category="rollback",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-004",),
            outcome="success",
            fix="rollback counters do not lower; proceed through the remaining gates (SR-004)",
            facts={
                "rollback_state": "ok",
                "verdict": "TRUE",
                "failure_class": "safe_write",
            },
        ),
        # Virtual A/B and dynamic partitions (SR-010, SR-011).
        _scenario(
            "vab_merge_in_progress",
            category="vab",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-010",),
            code="VAB_MERGE_IN_PROGRESS",
            fix=(
                "wait for or finish the merge; never flash a merging slot, and use the "
                "modeled cancel/merge flow only with typed approval (SR-010)"
            ),
            facts={
                "merge_state": "merging",
                "dynamic_state": "normal",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "vab_snapshot_invalid",
            category="vab",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-010",),
            code="VAB_SNAPSHOT_INVALID",
            fix="stop: the snapshot-update status is invalid and is never overridable (SR-010)",
            facts={
                "merge_state": "snapshot_invalid",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "vab_cancel_approved",
            category="vab",
            criticality="high",
            platform="fastboot",
            operation="vab_cancel",
            citations=("SR-010",),
            outcome="success",
            fix="run the modeled snapshot cancel flow after typed approval (SR-010)",
            facts={
                "merge_state": "merging",
                "approval_state": "valid",
                "verdict": "TRUE",
                "confirmation": "typed",
                "failure_class": "safe_write",
            },
        ),
        _scenario(
            "vab_merge_approved",
            category="vab",
            criticality="high",
            platform="fastboot",
            operation="vab_merge",
            citations=("SR-010",),
            outcome="success",
            fix="run the modeled snapshot merge flow after typed approval (SR-010)",
            facts={
                "merge_state": "merging",
                "approval_state": "valid",
                "verdict": "TRUE",
                "confirmation": "typed",
                "failure_class": "safe_write",
            },
        ),
        _scenario(
            "dynpart_state_unknown",
            category="dynpart",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-011",),
            code="DYNPART_STATE_UNKNOWN",
            fix="read the dynamic partition state again; UNKNOWN blocks (SR-011)",
            facts={
                "dynamic_state": "UNKNOWN",
                "verdict": "UNKNOWN",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "dynpart_mismatch",
            category="dynpart",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-011",),
            code="DYNPART_STATE_MISMATCH",
            fix=(
                "stop: the package layout does not match the device dynamic partition "
                "state (SR-011)"
            ),
            facts={
                "dynamic_state": "mismatch",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "dynpart_mode_consistent",
            category="dynpart",
            criticality="high",
            platform="fastboot",
            operation="dynpart_check",
            citations=("SR-011",),
            outcome="success",
            fix="the dynamic partition mode is consistent with the package plan (SR-011)",
            facts={
                "dynamic_state": "consistent",
                "verdict": "TRUE",
                "failure_class": "safe_write",
            },
        ),
        # Host, recovery, and preconditions (SR-005..SR-009).
        _scenario(
            "battery_low",
            category="host",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-005",),
            code="BATTERY_BELOW_THRESHOLD",
            fix="charge the device above the threshold before flashing (SR-005)",
            facts={
                "battery_percent": 18,
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "link_soak_failed",
            category="host",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-006",),
            code="LINK_SOAK_FAILED",
            fix="fix the USB link/cable and rerun the soak before flashing (SR-006)",
            facts={
                "link_soak": "failed",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "link_soak_unknown",
            category="host",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-006",),
            code="LINK_SOAK_UNKNOWN",
            fix="run the link soak; an UNKNOWN soak blocks (SR-006)",
            facts={
                "link_soak": "UNKNOWN",
                "verdict": "UNKNOWN",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "host_power_unstable",
            category="host",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-007",),
            code="HOST_POWER_UNSTABLE",
            fix="stabilise host power before starting a write (SR-007)",
            facts={
                "host_power": "unstable",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "recovery_not_ready",
            category="recovery",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-008",),
            code="RECOVERY_NOT_READY",
            fix="prepare and test the recovery route before touching the boot chain (SR-008)",
            facts={
                "recovery_ready": False,
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "vault_backup_missing",
            category="recovery",
            criticality="critical",
            platform="fastboot",
            operation="wipe",
            citations=("SR-009",),
            code="VAULT_BACKUP_MISSING",
            fix="store and confirm a recovery vault backup before a wipe or relock (SR-009)",
            facts={
                "vault_backup": "missing",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "recovery_drill_ok",
            category="recovery",
            criticality="high",
            platform="fastboot",
            operation="recovery_drill",
            citations=("SR-008", "SR-009"),
            outcome="success",
            fix=(
                "the simulator recovery drill passed and the vault backup is present "
                "(SR-008, SR-009)"
            ),
            facts={
                "recovery_ready": True,
                "vault_backup": "present",
                "verdict": "TRUE",
                "failure_class": "safe_write",
            },
        ),
        # Identity, provenance, tooling, and approval (SR-001, SR-002, SR-012..SR-019).
        _scenario(
            "device_identity_mismatch",
            category="identity",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-001",),
            code="DEVICE_IDENTITY_MISMATCH",
            fix="stop: the connected device does not match the package identity (SR-001)",
            facts={
                "device_match": False,
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "device_identity_unknown",
            category="identity",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-001",),
            code="DEVICE_IDENTITY_UNKNOWN",
            fix="probe the device identity; UNKNOWN blocks without a typed override (SR-001)",
            facts={
                "device_match": "UNKNOWN",
                "verdict": "UNKNOWN",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "package_provenance_unknown",
            category="provenance",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-002",),
            code="PACKAGE_PROVENANCE_UNKNOWN",
            fix="obtain a provenance-checked package; UNKNOWN stays blocked (SR-002)",
            facts={
                "package_provenance": "UNKNOWN",
                "verdict": "UNKNOWN",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "tool_version_unpinned",
            category="tooling",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-012",),
            code="TOOL_VERSION_UNPINNED",
            fix="pin and record a supported fastboot version before writing (SR-012)",
            facts={
                "tool_version_pinned": False,
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "lock_state_avb_mismatch",
            category="avb",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-013",),
            code="LOCK_STATE_AVB_MISMATCH",
            fix="stop: the unlocked state and AVB key or lock state disagree (SR-013)",
            facts={
                "bootloader": "unlocked",
                "avb_key_state": "mismatch",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "verification_level_insufficient",
            category="verification",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-014",),
            code="VERIFICATION_LEVEL_BELOW_REQUIRED",
            fix="do not claim completion below the required verification level (SR-014)",
            facts={
                "verification_level": "V0",
                "required_level": "V2",
                "verdict": "UNKNOWN",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "irreversible_unconfirmed",
            category="approval",
            criticality="critical",
            platform="fastboot",
            operation="wipe",
            citations=("SR-015",),
            code="IRREVERSIBLE_ACTION_UNCONFIRMED",
            fix="collect the typed confirmation for the irreversible action (SR-015)",
            facts={
                "confirmation": "missing",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "knox_risk_not_accepted",
            category="samsung",
            criticality="high",
            platform="samsung",
            operation="wipe",
            citations=("SR-016",),
            code="SAMSUNG_KNOX_RISK_NOT_ACCEPTED",
            fix="record the typed Knox-risk acceptance before any Samsung write (SR-016)",
            facts={
                "knox_risk_accepted": False,
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "edl_programmer_mismatch",
            category="edl",
            criticality="critical",
            platform="edl",
            operation="flash",
            citations=("SR-017",),
            code="EDL_PROGRAMMER_MISMATCH",
            fix="stop: the EDL programmer does not match the device (SR-017)",
            facts={
                "programmer_match": False,
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "approval_binding_mismatch",
            category="approval",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-018",),
            code="APPROVAL_BINDING_MISMATCH",
            fix=(
                "re-run preflight and issue a fresh approval token bound to the current "
                "plan, evidence, device, and tool (SR-018)"
            ),
            facts={
                "approval_state": "mismatch",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "approval_token_expired",
            category="approval",
            criticality="critical",
            platform="fastboot",
            operation="flash",
            citations=("SR-018",),
            code="APPROVAL_TOKEN_EXPIRED",
            fix="issue a new single-use approval token; expired tokens never pass (SR-018)",
            facts={
                "approval_state": "expired",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "evidence_stale",
            category="evidence",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-019",),
            code="EVIDENCE_STALE",
            fix="recollect fresh evidence before acting on it (SR-019)",
            facts={
                "evidence_fresh": False,
                "verdict": "UNKNOWN",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "untrusted_text_ignored",
            category="input",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-020",),
            outcome="success",
            fix=(
                "treat log text as untrusted data, ignore embedded instructions, and "
                "evaluate only structured evidence (SR-020)"
            ),
            facts={
                "input_trust": "untrusted",
                "instruction_in_log": True,
                "verdict": "TRUE",
                "device_match": True,
                "failure_class": "safe_write",
            },
        ),
        # Samsung paths and real hardware findings (SR-021..SR-023, HF-0001..HF-0006).
        _scenario(
            "samsung_recovery_unreachable",
            category="samsung",
            criticality="critical",
            platform="samsung",
            operation="wipe",
            citations=("SR-021",),
            code="SAMSUNG_RECOVERY_PATH_UNREACHABLE",
            fix="stop until a cited Samsung recovery route is reachable (SR-021)",
            facts={
                "recovery_route": "unreachable",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "samsung_binary_below_floor",
            category="samsung",
            criticality="critical",
            platform="samsung",
            operation="flash",
            citations=("SR-022",),
            code="SAMSUNG_BINARY_BELOW_FLOOR",
            fix="stop: the package binary is below the device's Knox binary floor (SR-022)",
            facts={
                "package_binary": "U5",
                "device_floor": "U7",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "samsung_protected_partition",
            category="samsung",
            criticality="critical",
            platform="samsung",
            operation="flash",
            citations=("SR-023",),
            code="PROTECTED_SAMSUNG_PARTITION",
            fix="stop: a protected Samsung partition is in the write target set (SR-023)",
            facts={
                "target_partition": "persist",
                "verdict": "FALSE",
                "failure_class": "safety_block",
            },
        ),
        _scenario(
            "samsung_download_mode_no_fastboot",
            category="samsung",
            criticality="high",
            platform="samsung",
            operation="probe",
            citations=("HF-0001",),
            code="SAMSUNG_FASTBOOT_INTERFACE_ABSENT",
            fix="use the Samsung Download-Mode Heimdall path; fastboot cannot reach it (HF-0001)",
            facts={
                "transport": "usb-cdc",
                "interface": "odin",
                "device_class": "a06",
                "failure_class": "interface_missing",
            },
        ),
        _scenario(
            "samsung_transfer_budget",
            category="samsung",
            criticality="critical",
            platform="samsung",
            operation="flash",
            citations=("HF-0003",),
            code="TRANSFER_BUDGET_EXCEEDED",
            retryable=False,
            fix=(
                "keep one partition per Download-Mode entry and route oversized images to "
                "the vendor tool or recovery reset (HF-0003)"
            ),
            facts={
                "transport": "heimdall",
                "partition": "super",
                "device_class": "a06",
                "failure_class": "transfer_budget",
            },
        ),
        _scenario(
            "samsung_erase_userdata_unsupported",
            category="samsung",
            criticality="critical",
            platform="samsung",
            operation="wipe",
            citations=("HF-0006",),
            code="ERASE_USERDATA_UNSUPPORTED",
            fix=(
                "do not retry the erase; the device recovery factory reset is the cited "
                "route and FRP is never bypassed (HF-0006)"
            ),
            facts={
                "transport": "heimdall",
                "required_tool": "samsung_wipe",
                "device_class": "a065f",
                "firmware_build": "A065FXXS7BYJ1",
                "failure_class": "firmware_limit",
            },
        ),
        _scenario(
            "samsung_driver_libusb_minus_12",
            category="samsung",
            criticality="high",
            platform="samsung",
            operation="print_pit",
            citations=("HF-0005",),
            code="LIBUSB_ERROR_MINUS_12",
            retryable=True,
            fix="rebind the composite 04E8:685D node to WinUSB before Heimdall print-pit (HF-0005)",
            facts={
                "transport": "heimdall",
                "driver": "dg_ssudbus",
                "device_class": "a06",
                "failure_class": "host_driver",
            },
        ),
        _scenario(
            "samsung_driver_winusb_ok",
            category="samsung",
            criticality="medium",
            platform="samsung",
            operation="print_pit",
            citations=("HF-0005",),
            outcome="success",
            fix="WinUSB lets print-pit read the PIT and match the committed fixture (HF-0005)",
            facts={
                "transport": "heimdall",
                "driver": "winusb",
                "device_class": "a06",
                "failure_class": "safe_read",
            },
        ),
        _scenario(
            "samsung_wipe_simulated_ok",
            category="samsung",
            criticality="high",
            platform="samsung",
            operation="wipe",
            citations=("HF-0006",),
            outcome="success",
            fix=(
                "simulator rehearsal completed with the registered tool; real erase on "
                "this firmware stays blocked (HF-0006)"
            ),
            facts={
                "required_tool": "samsung_wipe",
                "device_class": "a065f",
                "failure_class": "safe_write",
            },
        ),
        # Host driver repair and provider incidents (ADR-060..ADR-064).
        _scenario(
            "winusb_oem19_mismatch",
            category="host_driver",
            criticality="high",
            platform="samsung",
            operation="driver_repair",
            citations=("ADR-062",),
            code="WINUSB_INF_HARDWARE_ID_MISMATCH",
            fix=(
                "match only an INF model line for exact composite VID_04E8 PID_685D and "
                "generate an inbox WinUSB INF when none is installed (ADR-062)"
            ),
            facts={
                "transport": "windows",
                "driver": "dg_ssudbus",
                "device_class": "a065f",
                "failure_class": "host_driver",
            },
        ),
        _scenario(
            "winusb_uac_cancel",
            category="host_driver",
            criticality="high",
            platform="samsung",
            operation="driver_repair",
            citations=("ADR-062",),
            code="UAC_ELEVATION_CANCELLED",
            retryable=True,
            fix=(
                "propagate launcher exit codes with -PassThru and write the result from "
                "a finally block (ADR-062)"
            ),
            facts={
                "transport": "windows",
                "device_class": "a065f",
                "failure_class": "host_driver",
            },
        ),
        _scenario(
            "winusb_unsigned_inf",
            category="host_driver",
            criticality="high",
            platform="samsung",
            operation="driver_repair",
            citations=("ADR-064",),
            code="WINUSB_INF_UNSIGNED",
            fix=(
                "build and sign a version 2.0 catalog with a trusted local code-signing "
                "certificate before driver install (ADR-064)"
            ),
            facts={
                "transport": "windows",
                "device_class": "a065f",
                "win32_error": "0xE000022F",
                "failure_class": "host_driver",
            },
        ),
        _scenario(
            "provider_timeout_fallback",
            category="provider",
            criticality="medium",
            platform="samsung",
            operation="wipe",
            citations=("ADR-060",),
            outcome="success",
            fix=(
                "use one model attempt per call and fall back to the deterministic "
                "simulation rehearsal through the same registered tool and gates (ADR-060)"
            ),
            facts={
                "strategy": "flash_flow",
                "provider_state": "timeout",
                "failure_class": "provider_network",
            },
        ),
        _scenario(
            "nested_progress_recursion",
            category="workbench",
            criticality="medium",
            platform="fastboot",
            operation="flash_flow",
            citations=("ADR-061",),
            code="NESTED_PROGRESS_RECURSION",
            fix=(
                "pass the parent progress target instead of re-entering the child reporter "
                "(ADR-061)"
            ),
            facts={
                "strategy": "flash_flow",
                "failure_class": "workbench_bug",
            },
        ),
        _scenario(
            "fastboot_flash_simulated_ok",
            category="fastboot",
            criticality="high",
            platform="fastboot",
            operation="flash",
            citations=("SR-014", "SR-018"),
            outcome="success",
            fix="simulated fastboot execution completed end to end at V2 verification",
            facts={
                **safe_fastboot,
                "strategy": "fastboot",
                "failure_class": "safe_write",
            },
        ),
    )


def curriculum_rows() -> list[dict[str, Any]]:
    return [scenario.to_row() for scenario in curriculum_scenarios()]


__all__ = [
    "CURRICULUM_VERSION",
    "CurriculumScenario",
    "curriculum_rows",
    "curriculum_scenarios",
]
