"""Source-cited plain-language explainer for every safety check.

Each entry restates one safety rule, hardware finding, or verification level in
ordinary language and cites the document that defines it. The knowledge base is
static data: it never evaluates a rule, never changes a verdict, and never
contacts a device. Wording follows AGENTS.md rule 1: no entry claims that a
write was "verified" without a level.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True, slots=True)
class ExplainEntry:
    """One source-cited explanation."""

    id: str
    kind: str
    title: str
    plain: str
    blocks: str
    next_action: str
    override: str
    sources: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "kind": self.kind,
            "title": self.title,
            "plain": self.plain,
            "blocks": self.blocks,
            "next_action": self.next_action,
            "override": self.override,
            "sources": list(self.sources),
        }


_SAFETY: Final = "docs/SAFETY_RULES.md"
_FINDINGS: Final = "docs/HARDWARE_FINDINGS.md"
_SPEC: Final = "docs/SPEC_V2.md"


def _rule(
    entry_id: str,
    title: str,
    plain: str,
    blocks: str,
    next_action: str,
    override: str,
) -> ExplainEntry:
    anchor = "sr-" + entry_id.split("-")[1]
    return ExplainEntry(
        id=entry_id,
        kind="rule",
        title=title,
        plain=plain,
        blocks=blocks,
        next_action=next_action,
        override=override,
        sources=(f"{_SAFETY}#{anchor}", _SPEC),
    )


def _finding(entry_id: str, title: str, plain: str, next_action: str) -> ExplainEntry:
    anchor = entry_id.lower()
    return ExplainEntry(
        id=entry_id,
        kind="finding",
        title=title,
        plain=plain,
        blocks="Not a gate. A finding records what a real device did; rules cite it.",
        next_action=next_action,
        override="not applicable to a finding",
        sources=(f"{_FINDINGS}#{anchor}",),
    )


RULES: Final[tuple[ExplainEntry, ...]] = (
    _rule(
        "SR-001",
        "Device identity matches package",
        "The package model, region, variant, and hardware ID must match the connected device.",
        "FALSE blocks and cannot be overridden. UNKNOWN blocks; a typed override "
        "is allowed only after the operator confirms the exact model and region "
        "from a second source.",
        "Read the model and region on the device and compare them with the package name.",
        "FALSE never. UNKNOWN only with a typed reason.",
    ),
    _rule(
        "SR-002",
        "Package provenance",
        "The package hashes must match a vendor-published hash or the signed "
        "catalog's known-good index.",
        "FALSE blocks and cannot be overridden. UNKNOWN is Assisted; a typed "
        "override adds a warning.",
        "Get the package from the vendor or add its published hash to the catalog index.",
        "FALSE never. UNKNOWN only with a typed reason.",
    ),
    _rule(
        "SR-003",
        "AVB chain and VBMeta digest",
        "The AVB signature chain and the VBMeta digest must pass the chain check, "
        "and the lock state is taken into account.",
        "FALSE blocks and cannot be overridden. UNKNOWN blocks with no override; "
        "the report says the image is unverified.",
        "Check the vbmeta and chained images against the trusted key and the lock state.",
        "Never.",
    ),
    _rule(
        "SR-004",
        "Rollback Oracle",
        "The package must not lower any AVB rollback counter on this device.",
        "FALSE (a definite downgrade) blocks and cannot be overridden. UNKNOWN "
        "(stored counter unreadable) is a hard stop; only a cited catalog bound "
        "can prove safety.",
        "Read the stored counters or use a device with a cited catalog bound.",
        "Never.",
    ),
    _rule(
        "SR-005",
        "Battery above threshold",
        "The battery voltage must be above the flashing threshold; state of "
        "charge alone is not enough.",
        "FALSE blocks and cannot be overridden. UNKNOWN blocks; the fix is a probe "
        "or a charged-device confirmation protocol.",
        "Charge the phone and re-probe battery-soc-ok or battery-voltage.",
        "Never.",
    ),
    _rule(
        "SR-006",
        "Link soak passed",
        "A short link test must finish inside the error and throughput limits.",
        "FALSE and UNKNOWN block with no override.",
        "Fix the cable or port and run the link soak again.",
        "Never.",
    ),
    _rule(
        "SR-007",
        "Host power stable",
        "Sleep and USB selective suspend must be off, and the host must have no "
        "VM passthrough or known interfering software.",
        "FALSE blocks; a typed override is allowed only for read-only jobs. "
        "UNKNOWN blocks; a typed override for a write needs an explicit acknowledgement.",
        "Run cairn doctor and fix the listed host power items.",
        "Read-only FALSE; write UNKNOWN with a typed reason.",
    ),
    _rule(
        "SR-008",
        "Recovery readiness",
        "For a boot-chain write without a safe A/B path, the recovery assets "
        "must match their hashes and a last-resort path must be stated.",
        "FALSE or UNKNOWN blocks with no override for a boot-chain write.",
        "Supply the recovery image and its sha256, and state the last-resort path.",
        "Never for a boot-chain write.",
    ),
    _rule(
        "SR-009",
        "Vault backup before wipe or relock",
        "Critical partitions must be backed up, encrypted, hashed, and bound to "
        "this device before a wipe or relock.",
        "FALSE or UNKNOWN blocks with no override.",
        "Create and check the device-bound vault before the wipe or relock.",
        "Never.",
    ),
    _rule(
        "SR-010",
        "Virtual A/B merge state",
        "For a normal flash the device must not be in a snapshot merge state "
        "(snapshotted, merging, or merge_pending).",
        "FALSE and UNKNOWN block with no override; Cairn never cancels a snapshot on its own.",
        "Finish or cancel the merge as an explicit approved flow, or use a device "
        "with snapshot-update-status none.",
        "Never.",
    ),
    _rule(
        "SR-011",
        "Dynamic partition state",
        "The dynamic partition metadata and the required mode (fastbootd or "
        "bootloader) must match the job.",
        "FALSE blocks; a typed override needs catalog proof. UNKNOWN blocks; a "
        "typed override is allowed.",
        "Read the dynamic-partition getvars and run the job in the mode it requires.",
        "FALSE only with catalog proof; UNKNOWN with a typed reason.",
    ),
    _rule(
        "SR-012",
        "Tool version pinned and supported",
        "Every external tool must be pinned, hash-checked, at or above the package "
        "minimum, and recorded in the journal.",
        "FALSE and UNKNOWN block with no override.",
        "Point Cairn at the pinned tool version and record its hash.",
        "Never.",
    ),
    _rule(
        "SR-013",
        "Lock state vs AVB key",
        "The lock state must be known; on a locked device the signing key must "
        "match the trusted key.",
        "FALSE (locked device, key mismatch) blocks with no override. UNKNOWN "
        "(lock state unknown) blocks; a typed override is allowed after an explicit "
        "lock-state check. An unlocked mismatch is a warning.",
        "Probe the lock state and supply the trusted key or catalog anchor.",
        "FALSE never; UNKNOWN only after an explicit lock-state check.",
    ),
    _rule(
        "SR-014",
        "Verification level meets requirement",
        "The achieved verification level (V0 to V3) must be at least the level the job requires.",
        "FALSE blocks. UNKNOWN blocks; a typed override is allowed only if the "
        "catalog lowers the job requirement.",
        "State the required level and choose a path whose evidence reaches it.",
        "UNKNOWN only if the catalog lowers the requirement.",
    ),
    _rule(
        "SR-015",
        "Irreversible action confirmed",
        "The operator must type the exact irreversible-action confirmation twice.",
        "FALSE blocks with no override. UNKNOWN blocks.",
        "Read the irreversible warning and type the exact sentence twice.",
        "Never.",
    ),
    _rule(
        "SR-016",
        "Samsung Knox risk accepted",
        "The operator must accept that an unauthorized binary can permanently "
        "trip the Knox warranty bit.",
        "FALSE or UNKNOWN blocks.",
        "Use an official binary or record the typed risk acceptance.",
        "Typed acceptance only.",
    ),
    _rule(
        "SR-017",
        "EDL/MediaTek programmer match",
        "A supplied programmer or Download Agent must match the device and the "
        "catalog entry by hash.",
        "FALSE is always vetoed with no override. UNKNOWN blocks.",
        "Use the programmer that matches the device and the catalog entry.",
        "Never.",
    ),
    _rule(
        "SR-018",
        "Approval binding valid",
        "The approval token must match the current plan, evidence snapshot, "
        "package hashes, device nonce, and tool versions.",
        "FALSE or UNKNOWN blocks with no override.",
        "Issue a new approval token after the inputs are final.",
        "Never.",
    ),
    _rule(
        "SR-019",
        "Evidence fresh and usable",
        "Each evidence item must be fresh at decision time and must not be "
        "invalidated by a reboot.",
        "FALSE blocks. UNKNOWN blocks; a typed override is allowed only after re-probing.",
        "Re-probe the device so the evidence is fresh.",
        "FALSE never; UNKNOWN only after re-probing.",
    ),
    _rule(
        "SR-020",
        "Untrusted input handled as data",
        "Device strings, logs, release notes, package metadata, web pages, and "
        "model output are treated as data. An agent may run Cairn operations only "
        "through the registered tool list and cannot change a plan, set a verdict, "
        "type an override or consent phrase, or enable real execution.",
        "FALSE blocks with no override. UNKNOWN blocks.",
        "Keep untrusted text in data fields and route any model action through the "
        "registered tools and the safety engine.",
        "Never.",
    ),
    _rule(
        "SR-021",
        "Samsung recovery path reachable",
        "A recovery path must be reachable, or the operator must accept "
        "service-center risk with the exact typed sentence.",
        "FALSE blocks. UNKNOWN blocks; a typed service-risk acceptance is allowed.",
        "Check that Download or Maintenance Mode is reachable, or type the exact wipe "
        "consent sentence.",
        "UNKNOWN only with typed service-risk acceptance.",
    ),
    _rule(
        "SR-022",
        "Package not below the Samsung Knox binary floor",
        "The package binary must be at or above the device's Knox binary floor as "
        "shown on the Download Mode screen.",
        "FALSE blocks and cannot be overridden. UNKNOWN blocks; a typed "
        "floor-unknown acknowledgement is allowed.",
        "Read the binary floor on the Download Mode screen and state it.",
        "FALSE never; UNKNOWN only with a typed acknowledgement.",
    ),
    _rule(
        "SR-023",
        "No protected Samsung partition is a write target",
        "No plan entry may target a protected partition such as efs, frp, nvdata, or efuse.",
        "FALSE blocks with no override; the transport also refuses these partitions.",
        "Exclude protected partitions; Cairn skips them and records the reason.",
        "Never.",
    ),
)

FINDINGS: Final[tuple[ExplainEntry, ...]] = (
    _finding(
        "HF-0001",
        "Samsung Download Mode has no fastboot or adb",
        "A Galaxy A06 in Download Mode shows only the Odin CDC serial interface. "
        "Fastboot tools and adb cannot see it.",
        "Use the cairn samsung commands for Download Mode; do not point the fastboot wizard at it.",
    ),
    _finding(
        "HF-0002",
        "Samsung .tar.md5 layout and Loke session limits",
        "Samsung .tar.md5 files are plain USTAR tars with a whole-archive MD5 line. "
        "This Loke accepts one protocol initialisation per Download-Mode entry, "
        "limits multi-file confirmations, and Heimdall's own size check overflows "
        "for multi-gigabyte images.",
        "Use the pinned Heimdall with --skip-size-check; Cairn performs the exact fit "
        "check itself and sends one partition per session.",
    ),
    _finding(
        "HF-0003",
        "Loke transfer budget",
        "This Loke confirms about one file and three 30 MiB sequences (~90 MiB) per "
        "Download-Mode entry. Later sequences are accepted at begin and then never "
        "accept data, so large images such as super and userdata cannot pass "
        "through Heimdall.",
        "Use cairn samsung budget: route userdata to the recovery factory reset and "
        "other oversized images to the vendor emergency-recovery tool.",
    ),
    _finding(
        "HF-0004",
        "Galaxy A05 ADB-mode observation",
        "A Galaxy A05 answers read-only adb getprop commands, has a locked "
        "bootloader and dynamic partitions, has no A/B slot, and exposes no "
        "fastboot interface.",
        "Use the Download Mode/Heimdall path when it is proven for this model; M9 "
        "still needs a second Download Mode model.",
    ),
    _finding(
        "HF-0005",
        "WinUSB driver swap for Heimdall",
        "A Download Mode A06 first binds Samsung's dg_ssudbus driver. Heimdall "
        "detect can succeed while print-pit fails with libusb error -12 until "
        "Zadig binds the device to WinUSB. Odin and Smart Switch cannot see the "
        "phone in Download Mode until the Samsung driver is restored.",
        "Bind 04E8:685D to WinUSB for Heimdall, or restore the Samsung driver before "
        "using a vendor tool.",
    ),
)

LEVELS: Final[tuple[ExplainEntry, ...]] = (
    ExplainEntry(
        id="V0",
        kind="level",
        title="Transport acknowledged",
        plain="The write tool returned OKAY for each step, but the partition "
        "contents were not read back.",
        blocks="No level blocks by itself; SR-014 blocks when the achieved level is "
        "below the job requirement.",
        next_action="Use V0 only when the job's required level allows it.",
        override="Not applicable to a level.",
        sources=(f"{_SPEC}", "src/cairn/core/verification.py"),
    ),
    ExplainEntry(
        id="V1",
        kind="level",
        title="Host hash plus device acknowledgement",
        plain="The host-side source hash matched the manifest and the device "
        "acknowledged the write.",
        blocks="No level blocks by itself; SR-014 blocks when the achieved level is "
        "below the job requirement.",
        next_action="Keep the manifest hash with the journal as the V1 evidence.",
        override="Not applicable to a level.",
        sources=(f"{_SPEC}", "src/cairn/core/verification.py"),
    ),
    ExplainEntry(
        id="V2",
        kind="level",
        title="Device read-back hash",
        plain="The hash of the partition read back from the device matched the source image.",
        blocks="No level blocks by itself; SR-014 blocks when the achieved level is "
        "below the job requirement.",
        next_action="Use a transport that supports read-back; fastboot generally "
        "cannot read arbitrary partitions.",
        override="Not applicable to a level.",
        sources=(f"{_SPEC}", "src/cairn/core/verification.py"),
    ),
    ExplainEntry(
        id="V3",
        kind="level",
        title="Post-boot identity confirmed",
        plain="The device booted and its identity after boot was confirmed against "
        "what the job expected.",
        blocks="No level blocks by itself; SR-014 blocks when the achieved level is "
        "below the job requirement.",
        next_action="Record the post-boot evidence with its observation time.",
        override="Not applicable to a level.",
        sources=(f"{_SPEC}", "src/cairn/core/verification.py"),
    ),
)

ENTRIES: Final[tuple[ExplainEntry, ...]] = RULES + FINDINGS + LEVELS
