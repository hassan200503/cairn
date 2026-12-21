"""Read-only wizard stage implementations.

Each stage is a pure-ish function over ``WizardRun``: it consumes the inputs that
earlier stages produced and returns one ``StageResult``. The runner owns ordering,
resume policy, and persistence. A stage never writes to a device.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from dataclasses import replace as dataclass_replace
from datetime import datetime
from pathlib import Path

from cairn import __version__
from cairn.adapters.fastboot import IDENTITY_VARS, STATE_VARS, ProbeResult
from cairn.adapters.prepare import (
    PreparedFastboot,
    PrepareError,
    prepare_fastboot,
    tool_binding_from_payload,
)
from cairn.approval import (
    MAX_TOKEN_BYTES,
    ApprovalError,
    ApprovalInputs,
    ToolBinding,
    new_nonce,
    verify_approval,
)
from cairn.catalog import CatalogError, DeviceEntry, parse_catalog
from cairn.core.evidence import Evidence, EvidenceSource
from cairn.core.tristate import Tri
from cairn.host.doctor import SOAK_ATTEMPTS_DEFAULT, HostDoctor
from cairn.package.archive import PackageError, PackageManifest, load_package, sha256_file
from cairn.package.fastboot_info import UpdateSuperCommand
from cairn.plan.planner import (
    Plan,
    PlanError,
    PlanFacts,
    PlanOptions,
    SlotPolicy,
    build_plan,
)
from cairn.provenance.avb import (
    AvbError,
    AvbSignature,
    VbmetaImage,
    load_vbmeta,
    verify_vbmeta_chain,
    verify_vbmeta_signature,
)
from cairn.provenance.hash_index import (
    HashIndex,
    HashIndexError,
    ProvenanceResult,
    load_hash_index,
    verify_manifest,
)
from cairn.recovery.assets import readiness_check, verify_assets
from cairn.recovery.vault import (
    Vault,
    VaultDevice,
    VaultDeviceMismatch,
    VaultError,
    load_vault,
    restore_check,
)
from cairn.rollback.device import DeviceRollbackRead, read_stored_rollback_indexes
from cairn.rollback.oracle import (
    RollbackError,
    RollbackReport,
    evaluate_avb_rollback,
)
from cairn.safety.engine import (
    CheckState,
    DeviceIdentity,
    PackageIdentity,
    SafetyContext,
    SafetyEngine,
    SafetyReport,
)
from cairn.tools.runner import ToolRunner
from cairn.vab.dynpart import (
    MODE_BOOTLOADER,
    MODE_FASTBOOTD,
    DynPartError,
    read_dynpart,
)
from cairn.vab.merge_state import read_merge_state
from cairn.wizard.session import (
    ApprovalBundle,
    DeviceRecord,
    StageOutcome,
    WizardError,
    WizardSession,
    new_session,
)


@dataclass(frozen=True, slots=True)
class WizardOptions:
    package: Path
    index: Path
    state: Path
    fastboot: Path | None = None
    serial: str | None = None
    simulate: Path | None = None
    device_fingerprint: str | None = None
    soak: int = SOAK_ATTEMPTS_DEFAULT
    vbmeta: Path | None = None
    chain: Mapping[str, Path] = field(default_factory=dict)
    key: Path | None = None
    catalog: Path | None = None
    catalog_key: Path | None = None
    catalog_signature: Path | None = None
    lock_state: str | None = None
    stored: Mapping[int, int] = field(default_factory=dict)
    slot_policy: SlotPolicy = SlotPolicy.CURRENT
    rollback_slot: str | None = None
    mode: str | None = None
    wipe: bool = False
    retrofit_force: bool = False
    tools: tuple[ToolBinding, ...] = ()
    approval: Path | None = None
    approval_key: Path | None = None
    resume: bool = False
    force: bool = False
    recovery_asset: Path | None = None
    recovery_sha256: str | None = None
    last_resort: str | None = None
    vault: Path | None = None
    vault_passphrase_file: Path | None = None


@dataclass(slots=True)
class WizardRun:
    options: WizardOptions
    prepared: PreparedFastboot | None = None
    prepare_error: str | None = None
    manifest: PackageManifest | None = None
    index: HashIndex | None = None
    index_sha256: str | None = None
    provenance: ProvenanceResult | None = None
    probe: ProbeResult | None = None
    device: DeviceRecord | None = None
    lock_evidence: Evidence[str] | None = None
    vbmeta: VbmetaImage | None = None
    chain: Mapping[str, VbmetaImage] = field(default_factory=dict)
    avb_check: CheckState | None = None
    lock_key_check: CheckState | None = None
    rollback_read: DeviceRollbackRead | None = None
    rollback_report: RollbackReport | None = None
    rollback_check: CheckState | None = None
    merge_state: CheckState | None = None
    dynpart_mode: CheckState | None = None
    recovery_readiness: CheckState | None = None
    vault_backup: CheckState | None = None
    plan: Plan | None = None
    pre_safety: SafetyReport | None = None
    bundle: ApprovalBundle | None = None
    tool_binding: ToolBinding | None = None
    safety_context: SafetyContext | None = None
    approval_check: CheckState | None = None
    post_safety: SafetyReport | None = None


@dataclass(frozen=True, slots=True)
class StageResult:
    stage: str
    outcome: StageOutcome
    detail: str
    input_fingerprint: str | None = None
    evidence_ids: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    payload: Mapping[str, object] | None = None


@dataclass(frozen=True, slots=True)
class ReloadedPlan:
    manifest: PackageManifest
    index: HashIndex
    provenance: ProvenanceResult
    plan: Plan


def stage_doctor(
    run: WizardRun,
    *,
    runner: ToolRunner,
    now: datetime,
) -> StageResult:
    prepared = _ensure_prepared(run, runner)
    simulated = prepared.simulated if prepared is not None else run.options.simulate is not None
    prefix = prepared.prefix if prepared is not None else None
    label = prepared.label if prepared is not None else (run.prepare_error or "not found")
    extra_env = prepared.extra_env if prepared is not None else None
    report = HostDoctor(runner).run(
        fastboot_prefix=prefix,
        fastboot_label=label,
        adb_path=None,
        serial=run.options.serial,
        soak_attempts=run.options.soak,
        simulated=simulated,
        fastboot_extra_env=extra_env,
    )
    payload = report.to_dict()
    if simulated:
        outcome = StageOutcome.SIMULATED
        detail = "simulated host and link checks; not device evidence"
    elif report.verdict is Tri.TRUE:
        outcome = StageOutcome.PASS
        detail = "required host checks passed"
    elif report.verdict is Tri.FALSE:
        outcome = StageOutcome.FAIL
        detail = "a required host check failed; do not continue on this host"
    else:
        outcome = StageOutcome.BLOCKED
        detail = "required host checks did not complete"
    warnings = () if run.prepare_error is None else (run.prepare_error,)
    return StageResult(
        stage="doctor",
        outcome=outcome,
        detail=detail,
        input_fingerprint=doctor_fingerprint(run.options),
        warnings=warnings,
        payload=payload,
    )


def stage_inspect(run: WizardRun, *, now: datetime) -> StageResult:
    try:
        manifest = load_package(
            run.options.package,
            hash_files=True,
            hash_archive=True,
        )
    except PackageError as exc:
        return StageResult("inspect", StageOutcome.FAIL, str(exc))
    run.manifest = manifest
    fingerprint = _fingerprint(
        "inspect",
        str(manifest.path),
        str(manifest.archive_size),
        manifest.archive_sha256 or "",
    )
    return StageResult(
        stage="inspect",
        outcome=StageOutcome.PASS,
        detail=(
            f"{manifest.kind.value} package with {len(manifest.entries)} entries; "
            "archive was not extracted"
        ),
        input_fingerprint=fingerprint,
        warnings=manifest.warnings,
        payload=manifest.to_dict(),
    )


def stage_provenance(run: WizardRun, *, now: datetime) -> StageResult:
    if run.manifest is None:
        return StageResult(
            "provenance", StageOutcome.BLOCKED, "package inspection did not complete"
        )
    try:
        index = load_hash_index(run.options.index)
        index_sha256 = sha256_file(run.options.index)
        result = verify_manifest(index, run.manifest)
    except (HashIndexError, OSError) as exc:
        return StageResult("provenance", StageOutcome.FAIL, str(exc))
    run.index = index
    run.index_sha256 = index_sha256
    run.provenance = result
    if result.state is Tri.TRUE:
        outcome = StageOutcome.PASS
    elif result.state is Tri.FALSE:
        outcome = StageOutcome.FAIL
    else:
        outcome = StageOutcome.BLOCKED
    return StageResult(
        stage="provenance",
        outcome=outcome,
        detail="; ".join(result.reasons) or "no provenance detail",
        input_fingerprint=_fingerprint("provenance", index_sha256, result.state.name),
        evidence_ids=(_stable_id("provenance", result.state.name, *result.reasons),),
        payload=result.to_dict() | {"index_sha256": index_sha256},
    )


def stage_probe(run: WizardRun, *, runner: ToolRunner, now: datetime) -> StageResult:
    options = run.options
    device: DeviceRecord | None
    if options.device_fingerprint is not None:
        device = DeviceRecord(
            source="caller",
            simulated=False,
            nonce=new_nonce(),
            fingerprint_sha256=options.device_fingerprint,
            lock_state=options.lock_state,
        )
        run.device = device
        return StageResult(
            stage="probe",
            outcome=StageOutcome.SKIPPED,
            detail="caller-supplied device fingerprint; no device probe was performed",
            warnings=("a caller-supplied fingerprint is not device evidence",),
            payload=device.to_dict(),
        )

    prepared = _ensure_prepared(run, runner)
    if prepared is None:
        return StageResult(
            "probe",
            StageOutcome.BLOCKED,
            run.prepare_error or "fastboot is unavailable; the device was not probed",
        )
    client = prepared.client
    result = client.probe(
        serial=options.serial,
        expected_serial=options.serial,
        source=EvidenceSource.INFERRED if prepared.simulated else EvidenceSource.PROBED,
        now=now,
    )
    run.probe = result
    device = _device_from_probe(result, prepared.simulated, now)
    run.device = device
    run.lock_evidence = _lock_evidence(result, prepared.simulated)
    payload = _probe_payload(result, prepared, device)
    if prepared.simulated:
        outcome = StageOutcome.SIMULATED
        detail = "simulated transcript replay; this is not device evidence"
    elif not result.tool_ok:
        outcome = StageOutcome.FAIL
        detail = f"device probe failed: {result.detail}"
    elif device is None or device.fingerprint_sha256 is None:
        outcome = StageOutcome.BLOCKED
        detail = "probe did not produce a usable identity fingerprint"
    else:
        outcome = StageOutcome.PASS
        detail = "fresh read-only probe completed"
    warnings = () if device is None else _device_warnings(device)
    return StageResult(
        stage="probe",
        outcome=outcome,
        detail=detail,
        input_fingerprint=probe_fingerprint(run.options),
        evidence_ids=() if device is None else device.identity_evidence_ids,
        warnings=warnings,
        payload=payload,
    )


def _catalog_entry_for_run(run: WizardRun) -> tuple[DeviceEntry | None, str | None]:
    """Resolve the catalog device entry for this run, with the catalog sha256.

    The entry is selected by the caller-supplied device fingerprint or, when
    the device was probed, by the probed fingerprint from the session device.
    A caller-supplied detached signature is verified against the exact file
    bytes before anything from the catalog is used.
    """
    options = run.options
    if options.catalog is None:
        return None, None
    fingerprint = options.device_fingerprint
    if fingerprint is None and run.device is not None:
        fingerprint = run.device.fingerprint_sha256
    if fingerprint is None:
        return None, None
    catalog_bytes = options.catalog.read_bytes()
    catalog_sha256 = hashlib.sha256(catalog_bytes).hexdigest()
    hmac_key: bytes | None = None
    signature: str | None = None
    if options.catalog_key is not None:
        hmac_key = options.catalog_key.read_bytes()
        if options.catalog_signature is None:
            raise CatalogError("--catalog-signature is required with --catalog-key")
        signature = options.catalog_signature.read_text(encoding="ascii").strip()
    if hmac_key is not None and signature is not None:
        expected = hmac.new(hmac_key, catalog_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature.lower()):
            raise CatalogError("catalog signature does not match its bytes")
    catalog = parse_catalog(json.loads(catalog_bytes.decode("utf-8")))
    return catalog.device_by_fingerprint(fingerprint), catalog_sha256


def _anchored_key(run: WizardRun) -> tuple[bytes | None, str | None, str | None]:
    """Resolve the expected AVB key from a catalog entry (T30).

    The catalog anchors *which key* is expected and is caller-supplied input,
    never device evidence, so the stage keeps its warning.
    """
    if run.options.catalog is None or run.options.key is not None:
        return None, None, None
    entry, catalog_sha256 = _catalog_entry_for_run(run)
    if entry is None:
        return None, None, catalog_sha256
    if entry.trusted_key is None:
        return None, None, catalog_sha256
    return entry.trusted_key, entry.source, catalog_sha256


def _lock_key_check(
    signature: AvbSignature,
    *,
    lock: Evidence[str] | None,
    expected_key: bytes,
    key_source: str | None,
    catalog_sha256: str | None,
    avb_evidence_ids: tuple[str, ...],
    now: datetime,
) -> CheckState:
    """Combine a probed lock state with an expected-key match for SR-013.

    The offline ``avb key-check`` command is a caller-supplied diagnostic and is
    not SR-013 evidence. Here the lock state comes from the wizard's probe stage
    (or a reused probed record), and the expected key is either caller-supplied
    or anchored by the catalog to the probed fingerprint. The catalog and key are
    still caller-supplied inputs, so the check carries that warning.
    """
    key_matches = hmac.compare_digest(signature.key_blob, expected_key)
    if signature.valid is False and key_matches:
        state = Tri.FALSE
        detail = "VBMeta signature is invalid; key trust cannot be established"
    elif signature.valid is None:
        state = Tri.UNKNOWN
        detail = "unsigned VBMeta has no signature to compare"
    elif lock is None:
        state = Tri.UNKNOWN
        detail = "device lock state is unavailable; key trust cannot be interpreted"
    elif not lock.is_usable(now):
        state = Tri.UNKNOWN
        detail = "lock-state evidence is stale, inferred, or from another boot"
    elif lock.state is Tri.UNKNOWN:
        state = Tri.UNKNOWN
        detail = "device lock state is unknown; key trust cannot be interpreted"
    elif key_matches:
        state = Tri.TRUE
        detail = (
            "locked device and the image key matches the expected key"
            if lock.state is Tri.FALSE
            else "unlocked device and the image key matches the expected key"
        )
    elif lock.state is Tri.FALSE:
        state = Tri.FALSE
        detail = "locked device and the image key does not match the expected key"
    else:
        state = Tri.UNKNOWN
        detail = "unlocked device and the image key does not match the expected key"

    warnings: list[str] = []
    if lock is not None and lock.state is Tri.TRUE:
        warnings.append("device is unlocked; the key match is not enforced by lock state")
    if key_source is None:
        warnings.append("the expected key is caller-supplied and not device-bound")
    else:
        warnings.append(
            "the expected key came from a caller-supplied catalog entry, not device evidence"
        )
    evidence_ids = list(avb_evidence_ids)
    if lock is not None:
        evidence_ids.append(lock.evidence_id)
    if catalog_sha256 is not None and key_source is not None:
        evidence_ids.append(_stable_id("catalog", catalog_sha256, key_source))
    else:
        evidence_ids.append(_stable_id("key", signature.key_sha256, "caller"))
    return CheckState(
        state=state,
        detail=detail,
        evidence_ids=tuple(evidence_ids),
        warnings=tuple(warnings),
    )


def stage_avb(run: WizardRun, *, now: datetime) -> StageResult:
    options = run.options
    if options.vbmeta is None:
        return StageResult(
            "avb",
            StageOutcome.SKIPPED,
            "no VBMeta image was supplied; AVB checks were skipped",
        )
    try:
        image = load_vbmeta(options.vbmeta)
        chain = {name: load_vbmeta(path) for name, path in options.chain.items()}
        expected_key = None if options.key is None else _read_key(options.key)
        anchored_source: str | None = None
        catalog_sha256: str | None = None
        if options.key is None and options.catalog is not None:
            expected_key, anchored_source, catalog_sha256 = _anchored_key(run)
        if chain:
            report = verify_vbmeta_chain(image, chain, expected_key=expected_key)
            valid = report.valid
            detail = report.reason
            payload = report.to_dict()
            signature = report.signature
        else:
            signature = verify_vbmeta_signature(image, expected_key=expected_key)
            valid = signature.valid
            detail = signature.reason
            payload = signature.to_dict()
    except (AvbError, OSError, CatalogError, ValueError) as exc:
        return StageResult("avb", StageOutcome.BLOCKED, f"AVB input could not be read: {exc}")
    run.vbmeta = image
    run.chain = chain
    warnings: tuple[str, ...] = ()
    if anchored_source is not None and catalog_sha256 is not None:
        payload["trusted_key_source"] = anchored_source
        payload["catalog_sha256"] = catalog_sha256
        warnings = ("the expected key came from a caller-supplied catalog entry",)
    elif catalog_sha256 is not None:
        payload["catalog_sha256"] = catalog_sha256
        warnings = (
            "the catalog had no entry with an embedded key for this fingerprint; "
            "no key was anchored",
        )
    if valid is False:
        check = _check(Tri.FALSE, detail, payload, ("AVB signature or chain is invalid",))
        outcome = StageOutcome.FAIL
    elif valid is None:
        check = _check(Tri.UNKNOWN, detail, payload)
        outcome = StageOutcome.BLOCKED
    elif expected_key is None:
        no_key_warnings = [
            "internally consistent is not trust; supply --key to compare a trusted key"
        ]
        if catalog_sha256 is not None:
            no_key_warnings.append(
                "the catalog had no entry with an embedded key for this fingerprint; "
                "no key was anchored"
            )
        check = _check(
            Tri.UNKNOWN,
            "AVB is internally consistent but no expected key was supplied",
            payload,
            tuple(no_key_warnings),
        )
        warnings = check.warnings
        outcome = StageOutcome.BLOCKED
    else:
        true_warnings = ["the expected key is caller-supplied and not device-bound"]
        if anchored_source is not None:
            true_warnings.append("the expected key came from a caller-supplied catalog entry")
        check = _check(
            Tri.TRUE,
            detail,
            payload,
            tuple(true_warnings),
        )
        warnings = check.warnings
        outcome = StageOutcome.PASS
    run.avb_check = check
    if expected_key is not None:
        run.lock_key_check = _lock_key_check(
            signature,
            lock=run.lock_evidence,
            expected_key=expected_key,
            key_source=anchored_source,
            catalog_sha256=catalog_sha256,
            avb_evidence_ids=check.evidence_ids,
            now=now,
        )
        payload["lock_key"] = {
            "state": run.lock_key_check.state.name,
            "detail": run.lock_key_check.detail,
            "evidence_ids": list(run.lock_key_check.evidence_ids),
            "warnings": list(run.lock_key_check.warnings),
        }
    return StageResult(
        stage="avb",
        outcome=outcome,
        detail=check.detail,
        evidence_ids=check.evidence_ids,
        warnings=warnings,
        payload=payload,
    )


def stage_rollback(run: WizardRun, *, runner: ToolRunner, now: datetime) -> StageResult:
    options = run.options
    if run.vbmeta is None:
        return StageResult(
            "rollback",
            StageOutcome.SKIPPED,
            "no VBMeta image was supplied; rollback counters were not evaluated",
        )
    catalog_bounds: dict[int, tuple[int | None, int | None]] = {}
    bounds_source: str | None = None
    if options.catalog is not None:
        try:
            entry, _ = _catalog_entry_for_run(run)
        except (OSError, CatalogError, ValueError) as exc:
            return StageResult(
                "rollback", StageOutcome.BLOCKED, f"catalog could not be read: {exc}"
            )
        if entry is not None and entry.rollback_bounds:
            catalog_bounds = {
                location: (bound.minimum, bound.maximum)
                for location, bound in entry.rollback_bounds.items()
            }
            bounds_source = entry.source
    if not options.stored and not options.simulate and not catalog_bounds:
        prepared = _ensure_prepared(run, runner)
        if prepared is None or run.device is None or run.device.source == "caller":
            return StageResult(
                "rollback",
                StageOutcome.SKIPPED,
                "no stored indexes or usable device read; rollback counters were not evaluated",
            )
    stored: Mapping[int, int] | None
    stored_source: str
    simulated = False
    if options.stored:
        stored = options.stored
        stored_source = "caller"
    elif catalog_bounds:
        # Catalog bounds alone can prove safety or a downgrade (STATE.md,
        # SR-004); no device read is needed for a verdict in that case.
        stored = None
        stored_source = "catalog bounds"
    else:
        prepared = _ensure_prepared(run, runner)
        if prepared is None:
            return StageResult(
                "rollback",
                StageOutcome.SKIPPED,
                "fastboot is unavailable; stored rollback indexes were not read",
            )
        read = read_stored_rollback_indexes(
            prepared.client,
            serial=options.serial,
            slot=options.rollback_slot,
        )
        run.rollback_read = read
        stored = read.stored
        stored_source = "fastboot getvar all"
        simulated = prepared.simulated
    try:
        report = evaluate_avb_rollback(
            run.vbmeta,
            run.chain,
            slot=options.rollback_slot,
            stored=stored,
            stored_source=stored_source,
            catalog_bounds=catalog_bounds or None,
        )
    except RollbackError as exc:
        return StageResult("rollback", StageOutcome.BLOCKED, str(exc))
    if run.rollback_read is not None:
        extra = run.rollback_read.warnings + run.rollback_read.unresolved
        if extra:
            report = dataclass_replace(report, warnings=report.warnings + extra)
    run.rollback_report = report
    check = _check(
        report.state,
        "; ".join(report.reasons) or "rollback counters were evaluated",
        report.to_dict(),
        report.warnings
        + (
            ("rollback bounds came from a caller-supplied catalog entry",)
            if bounds_source is not None
            else ()
        ),
    )
    run.rollback_check = check
    if report.state is Tri.FALSE:
        outcome = StageOutcome.FAIL
    elif simulated:
        outcome = StageOutcome.SIMULATED
    elif report.state is Tri.TRUE:
        outcome = StageOutcome.PASS
    else:
        outcome = StageOutcome.BLOCKED
    payload = report.to_dict() | {"stored_source": stored_source, "simulated": simulated}
    if bounds_source is not None:
        payload["rollback_bounds_source"] = bounds_source
    return StageResult(
        stage="rollback",
        outcome=outcome,
        detail=check.detail,
        input_fingerprint=rollback_fingerprint(run.options),
        evidence_ids=check.evidence_ids,
        warnings=check.warnings,
        payload=payload,
    )


def _job_mode(run: WizardRun) -> str:
    """Derive the required flash mode from the package and the operator.

    A package whose fastboot-info carries update-super needs fastbootd. Any
    other package defaults to the bootloader mode; on a dynamic-partition
    device that combination is UNKNOWN and blocks (SR-011), never permissive.
    The operator can state the mode explicitly with --mode.
    """
    explicit = run.options.mode
    if explicit is not None:
        normalized = explicit.strip().lower()
        if normalized not in (MODE_FASTBOOTD, MODE_BOOTLOADER):
            raise DynPartError(f"unknown --mode {explicit!r}; use fastbootd or bootloader")
        return normalized
    manifest = run.manifest
    if (
        manifest is not None
        and manifest.fastboot_info is not None
        and any(
            isinstance(command, UpdateSuperCommand) for command in manifest.fastboot_info.commands
        )
    ):
        return MODE_FASTBOOTD
    return MODE_BOOTLOADER


def stage_vab(run: WizardRun, *, runner: ToolRunner, now: datetime) -> StageResult:
    """Read the Virtual A/B merge state and the dynamic-partition mode (SR-010/011).

    Both reads are single read-only getvars through the transport's read-only
    seam; they are safe on a real device. A FALSE merge state is never
    overridable; an unreadable state stays UNKNOWN and blocks the plan.
    """
    del now  # merge/dynpart reads carry no timestamped evidence of their own
    try:
        job_mode = _job_mode(run)
    except DynPartError as exc:
        return StageResult("vab", StageOutcome.FAIL, str(exc))
    prepared = _ensure_prepared(run, runner)
    if prepared is None:
        return StageResult(
            "vab",
            StageOutcome.BLOCKED,
            run.prepare_error or "fastboot is unavailable; the VAB state was not read",
        )
    simulated = prepared.simulated
    merge = read_merge_state(prepared.client, serial=run.options.serial, simulated=simulated)
    dynpart = read_dynpart(
        prepared.client,
        job_mode=job_mode,
        serial=run.options.serial,
        simulated=simulated,
    )
    run.merge_state = CheckState(
        state=merge.state,
        detail=merge.detail,
        evidence_ids=(_stable_id("merge-state", merge.state.name, merge.detail),),
        warnings=merge.warnings,
    )
    run.dynpart_mode = CheckState(
        state=dynpart.state,
        detail=dynpart.detail,
        evidence_ids=(_stable_id("dynpart", dynpart.state.name, dynpart.detail),),
        warnings=dynpart.warnings,
    )
    payload = {
        "job_mode": job_mode,
        "merge_state": merge.to_dict(),
        "dynpart": dynpart.to_dict(),
    }
    if merge.state is Tri.FALSE or dynpart.state is Tri.FALSE:
        outcome = StageOutcome.FAIL
        detail = "; ".join(
            check.detail
            for check in (run.merge_state, run.dynpart_mode)
            if check.state is Tri.FALSE
        )
    elif simulated:
        outcome = StageOutcome.SIMULATED
        detail = "simulated VAB reads; this is not device evidence"
    elif merge.state is Tri.TRUE and dynpart.state is Tri.TRUE:
        outcome = StageOutcome.PASS
        detail = "merge state is none and the flash mode matches the device"
    else:
        outcome = StageOutcome.BLOCKED
        detail = "; ".join(
            check.detail
            for check in (run.merge_state, run.dynpart_mode)
            if check.state is not Tri.TRUE
        )
    return StageResult(
        stage="vab",
        outcome=outcome,
        detail=detail,
        input_fingerprint=vab_fingerprint(run.options),
        evidence_ids=run.merge_state.evidence_ids + run.dynpart_mode.evidence_ids,
        warnings=(*merge.warnings, *dynpart.warnings),
        payload=payload,
    )


def vab_fingerprint(options: WizardOptions) -> str:
    return _fingerprint(
        "vab",
        options.mode or "",
        options.serial or "",
        str(options.simulate),
    )


def _vault_passphrase(options: WizardOptions) -> str:
    if options.vault_passphrase_file is not None:
        try:
            passphrase = options.vault_passphrase_file.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise WizardError(f"cannot read the vault passphrase file: {exc}") from exc
        if not passphrase:
            raise WizardError("the vault passphrase file is empty")
        return passphrase
    passphrase = os.environ.get("CAIRN_VAULT_PASSPHRASE", "")
    if not passphrase:
        raise WizardError(
            "no vault passphrase; pass --vault-passphrase-file or set CAIRN_VAULT_PASSPHRASE"
        )
    return passphrase


def _vault_device_from_record(record: DeviceRecord | None) -> VaultDevice | None:
    if record is None:
        return None
    facts = record.facts or {}
    product = facts.get("product")
    if not product or record.serial_sha256 is None or record.fingerprint_sha256 is None:
        return None
    try:
        return VaultDevice(
            product=product,
            serial_sha256=record.serial_sha256,
            fingerprint_sha256=record.fingerprint_sha256,
        )
    except VaultError:
        return None


def _vault_matches_device(vault: Vault, target: VaultDevice) -> bool:
    try:
        return restore_check(vault, target)
    except VaultDeviceMismatch:
        return False


def stage_recovery(run: WizardRun, *, now: datetime) -> StageResult:
    """Verify recovery assets (SR-008) and the device-bound vault backup (SR-009).

    Both checks are host-side: hashing the recovery asset and opening the vault
    never touches the device. The vault's device binding is checked against the
    probe stage's device record, so a vault from another device is FALSE, never
    silently ignored. SR-008/SR-009 are never overridable; with no recovery
    evidence at all the plan cannot proceed.
    """
    options = run.options
    checks: list[CheckState] = []
    warnings: list[str] = []

    if options.recovery_asset is not None:
        if options.recovery_sha256 is None or not options.recovery_sha256.strip():
            run.recovery_readiness = CheckState(
                state=Tri.UNKNOWN,
                detail="a recovery asset was supplied without an expected sha256",
                warnings=("the expected hash is caller-supplied anchoring input (ADR-013)",),
            )
        else:
            verdicts = verify_assets(
                {"recovery": (options.recovery_asset, options.recovery_sha256.strip())}
            )
            last_resort_stated = bool(options.last_resort and options.last_resort.strip())
            readiness = readiness_check(
                verdicts,
                last_resort_stated=last_resort_stated,
                observed_at=now,
            )
            warnings.append("the recovery asset and its hash are caller-supplied (ADR-013)")
            if last_resort_stated and options.last_resort is not None:
                warnings.append("the last-resort path is an operator statement, not a device fact")
            run.recovery_readiness = CheckState(
                state=readiness.state,
                detail=readiness.detail,
                warnings=tuple(warnings),
            )
    if run.recovery_readiness is not None:
        checks.append(run.recovery_readiness)

    if options.vault is not None:
        try:
            vault = load_vault(options.vault, passphrase=_vault_passphrase(options))
        except VaultError as exc:
            run.vault_backup = CheckState(
                state=Tri.UNKNOWN,
                detail=f"the vault could not be opened: {exc}",
            )
        except WizardError as exc:
            run.vault_backup = CheckState(state=Tri.UNKNOWN, detail=str(exc))
        else:
            target = _vault_device_from_record(run.device)
            if target is None:
                run.vault_backup = CheckState(
                    state=Tri.UNKNOWN,
                    detail=(
                        "no probed device identity with product, serial hash, and fingerprint;"
                        " the vault cannot be bound to this device"
                    ),
                )
            elif not _vault_matches_device(vault, target):
                run.vault_backup = CheckState(
                    state=Tri.FALSE,
                    detail=("the vault is bound to a different device; SR-009 refuses the restore"),
                )
            else:
                run.vault_backup = CheckState(
                    state=Tri.TRUE,
                    detail=(
                        f"vault {options.vault.name} opens and is bound to the probed device;"
                        f" covered partitions: {', '.join(vault.partitions)}"
                    ),
                    warnings=("vault coverage against the plan's erase targets is not checked",),
                )
    if run.vault_backup is not None:
        checks.append(run.vault_backup)

    if not checks:
        return StageResult(
            "recovery",
            StageOutcome.BLOCKED,
            "no recovery evidence was supplied; SR-008 and SR-009 will block the plan",
        )
    false_checks = [check for check in checks if check.state is Tri.FALSE]
    if false_checks:
        outcome = StageOutcome.FAIL
        detail = "; ".join(check.detail for check in false_checks)
    elif any(check.state is Tri.UNKNOWN for check in checks):
        outcome = StageOutcome.BLOCKED
        detail = "; ".join(check.detail for check in checks if check.state is Tri.UNKNOWN)
    else:
        outcome = StageOutcome.PASS
        detail = "; ".join(check.detail for check in checks)
    return StageResult(
        stage="recovery",
        outcome=outcome,
        detail=detail,
        input_fingerprint=recovery_fingerprint(options),
        warnings=tuple(dict.fromkeys(warnings)),
    )


def recovery_fingerprint(options: WizardOptions) -> str:
    return _fingerprint(
        "recovery",
        str(options.recovery_asset),
        options.recovery_sha256 or "",
        options.last_resort or "",
        str(options.vault),
        str(options.vault_passphrase_file),
    )


def stage_plan(run: WizardRun, *, runner: ToolRunner, now: datetime) -> StageResult:
    if run.manifest is None or run.provenance is None:
        return StageResult(
            "plan",
            StageOutcome.BLOCKED,
            "package inspection or provenance did not complete",
        )
    _ensure_prepared(run, runner)
    facts = PlanFacts(
        slot_count=None if run.device is None else run.device.slot_count,
        current_slot=None if run.device is None else run.device.current_slot,
    )
    options = PlanOptions(
        wipe=run.options.wipe,
        slot_policy=run.options.slot_policy,
        retrofit_force=run.options.retrofit_force,
    )
    try:
        plan = build_plan(run.manifest, run.provenance, options=options, facts=facts)
    except PlanError as exc:
        return StageResult("plan", StageOutcome.FAIL, str(exc))
    run.plan = plan

    package_identity, identity_warnings = _package_identity(run.manifest)
    device_identity = _device_identity(run.device)
    tool_binding = _fastboot_binding(run.prepared)
    tools, merge_error = _merge_tools(run.options.tools, tool_binding)
    if merge_error is not None:
        return StageResult("plan", StageOutcome.BLOCKED, merge_error)
    run.tool_binding = tool_binding
    context = SafetyContext(
        provenance=run.provenance,
        tool=None if run.prepared is None else run.prepared.tool_report,
        expected_tool="fastboot",
        lock_state=run.lock_evidence,
        avb_key=run.lock_key_check,
        avb_chain=run.avb_check,
        rollback_oracle=run.rollback_check,
        merge_state=run.merge_state,
        dynpart_mode=run.dynpart_mode,
        recovery_readiness=run.recovery_readiness,
        vault_backup=run.vault_backup,
        device_identity=device_identity,
        package_identity=package_identity,
        identity_evidence_ids=() if run.device is None else run.device.identity_evidence_ids,
        approval=None,
    )
    pre_safety = SafetyEngine.pre_approval().evaluate(context)
    run.pre_safety = pre_safety
    run.safety_context = context
    warnings = (*identity_warnings, *_report_warnings(pre_safety))
    bundle: ApprovalBundle | None = None
    if run.device is None:
        detail = "no device record; approval cannot be bound"
        outcome = StageOutcome.BLOCKED
    else:
        binding = run.device.binding()
        if binding is None:
            detail = "device fingerprint or nonce is unavailable; approval cannot be bound"
            outcome = StageOutcome.BLOCKED
        else:
            try:
                inputs = ApprovalInputs.from_manifest(
                    run.manifest,
                    plan,
                    pre_safety,
                    binding,
                    tools=tools,
                )
            except ApprovalError as exc:
                return StageResult("plan", StageOutcome.BLOCKED, str(exc))
            bundle = ApprovalBundle(
                plan_sha256=inputs.plan_sha256,
                evidence_snapshot_sha256=inputs.evidence_snapshot_sha256,
                archive_sha256=inputs.archive_sha256,
                package_hashes=inputs.package_hashes,
                tools=inputs.tools,
                pre_safety=pre_safety.to_dict(),
                plan_options=plan.options.to_dict(),
                plan_facts=plan.facts.to_dict(),
            )
            run.bundle = bundle
            if pre_safety.verdict is Tri.FALSE:
                detail = "pre-approval safety has a FALSE rule"
                outcome = StageOutcome.FAIL
            elif plan.executable and pre_safety.can_proceed:
                detail = "plan is structurally executable and the pre-approval safety gate passes"
                outcome = StageOutcome.PASS
            else:
                detail = (
                    "plan or pre-approval safety is not executable; approval will not be issued"
                )
                outcome = StageOutcome.BLOCKED
    payload: dict[str, object] = {
        "plan": plan.to_dict(),
        "safety": pre_safety.to_dict(),
        "package_identity": _identity_payload(package_identity),
        "device_identity": _identity_payload(device_identity),
    }
    return StageResult(
        stage="plan",
        outcome=outcome,
        detail=detail,
        input_fingerprint=_fingerprint(
            "plan",
            plan.plan_sha256,
            pre_safety.evidence_snapshot_sha256,
            "" if bundle is None else bundle.archive_sha256,
        ),
        evidence_ids=(_stable_id("plan", plan.plan_sha256),),
        warnings=warnings,
        payload=payload,
    )


def stage_approval(run: WizardRun, *, now: datetime) -> StageResult:
    options = run.options
    if options.approval is None:
        run.post_safety = run.pre_safety
        return StageResult(
            "approval",
            StageOutcome.SKIPPED,
            "no approval token was supplied",
        )
    if options.approval_key is None:
        return StageResult(
            "approval",
            StageOutcome.BLOCKED,
            "--approval requires --approval-key",
        )
    if run.bundle is None or run.device is None or run.pre_safety is None:
        return StageResult(
            "approval",
            StageOutcome.BLOCKED,
            "the plan stage did not produce a bindable approval bundle",
        )
    binding = run.device.binding()
    if binding is None:
        return StageResult("approval", StageOutcome.BLOCKED, "device binding is unavailable")
    try:
        token_text = _read_token_text(options.approval)
        key = _read_key(options.approval_key)
        current = ApprovalInputs(
            plan_sha256=run.bundle.plan_sha256,
            evidence_snapshot_sha256=run.bundle.evidence_snapshot_sha256,
            archive_sha256=run.bundle.archive_sha256,
            package_hashes=run.bundle.package_hashes,
            device=binding,
            tools=run.bundle.tools,
        )
        verdict = verify_approval(token_text, key, current)
    except (ApprovalError, OSError) as exc:
        return StageResult("approval", StageOutcome.FAIL, str(exc))
    check = verdict.to_check_state()
    run.approval_check = check
    if run.safety_context is None:
        return StageResult("approval", StageOutcome.BLOCKED, "safety context is unavailable")
    post_safety = SafetyEngine().evaluate(dataclass_replace(run.safety_context, approval=check))
    run.post_safety = post_safety
    if post_safety.evidence_snapshot_sha256 != run.pre_safety.evidence_snapshot_sha256:
        return StageResult(
            "approval",
            StageOutcome.FAIL,
            "post-approval evidence snapshot differs from the pre-approval snapshot",
        )
    if verdict.state is Tri.FALSE:
        outcome = StageOutcome.FAIL
    elif verdict.state is Tri.TRUE:
        outcome = StageOutcome.PASS
    else:
        outcome = StageOutcome.BLOCKED
    return StageResult(
        stage="approval",
        outcome=outcome,
        detail="; ".join(verdict.reasons),
        evidence_ids=check.evidence_ids,
        warnings=check.warnings,
        payload=verdict.to_dict() | {"post_safety": post_safety.to_dict()},
    )


def reload_session_plan(session: WizardSession) -> ReloadedPlan:
    """Rebuild and cross-check the plan recorded in a session."""
    bundle = session.bundle
    if bundle is None:
        raise WizardError("session has no approval bundle")
    if session.archive_sha256 is None or session.index_sha256 is None:
        raise WizardError("session is missing package or index hashes")
    try:
        manifest = load_package(Path(session.package_path), hash_files=True, hash_archive=True)
        index = load_hash_index(Path(session.index_path))
        index_sha256 = sha256_file(Path(session.index_path))
    except (PackageError, HashIndexError, OSError) as exc:
        raise WizardError(f"cannot reload session inputs: {exc}") from exc
    if manifest.archive_sha256 != session.archive_sha256:
        raise WizardError("package archive hash changed since the session was recorded")
    if index_sha256 != session.index_sha256:
        raise WizardError("hash index changed since the session was recorded")
    entries = {entry.name: entry.sha256 for entry in manifest.entries}
    if entries != dict(bundle.package_hashes):
        raise WizardError("package entry hashes changed since the session was recorded")
    provenance = verify_manifest(index, manifest)
    try:
        plan = build_plan(
            manifest,
            provenance,
            options=bundle.options(),
            facts=bundle.facts(),
        )
    except PlanError as exc:
        raise WizardError(f"cannot rebuild the recorded plan: {exc}") from exc
    if plan.plan_sha256 != bundle.plan_sha256:
        raise WizardError("rebuilt plan hash does not match the recorded approval bundle")
    return ReloadedPlan(manifest=manifest, index=index, provenance=provenance, plan=plan)


def new_wizard_session(options: WizardOptions, *, now: datetime | None = None) -> WizardSession:
    return new_session(
        package_path=options.package,
        index_path=options.index,
        cairn_version=__version__,
        now=now,
    )


def _ensure_prepared(run: WizardRun, runner: ToolRunner) -> PreparedFastboot | None:
    if run.prepared is not None:
        return run.prepared
    if run.prepare_error is not None:
        return None
    try:
        run.prepared = prepare_fastboot(
            fastboot=run.options.fastboot,
            simulate=run.options.simulate,
            runner=runner,
        )
    except PrepareError as exc:
        run.prepare_error = str(exc)
        return None
    return run.prepared


def _device_from_probe(
    result: ProbeResult,
    simulated: bool,
    now: datetime,
) -> DeviceRecord | None:
    if not result.tool_ok:
        return None
    facts: dict[str, str] = {}
    identity: dict[str, str | None] = {}
    identity_ids: list[str] = []
    for name in (*IDENTITY_VARS, *STATE_VARS):
        fact = result.fact(name)
        if fact is None:
            continue
        evidence = fact.evidence
        if name in ("serialno", "system-fingerprint", "vendor-fingerprint"):
            continue
        if evidence.value is not None:
            facts[name] = evidence.value
        if (
            name in ("product", "variant", "hw-revision")
            and evidence.state is Tri.TRUE
            and evidence.value is not None
        ):
            identity[name] = evidence.value
            identity_ids.append(evidence.evidence_id)
    serial_fact = result.fact("serialno")
    serial_hash = None
    if serial_fact is not None and serial_fact.evidence.value:
        serial_hash = hashlib.sha256(serial_fact.evidence.value.encode("utf-8")).hexdigest()
    fingerprint = None
    if not simulated:
        try:
            from cairn.approval.device import device_fingerprint

            fingerprint = device_fingerprint(result, now=now)
        except ApprovalError:
            fingerprint = None
    unlocked = result.fact("unlocked")
    lock_state = None
    if unlocked is not None and unlocked.evidence.state is Tri.TRUE:
        lock_state = "unlocked" if unlocked.evidence.value == "yes" else "locked"
    slot_count = None
    slot_fact = result.fact("slot-count")
    if slot_fact is not None and slot_fact.evidence.state is Tri.TRUE:
        try:
            slot_count = int(slot_fact.evidence.value or "", 10)
        except ValueError:
            slot_count = None
    current_slot = None
    current_fact = result.fact("current-slot")
    if current_fact is not None and current_fact.evidence.state is Tri.TRUE:
        current_slot = current_fact.evidence.value
    max_age_s = None
    if result.facts:
        observed = result.facts[0].evidence.max_age
        max_age_s = None if observed is None else observed.total_seconds()
    return DeviceRecord(
        source="simulated" if simulated else "probed",
        simulated=simulated,
        nonce=new_nonce(),
        fingerprint_sha256=fingerprint,
        serial_sha256=serial_hash,
        probed_at=now,
        max_age_s=max_age_s,
        facts=facts,
        identity=identity,
        identity_evidence_ids=tuple(identity_ids),
        lock_state=lock_state,
        slot_count=slot_count,
        current_slot=current_slot,
    )


def _lock_evidence(result: ProbeResult, simulated: bool) -> Evidence[str] | None:
    fact = result.fact("unlocked")
    if fact is None:
        return None
    return Evidence(
        state=fact.evidence.state,
        source=EvidenceSource.INFERRED if simulated else EvidenceSource.PROBED,
        observed_at=fact.evidence.observed_at,
        value=fact.evidence.value,
        max_age=fact.evidence.max_age,
        detail=fact.evidence.detail,
    )


def _probe_payload(
    result: ProbeResult,
    prepared: PreparedFastboot,
    device: DeviceRecord | None,
) -> dict[str, object]:
    return {
        "tool": prepared.tool_payload,
        "serial_sha256": None if device is None else device.serial_sha256,
        "tool_ok": result.tool_ok,
        "exit_code": result.exit_code,
        "timed_out": result.timed_out,
        "cancelled": result.cancelled,
        "detail": result.detail,
        "device": None if device is None else device.to_dict(),
        "facts": [
            {
                "name": fact.name,
                "state": fact.evidence.state.name,
                "value_sha256": (
                    None
                    if fact.evidence.value is None
                    else hashlib.sha256(fact.evidence.value.encode("utf-8")).hexdigest()
                ),
                "detail": fact.evidence.detail,
            }
            for fact in result.facts
        ],
    }


def _device_warnings(device: DeviceRecord) -> tuple[str, ...]:
    if device.fingerprint_sha256 is None:
        return ("device identity fingerprint is unavailable; approval cannot be bound",)
    if device.source == "simulated":
        return ("simulated probe facts are not device evidence",)
    return ()


def _device_identity(device: DeviceRecord | None) -> DeviceIdentity | None:
    if device is None or not device.identity:
        return None
    product = device.identity.get("product")
    if not product:
        return None
    return DeviceIdentity(
        product=product,
        variant=device.identity.get("variant"),
        hw_revision=device.identity.get("hw-revision"),
    )


def _package_identity(manifest: PackageManifest) -> tuple[PackageIdentity | None, tuple[str, ...]]:
    if manifest.ota_metadata is None:
        return None, ()
    values = manifest.ota_metadata.values("pre-device")
    if not values:
        return None, ()
    unique = sorted(set(values))
    if len(unique) > 1:
        return None, ("package metadata reports conflicting pre-device values",)
    product = unique[0].strip()
    if not product:
        return None, ("package metadata reports an empty pre-device value",)
    if "," in product or any(character.isspace() for character in product):
        return None, (
            "package pre-device value contains a comma or whitespace; the target is ambiguous",
        )
    return PackageIdentity(product=product), ()


def _fastboot_binding(prepared: PreparedFastboot | None) -> ToolBinding | None:
    if prepared is None:
        return None
    return tool_binding_from_payload(prepared.tool_payload)


def _merge_tools(
    tools: tuple[ToolBinding, ...],
    probed: ToolBinding | None,
) -> tuple[tuple[ToolBinding, ...], str | None]:
    if probed is None:
        return tools, None
    if any(tool.name == probed.name for tool in tools):
        return tools, f"--tool {probed.name!r} duplicates the probed fastboot binding"
    return tuple(sorted((*tools, probed), key=lambda tool: tool.name)), None


def _check(
    state: Tri,
    detail: str,
    payload: Mapping[str, object],
    warnings: tuple[str, ...] = (),
) -> CheckState:
    evidence_id = _stable_id("check", state.name, detail, _json(payload))
    return CheckState(
        state=state,
        detail=detail,
        evidence_ids=(evidence_id,),
        warnings=warnings,
    )


def _read_key(path: Path) -> bytes:
    if not path.is_file():
        raise AvbError(f"AVB public key not found at {path}")
    data = path.read_bytes()
    if not data:
        raise AvbError(f"AVB public key at {path} is empty")
    if len(data) > 8192:
        raise AvbError(f"AVB public key at {path} is above the 8192-byte limit")
    return data


def _read_token_text(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_TOKEN_BYTES:
        raise ApprovalError(f"approval token at {path} is above the {MAX_TOKEN_BYTES}-byte limit")
    return path.read_text(encoding="utf-8")


def doctor_fingerprint(options: WizardOptions) -> str:
    return _fingerprint(
        "doctor",
        str(options.fastboot),
        str(options.simulate),
        options.serial or "",
        str(options.soak),
    )


def probe_fingerprint(options: WizardOptions) -> str:
    return _fingerprint(
        "probe",
        str(options.fastboot),
        str(options.simulate),
        options.serial or "",
        options.device_fingerprint or "",
    )


def rollback_fingerprint(options: WizardOptions) -> str:
    chain = sorted((name, str(path)) for name, path in options.chain.items())
    stored = sorted(options.stored.items())
    return _fingerprint(
        "rollback",
        str(options.vbmeta),
        _json(chain),
        _json(stored),
        options.rollback_slot or "",
        str(options.simulate),
    )


def _report_warnings(report: SafetyReport) -> tuple[str, ...]:
    return tuple(warning for rule in report.rules for warning in rule.warnings)


def _identity_payload(
    identity: DeviceIdentity | PackageIdentity | None,
) -> dict[str, object] | None:
    if identity is None:
        return None
    return {
        "product": identity.product,
        "variant": identity.variant,
        "hw_revision": identity.hw_revision,
    }


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256(_json(list(parts)).encode("utf-8")).hexdigest()


def _stable_id(*parts: str) -> str:
    return hashlib.sha256(_json(list(parts)).encode("utf-8")).hexdigest()[:32]


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=repr)
