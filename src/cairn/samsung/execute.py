"""Simulator-gated executor for Samsung Download-Mode plans.

Mirrors the fastboot executor's discipline (ADR-027, ADR-032): a plan is
written only after its images re-verify, the device's live PIT matches the
plan's PIT digest, the safety engine returns TRUE for the Samsung rule subset,
and the operator's typed consent matches the plan. The write itself is one
Loke session through the pinned Heimdall transport; the simulator transport
records the argv instead, so a plan rehearsed in the simulator is exactly the
real invocation. Every step lands in the hash-chained journal.

The executor requires a dedicated signed Samsung approval token for every real
run and for any simulated run given a token (ADR-039, KU-036 closed). The
token binds the plan hash, PIT digest, image hashes, normalized device model,
stated Knox binary floor, pinned Heimdall version, and the typed wipe-consent
sentence for a wiping CSC plan; the token is a consistency boundary, not an
authorization boundary, so every safety gate still runs after verification.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from cairn.core.errors import CairnError, VerificationError
from cairn.core.progress import checkpoint, report_progress
from cairn.core.tristate import Tri
from cairn.executor.journal import Journal, JournalKind
from cairn.safety.engine import (
    SAMSUNG_RULES,
    CheckState,
    DeviceIdentity,
    PackageIdentity,
    SafetyContext,
    SafetyEngine,
)
from cairn.samsung.approval import (
    SamsungApprovalError,
    SamsungApprovalInputs,
    SamsungApprovalVerdict,
    samsung_approval_inputs,
    verify_samsung_approval,
)
from cairn.samsung.failures import classify_heimdall_output
from cairn.samsung.heimdall import HeimdallTool, SimulatedHeimdall
from cairn.samsung.pit import Pit
from cairn.samsung.plan import (
    SamsungFlashPlan,
    normalize_model,
    wipe_consent_sentence,
)
from cairn.samsung.sparse import inspect_sparse_image, is_sparse_image
from cairn.samsung.transfer import analyze_entries

_SESSION_SETTLE_S: Final = 5.0


class SamsungRefused(CairnError):
    code = "SAMSUNG_REFUSED"


@dataclass(frozen=True, slots=True)
class SamsungExecuteResult:
    ok: bool
    simulated: bool
    journal_path: Path
    flashed: tuple[str, ...]
    output: str
    duration_s: float


@dataclass(frozen=True, slots=True)
class SamsungWipeResult:
    ok: bool
    simulated: bool
    journal_path: Path
    output: str
    duration_s: float


def samsung_rule_engine() -> SafetyEngine:
    """The rule subset evaluated for a Samsung Download-Mode write.

    Exactly ``SAMSUNG_RULES``: SR-001 (identity), SR-021 (recovery path),
    SR-022 (binary floor), SR-023 (protected partitions). The fastboot rules
    evaluate UNKNOWN on a Samsung context; they are excluded so the report
    states what was actually checked, not what was silently skipped.
    """
    if tuple(spec.rule_id for spec, _ in SAMSUNG_RULES) != (
        "SR-001",
        "SR-021",
        "SR-022",
        "SR-023",
    ):
        raise CairnError("samsung rule subset does not match the documented set")
    return SafetyEngine(SAMSUNG_RULES)


def check_wipe_consent(plan: SamsungFlashPlan, consent: str | None) -> CheckState:
    """SR-021's typed service-risk acceptance plus the wipe acknowledgment."""
    if plan.wipe:
        expected = wipe_consent_sentence(plan.model, plan.csc_version)
        if consent is None or consent.strip() != expected:
            raise SamsungRefused(
                f"this plan uses the wiping CSC slot; type the exact sentence:\n  {expected}"
            )
        return CheckState(
            state=Tri.TRUE,
            detail="operator typed the exact wipe acknowledgment and accepted service risk",
            evidence_ids=("consent:wipe",),
        )
    return CheckState(
        state=Tri.TRUE,
        detail="plan does not request a wipe; no wipe acknowledgment is required",
        evidence_ids=("consent:no-wipe",),
    )


def validate_resume_journal(journal_path: Path, plan: SamsungFlashPlan) -> None:
    """Check a prior run's journal licenses skipping the live-PIT read.

    A resumed Samsung run cannot read the PIT mid-session, so the prior journal
    must prove the same plan was verified against the device's live PIT and that
    the write was interrupted before completion.
    """
    if not journal_path.is_file():
        raise VerificationError(f"resume journal not found: {journal_path}")
    try:
        records = [
            json.loads(line)
            for line in journal_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
    except (OSError, json.JSONDecodeError) as exc:
        raise VerificationError(f"{journal_path}: cannot read the resume journal: {exc}") from exc
    sessions = [record for record in records if record.get("kind") == "session"]
    if not sessions or sessions[-1].get("payload", {}).get("plan_sha256") != plan.plan_sha256:
        raise VerificationError(
            f"{journal_path}: the prior run used a different plan; resume only "
            "from a journal created for this exact plan"
        )
    kinds = [(record.get("kind"), (record.get("payload") or {}).get("step")) for record in records]
    if ("reconciled", "live-pit") not in kinds:
        raise VerificationError(
            f"{journal_path}: the prior run recorded no live-PIT verification; "
            "resume requires it (the device session cannot serve print-pit)"
        )
    started = kinds.count(("step_started", "heimdall-flash"))
    aborted = any(record.get("kind") == "aborted" for record in records)
    if ("step_done", "heimdall-flash") in kinds and not aborted:
        raise VerificationError(
            f"{journal_path}: the prior run's flash already completed; nothing to resume"
        )
    if started == 0 and not aborted:
        raise VerificationError(
            f"{journal_path}: the prior run never started a heimdall-flash step"
        )


def execute_samsung(
    plan: SamsungFlashPlan,
    *,
    transport: HeimdallTool | SimulatedHeimdall,
    real: bool,
    journal_path: Path,
    consent: str | None,
    device_model: str | None,
    device_binary_floor: int | None,
    live_pit: Pit | None = None,
    pit_digest_check: bool = True,
    already_flashed: frozenset[str] = frozenset(),
    resumed_from: str | None = None,
    pinned_pit: Pit | None = None,
    stop_after: int | None = None,
    approval_token: str | None = None,
    approval_key: bytes | None = None,
    now: datetime | None = None,
) -> SamsungExecuteResult:
    """Run a Samsung plan end to end under the full gate stack.

    ``already_flashed`` names partitions written in prior interrupted runs;
    they are validated against the plan, journaled as skips, and excluded from
    the write set. Every other gate runs unchanged on every invocation.
    ``resumed_from`` records the prior journal path of a resumed run; the CLI
    has verified the plan hash matches and that the prior run performed the
    live-PIT check, which this run then skips (the device session cannot serve
    print-pit mid-flash). ``pinned_pit`` supplies the device PIT on a resumed
    run (digest-verified against the plan by the CLI) so the image-fit check
    below still has authoritative partition sizes.
    """
    if now is None:
        now = datetime.now(UTC)
    checkpoint()
    report_progress(5, "samsung: validating plan and approval")
    simulated = isinstance(transport, SimulatedHeimdall)
    if real and simulated:
        raise SamsungRefused(
            "--real requires the pinned Heimdall transport; a simulated transport "
            "cannot perform a real write (ADR-027)"
        )
    if not real and not simulated:
        raise SamsungRefused(
            "real Heimdall transport supplied without --real; pass --simulate to rehearse"
        )

    if (approval_token is None) != (approval_key is None):
        raise SamsungRefused("Samsung approval token and key must be supplied together")
    if real and approval_token is None:
        raise SamsungRefused(
            "real Samsung writes require a signed approval token and key; issue one "
            "with `cairn samsung approval issue` (ADR-039, KU-036)"
        )

    heimdall_version = transport.require_pinned_version()
    if heimdall_version != plan.heimdall_version:
        raise SamsungRefused(
            f"plan was built for Heimdall {plan.heimdall_version!r} but the pinned "
            f"transport reports {heimdall_version!r}; rebuild the plan with the "
            "current pinned tool"
        )

    journal = Journal.create(
        journal_path,
        {
            "transport": "heimdall-simulated" if simulated else "heimdall-real",
            "plan_sha256": plan.plan_sha256,
            "model": plan.model,
            "pda_version": plan.pda_version,
            "wipe": plan.wipe,
            "heimdall_version": heimdall_version,
            "approval_required": real,
        },
    )

    if resumed_from is not None:
        if pit_digest_check or live_pit is not None:
            raise SamsungRefused(
                "a resumed run cannot read the live PIT mid-session; it relies on "
                "the prior run's live-PIT verification"
            )
        journal.append(
            JournalKind.RECONCILED,
            {
                "step": "resume",
                "from": resumed_from,
                "detail": (
                    "continuing a prior run against the same plan hash; the live-PIT "
                    "check was performed by the prior run"
                ),
            },
        )

    checkpoint()
    recovery_check = check_wipe_consent(plan, consent)
    journal.append(
        JournalKind.RECONCILED,
        {"step": "consent", "detail": recovery_check.detail},
    )

    _verify_samsung_approval(
        plan,
        journal=journal,
        token=approval_token,
        key=approval_key,
        device_model=device_model,
        device_binary_floor=device_binary_floor,
        consent=consent,
        heimdall_version=heimdall_version,
    )

    partition_check = CheckState(
        state=Tri.TRUE,
        detail=(
            f"all {len(plan.entries)} plan entries map to PIT partitions; "
            "none is a protected partition"
        ),
        evidence_ids=tuple(f"img:{e.partition}:{e.sha256[:16]}" for e in plan.entries),
    )
    binary_check = _binary_floor_check(plan, device_binary_floor)

    engine = samsung_rule_engine()
    evidence_ids, package_product = _identity_evidence(plan)
    # Samsung names the model two ways: the Download Mode screen says
    # "SM-A065F" while package version strings say "A065F". SR-001 compares
    # both sides normalized so the form the operator typed cannot turn into a
    # false mismatch.
    device_product = normalize_model(device_model)
    context = SafetyContext(
        samsung_recovery_path=recovery_check,
        samsung_partitions=partition_check,
        samsung_binary_floor=binary_check,
        identity_evidence_ids=evidence_ids,
        package_identity=PackageIdentity(product=package_product),
        device_identity=(
            DeviceIdentity(product=device_product) if device_product is not None else None
        ),
    )

    report = engine.evaluate(context, now=now)
    journal.append(
        JournalKind.RECONCILED,
        {
            "step": "safety-verdict",
            "verdict": report.verdict.name,
            "blocking": list(report.blocking),
        },
    )
    if not report.can_proceed:
        journal.append(JournalKind.ABORTED, {"reason": "safety verdict is not TRUE"})
        raise SamsungRefused(
            "safety verdict is "
            f"{report.verdict.name}; blocking: {', '.join(report.blocking) or 'none'}"
        )

    checkpoint()
    report_progress(30, "samsung: checking device PIT")
    if pit_digest_check:
        if live_pit is None:
            raise SamsungRefused(
                "no live PIT supplied; the executor refuses to flash without "
                "confirming the device's partition layout matches the plan"
            )
        if live_pit.digest() != plan.pit_sha256:
            journal.append(JournalKind.ABORTED, {"reason": "live PIT does not match the plan"})
            raise SamsungRefused(
                "the device's live PIT does not match the plan's PIT; the partition "
                "layout changed since the plan was built"
            )
        journal.append(
            JournalKind.RECONCILED,
            {
                "step": "live-pit",
                "detail": "device PIT digest matches the plan",
                "pit_sha256": plan.pit_sha256,
            },
        )

    # Real Loke sessions on this device class reject a second USB session that
    # opens immediately after the previous one closes (HF-0002 flash attempt:
    # print-pit OK, flash protocol-init failed 2s later). A short settle pause
    # between the live-PIT read and the write session lets Loke close cleanly.
    if real:
        time.sleep(_SESSION_SETTLE_S)
    # One Heimdall invocation for the whole write set (one Loke session).
    # Observed on-device (HF-0002 flash attempts): this Loke accepts only one
    # protocol initialisation per Download-Mode entry — even a cleanly ended
    # session (Heimdall v2, exit 0) wedges the next init. v1.4.2's protocol
    # layer additionally failed the second file's end-of-transfer confirmation
    # in a multi-file session; v2.1.0 rewrote that layer, so the batch goes in
    # a single session and per-partition evidence is parsed from the
    # "<partition> upload successful" lines. Every partition lands in the
    # journal so an interrupted run can be continued partition-wise.
    started = datetime.now(UTC)
    unknown = sorted(already_flashed - {e.partition for e in plan.entries})
    if unknown:
        raise SamsungRefused(
            "--already-flashed names partitions not in this plan: " + ", ".join(unknown)
        )
    pending = [e for e in plan.entries if e.partition not in already_flashed]
    # HF-0002: this Loke reliably confirms at most two file transfers per
    # Download-Mode entry; a third upload reaches 100% but its end-of-transfer
    # confirmation never arrives. ``stop_after`` caps the write set so an
    # operator-paced run writes exactly the partitions a session can confirm.
    deferred: list[str] = []
    if stop_after is not None:
        if stop_after < 1:
            raise SamsungRefused("--stop-after must be at least 1")
        deferred = [e.partition for e in pending[stop_after:]]
        pending = pending[:stop_after]
    # HF-0003: the Loke accepts ~3 sequences (~90 MiB) per Download-Mode entry
    # and NAKs the next sequence's data forever. Classify the write set before
    # any USB traffic; refuse images above the budget instead of spending a
    # session on a write the device cannot accept.
    budget_analysis = analyze_entries(pending)
    if budget_analysis.unflashable:
        journal.append(
            JournalKind.RECONCILED,
            {
                "step": "transfer-budget",
                **budget_analysis.to_dict(),
            },
        )
        details = "; ".join(
            f"{entry.partition} ({entry.size} B, {entry.sequences} sequences) -> "
            f"{entry.route}: {entry.reason}"
            for entry in budget_analysis.unflashable
        )
        journal.append(
            JournalKind.ABORTED,
            {"reason": "write set exceeds the Heimdall transfer budget", "detail": details},
        )
        raise SamsungRefused(
            "these partitions exceed the Heimdall transfer budget on this device class: "
            f"{details}; exclude them with --skip-partition or --already-flashed "
            "(citations: HF-0003)"
        )
    journal.append(
        JournalKind.RECONCILED,
        {
            "step": "transfer-budget",
            "partitions": [entry.partition for entry in budget_analysis.flashable],
            "detail": "every pending image fits the measured session transfer budget",
        },
    )
    # Image-fit check with exact integer arithmetic. Heimdall's own check is
    # bypassed (--skip-size-check) because its Windows build overflows 32-bit
    # unsigned long for multi-gigabyte images (HF-0002): a 9.65 GB partition
    # wraps to ~1.06 GB and a fitting 8.59 GB super.img is refused. Cairn
    # performs the equivalent check here; a PIT is mandatory for it.
    fit_pit = live_pit if live_pit is not None else pinned_pit
    if fit_pit is None:
        raise SamsungRefused(
            "no device PIT available for the image-fit check; provide --pit "
            "(the digest-verified PIT dump) or run without --resume-from"
        )
    by_name = {e.partition_name: e for e in fit_pit.entries}
    sparse_expanded: dict[str, int] = {}
    for entry in pending:
        pit_entry = by_name.get(entry.partition)
        if pit_entry is None:
            raise SamsungRefused(f"partition {entry.partition!r} is not in the device PIT")
        if is_sparse_image(entry.image_path):
            info = inspect_sparse_image(entry.image_path)
            sparse_expanded[entry.partition] = info.expanded_size
        if pit_entry.block_count == 0:
            continue  # dynamically sized (e.g. userdata); nothing to compare
        block_size = 4096 if "UFS" in pit_entry.device_type else 512
        capacity = pit_entry.block_count * block_size
        write_size = sparse_expanded.get(entry.partition, entry.size)
        if write_size > capacity:
            raise SamsungRefused(
                f"image for {entry.partition!r} ({write_size} bytes) does not fit "
                f"the partition ({capacity} bytes)"
            )
    journal.append(
        JournalKind.RECONCILED,
        {
            "step": "image-fit",
            "partitions": sorted(e.partition for e in pending),
            "sparse_expanded_sizes": sparse_expanded,
            "detail": "every image fits its partition (exact arithmetic)",
        },
    )
    # Pack the verified PIT to the binary form and hand it to Heimdall: with a
    # local --pit the flash session skips the device-PIT download, preserving
    # one of the ~two upload confirmations this Loke grants per entry.
    pit_binary_path = journal_path.parent / (journal_path.stem + "_local_pit.bin")
    pit_binary_path.write_bytes(fit_pit.to_binary())
    for skipped in plan.entries:
        if skipped.partition in already_flashed:
            journal.append(
                JournalKind.RECONCILED,
                {
                    "step": "heimdall-flash",
                    "partition": skipped.partition,
                    "detail": "skipped: marked already flashed in a prior run",
                },
            )
    journal.append(
        JournalKind.STEP_STARTED,
        {
            "step": "heimdall-flash",
            "partitions": sorted(e.partition for e in pending),
            "already_flashed": sorted(already_flashed),
        },
    )
    completed: list[str] = []
    output_tail = ""
    total_duration = 0.0
    if pending:
        # Cancellation before the write session starts leaves the journal
        # resumable; once Heimdall starts, the batch step runs to completion.
        checkpoint()
        report_progress(50, "samsung: flashing " + ", ".join(e.partition for e in pending))
        if real:
            time.sleep(_SESSION_SETTLE_S)
        journal.append(
            JournalKind.STEP_STARTED,
            {
                "step": "heimdall-flash",
                "partition": pending[0].partition,
                "batch": [e.partition for e in pending],
            },
        )
        # --resume is Heimdall's contract for an action that FOLLOWS another
        # action in the same Download-Mode entry (HF-0002: a first action with
        # --resume fails the session begin on this Loke). When this run read
        # the live PIT itself, the flash is a follow-up; a resumed run skips
        # that read, so its flash is the entry's first action.
        result = transport.flash(
            {e.partition: e.image_path for e in pending},
            timeout_s=7200.0,
            resume=live_pit is not None,
            skip_size_check=True,
            pit_file=pit_binary_path,
            tee_path=journal_path.parent / (journal_path.stem + "_flash_live.log"),
        )
        output_tail = result.output
        total_duration += result.duration_s
        # The bytes of a partition upload reliably complete and Heimdall
        # prints "<partition> upload successful"; that line is the write
        # evidence. When the session itself ends uncleanly (exit != 0) the
        # confirmed uploads are still journaled with a warning; the first
        # partition without upload evidence is a hard stop.
        for entry in pending:
            partition = entry.partition
            if f"{partition} upload successful" not in result.output:
                diagnosis = classify_heimdall_output(
                    result.output,
                    exit_code=result.exit_code,
                    partition=partition,
                )
                journal.append(
                    JournalKind.STEP_FAILED,
                    {
                        "step": "heimdall-flash",
                        "partition": partition,
                        "exit_code": result.exit_code,
                        "output": result.output[:2000],
                        "diagnosis": diagnosis.to_dict(),
                    },
                )
                journal.append(JournalKind.ABORTED, {"completed": sorted(completed)})
                raise SamsungRefused(
                    f"heimdall flash failed on partition {partition!r} (exit "
                    f"{result.exit_code}, {diagnosis.code}: {diagnosis.summary}): "
                    f"{result.output.strip()[-500:]}; completed so "
                    f"far: {', '.join(sorted(completed)) or 'none'}; resume with "
                    f"--already-flashed; next: {diagnosis.remediation}"
                )
            record: dict[str, object] = {
                "step": "heimdall-flash",
                "partition": partition,
                "duration_s": round(result.duration_s / len(pending), 3),
            }
            if not result.ok:
                record["warning"] = (
                    "upload successful but session-end unconfirmed "
                    f"(exit {result.exit_code}); treated as written on the "
                    "upload-successful evidence"
                )
            journal.append(JournalKind.STEP_DONE, record)
            completed.append(partition)
            report_progress(
                50 + int(40 * len(completed) / max(1, len(pending))),
                f"samsung: confirmed {partition}",
            )
    finished = datetime.now(UTC)
    journal.append(
        JournalKind.STEP_DONE,
        {
            "step": "heimdall-flash",
            "duration_s": round((finished - started).total_seconds(), 3),
        },
    )
    if deferred:
        # Operator-capped run: the flash is intentionally partial. Journal an
        # interrupted (not completed) outcome so the continuation is licensed.
        journal.append(
            JournalKind.ABORTED,
            {
                "completed": sorted(set(completed) | already_flashed),
                "deferred": sorted(deferred),
                "detail": "operator stop-after cap; continue with --already-flashed",
            },
        )
        return SamsungExecuteResult(
            ok=False,
            simulated=simulated,
            journal_path=journal_path,
            flashed=tuple(sorted(set(completed) | already_flashed)),
            output=output_tail[:4000],
            duration_s=total_duration,
        )
    journal.append(JournalKind.COMPLETED, {"partitions": sorted(set(completed) | already_flashed)})
    return SamsungExecuteResult(
        ok=True,
        simulated=simulated,
        journal_path=journal_path,
        flashed=tuple(sorted(set(completed) | already_flashed)),
        output=output_tail[:4000],
        duration_s=total_duration,
    )


def wipe_samsung(
    plan: SamsungFlashPlan,
    *,
    transport: HeimdallTool | SimulatedHeimdall,
    real: bool,
    journal_path: Path,
    consent: str | None,
    device_model: str | None,
    device_binary_floor: int | None,
    live_pit: Pit | None = None,
    pit_digest_check: bool = True,
    approval_token: str | None = None,
    approval_key: bytes | None = None,
    now: datetime | None = None,
) -> SamsungWipeResult:
    """Request the Odin protocol's own factory reset (erase userdata).

    This is a destructive Download-Mode session command (0x64/0x07), not a
    host write: the bootloader erases userdata in place, which also clears a
    forgotten screen lock (ADR-034, ADR-044). It does NOT bypass FRP: if the
    device still asks for the previously synced account after the erase, that
    is the expected FRP state and Cairn stops there (hard rule 5).

    Every gate of ``execute_samsung`` still applies: pinned Heimdall version,
    typed consent sentence, Samsung approval token for real runs, the Samsung
    rule subset, the live-PIT digest check, and the hash-chained journal.
    Success requires the device's own erase-confirmation response (V0: the
    erase confirmation is the evidence; userdata is not read back).
    """
    if now is None:
        now = datetime.now(UTC)
    checkpoint()
    report_progress(5, "samsung: validating plan and approval for factory reset")
    simulated = isinstance(transport, SimulatedHeimdall)
    if real and simulated:
        raise SamsungRefused(
            "--real requires the pinned Heimdall transport; a simulated transport "
            "cannot perform a real wipe (ADR-027)"
        )
    if not real and not simulated:
        raise SamsungRefused(
            "real Heimdall transport supplied without --real; pass --simulate to rehearse"
        )
    if (approval_token is None) != (approval_key is None):
        raise SamsungRefused("Samsung approval token and key must be supplied together")
    if real and approval_token is None:
        raise SamsungRefused(
            "real Samsung factory reset requires a signed approval token and key; issue "
            "one with `cairn samsung approval issue` (ADR-039, KU-036)"
        )
    heimdall_version = transport.require_pinned_version()
    if heimdall_version != plan.heimdall_version:
        raise SamsungRefused(
            f"plan was built for Heimdall {plan.heimdall_version!r} but the pinned "
            f"transport reports {heimdall_version!r}; rebuild the plan with the "
            "current pinned tool"
        )
    journal = Journal.create(
        journal_path,
        {
            "transport": "heimdall-simulated" if simulated else "heimdall-real",
            "operation": "erase-userdata",
            "plan_sha256": plan.plan_sha256,
            "model": plan.model,
            "pda_version": plan.pda_version,
            "csc_version": plan.csc_version,
            "heimdall_version": heimdall_version,
            "approval_required": real,
        },
    )

    checkpoint()
    # A factory reset always destroys userdata, so the exact typed wipe
    # sentence is required regardless of which CSC slot built the plan.
    expected = wipe_consent_sentence(plan.model or "", plan.csc_version or "")
    if consent is None or consent.strip() != expected:
        journal.append(JournalKind.ABORTED, {"reason": "wipe consent sentence missing"})
        raise SamsungRefused(f"a factory reset needs the exact typed sentence:\n  {expected}")
    recovery_check = CheckState(
        state=Tri.TRUE,
        detail="operator typed the exact wipe acknowledgment and accepted service risk",
        evidence_ids=("consent:wipe",),
    )
    journal.append(JournalKind.RECONCILED, {"step": "consent", "detail": recovery_check.detail})

    _verify_samsung_approval(
        plan,
        journal=journal,
        token=approval_token,
        key=approval_key,
        device_model=device_model,
        device_binary_floor=device_binary_floor,
        consent=consent,
        heimdall_version=heimdall_version,
    )

    partition_check = CheckState(
        state=Tri.TRUE,
        detail=(
            f"all {len(plan.entries)} plan entries map to PIT partitions; "
            "none is a protected partition; erase-userdata targets userdata only"
        ),
        # userdata is not a plan entry, so the fact that the session command
        # targets only userdata is its own evidence reference (SR-023).
        evidence_ids=(
            "wipe:userdata:session-0x07",
            *(f"img:{e.partition}:{e.sha256[:16]}" for e in plan.entries),
        ),
    )
    binary_check = _binary_floor_check(plan, device_binary_floor)
    engine = samsung_rule_engine()
    evidence_ids, package_product = _identity_evidence(plan)
    device_product = normalize_model(device_model)
    context = SafetyContext(
        samsung_recovery_path=recovery_check,
        samsung_partitions=partition_check,
        samsung_binary_floor=binary_check,
        identity_evidence_ids=evidence_ids,
        package_identity=PackageIdentity(product=package_product),
        device_identity=(
            DeviceIdentity(product=device_product) if device_product is not None else None
        ),
    )
    report = engine.evaluate(context, now=now)
    journal.append(
        JournalKind.RECONCILED,
        {
            "step": "safety-verdict",
            "verdict": report.verdict.name,
            "blocking": list(report.blocking),
        },
    )
    if not report.can_proceed:
        journal.append(JournalKind.ABORTED, {"reason": "safety verdict is not TRUE"})
        raise SamsungRefused(
            "safety verdict is "
            f"{report.verdict.name}; blocking: {', '.join(report.blocking) or 'none'}"
        )

    checkpoint()
    report_progress(30, "samsung: checking device PIT before factory reset")
    if pit_digest_check:
        if live_pit is None:
            raise SamsungRefused(
                "no live PIT supplied; the executor refuses to wipe without "
                "confirming the device's partition layout matches the plan"
            )
        if live_pit.digest() != plan.pit_sha256:
            journal.append(JournalKind.ABORTED, {"reason": "live PIT does not match the plan"})
            raise SamsungRefused(
                "the device's live PIT does not match the plan's PIT; the partition "
                "layout changed since the plan was built"
            )
        journal.append(
            JournalKind.RECONCILED,
            {
                "step": "live-pit",
                "detail": "device PIT digest matches the plan",
                "pit_sha256": plan.pit_sha256,
            },
        )

    if real:
        time.sleep(_SESSION_SETTLE_S)
    journal.append(
        JournalKind.STEP_STARTED,
        {
            "step": "heimdall-wipe",
            "operation": "erase-userdata",
            "detail": "Odin session command 0x64/0x07 (factory reset; no host write)",
        },
    )
    started = datetime.now(UTC)
    result = transport.erase_userdata(
        timeout_s=900.0,
        tee_path=journal_path.parent / (journal_path.stem + "_wipe_live.log"),
    )
    duration = round(result.duration_s, 3)
    if not result.ok:
        diagnosis = classify_heimdall_output(
            result.output, exit_code=result.exit_code, partition="userdata"
        )
        journal.append(
            JournalKind.STEP_FAILED,
            {
                "step": "heimdall-wipe",
                "operation": "erase-userdata",
                "exit_code": result.exit_code,
                "output": result.output[:2000],
                "diagnosis": diagnosis.to_dict(),
            },
        )
        journal.append(JournalKind.ABORTED, {"reason": "erase-userdata not confirmed"})
        raise SamsungRefused(
            f"heimdall erase-userdata was not confirmed by the device "
            f"(exit {result.exit_code}, {diagnosis.code}: {diagnosis.summary}); "
            f"next: {diagnosis.remediation}"
        )
    journal.append(
        JournalKind.STEP_DONE,
        {
            "step": "heimdall-wipe",
            "operation": "erase-userdata",
            "duration_s": duration,
            "verification_level": "V0",
            "evidence": "device confirmed userdata erase (factory reset); no read-back",
        },
    )
    finished = datetime.now(UTC)
    journal.append(
        JournalKind.COMPLETED,
        {
            "operation": "erase-userdata",
            "max_verification_level": "V0",
            "duration_s": round((finished - started).total_seconds(), 3),
            "detail": "factory reset confirmed; FRP state is not bypassed or evaluated",
        },
    )
    report_progress(100, "samsung: userdata erase confirmed")
    return SamsungWipeResult(
        ok=True,
        simulated=simulated,
        journal_path=journal_path,
        output=result.output[:4000],
        duration_s=result.duration_s,
    )


def _verify_samsung_approval(
    plan: SamsungFlashPlan,
    *,
    journal: Journal,
    token: str | None,
    key: bytes | None,
    device_model: str | None,
    device_binary_floor: int | None,
    consent: str | None,
    heimdall_version: str,
) -> SamsungApprovalVerdict | None:
    if token is None or key is None:
        journal.append(
            JournalKind.RECONCILED,
            {
                "step": "samsung-approval",
                "state": "NOT_REQUIRED",
                "detail": "simulated rehearsal without a token; real writes require one",
            },
        )
        return None
    try:
        current: SamsungApprovalInputs = samsung_approval_inputs(
            plan,
            device_model=device_model,
            device_binary_floor=device_binary_floor,
            wipe_consent=consent,
            heimdall_version=heimdall_version,
        )
        verdict = verify_samsung_approval(token, key, current)
    except SamsungApprovalError as exc:
        journal.append(
            JournalKind.RECONCILED,
            {
                "step": "samsung-approval",
                "state": Tri.FALSE.name,
                "detail": str(exc),
            },
        )
        journal.append(
            JournalKind.ABORTED,
            {"reason": "Samsung approval inputs could not be checked"},
        )
        raise SamsungRefused(f"Samsung approval could not be checked: {exc}") from exc
    journal.append(
        JournalKind.RECONCILED,
        {
            "step": "samsung-approval",
            "state": verdict.state.name,
            "token_sha256": verdict.token_sha256,
            "binding_sha256": verdict.binding_sha256,
            "key_id": verdict.key_id,
            "mismatches": list(verdict.mismatches),
            "warnings": list(verdict.warnings),
        },
    )
    if verdict.state is not Tri.TRUE:
        journal.append(
            JournalKind.ABORTED,
            {"reason": "Samsung approval verdict is not TRUE"},
        )
        raise SamsungRefused(
            f"Samsung approval verdict is {verdict.state.name}: " + "; ".join(verdict.reasons)
        )
    return verdict


def _binary_floor_check(plan: SamsungFlashPlan, device_floor: int | None) -> CheckState:
    if device_floor is None:
        return CheckState(
            state=Tri.UNKNOWN,
            detail="the device's Knox binary floor was not stated by the operator",
        )
    if plan.binary_version is None:
        return CheckState(
            state=Tri.UNKNOWN,
            detail="the package's binary version did not match the version grammar",
        )
    if plan.binary_version < device_floor:
        return CheckState(
            state=Tri.FALSE,
            detail=(
                f"package binary U{plan.binary_version} is below the device's floor "
                f"U{device_floor}; a downgrade bricks the device (Knox eFuse)"
            ),
            evidence_ids=(f"floor:device-U{device_floor}:package-U{plan.binary_version}",),
        )
    return CheckState(
        state=Tri.TRUE,
        detail=(
            f"package binary U{plan.binary_version} is at or above the device floor U{device_floor}"
        ),
        evidence_ids=(f"floor:device-U{device_floor}:package-U{plan.binary_version}",),
    )


def _identity_evidence(plan: SamsungFlashPlan) -> tuple[tuple[str, ...], str]:
    """Return the identity evidence ids and the normalized package model.

    Raises when the package's model could not be parsed: an unparsable
    identity never becomes a Samsung safety context.
    """
    if plan.model is None:
        raise VerificationError(
            "the package's model could not be parsed; refusing to build a Samsung context"
        )
    normalized = normalize_model(plan.model)
    if normalized is None:  # pragma: no cover - guarded by the check above
        raise VerificationError("the package's model normalized to an empty string")
    return (f"pkg-model:{plan.model}:{plan.pda_version or 'UNKNOWN'}",), normalized
