"""Evidence-gated Samsung rescue planner and plan builder.

The Galaxy A06 firmware ``A065FXXS7BYJ1`` rejects Download-Mode erase-userdata
``0x64/0x07`` with a NACK (HF-0006). Cairn does not retry a dead command or
invent a protocol bypass. Instead this module searches a finite, cited catalogue
of legal rescue routes, scores each route with deterministic tri-state evidence,
and builds a normal Samsung flash plan for the best buildable route.

Routes in order of directness:

``recovery-wipe``
    The phone's own recovery factory reset. No host write. Requires the
    operator to confirm the menu exists (HF-0006 remedy).
``recovery-reflash``
    Extract only the matching stock ``recovery`` image from a verified AP
    package and flash that small partition through the pinned Heimdall path
    (HF-0002, HF-0003). A stock recovery menu restores the wipe option.
``sparse-userdata``
    Build a tiny Android sparse image that expands to a full userdata zero
    overwrite, avoiding the NACKed erase command. The transfer stays inside the
    measured HF-0003 session budget. Hardware acceptance on this firmware is
    UNKNOWN until a lab finding records it.
``fastboot-unlocked``
    If the bootloader is legitimately unlocked and fastboot is available, the
    existing fastboot path may erase userdata. Cairn never unlocks a bootloader.
``official-service``
    Official Samsung service or Smart Switch emergency recovery. Always a
    cited stop path, never an automatic write.
``odin-style-userdata``
    Documented Odin-style transfer path for oversized raw images. Tracked as
    UNKNOWN (KU-037) until a real A06 run proves it; not buildable here.

The planner only chooses among legal actions. It never removes a safety gate,
approval binding, PIT check, or typed consent requirement. Plan execution uses
the existing simulator-first ``cairn.samsung.execute`` gate stack.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from cairn.core.errors import CairnError, VerificationError
from cairn.core.playbooks import remedy_by_code
from cairn.core.tristate import Tri
from cairn.samsung.package import PROTECTED_PARTITIONS, Member, SamsungPackage
from cairn.samsung.pit import Pit, PitEntry
from cairn.samsung.plan import (
    FlashEntry,
    SamsungFlashPlan,
    build_flash_entries,
    wipe_consent_sentence,
)
from cairn.samsung.sparse import (
    DEFAULT_BLOCK_BYTES,
    SparseImageInfo,
    sparse_zero_image_size,
    write_sparse_zero_image,
)
from cairn.samsung.transfer import analyze_entries

RESCUE_SCHEMA_VERSION: Final = 1
RESCUE_JSON_KIND: Final = "cairn.samsung-rescue"

STRATEGY_RECOVERY_WIPE: Final = "recovery-wipe"
STRATEGY_RECOVERY_REFLASH: Final = "recovery-reflash"
STRATEGY_SPARSE_USERDATA: Final = "sparse-userdata"
STRATEGY_FASTBOOT_UNLOCKED: Final = "fastboot-unlocked"
STRATEGY_ODIN_STYLE: Final = "odin-style-userdata"
STRATEGY_OFFICIAL_SERVICE: Final = "official-service"

BUILDABLE_STRATEGIES: Final = (STRATEGY_RECOVERY_REFLASH, STRATEGY_SPARSE_USERDATA)
STRATEGY_IDS: Final = (
    STRATEGY_RECOVERY_WIPE,
    STRATEGY_RECOVERY_REFLASH,
    STRATEGY_SPARSE_USERDATA,
    STRATEGY_FASTBOOT_UNLOCKED,
    STRATEGY_ODIN_STYLE,
    STRATEGY_OFFICIAL_SERVICE,
)


class RescueUnavailable(CairnError):
    """No cited rescue route is buildable for the given evidence."""

    code = "SAMSUNG_RESCUE_UNAVAILABLE"


@dataclass(frozen=True, slots=True)
class RescueFacts:
    """Operator-observed device mode facts; missing values stay UNKNOWN."""

    recovery_factory_reset: Tri = Tri.UNKNOWN
    bootloader_unlocked: Tri = Tri.UNKNOWN
    fastboot_available: Tri = Tri.UNKNOWN
    samsung_download_mode: Tri = Tri.UNKNOWN

    def to_dict(self) -> dict[str, str]:
        return {
            "recovery_factory_reset": self.recovery_factory_reset.name,
            "bootloader_unlocked": self.bootloader_unlocked.name,
            "fastboot_available": self.fastboot_available.name,
            "samsung_download_mode": self.samsung_download_mode.name,
        }


@dataclass(frozen=True, slots=True)
class RescueCandidate:
    """One evaluated legal rescue route."""

    strategy: str
    title: str
    summary: str
    route: str
    state: Tri
    reasons: tuple[str, ...]
    steps: tuple[str, ...]
    citations: tuple[str, ...]
    requires_host_write: bool
    buildable: bool
    evidence_status: str

    def to_dict(self) -> dict[str, object]:
        return {
            "strategy": self.strategy,
            "title": self.title,
            "summary": self.summary,
            "route": self.route,
            "state": self.state.name,
            "reasons": list(self.reasons),
            "steps": list(self.steps),
            "citations": list(self.citations),
            "requires_host_write": self.requires_host_write,
            "buildable": self.buildable,
            "evidence_status": self.evidence_status,
        }


@dataclass(frozen=True, slots=True)
class RescueReport:
    """Complete evaluated route matrix for one package/PIT/device context."""

    model: str | None
    pda_version: str | None
    facts: RescueFacts
    candidates: tuple[RescueCandidate, ...]
    recommended: str | None
    blockers: tuple[str, ...]
    notes: tuple[str, ...]

    def candidate(self, strategy: str) -> RescueCandidate | None:
        for item in self.candidates:
            if item.strategy == strategy:
                return item
        return None

    def to_dict(self) -> dict[str, object]:
        recommended_candidate = (
            self.candidate(self.recommended) if self.recommended is not None else None
        )
        next_action = recommended_candidate.to_dict() if recommended_candidate is not None else None
        return {
            "kind": RESCUE_JSON_KIND,
            "schema_version": RESCUE_SCHEMA_VERSION,
            "model": self.model,
            "pda_version": self.pda_version,
            "facts": self.facts.to_dict(),
            "recommended": self.recommended,
            "next_action": next_action,
            "candidates": [item.to_dict() for item in self.candidates],
            "blockers": list(self.blockers),
            "notes": list(self.notes),
        }


@dataclass(frozen=True, slots=True)
class RescueOutcome:
    """Evaluation plus an optional built plan for the selected route."""

    report: RescueReport
    selected_strategy: str
    plan: SamsungFlashPlan | None
    sparse_image: SparseImageInfo | None
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        payload = self.report.to_dict()
        payload["selected_strategy"] = self.selected_strategy
        payload["plan_sha256"] = self.plan.plan_sha256 if self.plan is not None else None
        payload["sparse_image"] = (
            self.sparse_image.to_dict() if self.sparse_image is not None else None
        )
        if self.plan is not None:
            payload["wipe"] = self.plan.wipe
            payload["entry_count"] = len(self.plan.entries)
            payload["consent_sentence"] = (
                wipe_consent_sentence(self.plan.model, self.plan.csc_version)
                if self.plan.wipe
                else None
            )
        if self.notes:
            payload["outcome_notes"] = list(self.notes)
        return payload


def tri_from_optional_bool(value: object) -> Tri:
    """Map an optional JSON/CLI boolean to TRUE/FALSE/UNKNOWN."""
    if value is None:
        return Tri.UNKNOWN
    if isinstance(value, bool):
        return Tri.from_bool(value)
    raise VerificationError("rescue facts must be booleans or omitted")


def facts_from_mapping(raw: Mapping[str, object] | None) -> RescueFacts:
    if raw is None:
        return RescueFacts()
    return RescueFacts(
        recovery_factory_reset=tri_from_optional_bool(raw.get("recovery_factory_reset")),
        bootloader_unlocked=tri_from_optional_bool(raw.get("bootloader_unlocked")),
        fastboot_available=tri_from_optional_bool(raw.get("fastboot_available")),
        samsung_download_mode=tri_from_optional_bool(raw.get("samsung_download_mode")),
    )


def evaluate_rescue(
    *,
    package: SamsungPackage | None,
    pit: Pit | None,
    facts: RescueFacts | None = None,
    userdata_size: int | None = None,
    lz4_supplied: bool = False,
) -> RescueReport:
    """Evaluate every cited rescue route with deterministic tri-state evidence."""
    facts = facts or RescueFacts()
    recovery_member = _recovery_member(package, pit)
    userdata_entry = pit.by_partition().get("userdata") if pit is not None else None
    effective_userdata_size, size_reasons = _effective_userdata_size(userdata_entry, userdata_size)

    recovery_wipe = _evaluate_recovery_wipe(facts)
    recovery_reflash = _evaluate_recovery_reflash(
        package, pit, recovery_member, lz4_supplied=lz4_supplied
    )
    sparse_userdata = _evaluate_sparse_userdata(
        package,
        userdata_entry,
        effective_userdata_size,
        size_reasons,
        userdata_size,
    )
    fastboot = _evaluate_fastboot(facts)
    odin_style = _evaluate_odin_style(package, userdata_entry)
    official = _official_service()

    candidates = (
        recovery_wipe,
        recovery_reflash,
        sparse_userdata,
        fastboot,
        odin_style,
        official,
    )
    recommended = _recommend(candidates, facts)
    blockers = tuple(
        f"{item.strategy}: {reason}"
        for item in candidates
        if item.state.is_false
        for reason in item.reasons[:1]
    )
    notes: list[str] = []
    if package is None:
        notes.append("No firmware package supplied; package-dependent routes are UNKNOWN.")
    if pit is None:
        notes.append("No PIT dump supplied; partition-dependent routes are UNKNOWN.")
    if not facts.samsung_download_mode.is_true:
        notes.append(
            "Download-Mode presence is "
            f"{facts.samsung_download_mode.name}; confirm the phone is in Download Mode "
            "before any real plan execution."
        )
    return RescueReport(
        model=package.model if package is not None else None,
        pda_version=package.pda_version if package is not None else None,
        facts=facts,
        candidates=candidates,
        recommended=recommended,
        blockers=blockers,
        notes=tuple(notes),
    )


def build_rescue_plan(
    *,
    package: SamsungPackage,
    pit: Pit,
    images_dir: Path,
    heimdall_version: str,
    strategy: str = "auto",
    facts: RescueFacts | None = None,
    userdata_size: int | None = None,
    lz4_binary: Path | None = None,
) -> RescueOutcome:
    """Select and build the best cited rescue plan, or report a no-plan route."""
    if strategy not in ("auto", *STRATEGY_IDS):
        raise VerificationError(
            f"unknown rescue strategy {strategy!r}; choose auto or one of "
            + ", ".join(STRATEGY_IDS)
        )
    facts = facts or RescueFacts()
    report = evaluate_rescue(
        package=package,
        pit=pit,
        facts=facts,
        userdata_size=userdata_size,
        lz4_supplied=lz4_binary is not None,
    )
    selected = report.recommended if strategy == "auto" else strategy
    if selected is None:
        raise RescueUnavailable(
            "no rescue route has enough evidence; supply the missing package, PIT, "
            "or device-mode facts"
        )
    candidate = report.candidate(selected)
    if candidate is None:
        raise VerificationError(f"unknown rescue strategy {selected!r}")
    if not candidate.state.is_true:
        detail = "; ".join(candidate.reasons) or "route is not available"
        raise RescueUnavailable(f"rescue strategy {selected!r} is not available: {detail}")
    if not candidate.buildable:
        return RescueOutcome(
            report=report,
            selected_strategy=selected,
            plan=None,
            sparse_image=None,
            notes=(
                "This route is operator or official-service action; it does not produce "
                "a host flash plan.",
            ),
        )

    if selected == STRATEGY_RECOVERY_REFLASH:
        plan = build_recovery_reflash_plan(
            package=package,
            pit=pit,
            images_dir=images_dir,
            heimdall_version=heimdall_version,
            lz4_binary=lz4_binary,
        )
        return RescueOutcome(
            report=report,
            selected_strategy=selected,
            plan=plan,
            sparse_image=None,
            notes=(
                "Stock recovery flash planned; boot the stock recovery menu after the "
                "gated write and choose Wipe data/factory reset.",
            ),
        )
    if selected == STRATEGY_SPARSE_USERDATA:
        plan, info = build_sparse_userdata_plan(
            package=package,
            pit=pit,
            images_dir=images_dir,
            heimdall_version=heimdall_version,
            userdata_size=userdata_size,
        )
        return RescueOutcome(
            report=report,
            selected_strategy=selected,
            plan=plan,
            sparse_image=info,
            notes=(
                "Sparse zero-overwrite plan is simulation-buildable; actual firmware "
                "acceptance is UNKNOWN until a hardware finding records it (KU-040).",
            ),
        )
    raise VerificationError(f"strategy {selected!r} is not buildable")


def build_recovery_reflash_plan(
    *,
    package: SamsungPackage,
    pit: Pit,
    images_dir: Path,
    heimdall_version: str,
    lz4_binary: Path | None = None,
) -> SamsungFlashPlan:
    """Build a one-partition stock recovery flash plan (no wipe)."""
    if package.ap is None:
        raise VerificationError("recovery reflash requires the official AP package slot")
    if package.ap.integrity == "unverified":
        raise VerificationError(
            "the AP archive has unverified download integrity; supply the publisher "
            "MD5 before it can enter a rescue plan"
        )
    if package.model is None or package.pda_version is None or package.binary_version is None:
        raise VerificationError(
            "AP package identity is incomplete (model, PDA version, or binary version); "
            "refusing to guess"
        )
    # Only the AP slot may supply the recovery image. Build from an AP-only view so
    # a duplicate member in a later slot (for example CSC) cannot supersede it.
    ap_package = replace(package, bl=None, cp=None, csc=None)
    built = build_flash_entries(
        ap_package,
        pit,
        images_dir=images_dir,
        lz4_binary=lz4_binary,
        only_partitions=("recovery",),
    )
    if len(built.entries) != 1 or built.entries[0].partition != "recovery":
        raise VerificationError(
            "recovery reflash package did not yield exactly one recovery image entry"
        )
    return SamsungFlashPlan(
        model=package.model,
        pda_version=package.pda_version,
        csc_version=package.csc_version,
        binary_version=package.binary_version,
        wipe=False,
        entries=built.entries,
        skipped=built.skipped,
        images_dir=Path(images_dir),
        heimdall_version=heimdall_version,
        pit_sha256=pit.digest(),
    )


def build_sparse_userdata_plan(
    *,
    package: SamsungPackage,
    pit: Pit,
    images_dir: Path,
    heimdall_version: str,
    userdata_size: int | None,
) -> tuple[SamsungFlashPlan, SparseImageInfo]:
    """Build a one-entry sparse zero-overwrite userdata plan."""
    _require_verified_package(package)
    if package.ap is None:
        raise VerificationError("sparse userdata rescue requires the official AP package slot")
    if package.csc is None or package.csc_version is None:
        raise VerificationError(
            "sparse userdata rescue needs a verified CSC or HOME_CSC slot for the "
            "exact wipe-consent sentence"
        )
    if package.model is None or package.pda_version is None or package.binary_version is None:
        raise VerificationError(
            "sparse userdata rescue needs a parsable model, PDA version, and binary version"
        )
    by_partition = pit.by_partition()
    userdata = by_partition.get("userdata")
    if userdata is None:
        raise VerificationError("device PIT has no userdata partition")
    expanded_size, reasons = _effective_userdata_size(userdata, userdata_size)
    if expanded_size is None:
        raise VerificationError("; ".join(reasons) or "userdata expanded size is missing")
    if expanded_size % DEFAULT_BLOCK_BYTES != 0:
        raise VerificationError(
            f"userdata expanded size {expanded_size} is not a multiple of {DEFAULT_BLOCK_BYTES}"
        )
    images_dir = Path(images_dir)
    image_path = images_dir / "userdata.sparse.img"
    info = write_sparse_zero_image(image_path, expanded_size)
    entry = FlashEntry(
        partition="userdata",
        image_path=image_path,
        sha256=info.sha256,
        size=info.file_size,
        from_role="RESCUE",
        member_name="userdata.sparse.img",
    )
    analysis = analyze_entries((entry,))
    if analysis.unflashable:
        detail = analysis.unflashable[0]
        raise VerificationError(
            f"sparse userdata image still exceeds the HF-0003 transfer budget: {detail.reason}"
        )
    if entry.partition in PROTECTED_PARTITIONS:  # pragma: no cover - guard
        raise VerificationError("userdata unexpectedly classified as protected")
    plan = SamsungFlashPlan(
        model=package.model,
        pda_version=package.pda_version,
        csc_version=package.csc_version,
        binary_version=package.binary_version,
        wipe=True,
        entries=(entry,),
        skipped=(),
        images_dir=images_dir,
        heimdall_version=heimdall_version,
        pit_sha256=pit.digest(),
    )
    return plan, info


def _evaluate_recovery_wipe(facts: RescueFacts) -> RescueCandidate:
    remedy = remedy_by_code("ERASE_USERDATA_UNSUPPORTED")
    steps = tuple(remedy.steps) if remedy is not None else ()
    citations = remedy.citations if remedy is not None else ("UNKNOWN",)
    if facts.recovery_factory_reset.is_true:
        return RescueCandidate(
            strategy=STRATEGY_RECOVERY_WIPE,
            title="Use the phone's own recovery factory reset",
            summary="The operator confirms the recovery menu offers Wipe data/factory reset.",
            route="recovery-wipe",
            state=Tri.TRUE,
            reasons=("operator confirmed the recovery factory-reset option is available",),
            steps=steps,
            citations=citations,
            requires_host_write=False,
            buildable=False,
            evidence_status="OPERATOR_CONFIRMED",
        )
    if facts.recovery_factory_reset.is_false:
        reason = (
            "the phone reports no recovery factory-reset option; use stock-recovery "
            "reflash, sparse userdata, or official service"
        )
    else:
        reason = (
            "recovery factory-reset availability is UNKNOWN; check the menu or use "
            "stock-recovery reflash"
        )
    return RescueCandidate(
        strategy=STRATEGY_RECOVERY_WIPE,
        title="Use the phone's own recovery factory reset",
        summary="The phone's stock recovery can reformat userdata without a host write.",
        route="recovery-wipe",
        state=facts.recovery_factory_reset,
        reasons=(reason,),
        steps=steps,
        citations=citations,
        requires_host_write=False,
        buildable=False,
        evidence_status="UNKNOWN",
    )


def _evaluate_recovery_reflash(
    package: SamsungPackage | None,
    pit: Pit | None,
    recovery_member: Member | None,
    *,
    lz4_supplied: bool,
) -> RescueCandidate:
    steps = (
        "Use a verified official AP package for the exact model and firmware.",
        "Extract only recovery.img and write it to the recovery partition through the "
        "pinned Heimdall transport, one partition per Download-Mode entry.",
        "Boot the stock recovery menu with the official key combination.",
        "Select Wipe data/factory reset, then Reboot system now.",
        "If the phone asks for the previous Google or Samsung account, stop: that is "
        "FRP and Cairn never bypasses it.",
    )
    citations = ("HF-0002", "HF-0003", "HF-0006")
    if package is None:
        return _candidate(
            STRATEGY_RECOVERY_REFLASH,
            "Reflash the matching stock recovery",
            "Restore the stock recovery partition so the factory-reset menu exists.",
            "recovery-reflash",
            Tri.UNKNOWN,
            ("no firmware package was supplied; provide the official AP package",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="HYPOTHESIS",
        )
    if package.ap is None:
        return _candidate(
            STRATEGY_RECOVERY_REFLASH,
            "Reflash the matching stock recovery",
            "Restore the stock recovery partition so the factory-reset menu exists.",
            "recovery-reflash",
            Tri.FALSE,
            ("the package has no AP slot, so no recovery image can be extracted",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="HYPOTHESIS",
        )
    if package.ap.integrity == "unverified":
        return _candidate(
            STRATEGY_RECOVERY_REFLASH,
            "Reflash the matching stock recovery",
            "Restore the stock recovery partition so the factory-reset menu exists.",
            "recovery-reflash",
            Tri.FALSE,
            ("the AP archive has no appended MD5 and no publisher MD5 was supplied",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="HYPOTHESIS",
        )
    if package.model is None or package.pda_version is None or package.binary_version is None:
        return _candidate(
            STRATEGY_RECOVERY_REFLASH,
            "Reflash the matching stock recovery",
            "Restore the stock recovery partition so the factory-reset menu exists.",
            "recovery-reflash",
            Tri.FALSE,
            (
                "the AP package identity is incomplete (model, PDA version, or binary "
                "version could not be parsed)",
            ),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="HYPOTHESIS",
        )
    if pit is None:
        return _candidate(
            STRATEGY_RECOVERY_REFLASH,
            "Reflash the matching stock recovery",
            "Restore the stock recovery partition so the factory-reset menu exists.",
            "recovery-reflash",
            Tri.UNKNOWN,
            ("no PIT dump was supplied; recovery partition mapping cannot be checked",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="HYPOTHESIS",
        )
    if "recovery" not in pit.by_partition():
        return _candidate(
            STRATEGY_RECOVERY_REFLASH,
            "Reflash the matching stock recovery",
            "Restore the stock recovery partition so the factory-reset menu exists.",
            "recovery-reflash",
            Tri.FALSE,
            ("the device PIT has no recovery partition",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="HYPOTHESIS",
        )
    if recovery_member is None:
        return _candidate(
            STRATEGY_RECOVERY_REFLASH,
            "Reflash the matching stock recovery",
            "Restore the stock recovery partition so the factory-reset menu exists.",
            "recovery-reflash",
            Tri.FALSE,
            ("the AP package has no member mapping to the PIT recovery partition",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="HYPOTHESIS",
        )
    if recovery_member.compressed and not lz4_supplied:
        return _candidate(
            STRATEGY_RECOVERY_REFLASH,
            "Reflash the matching stock recovery",
            "Restore the stock recovery partition so the factory-reset menu exists.",
            "recovery-reflash",
            Tri.UNKNOWN,
            (
                "the recovery member is lz4-compressed; supply a pinned --lz4 binary to "
                "build the extraction plan",
            ),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="HYPOTHESIS",
        )
    return _candidate(
        STRATEGY_RECOVERY_REFLASH,
        "Reflash the matching stock recovery",
        "Restore the stock recovery partition so the factory-reset menu exists.",
        "recovery-reflash",
        Tri.TRUE,
        (
            "matching AP recovery member and PIT recovery partition are present; "
            "the small image fits the measured one-partition-per-entry HF-0003 cadence",
        ),
        steps,
        citations,
        requires_host_write=True,
        buildable=True,
        evidence_status="HYPOTHESIS",
    )


def _evaluate_sparse_userdata(
    package: SamsungPackage | None,
    userdata: PitEntry | None,
    expanded_size: int | None,
    size_reasons: tuple[str, ...],
    operator_size: int | None,
) -> RescueCandidate:
    steps = (
        "Use a verified official AP plus CSC/HOME_CSC package for the exact model.",
        "Build the sparse zero-overwrite userdata image sized to the userdata partition.",
        "Execute the resulting normal Samsung plan through the simulator first, then "
        "the gated real path with token, PIT, safety TRUE, and typed wipe consent.",
        "Boot the phone; if it asks for the previous Google or Samsung account, stop: "
        "that is FRP and Cairn never bypasses it.",
    )
    citations = ("HF-0003", "HF-0006")
    title = "Write a sparse zero-overwrite userdata image"
    summary = (
        "Avoid the NACKed erase command by writing a tiny sparse image that expands "
        "to a full userdata overwrite."
    )
    if package is None:
        return _candidate(
            STRATEGY_SPARSE_USERDATA,
            title,
            summary,
            "sparse-userdata",
            Tri.UNKNOWN,
            ("no firmware package was supplied; provide the official AP and CSC package",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="UNKNOWN",
        )
    if package.ap is None:
        return _candidate(
            STRATEGY_SPARSE_USERDATA,
            title,
            summary,
            "sparse-userdata",
            Tri.FALSE,
            ("the package has no AP slot for device identity",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="UNKNOWN",
        )
    if _has_unverified_file(package):
        return _candidate(
            STRATEGY_SPARSE_USERDATA,
            title,
            summary,
            "sparse-userdata",
            Tri.FALSE,
            ("at least one supplied package archive has unverified download integrity",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="UNKNOWN",
        )
    if package.csc is None or package.csc_version is None:
        return _candidate(
            STRATEGY_SPARSE_USERDATA,
            title,
            summary,
            "sparse-userdata",
            Tri.UNKNOWN,
            (
                "supply the verified CSC or HOME_CSC slot so the exact wipe-consent "
                "sentence binds the CSC version",
            ),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="UNKNOWN",
        )
    if userdata is None:
        return _candidate(
            STRATEGY_SPARSE_USERDATA,
            title,
            summary,
            "sparse-userdata",
            Tri.FALSE,
            ("the device PIT has no userdata partition",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="UNKNOWN",
        )
    if expanded_size is None:
        return _candidate(
            STRATEGY_SPARSE_USERDATA,
            title,
            summary,
            "sparse-userdata",
            Tri.UNKNOWN,
            size_reasons or ("userdata expanded size was not stated",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="UNKNOWN",
        )
    if expanded_size % DEFAULT_BLOCK_BYTES != 0:
        return _candidate(
            STRATEGY_SPARSE_USERDATA,
            title,
            summary,
            "sparse-userdata",
            Tri.FALSE,
            (f"userdata expanded size must be a multiple of {DEFAULT_BLOCK_BYTES} bytes",),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="UNKNOWN",
        )
    sparse_size = sparse_zero_image_size(expanded_size)
    budget_probe = FlashEntry(
        partition="userdata",
        image_path=Path("userdata.sparse.img"),
        sha256="0" * 64,
        size=sparse_size,
        from_role="RESCUE",
        member_name="userdata.sparse.img",
    )
    analysis = analyze_entries((budget_probe,))
    if analysis.unflashable:
        return _candidate(
            STRATEGY_SPARSE_USERDATA,
            title,
            summary,
            "sparse-userdata",
            Tri.FALSE,
            (analysis.unflashable[0].reason,),
            steps,
            citations,
            requires_host_write=True,
            buildable=True,
            evidence_status="UNKNOWN",
        )
    size_note = (
        f"expanded size {expanded_size} bytes is operator-stated because the PIT reports "
        "userdata as dynamic"
        if operator_size is not None and _is_dynamic(userdata)
        else f"expanded size {expanded_size} bytes is the PIT userdata capacity"
    )
    return _candidate(
        STRATEGY_SPARSE_USERDATA,
        title,
        summary,
        "sparse-userdata",
        Tri.TRUE,
        (
            f"sparse image is {sparse_size} bytes, one transfer sequence inside the HF-0003 "
            f"budget; {size_note}",
            "hardware acceptance of a sparse userdata image on this firmware is UNKNOWN "
            "until recorded as a hardware finding",
        ),
        steps,
        citations,
        requires_host_write=True,
        buildable=True,
        evidence_status="UNKNOWN",
    )


def _evaluate_fastboot(facts: RescueFacts) -> RescueCandidate:
    steps = (
        "Confirm the bootloader is already unlocked by the owner; Cairn never unlocks it.",
        "Boot fastbootd or fastboot on the device.",
        "Run the gated fastboot path to erase userdata or run fastboot -w.",
        "Stop if FRP appears; never bypass the account gate.",
    )
    state = facts.bootloader_unlocked.and_(facts.fastboot_available)
    reasons: list[str] = []
    if facts.bootloader_unlocked.is_false:
        reasons.append("the bootloader is locked; Cairn does not unlock bootloaders")
    elif facts.bootloader_unlocked.is_unknown:
        reasons.append("bootloader unlock state is UNKNOWN")
    if facts.fastboot_available.is_false:
        reasons.append("fastboot is not available on the device")
    elif facts.fastboot_available.is_unknown:
        reasons.append("fastboot availability is UNKNOWN")
    if state.is_true:
        reasons.append(
            "bootloader is legitimately unlocked and fastboot is available; use the "
            "existing gated fastboot path"
        )
    return _candidate(
        STRATEGY_FASTBOOT_UNLOCKED,
        "Use fastboot on an unlocked bootloader",
        "Erase userdata through the existing fastboot erase path when the owner already "
        "unlocked the bootloader.",
        "fastboot",
        state,
        tuple(reasons),
        steps,
        ("ADR-032",),
        requires_host_write=True,
        buildable=False,
        evidence_status="UNKNOWN",
    )


def _evaluate_odin_style(
    package: SamsungPackage | None,
    userdata: PitEntry | None,
) -> RescueCandidate:
    steps = (
        "Keep the verified full stock package and PIT dump.",
        "Test the documented Odin-style transfer path on a lab device and record a new "
        "hardware finding before any supported run.",
        "If the lab run proves the path, route the full userdata image through the "
        "separate pinned vendor/Odin process with hash and journal checks.",
    )
    reasons: list[str] = [
        "the documented Odin-style transfer path is not yet proven on SM-A065F "
        "firmware (KU-037); no real execution is built for it"
    ]
    if package is None:
        reasons.append("no firmware package was supplied")
    if userdata is None:
        reasons.append("no userdata PIT entry is available")
    return _candidate(
        STRATEGY_ODIN_STYLE,
        "Use the documented Odin-style userdata transfer",
        "A full userdata image may fit a documented Odin-style session, but the path "
        "still needs a real hardware finding.",
        "vendor-tool",
        Tri.UNKNOWN,
        tuple(reasons),
        steps,
        ("HF-0003", "KU-037", "ADR-044"),
        requires_host_write=True,
        buildable=False,
        evidence_status="UNKNOWN",
    )


def _official_service() -> RescueCandidate:
    return _candidate(
        STRATEGY_OFFICIAL_SERVICE,
        "Use official Samsung service or Smart Switch emergency recovery",
        "The last cited path when no legal self-service route is available.",
        "service",
        Tri.TRUE,
        (
            "official Samsung service or Smart Switch emergency recovery is always a "
            "legal stop path",
        ),
        (
            "Back up anything readable first if the phone still boots.",
            "Use Samsung Smart Switch emergency recovery or an authorized service center.",
            "Never ask a third-party service to bypass FRP, IMEI, or loader authentication.",
        ),
        ("HF-0006", "ADR-044"),
        requires_host_write=False,
        buildable=False,
        evidence_status="CITED",
    )


def _candidate(
    strategy: str,
    title: str,
    summary: str,
    route: str,
    state: Tri,
    reasons: tuple[str, ...],
    steps: tuple[str, ...],
    citations: tuple[str, ...],
    *,
    requires_host_write: bool,
    buildable: bool,
    evidence_status: str,
) -> RescueCandidate:
    return RescueCandidate(
        strategy=strategy,
        title=title,
        summary=summary,
        route=route,
        state=state,
        reasons=reasons,
        steps=steps,
        citations=citations,
        requires_host_write=requires_host_write,
        buildable=buildable,
        evidence_status=evidence_status,
    )


def _recommend(candidates: tuple[RescueCandidate, ...], facts: RescueFacts) -> str | None:
    by_id = {item.strategy: item for item in candidates}
    if facts.recovery_factory_reset.is_true:
        return STRATEGY_RECOVERY_WIPE
    for strategy in (STRATEGY_RECOVERY_REFLASH, STRATEGY_SPARSE_USERDATA):
        candidate = by_id[strategy]
        if candidate.state.is_true and candidate.buildable:
            return strategy
    fastboot = by_id[STRATEGY_FASTBOOT_UNLOCKED]
    if fastboot.state.is_true:
        return STRATEGY_FASTBOOT_UNLOCKED
    return STRATEGY_OFFICIAL_SERVICE


def _recovery_member(package: SamsungPackage | None, pit: Pit | None) -> Member | None:
    if package is None or package.ap is None or pit is None:
        return None
    recovery = pit.by_partition().get("recovery")
    if recovery is None:
        return None
    flash_name = recovery.flash_filename or "recovery.img"
    for member in package.ap.members:
        if member.base_name in (flash_name, "recovery", "recovery.img"):
            return member
    return None


def _has_unverified_file(package: SamsungPackage) -> bool:
    return any(item.integrity == "unverified" for item in package.files())


def _require_verified_package(package: SamsungPackage) -> None:
    for item in package.files():
        if item.integrity == "unverified":
            raise VerificationError(
                f"{item.role} archive {item.path.name} has unverified download integrity; "
                "supply the publisher MD5 before it can enter a rescue plan"
            )


def _is_dynamic(entry: PitEntry) -> bool:
    return int(entry.block_count) == 0


def _effective_userdata_size(
    entry: PitEntry | None,
    operator_size: int | None,
) -> tuple[int | None, tuple[str, ...]]:
    if entry is None:
        return None, ("the device PIT has no userdata partition",)
    block_count = int(entry.block_count)
    if block_count > 0:
        block_size = 4096 if "UFS" in str(entry.device_type) else 512
        capacity = block_count * block_size
        if operator_size is not None and operator_size != capacity:
            return None, (
                f"operator-stated userdata size {operator_size} does not match the PIT "
                f"capacity {capacity}; omit it or state the exact partition size",
            )
        return capacity, ()
    if operator_size is None:
        return None, (
            "the PIT reports userdata as dynamic (block count 0); state the partition size "
            "in bytes with --userdata-size (for the A06 lab device HF-0003 observed 16 GiB)",
        )
    if isinstance(operator_size, bool) or operator_size <= 0:
        return None, ("userdata size must be a positive integer number of bytes",)
    return int(operator_size), ()
