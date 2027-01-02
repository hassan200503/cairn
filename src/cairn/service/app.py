"""Application service layer: JSON operations over the audited core.

Every operation composes the same public building blocks the CLI composes —
never a parallel implementation. The local dashboard, the durable job queue,
and any future front end call this layer; transport parsing and HTTP framing
stay outside it. This layer can construct only the transcript simulator and
read-only probes (ADR-027); the CLI exposes the gated real fastboot transport
separately (ADR-032).
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import secrets
import shutil
import sys
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cairn import __version__
from cairn.adapters.device_control import DeviceControlBlocker, run_control
from cairn.adapters.fastboot import FastbootClient, ProbeResult
from cairn.adapters.prepare import PrepareError, prepare_fastboot
from cairn.adapters.screenshot import (
    ScreenshotBlockers,
    ScreenshotError,
    default_capture_manager,
    write_screenshot,
)
from cairn.advisor import AdvisorError, AdvisorService
from cairn.ai import runtime as ai_runtime
from cairn.approval.binding import ApprovalError, ApprovalInputs, ToolBinding
from cairn.approval.device import (
    build_device_binding,
    caller_device_binding,
)
from cairn.approval.session import session_approval_inputs
from cairn.approval.token import (
    MAX_TOKEN_BYTES,
    generate_approval_key,
    issue_approval,
    key_id,
    load_approval_key,
    parse_approval_token,
    verify_approval,
    write_approval_key,
)
from cairn.catalog import (
    CatalogError,
    DeviceEntry,
    load_catalog,
    load_catalog_verified,
    sign_catalog_bytes,
)
from cairn.core.errors import ConfigurationError, ProtocolError, ToolError, VerificationError
from cairn.core.evidence import EvidenceSource
from cairn.core.progress import (
    ProgressState,
    bind_progress,
    cancel_requested,
    current_progress,
    report_event,
    report_progress,
)
from cairn.core.tristate import Tri
from cairn.core.verification import VerificationLevel
from cairn.executor.executor import (
    ExecutionRequest,
    ExecutorRefused,
    SafetyGate,
    SimulatedFastbootTransport,
    execute_plan,
)
from cairn.executor.journal import JournalCorruptError, JournalWriteError
from cairn.executor.real_transport import RealFastbootTransport
from cairn.flash import (
    FlashProfileStore,
    SimulationGrantError,
    SimulationGrantStore,
    clear_detection_cache,
    discover_heimdall,
    evaluate_profile,
    probe_download_mode,
)
from cairn.flash.profile import FlashProfile, FlashProfileError, profile_from_mapping
from cairn.host.doctor import HostDoctor
from cairn.jobs import Job, JobError, JobManager
from cairn.knowledge import (
    KnowledgeError,
    explain_entry,
    list_entries,
    search_entries,
)
from cairn.package.archive import PackageError, load_package
from cairn.plan.planner import PlanError, PlanOptions, SlotPolicy, build_plan
from cairn.plan.safety import assess_plan
from cairn.provenance.avb import (
    AvbError,
    load_vbmeta,
    verify_vbmeta_chain,
    verify_vbmeta_signature,
)
from cairn.provenance.hash_index import HashIndexError, load_hash_index, verify_manifest
from cairn.provenance.trust import LockState, evaluate_lock_key
from cairn.recovery.drill import DrillError, DrillInputs, run_drill
from cairn.recovery.vault import VaultDevice, VaultError, create_vault, save_vault
from cairn.rollback.device import read_stored_rollback_indexes
from cairn.rollback.oracle import evaluate_avb_rollback
from cairn.safety.engine import SafetyContext, SafetyEngine
from cairn.samsung.approval import (
    SamsungApprovalError,
    issue_samsung_approval,
    parse_samsung_approval_token,
    samsung_approval_inputs,
    validate_samsung_issue_context,
    verify_samsung_approval,
)
from cairn.samsung.capabilities import CapabilityMemory
from cairn.samsung.driver import (
    DriverRepairError,
    check_download_driver,
    repair_download_driver,
)
from cairn.samsung.execute import (
    SamsungRefused,
    execute_samsung,
    validate_resume_journal,
    wipe_samsung,
)
from cairn.samsung.heimdall import HeimdallTool, SimulatedHeimdall
from cairn.samsung.package import SamsungPackage, inspect_package
from cairn.samsung.pit import Pit, parse_pit_file, parse_pit_text
from cairn.samsung.plan import (
    SamsungFlashPlan,
    build_flash_entries,
    load_plan,
    wipe_consent_sentence,
    write_plan,
)
from cairn.samsung.rescue import (
    RescueUnavailable,
    build_rescue_plan,
    facts_from_mapping,
)
from cairn.samsung.transfer import analyze_entries, next_session
from cairn.service.policy import RealExecutionPolicy
from cairn.sim.invocation import fastboot_simulator_prefix
from cairn.sim.transcript import TRANSCRIPT_ENV
from cairn.tools.manifest import TOOL_MANIFEST
from cairn.tools.resolve import resolve_fastboot
from cairn.tools.runner import ToolRunner
from cairn.vab.dynpart import read_dynpart
from cairn.vab.merge_state import read_merge_state
from cairn.wizard.render import session_exit_code
from cairn.wizard.runner import run_wizard
from cairn.wizard.session import SessionOutcome, WizardError, load_session
from cairn.wizard.stages import WizardOptions, reload_session_plan
from cairn.workspace.artifacts import ArtifactError, ArtifactStore


class ServiceError(Exception):
    """An operation-level failure with a stable HTTP status and message."""

    def __init__(self, message: str, *, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def _require(body: dict[str, Any], key: str) -> Any:
    value = body.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ServiceError(f"missing required field: {key}")
    return value


def _opt_path(body: dict[str, Any], key: str) -> Path | None:
    value = body.get(key)
    return None if value in (None, "") else Path(str(value))


def _opt_str(body: dict[str, Any], key: str) -> str | None:
    value = body.get(key)
    return None if value in (None, "") else str(value)


def _chain_map(body: dict[str, Any]) -> dict[str, Path]:
    chain: dict[str, Path] = {}
    for spec in body.get("chain", []) or []:
        name, separator, path_text = str(spec).partition("=")
        if not separator or not name or not path_text:
            raise ServiceError(f"malformed chain spec {spec!r}; use NAME=PATH")
        if name in chain:
            raise ServiceError(f"duplicate chain {name!r}")
        chain[name] = Path(path_text)
    return chain


_ARTIFACT_FIELDS: dict[str, str] = {
    "package_artifact": "package",
    "index_artifact": "index",
    "simulate_artifact": "simulate",
    "transcript_artifact": "simulate",
    "image_artifact": "image",
    "vbmeta_artifact": "vbmeta",
    "catalog_artifact": "catalog",
    "catalog_key_artifact": "catalog_key",
    "catalog_signature_artifact": "catalog_signature",
    "token_artifact": "token",
    "key_artifact": "key",
    "approval_artifact": "approval",
    "approval_key_artifact": "approval_key",
    "asset_artifact": "asset",
    "bl_artifact": "bl",
    "ap_artifact": "ap",
    "cp_artifact": "cp",
    "csc_artifact": "csc",
    "home_csc_artifact": "home_csc",
    "pit_artifact": "pit",
    "plan_artifact": "plan",
    "lz4_artifact": "lz4",
    "session_artifact": "session",
    "state_artifact": "state",
}


def _artifact_path(artifacts: ArtifactStore | None, ref_key: str, ref: object) -> Path:
    if artifacts is None:
        raise ServiceError(
            "the artifact workspace is not configured; supply a host path instead", status=503
        )
    if not isinstance(ref, str) or not ref.strip():
        raise ServiceError(f"{ref_key} must be an artifact id string")
    try:
        return artifacts.path(ref.strip())
    except ArtifactError as exc:
        raise ServiceError(str(exc), status=400) from exc


def resolve_artifacts(
    body: dict[str, Any],
    artifacts: ArtifactStore | None,
) -> dict[str, Any]:
    """Resolve ``*_artifact`` ids into the path fields the core expects.

    Supplying both a host path and an artifact id for the same field is refused
    as ambiguous rather than silently choosing one.
    """
    resolved = dict(body)
    for ref_key, field in _ARTIFACT_FIELDS.items():
        ref = resolved.get(ref_key)
        if ref in (None, ""):
            continue
        existing = resolved.get(field)
        if existing not in (None, ""):
            raise ServiceError(f"supply either {field!r} or {ref_key!r}, not both")
        resolved[field] = str(_artifact_path(artifacts, ref_key, ref))
        resolved.pop(ref_key, None)
    chain_artifacts = resolved.pop("chain_artifacts", None)
    if chain_artifacts not in (None, {}, []):
        if not isinstance(chain_artifacts, dict):
            raise ServiceError("chain_artifacts must be an object mapping names to artifact ids")
        chain = list(resolved.get("chain", []) or [])
        for name, ref in chain_artifacts.items():
            name_text = str(name)
            if not name_text or "=" in name_text:
                raise ServiceError(f"invalid chain artifact name {name!r}")
            path = _artifact_path(artifacts, f"chain_artifacts[{name_text}]", ref)
            chain.append(f"{name_text}={path}")
        resolved["chain"] = chain
    return resolved


def _stored_map(body: dict[str, Any]) -> dict[int, int]:
    stored: dict[int, int] = {}
    for spec in body.get("stored", []) or []:
        location_text, separator, value_text = str(spec).partition("=")
        if not separator:
            raise ServiceError(f"malformed stored spec {spec!r}; use LOCATION=VALUE")
        try:
            stored[int(location_text, 0)] = int(value_text, 0)
        except ValueError as exc:
            raise ServiceError(f"malformed stored spec {spec!r}; use integers") from exc
    return stored


def _prepared_client(
    body: dict[str, Any],
) -> tuple[FastbootClient, dict[str, object], bool]:
    """A read-only fastboot client or a transcript-replay client (ADR-027)."""
    simulate = _opt_path(body, "simulate")
    if simulate is not None:
        prefix: tuple[str, ...] = fastboot_simulator_prefix()
        extra_env = {TRANSCRIPT_ENV: str(simulate)}
        return (
            FastbootClient(prefix, runner=ToolRunner(), extra_env=extra_env),
            {
                "kind": "simulated",
                "name": "fastboot",
                "transcript": str(simulate),
                "simulated": True,
            },
            True,
        )
    fastboot = resolve_fastboot(_opt_path(body, "fastboot"))
    if fastboot is None:
        raise ServiceError("fastboot not found; supply fastboot or simulate", status=400)
    runner = ToolRunner()
    try:
        report = TOOL_MANIFEST.verify("fastboot", fastboot, runner)
    except Exception as exc:  # ToolError
        raise ServiceError(str(exc)) from exc
    return (
        FastbootClient((str(fastboot),), runner=runner),
        {
            "kind": "fastboot",
            "name": "fastboot",
            "path": str(report.path),
            "version": report.version,
            "sha256": report.sha256,
            "manifest_ok": report.ok,
            "simulated": False,
        },
        False,
    )


def _probe_payload(result: ProbeResult, *, simulated: bool) -> dict[str, object]:
    return {
        "simulated": simulated,
        "tool_ok": result.tool_ok,
        "detail": result.detail,
        "serial_present": result.serial is not None,
        "facts": [
            {
                "name": fact.name,
                "state": fact.evidence.state.name,
                "value": fact.evidence.value,
                "detail": fact.evidence.detail,
                "source": fact.evidence.source.name,
            }
            for fact in result.facts
        ],
    }


# ---------------------------------------------------------------- endpoints


def _state(_body: dict[str, Any]) -> dict[str, object]:
    return {
        "version": __version__,
        "platform": f"{platform.system()} {platform.release()}",
        "python": sys.version.split()[0],
        "levels": {level.name: level.label for level in VerificationLevel},
        "boundary": (
            "This dashboard executes writes through the transcript simulator by "
            "default (ADR-027). Real-device execution is disabled unless the local "
            "operator explicitly enables it and supplies the exact confirmation, a "
            "READY/CLEARED session, a TRUE safety verdict, and a verified approval "
            "token (ADR-032). The KU-032 external reviews remain open."
        ),
    }


def _doctor(body: dict[str, Any]) -> dict[str, object]:
    simulate = _opt_path(body, "simulate")
    fastboot_prefix: tuple[str, ...] | None = None
    fastboot_label = "not requested"
    extra_env = None
    simulated = False
    if simulate is not None:
        fastboot_prefix = fastboot_simulator_prefix()
        extra_env = {TRANSCRIPT_ENV: str(simulate)}
        fastboot_label = "transcript simulator"
        simulated = True
    elif body.get("run_link_soak"):
        fastboot = resolve_fastboot(_opt_path(body, "fastboot"))
        if fastboot is None:
            raise ServiceError("fastboot not found; supply fastboot or simulate")
        fastboot_prefix = (str(fastboot),)
        fastboot_label = str(fastboot)
    soak = int(body.get("soak", 3) or 0)
    doctor = HostDoctor(ToolRunner())
    return doctor.run(
        fastboot_prefix=fastboot_prefix,
        fastboot_label=fastboot_label,
        adb_path=None,
        serial=_opt_str(body, "serial"),
        soak_attempts=soak,
        simulated=simulated,
        fastboot_extra_env=extra_env,
    ).to_dict()


def _probe(body: dict[str, Any]) -> dict[str, object]:
    client, tool, simulated = _prepared_client(body)
    result = client.probe(serial=_opt_str(body, "serial"))
    return _probe_payload(result, simulated=simulated) | {"tool": tool}


def _control(body: dict[str, Any]) -> dict[str, object]:
    """Operator-gated device control; requires the exact confirmation phrase."""
    action = _opt_str(body, "action") or ""
    transport = _opt_str(body, "transport") or "auto"
    serial = _opt_str(body, "serial")
    confirmation = _opt_str(body, "confirm")
    adb = _opt_path(body, "adb")
    fastboot = _opt_path(body, "fastboot")
    try:
        result = run_control(
            action,
            transport=transport,
            serial=serial,
            confirmation=confirmation,
            adb=adb,
            fastboot=fastboot,
        )
    except DeviceControlBlocker as exc:
        raise ServiceError(f"{exc.detail}; remedy: {exc.remedy}", status=409) from exc
    return result.to_dict()


def _screenshot(body: dict[str, Any], artifacts: ArtifactStore | None) -> dict[str, object]:
    """Read-only screen capture through the capture backend chain."""
    state_dir = artifacts.state_dir if artifacts is not None else Path(tempfile.gettempdir())
    out_dir = _opt_path(body, "out_dir")
    if out_dir is None:
        out_dir = state_dir / "screenshots"
    inbox = _opt_path(body, "inbox")
    if inbox is None:
        inbox = out_dir / "inbox"
    simulate = _opt_path(body, "simulate")
    adb = _opt_path(body, "adb")
    serial = _opt_str(body, "serial")
    camera = _opt_str(body, "camera")
    camera_format = _opt_str(body, "camera_format")
    ffmpeg = _opt_path(body, "ffmpeg")
    http_camera = _opt_str(body, "http_camera")
    try:
        manager = default_capture_manager(
            adb=adb,
            serial=serial,
            inbox_dir=inbox,
            simulate=simulate,
            camera=camera,
            camera_format=camera_format,
            ffmpeg=ffmpeg,
            http_camera=http_camera,
        )
        result = manager.capture(serial)
        path = write_screenshot(result, out_dir)
    except ScreenshotBlockers as exc:
        return exc.to_dict()
    except ScreenshotError as exc:
        raise ServiceError(str(exc), status=400) from exc
    return result.to_dict(image_path=str(path))


def _wizard(body: dict[str, Any], artifacts: ArtifactStore | None) -> dict[str, object]:
    managed = _opt_path(body, "state") is None
    if managed and artifacts is None:
        raise ServiceError("wizard requires state or an artifact workspace", status=503)
    if managed:
        assert artifacts is not None
        sessions_dir = artifacts.state_dir / "sessions"
        try:
            sessions_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ServiceError(f"cannot create the session directory: {exc}", status=400) from exc
        state_path = sessions_dir / f"wizard-{secrets.token_hex(12)}.json"
    else:
        state_path = Path(str(body.get("state")))
    options = WizardOptions(
        package=Path(str(_require(body, "package"))),
        index=Path(str(_require(body, "index"))),
        state=state_path,
        fastboot=_opt_path(body, "fastboot"),
        serial=_opt_str(body, "serial"),
        simulate=_opt_path(body, "simulate"),
        device_fingerprint=_opt_str(body, "device_fingerprint"),
        soak=int(body.get("soak", 3) or 0),
        vbmeta=_opt_path(body, "vbmeta"),
        chain=_chain_map(body),
        key=_opt_path(body, "key"),
        catalog=_opt_path(body, "catalog"),
        catalog_key=_opt_path(body, "catalog_key"),
        catalog_signature=_opt_path(body, "catalog_signature"),
        lock_state=_opt_str(body, "lock_state"),
        stored=_stored_map(body),
        wipe=bool(body.get("wipe")),
        retrofit_force=bool(body.get("retrofit_force")),
        approval=_opt_path(body, "approval"),
        approval_key=_opt_path(body, "approval_key"),
        resume=bool(body.get("resume")),
        force=bool(body.get("force")),
    )
    try:
        session = run_wizard(options)
    except (WizardError, OSError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    payload = session.to_dict() | {"exit_code": session_exit_code(session)}
    if managed and artifacts is not None:
        try:
            stored = artifacts.add_bytes(
                "session",
                f"session-{session.session_id[:12]}.json",
                state_path.read_bytes(),
            )
        except (OSError, ArtifactError) as exc:
            raise ServiceError(f"cannot store wizard session: {exc}", status=500) from exc
        payload["session_artifact"] = stored.to_dict()
    return payload


def _plan(body: dict[str, Any]) -> dict[str, object]:
    try:
        index = load_hash_index(Path(str(_require(body, "index"))))
        manifest = load_package(
            Path(str(_require(body, "package"))),
            hash_files=True,
            hash_archive=True,
        )
        provenance = verify_manifest(index, manifest)
        plan = build_plan(
            manifest,
            provenance,
            options=PlanOptions(
                wipe=bool(body.get("wipe")),
                retrofit_force=bool(body.get("retrofit_force")),
            ),
        )
        pre_safety = SafetyEngine.pre_approval().evaluate(SafetyContext(provenance=provenance))
        assessment = assess_plan(plan, pre_safety)
    except (HashIndexError, PackageError, PlanError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    return assessment.to_dict()


def _execute(
    body: dict[str, Any],
    policy: RealExecutionPolicy | None = None,
) -> dict[str, object]:
    state_path = Path(str(_require(body, "state")))
    token_path = Path(str(_require(body, "token")))
    key_path = Path(str(_require(body, "key")))
    simulate = _opt_path(body, "simulate")
    real = bool(body.get("real"))
    if real and simulate is not None:
        raise ServiceError("choose real or simulate, not both")
    if not real and simulate is None:
        raise ServiceError(
            "execute runs in the transcript simulator only unless real execution "
            "is enabled; supply simulate"
        )
    if real:
        active_policy = policy if policy is not None else RealExecutionPolicy.from_env()
        if not active_policy.enabled:
            raise ServiceError(
                "real-device execution is disabled by local policy; set "
                "CAIRN_ENABLE_REAL_EXECUTION=1 or start cairn ui with "
                "--enable-real-execution, and remember the KU-032 reviews remain open",
                status=403,
            )
        confirmation = _opt_str(body, "confirmation") or ""
        if confirmation.strip() != active_policy.confirmation_phrase:
            raise ServiceError(
                "real-device execution requires the exact confirmation phrase: "
                f"{active_policy.confirmation_phrase}",
                status=400,
            )
    try:
        session = load_session(state_path)
    except WizardError as exc:
        raise ServiceError(str(exc), status=400) from exc
    allowed = (
        (SessionOutcome.READY, SessionOutcome.CLEARED)
        if real
        else (SessionOutcome.READY, SessionOutcome.CLEARED, SessionOutcome.SIMULATED)
    )
    if session.outcome not in allowed:
        expected = "READY or CLEARED" if real else "READY, CLEARED, or SIMULATED"
        raise ServiceError(
            f"wizard session outcome is {session.outcome.value}; execution requires {expected}",
            status=409,
        )
    if session.bundle is None or session.plan is None or session.pre_safety is None:
        raise ServiceError("wizard session has no plan or approval bundle to execute", status=409)
    verdict_name = session.pre_safety.get("verdict")
    if verdict_name not in {"TRUE", "FALSE", "UNKNOWN"}:
        raise ServiceError("session pre-approval safety verdict is missing or invalid", status=409)
    if verdict_name == "FALSE":
        raise ServiceError(
            "the session's safety verdict is FALSE and is never overridable", status=409
        )
    if real and verdict_name != "TRUE":
        raise ServiceError(
            "a real-device run requires a TRUE safety verdict; "
            f"this session's verdict is {verdict_name}",
            status=409,
        )
    try:
        reloaded = reload_session_plan(session)
    except WizardError as exc:
        raise ServiceError(str(exc), status=400) from exc

    binding = None
    if session.device is not None:
        candidate = session.device.binding()
        if candidate is not None and candidate.source.value == "probed":
            binding = candidate
    if binding is None:
        nonce = _opt_str(body, "nonce")
        fingerprint = _opt_str(body, "device_fingerprint")
        if nonce is None or fingerprint is None:
            raise ServiceError(
                "the session has no probed device binding; supply nonce and "
                "device_fingerprint exactly as used at issue time",
                status=400,
            )
        try:
            binding = caller_device_binding(nonce, fingerprint)
        except ApprovalError as exc:
            raise ServiceError(str(exc), status=400) from exc

    try:
        key = load_approval_key(key_path)
        token_text = _read_token_text(token_path)
    except ApprovalError as exc:
        raise ServiceError(str(exc), status=400) from exc
    current = ApprovalInputs(
        plan_sha256=session.bundle.plan_sha256,
        evidence_snapshot_sha256=session.bundle.evidence_snapshot_sha256,
        archive_sha256=session.bundle.archive_sha256,
        package_hashes=session.bundle.package_hashes,
        device=binding,
        tools=session.bundle.tools,
    )
    approval = verify_approval(token_text, key, current)
    if approval.state is not Tri.TRUE:
        return {
            "approval": approval.to_dict(),
            "executed": False,
            "simulated": not real,
            "mode": "real" if real else "simulated",
        }

    try:
        prepared = prepare_fastboot(
            fastboot=_opt_path(body, "fastboot") if real else None,
            simulate=simulate,
        )
    except PrepareError as exc:
        raise ServiceError(str(exc), status=409) from exc
    try:
        transport: SimulatedFastbootTransport | RealFastbootTransport
        if real:
            transport = RealFastbootTransport.from_prepared(prepared)
        else:
            transport = SimulatedFastbootTransport.from_prepared(prepared)
    except ExecutorRefused as exc:
        raise ServiceError(str(exc), status=409) from exc

    blocking_raw = session.pre_safety.get("blocking")
    blocking = tuple(blocking_raw) if isinstance(blocking_raw, list) else ()
    safety = SafetyGate(verdict=Tri[str(verdict_name)], blocking=blocking)
    journal = _opt_path(body, "journal") or Path(f"{state_path}.journal")
    staging_dir = _opt_path(body, "staging_dir") or Path(tempfile.mkdtemp(prefix="cairn-stage-"))
    request = ExecutionRequest(
        plan=reloaded.plan,
        package_path=Path(session.package_path),
        expected_entry_hashes=dict(session.bundle.package_hashes),
        safety=safety,
        approval=approval,
        transport=transport,
        staging_dir=staging_dir,
        timeout_s=int(body.get("timeout_s", 600) or 600),
        simulated=not real,
    )
    try:
        result = execute_plan(request, journal)
    except ExecutorRefused as exc:
        raise ServiceError(str(exc), status=409) from exc
    except (JournalWriteError, JournalCorruptError) as exc:
        raise ServiceError(f"journal: {exc}", status=500) from exc
    return result.to_dict() | {
        "journal_path": str(result.journal_path),
        "simulated": not real,
        "mode": "real" if real else "simulated",
    }


def _policy(policy: RealExecutionPolicy | None) -> dict[str, object]:
    active = policy if policy is not None else RealExecutionPolicy.from_env()
    return {"real_execution": active.to_dict()}


def _advisor(body: dict[str, Any], artifacts: ArtifactStore | None = None) -> dict[str, object]:
    action = str(_require(body, "action"))
    try:
        service = AdvisorService(ai_runtime.resolve_advisor_config(_state_dir_for(artifacts)))
        if action == "status":
            return service.status()
        if action in {"explain", "grounded"}:
            facts = body.get("facts")
            if facts is not None and not isinstance(facts, Mapping):
                raise ServiceError("facts must be a JSON object")
            if action == "grounded":
                return service.explain_grounded(str(_require(body, "question")), facts)
            return service.explain(str(_require(body, "question")), facts)
    except AdvisorError as exc:
        raise ServiceError(str(exc), status=400) from exc
    raise ServiceError(
        "unknown advisor action; use status, explain, grounded, or explain_job", status=400
    )


def _avb(body: dict[str, Any]) -> dict[str, object]:
    action = str(_require(body, "action"))
    image_path = Path(str(_require(body, "image")))
    chain = _chain_map(body)
    try:
        image = load_vbmeta(image_path)
        if action == "info":
            return image.to_dict()
        if action == "verify":
            key = _opt_path(body, "key")
            expected = key.read_bytes() if key is not None else None
            if chain:
                chained = {n: load_vbmeta(p) for n, p in chain.items()}
                report = verify_vbmeta_chain(image, chained, expected_key=expected)
                return report.to_dict()
            return verify_vbmeta_signature(image, expected_key=expected).to_dict()
        if action == "key-check":
            catalog = _opt_path(body, "catalog")
            trusted_key = None
            trusted_key_source = None
            if catalog is not None:
                entry = _catalog_entry(body, catalog, "ui avb key-check")
                if entry is not None:
                    if entry.trusted_key is None:
                        raise ServiceError("the catalog entry carries no trusted_key_b64")
                    trusted_key = entry.trusted_key
                    trusted_key_source = entry.source
            result = evaluate_lock_key(
                verify_vbmeta_signature(image, expected_key=trusted_key),
                lock_state=LockState(str(_require(body, "lock_state"))),
                trusted_key=trusted_key,
                trusted_key_source=trusted_key_source,
            )
            return result.to_dict()
    except AvbError as exc:
        raise ServiceError(str(exc), status=400) from exc
    except CatalogError as exc:
        raise ServiceError(str(exc), status=400) from exc
    raise ServiceError(f"unknown avb action {action!r}")


def _catalog_entry(body: dict[str, Any], catalog_path: Path, what: str) -> DeviceEntry:
    key_path = _opt_path(body, "catalog_key")
    signature_path = _opt_path(body, "catalog_signature")
    hmac_key: bytes | None = None
    signature: str | None = None
    if key_path is not None:
        if signature_path is None:
            raise ServiceError("catalog-signature is required with catalog-key")
        hmac_key = key_path.read_bytes()
        signature = signature_path.read_text(encoding="ascii").strip()
    if hmac_key is None:
        catalog = load_catalog(catalog_path)
    else:
        catalog = load_catalog_verified(catalog_path, hmac_key=hmac_key, signature=signature)
    fingerprint = _opt_str(body, "device_fingerprint")
    product = _opt_str(body, "product")
    entry = (
        catalog.device_by_fingerprint(fingerprint)
        if fingerprint is not None
        else catalog.device_by_product(product)
        if product is not None
        else None
    )
    if entry is None:
        raise ServiceError(f"{what}: no catalog device matches the supplied identity")
    return entry


def _rollback(body: dict[str, Any]) -> dict[str, object]:
    action = str(_require(body, "action"))
    if action == "read":
        client, _tool, _sim = _prepared_client(body)
        read = read_stored_rollback_indexes(client, serial=_opt_str(body, "serial"))
        return read.to_dict()
    if action != "check":
        raise ServiceError(f"unknown rollback action {action!r}")
    image_path = Path(str(_require(body, "image")))
    stored = _stored_map(body)
    simulated = False
    device_read = None
    if not stored:
        client, _tool, simulated = _prepared_client(body)
        device_read = read_stored_rollback_indexes(client, serial=_opt_str(body, "serial"))
        stored = device_read.stored
    catalog_bounds: dict[int, tuple[int | None, int | None]] = {}
    bounds_source = None
    catalog = _opt_path(body, "catalog")
    if catalog is not None:
        try:
            entry = _catalog_entry(body, catalog, "ui rollback check")
        except CatalogError as exc:
            raise ServiceError(str(exc), status=400) from exc
        if entry.rollback_bounds:
            catalog_bounds = {
                location: (bound.minimum, bound.maximum)
                for location, bound in entry.rollback_bounds.items()
            }
            bounds_source = entry.source
    chain = _chain_map(body)
    if device_read is not None:
        stored_source = "device" if stored else "unknown"
    else:
        stored_source = "caller" if stored else "unknown"
    try:
        report = evaluate_avb_rollback(
            load_vbmeta(image_path),
            {n: load_vbmeta(p) for n, p in chain.items()},
            stored=stored or None,
            stored_source=stored_source,
            catalog_bounds=catalog_bounds or None,
        )
    except AvbError as exc:
        raise ServiceError(str(exc), status=400) from exc
    if device_read is not None:
        extra = device_read.warnings + device_read.unresolved
        if extra:
            report = replace(report, warnings=report.warnings + extra)
    payload = report.to_dict() | {"simulated": simulated}
    if bounds_source is not None:
        payload["rollback_bounds_source"] = bounds_source
    return payload


def _vab(body: dict[str, Any]) -> dict[str, object]:
    action = str(_require(body, "action"))
    client, _tool, simulated = _prepared_client(body)
    if action == "status":
        read = read_merge_state(client, serial=_opt_str(body, "serial"), simulated=simulated)
        return read.to_dict()
    if action == "dynpart":
        mode = str(_require(body, "mode"))
        dyn = read_dynpart(
            client,
            job_mode=mode,
            serial=_opt_str(body, "serial"),
            simulated=simulated,
        )
        return dyn.to_dict() | {"job_mode": mode}
    raise ServiceError(f"unknown vab action {action!r}")


def _catalog(body: dict[str, Any]) -> dict[str, object]:
    action = str(_require(body, "action"))
    catalog_path = Path(str(_require(body, "catalog")))
    key_path = _opt_path(body, "key")
    if action == "check":
        try:
            catalog = load_catalog(catalog_path)
        except CatalogError as exc:
            raise ServiceError(str(exc), status=400) from exc
        return {
            "devices": [entry.to_dict() for entry in catalog.devices],
            "packages": [
                {
                    "archive_sha256": entry.archive_sha256,
                    "label": entry.label,
                    "source": entry.source,
                    "notes": entry.notes,
                }
                for entry in catalog.packages
            ],
        }
    if action == "sign":
        if key_path is None:
            raise ServiceError("sign requires key")
        key = key_path.read_bytes()
        data = catalog_path.read_bytes()
        signature_path = _opt_path(body, "signature") or Path(str(catalog_path) + ".sig")
        signature_path.write_text(sign_catalog_bytes(data, key) + "\n", encoding="ascii")
        return {"signed": str(catalog_path), "signature": str(signature_path)}
    if action == "verify":
        if key_path is None:
            raise ServiceError("verify requires key")
        signature_path = _opt_path(body, "signature") or Path(str(catalog_path) + ".sig")
        try:
            load_catalog_verified(
                catalog_path,
                hmac_key=key_path.read_bytes(),
                signature=signature_path.read_text(encoding="ascii").strip(),
            )
        except CatalogError as exc:
            raise ServiceError(str(exc), status=400) from exc
        return {"verified": str(catalog_path)}
    raise ServiceError(f"unknown catalog action {action!r}")


def _recovery(body: dict[str, Any]) -> dict[str, object]:
    action = str(_require(body, "action"))
    if action == "backup":
        return _recovery_backup(body)
    if action == "drill":
        return _recovery_drill(body)
    raise ServiceError(f"unknown recovery action {action!r}; the UI offers backup and drill")


def _recovery_backup(body: dict[str, Any]) -> dict[str, object]:
    passphrase = _passphrase(body)
    try:
        device = VaultDevice(
            product=str(_require(body, "product")),
            serial_sha256=str(_require(body, "serial_sha256")),
            fingerprint_sha256=str(_require(body, "device_fingerprint")),
        )
    except VaultError as exc:
        raise ServiceError(str(exc), status=400) from exc
    asset_path = Path(str(_require(body, "asset")))
    try:
        plaintext = asset_path.read_bytes()
        vault = create_vault(
            device=device,
            entries={str(_require(body, "partition")): plaintext},
            passphrase=passphrase,
        )
        vault_path = Path(str(_require(body, "vault")))
        save_vault(vault_path, vault, passphrase=passphrase)
    except (VaultError, OSError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    return {
        "vault": str(vault_path),
        "partition": str(body.get("partition")),
        "sha256": hashlib.sha256(plaintext).hexdigest(),
        "device": device.to_dict(),
        "refusal": "restore is refused for any other device identity; never overridable",
    }


def _passphrase(body: dict[str, Any]) -> str:
    passphrase_file = _opt_path(body, "passphrase_file")
    if passphrase_file is not None:
        text = passphrase_file.read_text(encoding="utf-8").strip()
        if not text:
            raise ServiceError("passphrase file is empty")
        return text
    raise ServiceError("no passphrase; supply passphrase_file")


def _recovery_drill(body: dict[str, Any]) -> dict[str, object]:
    simulate = _opt_path(body, "simulate")
    if simulate is None:
        raise ServiceError("the drill restores through the transcript simulator; supply simulate")
    passphrase = _passphrase(body)
    try:
        device = VaultDevice(
            product=str(_require(body, "product")),
            serial_sha256=str(_require(body, "serial_sha256")),
            fingerprint_sha256=str(_require(body, "device_fingerprint")),
        )
        other = VaultDevice(
            product=f"{body.get('product')}-other",
            serial_sha256=str(_require(body, "other_serial_sha256")),
            fingerprint_sha256=str(_require(body, "other_fingerprint")),
        )
    except VaultError as exc:
        raise ServiceError(str(exc), status=400) from exc
    vault_path = Path(str(_require(body, "vault")))
    prepared = prepare_fastboot(fastboot=None, simulate=simulate)
    try:
        transport = SimulatedFastbootTransport.from_prepared(prepared)
    except Exception as exc:  # ExecutorRefused
        raise ServiceError(str(exc), status=409) from exc
    inputs = DrillInputs(
        partition=str(_require(body, "partition")),
        asset_path=Path(str(_require(body, "asset"))),
        asset_sha256=str(_require(body, "expected_sha256")),
        device=device,
        other_device=other,
        vault_path=vault_path,
        staging_dir=vault_path.parent / "drill-staging",
        passphrase=passphrase,
        journal_path=Path(f"{vault_path}.drill-journal"),
        last_resort_path=str(_require(body, "last_resort")),
    )
    try:
        report = run_drill(inputs, transport, now=datetime.now(UTC))
    except (DrillError, VaultError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    return report.to_dict() | {"simulated": True}


# ---------------------------------------------------------------- approval/session/device


def _read_token_text(path: Path) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ApprovalError(f"cannot stat approval token {path}: {exc}") from exc
    if size > MAX_TOKEN_BYTES:
        raise ApprovalError(f"approval token at {path} is above the {MAX_TOKEN_BYTES}-byte limit")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ApprovalError(f"cannot read approval token {path}: {exc}") from exc


def _tool_bindings(body: dict[str, Any]) -> tuple[ToolBinding, ...]:
    raw = body.get("tools", body.get("tool"))
    if raw in (None, [], ()):
        return ()
    specs: list[object] = list(raw) if isinstance(raw, (list, tuple)) else [raw]
    bindings: dict[str, ToolBinding] = {}
    for spec in specs:
        if isinstance(spec, Mapping):
            name = spec.get("name")
            version = spec.get("version")
            sha256 = spec.get("sha256")
            if not isinstance(name, str):
                raise ServiceError("each tool binding needs a string name")
            if version is not None and not isinstance(version, str):
                raise ServiceError("tool binding version must be a string")
            if sha256 is not None and not isinstance(sha256, str):
                raise ServiceError("tool binding sha256 must be a string")
            try:
                binding = ToolBinding(name=name, version=version, sha256=sha256)
            except ApprovalError as exc:
                raise ServiceError(str(exc)) from exc
        elif isinstance(spec, str):
            name, separator, rest = spec.partition("=")
            version_text, at, digest_text = rest.partition("@")
            if not separator or not name.strip() or not version_text.strip():
                raise ServiceError(f"malformed tool binding {spec!r}; use NAME=VERSION[@SHA256]")
            try:
                binding = ToolBinding(
                    name=name.strip(),
                    version=version_text.strip(),
                    sha256=digest_text.strip() if at else None,
                )
            except ApprovalError as exc:
                raise ServiceError(str(exc)) from exc
        else:
            raise ServiceError("tool bindings must be objects or NAME=VERSION[@SHA256] strings")
        if binding.name in bindings:
            raise ServiceError(f"duplicate tool binding {binding.name!r}")
        bindings[binding.name] = binding
    return tuple(bindings[name] for name in sorted(bindings))


def _tool_binding_from_payload(tool: Mapping[str, object]) -> ToolBinding | None:
    if tool.get("kind") != "fastboot":
        return None
    name = tool.get("name")
    version = tool.get("version")
    sha256 = tool.get("sha256")
    if not isinstance(name, str) or not isinstance(sha256, str):
        return None
    if version is not None and not isinstance(version, str):
        return None
    try:
        return ToolBinding(name=name, version=version, sha256=sha256)
    except ApprovalError:
        return None


def _session_conflicts(body: dict[str, Any]) -> list[str]:
    conflicts: list[str] = []
    for field in (
        "package",
        "index",
        "nonce",
        "device_fingerprint",
        "fastboot",
        "simulate",
        "serial",
        "tool",
        "tools",
    ):
        value = body.get(field)
        if value not in (None, "", [], ()):
            conflicts.append(field)
    if body.get("wipe"):
        conflicts.append("wipe")
    if _opt_str(body, "slot_policy") not in (None, "current"):
        conflicts.append("slot_policy")
    if body.get("retrofit_force"):
        conflicts.append("retrofit_force")
    return conflicts


def _approval_inputs(body: dict[str, Any], *, for_issue: bool) -> ApprovalInputs:
    session_path = _opt_path(body, "session")
    if session_path is not None:
        conflicts = _session_conflicts(body)
        if conflicts:
            raise ServiceError("session cannot be combined with " + ", ".join(conflicts))
        return session_approval_inputs(
            session_path,
            "approval issue" if for_issue else "approval verify",
            require_ready=for_issue,
        )

    package_path = Path(str(_require(body, "package")))
    index_path = Path(str(_require(body, "index")))
    nonce = str(_require(body, "nonce"))
    slot_text = _opt_str(body, "slot_policy") or SlotPolicy.CURRENT.value
    try:
        slot_policy = SlotPolicy(slot_text)
    except ValueError as exc:
        raise ServiceError(
            "slot_policy must be one of " + ", ".join(policy.value for policy in SlotPolicy)
        ) from exc
    try:
        index = load_hash_index(index_path)
        manifest = load_package(package_path, hash_files=True, hash_archive=True)
        provenance = verify_manifest(index, manifest)
        plan = build_plan(
            manifest,
            provenance,
            options=PlanOptions(
                wipe=bool(body.get("wipe")),
                slot_policy=slot_policy,
                retrofit_force=bool(body.get("retrofit_force")),
            ),
        )
        pre_safety = SafetyEngine.pre_approval().evaluate(SafetyContext(provenance=provenance))
    except (HashIndexError, PackageError, PlanError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    if for_issue:
        if not plan.executable:
            raise ServiceError(
                "plan is not structurally executable; refusing to approve it", status=409
            )
        if not pre_safety.can_proceed:
            blocking = ", ".join(pre_safety.blocking) or "none"
            raise ServiceError(f"pre-approval safety report blocks: {blocking}", status=409)

    tools = _tool_bindings(body)
    fingerprint = _opt_str(body, "device_fingerprint")
    has_probe_source = any(body.get(key) not in (None, "") for key in ("fastboot", "simulate"))
    if fingerprint is not None and has_probe_source:
        raise ServiceError("choose device_fingerprint or fastboot, not both")
    if fingerprint is not None:
        try:
            binding = caller_device_binding(nonce, fingerprint)
        except ApprovalError as exc:
            raise ServiceError(str(exc), status=400) from exc
        probed_tool = None
    else:
        if _opt_path(body, "simulate") is not None:
            raise ServiceError("simulated probes are not device evidence", status=409)
        if _opt_path(body, "fastboot") is None:
            raise ServiceError("choose device_fingerprint or fastboot")
        client, tool, simulated = _prepared_client(body)
        if simulated:
            raise ServiceError("simulated probes are not device evidence", status=409)
        if for_issue and tool.get("manifest_ok") is not True:
            raise ServiceError(
                "fastboot tool is not acceptable: " + str(tool.get("manifest_detail") or ""),
                status=409,
            )
        serial = _opt_str(body, "serial")
        result = client.probe(serial=serial, expected_serial=serial, source=EvidenceSource.PROBED)
        try:
            binding = build_device_binding(result, nonce)
        except ApprovalError as exc:
            raise ServiceError(str(exc), status=400) from exc
        probed_tool = _tool_binding_from_payload(tool)
        if probed_tool is None:
            raise ServiceError("fastboot tool identity is unavailable", status=409)
    merged = list(tools)
    if probed_tool is not None:
        if any(tool.name == probed_tool.name for tool in tools):
            raise ServiceError(f"tool {probed_tool.name!r} duplicates the probed fastboot binding")
        merged.append(probed_tool)
    try:
        return ApprovalInputs.from_manifest(manifest, plan, pre_safety, binding, tools=merged)
    except ApprovalError as exc:
        raise ServiceError(str(exc), status=400) from exc


def _approval(body: dict[str, Any], artifacts: ArtifactStore | None) -> dict[str, object]:
    action = str(_require(body, "action"))
    if action == "keygen":
        out_path = _opt_path(body, "out")
        key = generate_approval_key()
        identifier = key_id(key)
        if out_path is not None:
            try:
                write_approval_key(out_path, key, overwrite=bool(body.get("force")))
            except ApprovalError as exc:
                raise ServiceError(str(exc), status=400) from exc
            return {"key": str(out_path), "key_id": identifier, "bytes": len(key)}
        if artifacts is None:
            raise ServiceError("approval keygen requires out or an artifact workspace", status=503)
        stored = artifacts.add_bytes(
            "approval_key",
            f"approval-{identifier}.key",
            (key.hex() + "\n").encode("ascii"),
        )
        return {"key_id": identifier, "bytes": len(key), "key_artifact": stored.to_dict()}
    if action == "inspect":
        key_path = _opt_path(body, "key")
        token_path = _opt_path(body, "token")
        if key_path is None:
            raise ServiceError("missing required field: key")
        if token_path is None:
            raise ServiceError("missing required field: token")
        try:
            key = load_approval_key(key_path)
            token_text = _read_token_text(token_path)
            token = parse_approval_token(token_text, key)
        except ApprovalError as exc:
            raise ServiceError(str(exc), status=400) from exc
        return token.to_dict() | {
            "token_sha256": hashlib.sha256(token_text.encode("utf-8")).hexdigest()
        }
    if action == "issue":
        key_path = _opt_path(body, "key")
        if key_path is None:
            raise ServiceError("missing required field: key")
        operator = str(_require(body, "operator"))
        reason = str(_require(body, "reason"))
        try:
            key = load_approval_key(key_path)
            inputs = _approval_inputs(body, for_issue=True)
            token = issue_approval(inputs, key, operator=operator, reason=reason)
        except (ApprovalError, WizardError) as exc:
            raise ServiceError(str(exc), status=400) from exc
        token_text = token.to_json()
        token_sha256 = hashlib.sha256(token_text.encode("utf-8")).hexdigest()
        payload: dict[str, object] = {
            "token_sha256": token_sha256,
            "key_id": token.key_id,
            "binding_sha256": token.binding_sha256,
            "plan_sha256": token.inputs.plan_sha256,
            "evidence_snapshot_sha256": token.inputs.evidence_snapshot_sha256,
            "archive_sha256": token.inputs.archive_sha256,
            "device_source": token.inputs.device.source.value,
            "tools": [tool.to_dict() for tool in token.inputs.tools],
        }
        out_path = _opt_path(body, "out")
        if out_path is not None:
            try:
                out_path.write_text(token_text, encoding="utf-8", newline="\n")
            except OSError as exc:
                raise ServiceError(f"cannot write token {out_path}: {exc}", status=400) from exc
            return payload | {"token": str(out_path)}
        if artifacts is None:
            raise ServiceError("approval issue requires out or an artifact workspace", status=503)
        stored = artifacts.add_bytes(
            "approval_token",
            f"approval-{token.key_id}-{token_sha256[:12]}.json",
            token_text.encode("utf-8"),
        )
        return payload | {"token_artifact": stored.to_dict()}
    if action == "verify":
        key_path = _opt_path(body, "key")
        token_path = _opt_path(body, "token")
        if key_path is None:
            raise ServiceError("missing required field: key")
        if token_path is None:
            raise ServiceError("missing required field: token")
        try:
            key = load_approval_key(key_path)
            token_text = _read_token_text(token_path)
            current = _approval_inputs(body, for_issue=False)
            verdict = verify_approval(token_text, key, current)
        except (ApprovalError, WizardError) as exc:
            raise ServiceError(str(exc), status=400) from exc
        return verdict.to_dict() | {
            "plan_sha256": current.plan_sha256,
            "evidence_snapshot_sha256": current.evidence_snapshot_sha256,
            "archive_sha256": current.archive_sha256,
            "device_source": current.device.source.value,
            "tools": [tool.to_dict() for tool in current.tools],
        }
    raise ServiceError(f"unknown approval action {action!r}")


def _sessions(body: dict[str, Any]) -> dict[str, object]:
    action = str(_require(body, "action"))
    if action != "inspect":
        raise ServiceError(f"unknown sessions action {action!r}")
    state_path = Path(str(_require(body, "state")))
    try:
        session = load_session(state_path)
    except WizardError as exc:
        raise ServiceError(str(exc), status=400) from exc
    return session.to_dict() | {"exit_code": session_exit_code(session)}


def _state_profile(
    artifacts: ArtifactStore | None,
) -> tuple[FlashProfileStore, FlashProfile | None]:
    store = FlashProfileStore(_state_dir_for(artifacts))
    try:
        return store, store.load()
    except FlashProfileError as exc:
        raise ServiceError(str(exc), status=400) from exc


def _samsung_detection(body: dict[str, Any], artifacts: ArtifactStore | None) -> dict[str, object]:
    profile: FlashProfile | None = None
    profile_error = ""
    try:
        _, profile = _state_profile(artifacts)
    except ServiceError as exc:
        profile_error = str(exc)
    binary = discover_heimdall(body.get("heimdall"), profile=profile)
    if binary is None:
        return {
            "configured": False,
            "available": False,
            "detected": False,
            "version": None,
            "detail": profile_error
            or "no Heimdall binary configured; save a Samsung flash profile or set CAIRN_HEIMDALL",
        }
    probe = probe_download_mode(binary)
    return {"configured": True, **probe.to_dict()}


def _devices(body: dict[str, Any], artifacts: ArtifactStore | None = None) -> dict[str, object]:
    devices: list[dict[str, object]] = []
    fastboot_tool: dict[str, object] | None = None
    fastboot_ok = False
    fastboot_detail = ""
    simulated = body.get("simulate") not in (None, "")
    try:
        client, fastboot_tool, simulated = _prepared_client(body)
    except ServiceError as exc:
        # The workbench polls device presence; a missing tool is an ordinary
        # "no device seen yet" state, not a failed request.
        if exc.status != 400:
            raise
        fastboot_detail = str(exc)
    else:
        result = client.devices()
        fastboot_ok = result.ok
        if result.ok:
            for line in result.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) < 2:
                    continue
                serial = parts[0]
                digest = hashlib.sha256(serial.encode("utf-8")).hexdigest()
                devices.append(
                    {
                        "id": f"fastboot:{digest[:16]}",
                        "serial_sha256": digest,
                        "state": parts[1],
                        "transport": "fastboot",
                    }
                )
        else:
            fastboot_detail = (
                result.stderr.strip() or result.stdout.strip() or "fastboot devices failed"
            )
    samsung_payload: dict[str, object] | None = None
    if body.get("detect_samsung") is True:
        samsung_payload = _samsung_detection(body, artifacts)
        if samsung_payload.get("detected") is True:
            devices.append(
                {
                    "id": "samsung:download-mode",
                    "serial_sha256": None,
                    "state": "download",
                    "transport": "samsung-download",
                    "platform": "samsung",
                }
            )
    samsung_detected = bool(samsung_payload and samsung_payload.get("detected") is True)
    ok = fastboot_ok or samsung_detected
    detail = ""
    if not ok:
        parts_detail = [fastboot_detail] if fastboot_detail else []
        if samsung_payload is not None and samsung_payload.get("detail"):
            parts_detail.append(str(samsung_payload["detail"]))
        detail = "; ".join(parts_detail) or "no device detected"
    response: dict[str, object] = {
        "simulated": simulated,
        "tool": fastboot_tool,
        "ok": ok,
        "detail": detail,
        "devices": devices,
        "raw_serials_returned": False,
    }
    if samsung_payload is not None:
        response["samsung"] = samsung_payload
    return response


# ---------------------------------------------------------------- samsung

_SAMSUNG_ROLES = ("bl", "ap", "cp", "csc", "home_csc")


def _samsung_tool(body: dict[str, Any], *, required: bool) -> HeimdallTool | None:
    binary = _opt_path(body, "heimdall")
    if binary is None:
        configured = os.environ.get("CAIRN_HEIMDALL")
        found = shutil.which("heimdall") if configured is None else configured
        binary = Path(found) if found else None
    if binary is None:
        if required:
            raise ServiceError(
                "heimdall was not found; supply heimdall or set CAIRN_HEIMDALL",
                status=400,
            )
        return None
    return HeimdallTool(binary)


def _samsung_md5(body: dict[str, Any]) -> dict[str, str]:
    raw = body.get("md5")
    if raw in (None, "", {}, []):
        return {}
    items: list[object]
    if isinstance(raw, Mapping):
        items = [f"{key}={value}" for key, value in raw.items()]
    elif isinstance(raw, list):
        items = list(raw)
    else:
        raise ServiceError("md5 must be an object mapping role to hex or a list of ROLE=HEX")
    parsed: dict[str, str] = {}
    for item in items:
        role, separator, digest = str(item).partition("=")
        role = role.strip().upper()
        digest = digest.strip().lower()
        if role not in ("BL", "AP", "CP", "CSC", "HOME_CSC") or not separator:
            raise ServiceError(f"malformed md5 spec {item!r}; use ROLE=32-hex")
        if len(digest) != 32 or any(character not in "0123456789abcdef" for character in digest):
            raise ServiceError(f"malformed md5 digest for {role!r}; expected 32 hex characters")
        parsed[role] = digest
    return parsed


def _samsung_package(body: dict[str, Any]) -> SamsungPackage:
    paths = {role: _opt_path(body, role) for role in _SAMSUNG_ROLES}
    if all(path is None for path in paths.values()):
        raise ServiceError("supply at least one of bl, ap, cp, csc, or home_csc")
    try:
        return inspect_package(
            bl=paths["bl"],
            ap=paths["ap"],
            cp=paths["cp"],
            csc=paths["csc"],
            home_csc=paths["home_csc"],
            expected_md5=_samsung_md5(body),
        )
    except (VerificationError, OSError, ValueError) as exc:
        raise ServiceError(str(exc), status=400) from exc


def _samsung_pit(body: dict[str, Any]) -> Pit:
    pit_path = _opt_path(body, "pit")
    if pit_path is not None:
        try:
            return parse_pit_file(pit_path)
        except (ProtocolError, OSError, ValueError) as exc:
            raise ServiceError(str(exc), status=400) from exc
    if body.get("simulated") is True or body.get("simulate") is True:
        raise ServiceError(
            "the simulated Heimdall has no PIT; upload a saved print-pit dump as pit",
            status=400,
        )
    tool = _samsung_tool(body, required=True)
    assert tool is not None
    try:
        tool.require_pinned_version()
        return tool.print_pit()
    except (ToolError, ConfigurationError, ProtocolError) as exc:
        raise ServiceError(str(exc), status=409) from exc


def _samsung_pit_payload(pit: Pit) -> dict[str, object]:
    return {
        "digest": pit.digest(),
        "entry_count": pit.entry_count,
        "partitions": [
            {
                "name": entry.partition_name,
                "identifier": entry.identifier,
                "block_offset": entry.block_offset,
                "block_count": entry.block_count,
                "flash_filename": entry.flash_filename,
            }
            for entry in pit.entries
        ],
    }


def _samsung_package_payload(package: SamsungPackage) -> dict[str, object]:
    return {
        "model": package.model,
        "pda_version": package.pda_version,
        "csc_version": package.csc_version,
        "binary_version": package.binary_version,
        "wipe": package.wipe,
        "files": [
            {
                "role": file.role,
                "path": str(file.path),
                "sha256": file.sha256,
                "integrity": file.integrity,
                "members": [
                    {
                        "name": member.name,
                        "size": member.size,
                        "md5": member.md5,
                        "sha256": member.sha256,
                        "compressed": member.compressed,
                    }
                    for member in file.members
                ],
            }
            for file in package.files()
        ],
    }


def _samsung_plan_payload(plan: SamsungFlashPlan) -> dict[str, object]:
    analysis = analyze_entries(plan.entries)
    return {
        "plan_sha256": plan.plan_sha256,
        "model": plan.model,
        "pda_version": plan.pda_version,
        "csc_version": plan.csc_version,
        "binary_version": plan.binary_version,
        "wipe": plan.wipe,
        "heimdall_version": plan.heimdall_version,
        "pit_sha256": plan.pit_sha256,
        "entry_count": len(plan.entries),
        "entries": [
            {
                "partition": entry.partition,
                "size": entry.size,
                "sha256": entry.sha256,
                "from_role": entry.from_role,
                "member_name": entry.member_name,
            }
            for entry in plan.entries
        ],
        "skipped": [
            {
                "role": skipped.role,
                "member_name": skipped.member_name,
                "reason": skipped.reason,
            }
            for skipped in plan.skipped
        ],
        "consent_sentence": (
            wipe_consent_sentence(plan.model, plan.csc_version) if plan.wipe else None
        ),
        "transfer_analysis": analysis.to_dict(),
        "next_session": next_session(analysis).to_dict(),
    }


def _samsung_once_flashed(body: dict[str, Any]) -> frozenset[str]:
    raw = body.get("already_flashed", [])
    if isinstance(raw, str):
        return frozenset(item.strip() for item in raw.split(",") if item.strip())
    if isinstance(raw, list):
        return frozenset(str(item).strip() for item in raw if str(item).strip())
    raise ServiceError("already_flashed must be a list or a comma-separated string")


def _samsung_budget(body: dict[str, Any]) -> dict[str, object]:
    plan_path = Path(str(_require(body, "plan")))
    try:
        plan = load_plan(plan_path)
    except (VerificationError, OSError, ValueError, KeyError, TypeError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    already = _samsung_once_flashed(body)
    unknown = sorted(already - {entry.partition for entry in plan.entries})
    if unknown:
        raise ServiceError(
            "already_flashed names partitions not in this plan: " + ", ".join(unknown),
            status=400,
        )
    analysis = analyze_entries(plan.entries)
    advice = next_session(analysis, already)
    return (
        {"plan_sha256": plan.plan_sha256, "already_flashed": sorted(already)}
        | analysis.to_dict()
        | {"next_session": advice.to_dict()}
    )


def _samsung_plan(body: dict[str, Any], artifacts: ArtifactStore | None) -> dict[str, object]:
    package = _samsung_package(body)
    pit = _samsung_pit(body)
    tool = _samsung_tool(body, required=False)
    pinned = _opt_str(body, "heimdall_version")
    if pinned is None:
        if tool is not None:
            try:
                pinned = tool.require_pinned_version()
            except (ToolError, ConfigurationError) as exc:
                raise ServiceError(str(exc), status=409) from exc
        else:
            pinned = "v2.1.0"
    images_dir = _opt_path(body, "images_dir")
    if images_dir is None:
        if artifacts is None:
            raise ServiceError("plan requires images_dir or an artifact workspace", status=503)
        images_dir = artifacts.state_dir / "samsung-plans" / secrets.token_hex(8) / "images"
    try:
        built = build_flash_entries(
            package,
            pit,
            images_dir=images_dir,
            lz4_binary=_opt_path(body, "lz4"),
            skip_partitions=tuple(str(item) for item in body.get("skip_partition", []) or []),
        )
    except (VerificationError, ProtocolError, OSError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    plan = SamsungFlashPlan(
        model=package.model,
        pda_version=package.pda_version,
        csc_version=package.csc_version,
        binary_version=package.binary_version,
        wipe=package.wipe,
        entries=built.entries,
        skipped=built.skipped,
        images_dir=images_dir,
        heimdall_version=pinned,
        pit_sha256=pit.digest(),
    )
    out = _opt_path(body, "out")
    payload = _samsung_plan_payload(plan)
    if out is not None:
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            write_plan(plan, out)
        except OSError as exc:
            raise ServiceError(f"cannot write plan {out}: {exc}", status=400) from exc
        return payload | {"plan": str(out)}
    if artifacts is None:
        raise ServiceError("plan requires out or an artifact workspace", status=503)
    plan_path = images_dir.parent / "plan.json"
    try:
        write_plan(plan, plan_path)
        stored = artifacts.add_bytes(
            "samsung_plan",
            f"samsung-plan-{plan.plan_sha256[:16]}.json",
            plan_path.read_bytes(),
        )
    except (OSError, ArtifactError) as exc:
        raise ServiceError(f"cannot store plan: {exc}", status=500) from exc
    return payload | {"plan_artifact": stored.to_dict()}


def _samsung_rescue(
    body: dict[str, Any],
    artifacts: ArtifactStore | None,
) -> dict[str, object]:
    package = _samsung_package(body)
    pit = _samsung_pit(body)
    tool = _samsung_tool(body, required=False)
    pinned = _opt_str(body, "heimdall_version")
    if pinned is None:
        if tool is not None:
            try:
                pinned = tool.require_pinned_version()
            except (ToolError, ConfigurationError) as exc:
                raise ServiceError(str(exc), status=409) from exc
        else:
            pinned = "v2.1.0"
    images_dir = _opt_path(body, "images_dir")
    if images_dir is None:
        if artifacts is None:
            raise ServiceError("rescue requires images_dir or an artifact workspace", status=503)
        images_dir = artifacts.state_dir / "samsung-rescue" / secrets.token_hex(8) / "images"
    raw_size = body.get("userdata_size")
    userdata_size: int | None
    if raw_size in (None, ""):
        userdata_size = None
    elif isinstance(raw_size, bool) or not isinstance(raw_size, int):
        raise ServiceError("userdata_size must be an integer number of bytes", status=400)
    else:
        userdata_size = raw_size
    try:
        facts = facts_from_mapping(
            {
                "recovery_factory_reset": body.get("recovery_factory_reset"),
                "bootloader_unlocked": body.get("bootloader_unlocked"),
                "fastboot_available": body.get("fastboot_available"),
                "samsung_download_mode": body.get("samsung_download_mode"),
            }
        )
        outcome = build_rescue_plan(
            package=package,
            pit=pit,
            images_dir=images_dir,
            heimdall_version=pinned,
            strategy=_opt_str(body, "strategy") or "auto",
            facts=facts,
            userdata_size=userdata_size,
            lz4_binary=_opt_path(body, "lz4"),
        )
    except RescueUnavailable as exc:
        raise ServiceError(str(exc), status=409) from exc
    except (VerificationError, ProtocolError, OSError, ValueError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    payload = outcome.to_dict()
    if outcome.plan is not None:
        payload.update(_samsung_plan_payload(outcome.plan))
        out = _opt_path(body, "out")
        if out is not None:
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
                write_plan(outcome.plan, out)
            except OSError as exc:
                raise ServiceError(f"cannot write plan {out}: {exc}", status=400) from exc
            payload["plan"] = str(out)
        elif artifacts is not None:
            plan_path = images_dir.parent / "rescue-plan.json"
            try:
                write_plan(outcome.plan, plan_path)
                stored = artifacts.add_bytes(
                    "samsung_plan",
                    f"samsung-rescue-{outcome.plan.plan_sha256[:16]}.json",
                    plan_path.read_bytes(),
                )
            except (OSError, ArtifactError) as exc:
                raise ServiceError(f"cannot store rescue plan: {exc}", status=500) from exc
            payload["plan_artifact"] = stored.to_dict()
        else:
            raise ServiceError(
                "rescue produced a plan; supply out or an artifact workspace to store it",
                status=503,
            )
    return payload


def _samsung_approval(
    body: dict[str, Any],
    artifacts: ArtifactStore | None,
) -> dict[str, object]:
    action = str(_require(body, "approval_action"))
    if action == "keygen":
        out_path = _opt_path(body, "out")
        key = generate_approval_key()
        identifier = key_id(key)
        if out_path is not None:
            try:
                write_approval_key(out_path, key, overwrite=bool(body.get("force")))
            except ApprovalError as exc:
                raise ServiceError(str(exc), status=400) from exc
            return {"key": str(out_path), "key_id": identifier, "bytes": len(key)}
        if artifacts is None:
            raise ServiceError(
                "Samsung approval keygen requires out or an artifact workspace",
                status=503,
            )
        stored = artifacts.add_bytes(
            "approval_key",
            f"samsung-approval-{identifier}.key",
            (key.hex() + "\n").encode("ascii"),
        )
        return {"key_id": identifier, "bytes": len(key), "key_artifact": stored.to_dict()}
    if action == "inspect":
        key_path = _opt_path(body, "key")
        token_path = _opt_path(body, "token")
        if key_path is None or token_path is None:
            raise ServiceError("Samsung approval inspect requires key and token")
        try:
            key = load_approval_key(key_path)
            token_text = _read_token_text(token_path)
            token = parse_samsung_approval_token(token_text, key)
        except (ApprovalError, SamsungApprovalError) as exc:
            raise ServiceError(str(exc), status=400) from exc
        return token.to_dict() | {
            "token_sha256": hashlib.sha256(token_text.encode("utf-8")).hexdigest()
        }
    if action in {"issue", "verify"}:
        key_path = _opt_path(body, "key")
        plan_path = _opt_path(body, "plan")
        if key_path is None or plan_path is None:
            raise ServiceError(f"Samsung approval {action} requires key and plan")
        try:
            key = load_approval_key(key_path)
            plan = load_plan(plan_path)
            current = samsung_approval_inputs(
                plan,
                device_model=_opt_str(body, "device_model"),
                device_binary_floor=(
                    None
                    if body.get("device_binary_floor") is None
                    else int(body["device_binary_floor"])
                ),
                wipe_consent=_opt_str(body, "consent"),
            )
        except (ApprovalError, SamsungApprovalError, VerificationError, OSError, ValueError) as exc:
            raise ServiceError(str(exc), status=400) from exc
        if action == "verify":
            token_path = _opt_path(body, "token")
            if token_path is None:
                raise ServiceError("Samsung approval verify requires token")
            try:
                verdict = verify_samsung_approval(_read_token_text(token_path), key, current)
            except (ApprovalError, SamsungApprovalError, OSError) as exc:
                raise ServiceError(str(exc), status=400) from exc
            return verdict.to_dict() | {
                "current_binding_sha256": current.binding_sha256,
                "plan_sha256": current.plan_sha256,
                "pit_sha256": current.pit_sha256,
                "device_model": current.device_model,
                "device_binary_floor": current.device_binary_floor,
                "heimdall_version": current.heimdall_version,
            }
        try:
            validate_samsung_issue_context(
                plan,
                device_model=_opt_str(body, "device_model"),
                device_binary_floor=(
                    None
                    if body.get("device_binary_floor") is None
                    else int(body["device_binary_floor"])
                ),
                wipe_consent=_opt_str(body, "consent"),
            )
            token = issue_samsung_approval(
                current,
                key,
                operator=str(_require(body, "operator")),
                reason=str(_require(body, "reason")),
            )
        except (ApprovalError, SamsungApprovalError, ValueError) as exc:
            raise ServiceError(str(exc), status=400) from exc
        token_text = token.to_json()
        token_sha256 = hashlib.sha256(token_text.encode("utf-8")).hexdigest()
        payload: dict[str, object] = {
            "token_sha256": token_sha256,
            "key_id": token.key_id,
            "binding_sha256": token.binding_sha256,
            "plan_sha256": token.inputs.plan_sha256,
            "pit_sha256": token.inputs.pit_sha256,
            "device_model": token.inputs.device_model,
            "device_binary_floor": token.inputs.device_binary_floor,
            "wipe": token.inputs.wipe,
        }
        out_path = _opt_path(body, "out")
        if out_path is not None:
            try:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(token_text, encoding="utf-8", newline="\n")
            except OSError as exc:
                raise ServiceError(
                    f"cannot write Samsung approval token: {exc}", status=400
                ) from exc
            return payload | {"token": str(out_path)}
        if artifacts is None:
            raise ServiceError(
                "Samsung approval issue requires out or an artifact workspace",
                status=503,
            )
        stored = artifacts.add_bytes(
            "samsung_approval_token",
            f"samsung-approval-{token.key_id}-{token_sha256[:12]}.json",
            token_text.encode("utf-8"),
        )
        return payload | {"token_artifact": stored.to_dict()}
    raise ServiceError(f"unknown Samsung approval action {action!r}")


def _samsung_pit_file(body: dict[str, Any], plan: SamsungFlashPlan) -> Pit | None:
    pit_path = _opt_path(body, "pit")
    if pit_path is None:
        return None
    try:
        pinned = parse_pit_file(pit_path)
    except (ProtocolError, OSError, ValueError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    if pinned.digest() != plan.pit_sha256:
        raise ServiceError(
            "the supplied PIT digest does not match the plan's pit_sha256; "
            "refusing to size-check against a foreign PIT",
            status=409,
        )
    return pinned


def _samsung_execute(
    body: dict[str, Any],
    artifacts: ArtifactStore | None,
    policy: RealExecutionPolicy | None,
) -> dict[str, object]:
    plan_path = Path(str(_require(body, "plan")))
    try:
        plan = load_plan(plan_path)
    except (VerificationError, OSError, ValueError, KeyError, TypeError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    real = bool(body.get("real"))
    active = policy if policy is not None else RealExecutionPolicy.from_env()
    if real:
        if not active.enabled:
            raise ServiceError(
                "real-device execution is disabled by local policy; set "
                "CAIRN_ENABLE_REAL_EXECUTION=1 or start cairn ui with "
                "--enable-real-execution, and remember the KU-032 reviews remain open",
                status=403,
            )
        if (_opt_str(body, "confirmation") or "").strip() != active.confirmation_phrase:
            raise ServiceError(
                "real-device execution requires the exact confirmation phrase: "
                f"{active.confirmation_phrase}",
                status=400,
            )
    tool = _samsung_tool(body, required=real)
    if real:
        assert tool is not None
        try:
            tool.require_pinned_version()
        except (ToolError, ConfigurationError) as exc:
            raise ServiceError(str(exc), status=409) from exc
        transport: HeimdallTool | SimulatedHeimdall = tool
    else:
        transport = SimulatedHeimdall()
    token_path = _opt_path(body, "token")
    key_path = _opt_path(body, "key")
    if (token_path is None) != (key_path is None):
        raise ServiceError("Samsung approval token and key must be supplied together")
    token_text: str | None = None
    key: bytes | None = None
    if token_path is not None and key_path is not None:
        try:
            token_text = _read_token_text(token_path)
            key = load_approval_key(key_path)
        except ApprovalError as exc:
            raise ServiceError(str(exc), status=400) from exc
    state_dir = artifacts.state_dir if artifacts is not None else plan_path.parent
    journal = _opt_path(body, "journal") or (
        state_dir / "samsung-journals" / f"{plan.plan_sha256[:12]}-{secrets.token_hex(6)}.jsonl"
    )
    try:
        journal.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ServiceError(f"cannot create the journal directory: {exc}", status=400) from exc
    resume_from = _opt_str(body, "resume_from")
    pinned_pit: Pit | None = None
    live_pit: Pit | None = None
    if resume_from is not None:
        try:
            validate_resume_journal(Path(resume_from), plan)
        except (VerificationError, OSError) as exc:
            raise ServiceError(str(exc), status=409) from exc
        pinned_pit = _samsung_pit_file(body, plan)
        if pinned_pit is None:
            raise ServiceError(
                "a resumed Samsung run requires the digest-verified PIT (pit) "
                "for the image-fit check",
                status=400,
            )
    elif real:
        assert tool is not None
        try:
            live_pit = tool.print_pit()
        except (ToolError, ConfigurationError, ProtocolError) as exc:
            raise ServiceError(str(exc), status=409) from exc
    else:
        pinned_pit = _samsung_pit_file(body, plan)
    already = body.get("already_flashed", [])
    if isinstance(already, str):
        already_flashed = frozenset(item.strip() for item in already.split(",") if item.strip())
    elif isinstance(already, list):
        already_flashed = frozenset(str(item).strip() for item in already if str(item).strip())
    else:
        raise ServiceError("already_flashed must be a list or a comma-separated string")
    try:
        result = execute_samsung(
            plan,
            transport=transport,
            real=real,
            journal_path=journal,
            consent=_opt_str(body, "consent"),
            device_model=_opt_str(body, "device_model"),
            device_binary_floor=(
                None
                if body.get("device_binary_floor") is None
                else int(body["device_binary_floor"])
            ),
            live_pit=live_pit,
            pit_digest_check=live_pit is not None,
            already_flashed=already_flashed,
            resumed_from=resume_from,
            pinned_pit=pinned_pit,
            stop_after=(None if body.get("stop_after") is None else int(body["stop_after"])),
            approval_token=token_text,
            approval_key=key,
        )
    except SamsungRefused as exc:
        raise ServiceError(str(exc), status=409) from exc
    except (ToolError, VerificationError, ProtocolError, ValueError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    return {
        "simulated": result.simulated,
        "mode": "simulated" if result.simulated else "real",
        "verification_level": "SIMULATED" if result.simulated else "V0",
        "ok": result.ok,
        "flashed": list(result.flashed),
        "journal_path": str(result.journal_path),
        "duration_s": result.duration_s,
        "output": result.output,
        "plan_sha256": plan.plan_sha256,
    }


def _samsung_wipe(
    body: dict[str, Any],
    artifacts: ArtifactStore | None,
    policy: RealExecutionPolicy | None,
) -> dict[str, object]:
    plan_path = Path(str(_require(body, "plan")))
    try:
        plan = load_plan(plan_path)
    except (VerificationError, OSError, ValueError, KeyError, TypeError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    real = bool(body.get("real"))
    active = policy if policy is not None else RealExecutionPolicy.from_env()
    if real:
        if not active.enabled:
            raise ServiceError(
                "real-device execution is disabled by local policy; set "
                "CAIRN_ENABLE_REAL_EXECUTION=1 or start cairn ui with "
                "--enable-real-execution, and remember the KU-032 reviews remain open",
                status=403,
            )
        if (_opt_str(body, "confirmation") or "").strip() != active.confirmation_phrase:
            raise ServiceError(
                "real-device execution requires the exact confirmation phrase: "
                f"{active.confirmation_phrase}",
                status=400,
            )
    state_dir = artifacts.state_dir if artifacts is not None else plan_path.parent
    if real:
        capability = CapabilityMemory(state_dir).blocker_for(
            model=plan.model,
            pda_version=plan.pda_version,
            operation="erase-userdata",
        )
        if capability is not None:
            remedy = capability.get("remedy")
            title = remedy.get("title") if isinstance(remedy, Mapping) else "use the remedy"
            citations = capability.get("citation") or "UNKNOWN"
            raise ServiceError(
                f"capability:{capability.get('code')}: {capability.get('summary')} "
                f"Next: {title} (citations: {citations}). Do not retry the same command.",
                status=409,
            )
    tool = _samsung_tool(body, required=real)
    if real:
        assert tool is not None
        try:
            tool.require_pinned_version()
        except (ToolError, ConfigurationError) as exc:
            raise ServiceError(str(exc), status=409) from exc
        transport: HeimdallTool | SimulatedHeimdall = tool
    else:
        transport = SimulatedHeimdall()
    token_path = _opt_path(body, "token")
    key_path = _opt_path(body, "key")
    if (token_path is None) != (key_path is None):
        raise ServiceError("Samsung approval token and key must be supplied together")
    token_text: str | None = None
    key: bytes | None = None
    if token_path is not None and key_path is not None:
        try:
            token_text = _read_token_text(token_path)
            key = load_approval_key(key_path)
        except ApprovalError as exc:
            raise ServiceError(str(exc), status=400) from exc
    journal = _opt_path(body, "journal") or (
        state_dir
        / "samsung-journals"
        / f"{plan.plan_sha256[:12]}-wipe-{secrets.token_hex(6)}.jsonl"
    )
    try:
        journal.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ServiceError(f"cannot create the journal directory: {exc}", status=400) from exc
    live_pit: Pit | None = None
    pit_digest_check = False
    if real:
        pit_path = _opt_path(body, "pit")
        if pit_path is None:
            raise ServiceError(
                "a real Samsung factory reset requires a digest-verified PIT dump; "
                "read the PIT in its own Download-Mode entry first (HF-0002)",
                status=400,
            )
        try:
            assert tool is not None
            tool.require_pinned_version()
            pinned = parse_pit_text(pit_path.read_text(encoding="utf-8"))
        except (ToolError, ConfigurationError, OSError, ValueError) as exc:
            raise ServiceError(f"the PIT dump could not be read: {exc}", status=400) from exc
        if pinned.digest() != plan.pit_sha256:
            raise ServiceError(
                "the PIT dump digest does not match the plan's pit_sha256; refusing "
                "to wipe against a foreign PIT",
                status=409,
            )
        live_pit = pinned
        pit_digest_check = True
    else:
        pinned = None
        pit_artifact_path = _opt_path(body, "pit")
        if pit_artifact_path is not None:
            try:
                pinned = parse_pit_text(pit_artifact_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ServiceError(f"the PIT dump could not be read: {exc}", status=400) from exc
            if pinned.digest() != plan.pit_sha256:
                raise ServiceError(
                    "the PIT dump digest does not match the plan's pit_sha256",
                    status=409,
                )
            live_pit = pinned
            pit_digest_check = True
    try:
        result = wipe_samsung(
            plan,
            transport=transport,
            real=real,
            journal_path=journal,
            consent=_opt_str(body, "consent"),
            device_model=_opt_str(body, "device_model"),
            device_binary_floor=(
                None
                if body.get("device_binary_floor") is None
                else int(body["device_binary_floor"])
            ),
            live_pit=live_pit,
            pit_digest_check=pit_digest_check,
            approval_token=token_text,
            approval_key=key,
        )
    except SamsungRefused as exc:
        message = str(exc)
        if real and "ERASE_USERDATA_UNSUPPORTED" in message:
            CapabilityMemory(state_dir).record(
                model=plan.model,
                pda_version=plan.pda_version,
                operation="erase-userdata",
                code="ERASE_USERDATA_UNSUPPORTED",
                citation="HF-0006",
            )
        raise ServiceError(message, status=409) from exc
    except (ToolError, VerificationError, ProtocolError, ValueError) as exc:
        raise ServiceError(str(exc), status=400) from exc
    return {
        "simulated": result.simulated,
        "mode": "simulated" if result.simulated else "real",
        "operation": "erase-userdata",
        "verification_level": "SIMULATED" if result.simulated else "V0",
        "ok": result.ok,
        "journal_path": str(result.journal_path),
        "duration_s": result.duration_s,
        "plan_sha256": plan.plan_sha256,
    }


def _samsung_driver(
    body: dict[str, Any],
    artifacts: ArtifactStore | None,
    policy: RealExecutionPolicy | None,
) -> dict[str, object]:
    try:
        if body.get("action") == "driver_check":
            return check_download_driver().to_dict()
        active = policy if policy is not None else RealExecutionPolicy.from_env()
        if body.get("real") is not True:
            raise ServiceError(
                "driver repair is a host system change; it is allowed only in the "
                "operator-approved real phase",
                status=403,
            )
        if not active.enabled:
            raise ServiceError(
                "driver repair needs the real-execution policy; start cairn ui with "
                "--enable-real-execution",
                status=403,
            )
        result = repair_download_driver(_state_dir_for(artifacts))
        if result.get("ok") is True:
            clear_detection_cache()
        return result
    except DriverRepairError as exc:
        raise ServiceError(str(exc), status=409) from exc


def _samsung(
    body: dict[str, Any],
    artifacts: ArtifactStore | None,
    policy: RealExecutionPolicy | None,
) -> dict[str, object]:
    action = str(_require(body, "action"))
    if action in {"driver_check", "driver_repair"}:
        return _samsung_driver(body, artifacts, policy)
    if action == "detect":
        if body.get("simulated") is True or body.get("simulate") is True:
            return {
                "simulated": True,
                "version": SimulatedHeimdall().require_pinned_version(),
                "detected": True,
                "state": "detected",
            }
        tool = _samsung_tool(body, required=True)
        assert tool is not None
        try:
            version = tool.require_pinned_version()
            detected = tool.detect()
        except (ToolError, ConfigurationError) as exc:
            raise ServiceError(str(exc), status=409) from exc
        return {
            "simulated": False,
            "version": version,
            "detected": detected,
            "state": "detected" if detected else "not detected",
        }
    if action == "pit":
        pit = _samsung_pit(body)
        return _samsung_pit_payload(pit) | {"simulated": bool(body.get("simulated") is True)}
    if action == "inspect":
        return _samsung_package_payload(_samsung_package(body))
    if action == "plan":
        return _samsung_plan(body, artifacts)
    if action == "rescue":
        return _samsung_rescue(body, artifacts)
    if action == "approval":
        return _samsung_approval(body, artifacts)
    if action == "execute":
        return _samsung_execute(body, artifacts, policy)
    if action == "wipe":
        return _samsung_wipe(body, artifacts, policy)
    if action == "budget":
        return _samsung_budget(body)
    raise ServiceError(f"unknown Samsung action {action!r}")


def _explain(body: dict[str, Any]) -> dict[str, object]:
    action = str(body.get("action") or "list")
    kind = _opt_str(body, "kind")
    try:
        if action == "get":
            entry = explain_entry(str(_require(body, "entry")))
            return {"entry": entry.to_dict()}
        if action == "search":
            matches = search_entries(str(_require(body, "query")), kind)
            return {"entries": [entry.to_dict() for entry in matches], "count": len(matches)}
        if action == "list":
            entries = list_entries(kind)
            return {"entries": [entry.to_dict() for entry in entries], "count": len(entries)}
    except KnowledgeError as exc:
        raise ServiceError(str(exc), status=400) from exc
    raise ServiceError("unknown explain action; use get, search, or list", status=400)


def _flash_now(body: dict[str, Any], artifacts: ArtifactStore | None = None) -> dict[str, object]:
    from cairn.agent.loop import AgentLimits, AgentLoop
    from cairn.agent.providers import create_provider
    from cairn.agent.tools import build_tools

    config = ai_runtime.resolve_agent_config(_state_dir_for(artifacts))
    if not config.enabled:
        raise ServiceError(
            "agent model is not configured; configure an AI provider in the workbench "
            "admin page or set CAIRN_AGENT_MODEL",
            status=400,
        )
    try:
        provider = create_provider(config)
    except Exception as exc:
        raise ServiceError(str(exc), status=400) from exc
    max_steps = int(body.get("max_steps", 20) or 20)
    if max_steps < 1:
        max_steps = 1
    if max_steps > 60:
        max_steps = 60
    max_time_s = float(body.get("max_time_s", 300) or 300)
    if max_time_s <= 0:
        max_time_s = 300.0

    def on_activity(event: dict[str, Any]) -> None:
        activity = str(event.get("type", "activity"))
        step = int(event.get("step", 0) or 0)
        if activity == "agent_started":
            report_progress(3, "AI session started; preparing evidence tools")
        elif activity == "thinking":
            report_progress(min(85, 8 + step * 6), "AI is reasoning about the next step")
        elif activity == "assistant":
            calls = event.get("calls") or event.get("tool_calls") or []
            label = "AI planned the next action" if calls else "AI is forming a conclusion"
            report_progress(min(85, 10 + step * 6), label)
        elif activity == "tool_started":
            report_progress(min(85, 10 + step * 6), f"Calling tool {event.get('name', '')}")
        elif activity == "tool_finished":
            state = "succeeded" if event.get("ok") else "failed"
            report_progress(min(85, 12 + step * 6), f"Tool {event.get('name', '')} {state}")
        elif activity == "agent_finished":
            report_progress(95, "AI session finished; collecting the result")
        report_event(activity, event)

    tools = build_tools({"simulate": body.get("simulate")})
    loop = AgentLoop(
        provider,
        tools,
        limits=AgentLimits(max_steps=max_steps, max_time_s=max_time_s),
        cancel_check=cancel_requested,
        on_event=on_activity,
    )
    prompt = (
        "Flash connected device now. Detect exactly one device, gather evidence, "
        "plan and simulate, then stop for operator confirmation before any real "
        "write. Explain each step briefly so the operator can follow your work."
    )
    report_event(
        "agent_configured",
        {
            "provider": config.provider,
            "model": config.model,
            "verification_level": "V0",
            "simulated": body.get("simulate") not in (None, ""),
            "note": "Model output is advisory; safety gates stay deterministic.",
        },
    )
    result = loop.run(prompt, context=dict(body))
    return {
        "final": result.final_text,
        "steps": result.steps,
        "stopped_reason": result.stopped_reason,
        "cancelled": result.cancelled,
        "trace": [
            {"step": entry.step, "kind": entry.kind, "payload": entry.payload}
            for entry in result.trace
        ],
        "usage": {
            "input_tokens": result.usage_input_tokens,
            "output_tokens": result.usage_output_tokens,
        },
        "verification_level": "V0",
        "simulated": body.get("simulate") not in (None, ""),
    }


def _state_dir_for(artifacts: ArtifactStore | None) -> Path:
    if artifacts is not None:
        return artifacts.state_dir
    return ai_runtime.default_state_dir()


def _software_query(body: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: body[key]
        for key in (
            "platform",
            "brand",
            "model",
            "device_model",
            "product",
            "firmware_build",
            "region",
            "csc",
        )
        if body.get(key) not in (None, "")
    }


def _software(body: dict[str, Any], artifacts: ArtifactStore | None) -> dict[str, object]:
    from cairn.agent.software import (
        SoftwareError,
        acquire_software,
        index_sources,
        load_software_index,
        search_software,
    )

    action = str(body.get("action") or "search").strip().lower()
    state_dir = _state_dir_for(artifacts)
    query = _software_query(body)
    if action == "search":
        try:
            sources = index_sources(state_dir, body.get("sources"))
            candidates, errors = load_software_index(sources)
            matches = search_software(candidates, query)
        except SoftwareError as exc:
            raise ServiceError(str(exc), status=400) from exc
        return {
            "ok": True,
            "candidates": [candidate.to_dict() for candidate in matches],
            "count": len(matches),
            "source_errors": errors,
            "untrusted": True,
            "verification_level": "V0",
        }
    if action == "acquire":
        explicit = body.get("sources") if body.get("sources") is not None else None
        acquire_sources = index_sources(state_dir, explicit) if explicit is not None else None

        def on_event(kind: str, payload: dict[str, Any]) -> None:
            report_event(kind, payload)

        def on_progress(payload: dict[str, Any]) -> None:
            percent = payload.get("percent")
            message = str(payload.get("message") or "Downloading software")
            if isinstance(percent, (int, float)):
                report_progress(int(percent), message)

        try:
            return acquire_software(
                query,
                state_dir=state_dir,
                sources=acquire_sources,
                on_event=on_event,
                on_progress=on_progress,
                cancel_check=cancel_requested,
            )
        except SoftwareError as exc:
            raise ServiceError(str(exc), status=409) from exc
    raise ServiceError("unknown software action; use search or acquire", status=400)


def _learning_paths(artifacts: ArtifactStore | None) -> tuple[Path, Path]:
    base = _state_dir_for(artifacts)
    root = base / "agent" / "learning"
    root.mkdir(parents=True, exist_ok=True)
    return root / "experiences.sqlite3", root / "model.json"


_FLASH_PROFILE_KEYS: tuple[str, ...] = (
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
)

_FLASH_FINGERPRINT_KEYS: tuple[str, ...] = (
    "platform",
    "operation",
    "heimdall",
    "plan",
    "pit",
    "device_model",
    "device_binary_floor",
    "token",
    "key",
    "package",
    "index",
    "state",
    "simulate",
    "fastboot",
    "journal",
    "staging_dir",
)


def _flash_auto(
    body: dict[str, Any],
    artifacts: ArtifactStore | None,
    policy: RealExecutionPolicy | None,
) -> dict[str, object]:
    action = str(body.get("action") or "get").strip().lower()
    store = FlashProfileStore(_state_dir_for(artifacts))
    profile: FlashProfile | None
    if action == "get":
        try:
            profile = store.load()
        except FlashProfileError as exc:
            raise ServiceError(str(exc), status=400) from exc
    elif action == "clear":
        store.clear()
        profile = None
    elif action == "save":
        raw = {key: body.get(key) for key in _FLASH_PROFILE_KEYS if key in body}
        floor = raw.get("device_binary_floor")
        if isinstance(floor, str) and floor.strip().isdigit():
            raw["device_binary_floor"] = int(floor.strip())
        raw.setdefault("enabled", True)
        if raw.get("enabled") is None:
            raw["enabled"] = True
        try:
            profile = store.save(profile_from_mapping(raw))
        except FlashProfileError as exc:
            raise ServiceError(str(exc), status=400) from exc
    else:
        raise ServiceError("unknown flash_auto action; use get, save, or clear", status=400)

    active = policy if policy is not None else RealExecutionPolicy.from_env()
    preflight: dict[str, object] | None = None
    if profile is not None:
        preflight = evaluate_profile(profile, state_dir=_state_dir_for(artifacts))
        preflight["policy_enabled"] = active.enabled
        preflight["confirmation_phrase"] = active.confirmation_phrase
        preflight["real_ready"] = bool(preflight.get("real_ready")) and active.enabled
        if not active.enabled:
            raw_blocking = preflight.get("blocking")
            blocking: list[object] = list(raw_blocking) if isinstance(raw_blocking, list) else []
            blocking.append(
                "real_execution: real-device execution is disabled by local policy; "
                "start cairn ui with --enable-real-execution"
            )
            preflight["blocking"] = blocking
    return {
        "configured": profile is not None,
        "profile": profile.to_dict() if profile is not None else None,
        "policy": active.to_dict(),
        "preflight": preflight,
    }


def _merge_flash_profile(body: dict[str, Any], artifacts: ArtifactStore | None) -> dict[str, Any]:
    merged = dict(body)
    if merged.get("use_profile") is not True:
        return merged
    _, profile = _state_profile(artifacts)
    if profile is None:
        raise ServiceError("Samsung auto-flash profile is not configured", status=400)
    if not profile.enabled:
        raise ServiceError("Samsung auto-flash profile is disabled", status=400)
    for key, value in profile.request_fields().items():
        if merged.get(key) in (None, ""):
            merged[key] = value
    return merged


def _flash_fingerprint(body: Mapping[str, Any]) -> str:
    material: dict[str, object] = {}
    for key in _FLASH_FINGERPRINT_KEYS:
        value = body.get(key)
        if value not in (None, ""):
            material[key] = value
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _flash_platform(body: Mapping[str, Any]) -> str:
    platform = str(body.get("platform") or "").strip().lower()
    if not platform:
        platform = "samsung" if body.get("plan") and not body.get("package") else "fastboot"
    if platform not in {"samsung", "fastboot"}:
        raise ServiceError("platform must be samsung or fastboot", status=400)
    return platform


def _flash_operation(body: Mapping[str, Any]) -> str:
    operation = str(body.get("operation") or "flash").strip().lower()
    if operation not in {"wipe", "flash"}:
        raise ServiceError("operation must be wipe or flash", status=400)
    return operation


def _flash_required_tool(platform: str, operation: str) -> str:
    if platform == "samsung":
        return "samsung_wipe" if operation == "wipe" else "samsung_execute"
    if operation != "flash":
        raise ServiceError("the wipe operation requires the samsung platform", status=400)
    return "execute"


def _flash_consent_sentence(body: Mapping[str, Any]) -> str:
    plan_value = body.get("plan")
    if not isinstance(plan_value, str) or not plan_value.strip():
        raise ServiceError("a Samsung wipe flow requires a plan", status=400)
    try:
        plan = load_plan(Path(plan_value))
        return wipe_consent_sentence(plan.model, plan.csc_version)
    except Exception as exc:
        raise ServiceError(f"cannot load the Samsung plan: {exc}", status=400) from exc


def _validate_real_grant_request(
    body: Mapping[str, Any], active: RealExecutionPolicy
) -> tuple[str, str, str, str]:
    """Validate the operator inputs for a grant-based real phase without writing."""
    if not active.enabled:
        raise ServiceError(
            "real-device execution is disabled by local policy; set "
            "CAIRN_ENABLE_REAL_EXECUTION=1 or start cairn ui with "
            "--enable-real-execution, and remember the KU-032 reviews remain open",
            status=403,
        )
    confirmation = body.get("confirmation")
    if not isinstance(confirmation, str) or confirmation.strip() != active.confirmation_phrase:
        raise ServiceError(
            "real-device execution requires the exact confirmation phrase: "
            f"{active.confirmation_phrase}",
            status=400,
        )
    platform = _flash_platform(body)
    operation = _flash_operation(body)
    required_tool = _flash_required_tool(platform, operation)
    simulation_id = body.get("simulation_id")
    if not isinstance(simulation_id, str) or not simulation_id.strip():
        raise ServiceError(
            "the real phase needs the simulation_id from a passed simulation phase",
            status=400,
        )
    if platform == "samsung":
        try:
            plan = load_plan(Path(str(body.get("plan") or "")))
        except Exception as exc:
            raise ServiceError(f"cannot load the Samsung plan: {exc}", status=400) from exc
        if operation == "wipe" or plan.wipe:
            expected = _flash_consent_sentence(body)
            actual = body.get("consent")
            if not isinstance(actual, str) or actual.strip() != expected.strip():
                raise ServiceError(
                    f"the real Samsung wipe requires the exact wipe consent sentence: {expected}",
                    status=400,
                )
    return platform, operation, required_tool, simulation_id.strip()


def _is_windows_host() -> bool:
    return sys.platform == "win32"


def _prepare_samsung_host_driver(state_dir: Path) -> dict[str, object]:
    """Prepare the host USB driver for an approved real Samsung write.

    This is a host precondition, not a device write. It uses the fast read-only
    probe first and, only when the phone is present under a non-WinUSB driver,
    runs the UAC-gated rebind once. Any failure returns a typed blocker so the
    flow stops before touching the device transport.
    """
    if not _is_windows_host():
        return {
            "ok": True,
            "skipped": True,
            "detail": "Windows USB driver binding is not required on this host.",
        }
    try:
        before = check_download_driver()
    except DriverRepairError as exc:
        return {"ok": False, "stage": "check", "detail": str(exc)}
    if before.is_winusb:
        return {
            "ok": True,
            "already_winusb": True,
            "detail": before.detail,
            "driver": before.to_dict(),
        }
    if not before.present:
        return {
            "ok": False,
            "stage": "check",
            "detail": before.detail,
            "driver": before.to_dict(),
        }
    try:
        result = repair_download_driver(state_dir)
    except DriverRepairError as exc:
        return {
            "ok": False,
            "stage": "repair",
            "detail": str(exc),
            "driver": before.to_dict(),
        }
    if result.get("ok") is True:
        clear_detection_cache()
    return result


def _flash_flow(
    body_in: dict[str, Any],
    artifacts: ArtifactStore | None,
    policy: RealExecutionPolicy | None,
) -> dict[str, object]:
    """Simulation-first, self-healing flow with learning and a gated real phase."""
    from cairn.agent.flash_flow import FlashFlow, real_tool_evidence
    from cairn.agent.learning.engine import LearningEngine
    from cairn.agent.learning.experience import ExperienceStore
    from cairn.agent.loop import AgentLimits, AgentLoop
    from cairn.agent.mind import CairnMind
    from cairn.agent.providers import create_provider
    from cairn.agent.tools import build_tools

    body = _merge_flash_profile(dict(body_in), artifacts)

    config = ai_runtime.resolve_agent_config(_state_dir_for(artifacts))
    if not config.enabled:
        raise ServiceError(
            "agent model is not configured; configure an AI provider in the workbench "
            "admin page or set CAIRN_AGENT_MODEL",
            status=400,
        )
    try:
        # The flow owns the retry budget. Nested provider retries multiplied a
        # 60 s request timeout into 180 s before any fallback could run, so each
        # model call in this flow gets one attempt and a provider failure falls
        # back to the deterministic simulation rehearsal (ADR-060).
        provider = create_provider(replace(config, retries=0))
    except Exception as exc:
        raise ServiceError(str(exc), status=400) from exc

    max_attempts = int(body.get("max_attempts", 3) or 3)
    max_attempts = max(1, min(max_attempts, 8))
    max_steps = int(body.get("max_steps", 20) or 20)
    max_steps = max(1, min(max_steps, 60))
    epochs = int(body.get("epochs", 40) or 40)
    epochs = max(1, min(epochs, 300))
    max_time_s = float(body.get("max_time_s", 300) or 300)
    if max_time_s <= 0:
        max_time_s = 300.0

    platform_label = _flash_platform(body)
    operation = _flash_operation(body)
    required_tool = _flash_required_tool(platform_label, operation)
    real_requested = bool(body.get("real"))
    profile_flow = body.get("use_profile") is True
    raw_simulation_id = body.get("simulation_id")
    simulation_id_in = raw_simulation_id.strip() if isinstance(raw_simulation_id, str) else ""
    grant_mode = profile_flow or bool(simulation_id_in)

    active_policy = policy if policy is not None else RealExecutionPolicy.from_env()
    consumed_simulation_id: str | None = None
    if real_requested and grant_mode:
        _, _, _, simulation_id_in = _validate_real_grant_request(body, active_policy)
        fingerprint = _flash_fingerprint(body)
        grants = SimulationGrantStore(_state_dir_for(artifacts))
        try:
            grant = grants.consume(simulation_id_in, fingerprint)
        except SimulationGrantError as exc:
            raise ServiceError(str(exc), status=400) from exc
        if (
            grant.metadata.get("platform") != platform_label
            or grant.metadata.get("operation") != operation
            or grant.metadata.get("required_tool") != required_tool
        ):
            raise ServiceError(
                "this simulation grant was issued for a different operation; run the "
                "simulation phase again",
                status=400,
            )
        consumed_simulation_id = grant.simulation_id
    prior_simulation = real_requested and grant_mode

    store: ExperienceStore | None = None
    engine: LearningEngine | None = None
    model_path: Path | None = None
    try:
        experience_path, model_path = _learning_paths(artifacts)
        store = ExperienceStore(experience_path)
        engine = LearningEngine(store)
    except Exception:
        store = None
        engine = None

    defs_keys = (
        "simulate",
        "package",
        "index",
        "state",
        "token",
        "key",
        "journal",
        "staging_dir",
        "plan",
        "pit",
        "bl",
        "ap",
        "cp",
        "csc",
        "home_csc",
        "md5",
        "consent",
        "device_model",
        "device_binary_floor",
        "already_flashed",
        "confirmation",
        "fastboot",
        "heimdall",
        "resume_from",
        "nonce",
        "device_fingerprint",
        "timeout_s",
    )
    flow_defaults = {key: body[key] for key in defs_keys if body.get(key) not in (None, "")}
    simulation_defaults = dict(flow_defaults)
    if platform_label == "samsung" and body.get("plan"):
        # The simulation runs with the sentence the operator will have to type
        # for the real wipe; the real phase still requires the typed value.
        simulation_defaults["consent"] = _flash_consent_sentence(body)
    simulation_context = dict(body)
    simulation_context.pop("confirmation", None)
    simulation_context.update(
        {
            "simulation_only": True,
            "real_authorized": False,
            "required_write_tool": required_tool,
            "flow_defaults": simulation_defaults,
            "experience_store": store,
            "learning_engine": engine,
            "artifacts": artifacts,
            "policy": policy,
        }
    )

    mind = CairnMind(on_change=lambda snapshot: report_event("mind_state", snapshot))

    def emit(kind: str, payload: dict[str, Any]) -> None:
        report_event(kind, payload)

    def publish(kind: str, payload: dict[str, Any]) -> None:
        mind.observe(kind, payload)
        report_event(kind, payload)

    def progress(percent: int, message: str) -> None:
        report_progress(percent, message)

    def run_agent(attempt: int, prompt: str, context: dict[str, Any]) -> Any:
        tools = build_tools(context)

        def on_activity(event: dict[str, Any]) -> None:
            activity = str(event.get("type", "activity"))
            step = int(event.get("step", 0) or 0)
            enriched = dict(event)
            enriched["attempt"] = attempt
            enriched["phase"] = "simulate"
            enriched["mode"] = "simulation"
            if activity == "agent_started":
                report_progress(
                    min(70, 10 + attempt * 5), f"Running simulation flash · attempt {attempt}"
                )
            elif activity == "thinking":
                report_progress(
                    min(70, 12 + attempt * 5 + step), "AI is reasoning about the simulation"
                )
            elif activity == "assistant":
                calls = event.get("calls") or event.get("tool_calls") or []
                label = "AI planned the next action" if calls else "AI is forming a conclusion"
                report_progress(min(70, 14 + attempt * 5 + step), label)
            elif activity == "tool_started":
                report_progress(
                    min(70, 14 + attempt * 5 + step), f"Calling tool {event.get('name', '')}"
                )
            elif activity == "tool_finished":
                state = "succeeded" if event.get("ok") else "failed"
                report_progress(
                    min(70, 16 + attempt * 5 + step), f"Tool {event.get('name', '')} {state}"
                )
            report_event(activity, enriched)

        loop = AgentLoop(
            provider,
            tools,
            limits=AgentLimits(max_steps=max_steps, max_time_s=max_time_s),
            cancel_check=cancel_requested,
            on_event=on_activity,
            mind=mind,
        )
        return loop.run(prompt, context=context)

    def run_deterministic_simulation(
        attempt_context: Mapping[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        """Run the registered simulation write tool when the model provider fails.

        The model is advisory. The tool receives the same simulation-only context
        and operator defaults as the model-driven rehearsal, so real writes stay
        off and every deterministic gate still applies (ADR-060).
        """
        context = dict(attempt_context)
        context["platform"] = platform_label
        attempt_number = int(context.get("flash_attempt", 1) or 1)
        publish(
            "tool_started",
            {
                "step": 1,
                "call_id": "deterministic-simulation-1",
                "name": required_tool,
                "arguments": {},
                "attempt": attempt_number,
                "phase": "simulate",
                "mode": "simulation",
            },
        )
        tools = build_tools(context)
        parent = current_progress()

        def mapped_report(inner_percent: int, message: str) -> None:
            # Report to the captured parent state, not the global helper: inside
            # bind_progress(nested), report_progress would call this reporter
            # again and recurse until RecursionError.
            real_percent = 20 + int(max(0, min(int(inner_percent), 100)) * 0.45)
            if parent is not None:
                parent.report(min(70, real_percent), message)

        nested_events = parent.report_event if parent is not None else lambda _kind, _payload: None
        nested_cancel = parent.cancel_event if parent is not None else threading.Event()
        nested = ProgressState(
            reporter=mapped_report,
            event_reporter=nested_events,
            cancel_event=nested_cancel,
        )
        try:
            with bind_progress(nested):
                result = tools.call(required_tool, {}, context)
        except Exception as exc:  # fail closed with a typed error payload
            result = {
                "_status": 500,
                "error": f"{type(exc).__name__}: {exc}",
                "_tool": required_tool,
            }
        status = int(result.get("_status", 200) or 200)
        summary: dict[str, object] = {}
        for index, (key, value) in enumerate(result.items()):
            if index >= 24:
                summary["_truncated"] = True
                break
            if isinstance(value, (str, int, float, bool)) or value is None:
                summary[str(key)] = value if not isinstance(value, str) else value[:500]
            else:
                summary[str(key)] = json.dumps(value, ensure_ascii=False, default=str)[:500]
        publish(
            "tool_finished",
            {
                "step": 1,
                "call_id": "deterministic-simulation-1",
                "name": required_tool,
                "status": status,
                "ok": status < 400,
                "result": summary,
                "attempt": attempt_number,
                "phase": "simulate",
                "mode": "simulation",
            },
        )
        return status, dict(result)

    acquired_hold: dict[str, Any] = {}

    def _software_needed(_record: Any, _context: Mapping[str, Any]) -> bool:
        if platform_label == "samsung":
            return not (body.get("plan") or acquired_hold.get("plan"))
        # The fastboot simulator needs a transcript; acquisition supplies the
        # package that the transcripted run would otherwise lack.
        return bool(body.get("simulate")) and not (
            body.get("package") or acquired_hold.get("package")
        )

    def _software_runner(_facts: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        from cairn.agent.software import SoftwareError, acquire_software, index_sources

        state_dir = _state_dir_for(artifacts)
        query = _software_query(body)
        query.setdefault("platform", platform_label)
        if platform_label == "samsung":
            query.setdefault("brand", "samsung")
        explicit = body.get("software_sources")
        try:
            sources = index_sources(state_dir, explicit) if explicit is not None else None
        except SoftwareError as exc:
            return 400, {"ok": False, "error": str(exc)}

        def on_progress(payload: dict[str, Any]) -> None:
            percent = payload.get("percent")
            message = str(payload.get("message") or "Downloading software")
            if isinstance(percent, (int, float)):
                bounded = max(0, min(100, int(percent)))
                progress(20 + int(bounded * 0.35), message)

        try:
            result = acquire_software(
                query,
                state_dir=state_dir,
                sources=sources,
                on_event=publish,
                on_progress=on_progress,
                cancel_check=cancel_requested,
            )
        except SoftwareError as exc:
            return 409, {"ok": False, "error": str(exc)}
        raw_inputs = result.get("inputs")
        inputs: dict[str, Any] = dict(raw_inputs) if isinstance(raw_inputs, Mapping) else {}
        out_inputs = dict(inputs)
        if platform_label == "samsung":
            plan_body = {**body, **inputs, "platform": platform_label}
            candidate_id = "software"
            raw_candidate = result.get("candidate")
            if isinstance(raw_candidate, Mapping) and raw_candidate.get("id"):
                candidate_id = str(raw_candidate["id"])
            safe_id = candidate_id.replace("_", "").replace("-", "").replace(".", "")
            if not safe_id or not safe_id.isalnum() or len(candidate_id) > 80:
                candidate_id = "software"
            plan_body["out"] = str(state_dir / "software" / "plans" / candidate_id / "plan.json")
            try:
                plan_payload = _samsung_plan(plan_body, artifacts)
            except ServiceError as exc:
                publish(
                    "software_error",
                    {
                        "state": "blocked",
                        "message": str(exc),
                        "error": str(exc),
                        "verification_level": "V0",
                    },
                )
                return 409, {"ok": False, "error": str(exc)}
            plan_path = plan_payload.get("plan")
            if not isinstance(plan_path, str) or not plan_path:
                return 409, {"ok": False, "error": "the Samsung plan was not written"}
            out_inputs = {"plan": plan_path}
            if body.get("pit") not in (None, ""):
                out_inputs["pit"] = body["pit"]
            try:
                consent = _flash_consent_sentence({"plan": plan_path})
            except ServiceError:
                consent = None
            if consent:
                simulation_defaults["consent"] = consent
                flow_defaults["consent"] = consent
            body["plan"] = plan_path
        else:
            if not out_inputs.get("package"):
                return 409, {
                    "ok": False,
                    "error": "the downloaded software did not include a package",
                }
        for key, value in out_inputs.items():
            acquired_hold[key] = value
            body[key] = value
            simulation_defaults[key] = value
            flow_defaults[key] = value
        return 200, {
            "ok": True,
            "inputs": out_inputs,
            "candidate": result.get("candidate"),
            "files": result.get("files"),
            "citation": result.get("citation"),
            "download_integrity": result.get("download_integrity"),
            "verification_level": "V0",
        }

    real_context = dict(body)
    real_context.pop("simulate", None)
    real_context.update(
        {
            "simulation_only": False,
            "real_authorized": bool(body.get("real")),
            "required_write_tool": required_tool,
            "flow_defaults": flow_defaults,
            "artifacts": artifacts,
            "policy": policy,
        }
    )

    direct_samsung_real = real_requested and platform_label == "samsung"

    def real_stage_event(percent: int, message: str, *, state: ProgressState | None = None) -> None:
        bounded = max(0, min(int(percent), 100))
        target = state if state is not None else current_progress()
        if target is None:
            return
        target.report_event(
            "flash_progress",
            {
                "mode": "real",
                "phase": "real",
                "percent": bounded,
                "message": message,
                "attempt": 1,
                "verification_level": "V0",
            },
        )
        target.report(80 + int(bounded * 0.16), message)

    def run_real_direct() -> tuple[int, dict[str, Any]]:
        """Run the approved Samsung real phase without a model round-trip.

        The operator click is the approval. The deterministic service gates
        still validate policy, phrase, consent, grant, token, safety verdict,
        and PIT before any device command. The host driver is prepared first;
        a transient check or missing binding is retried/repaired once through
        the UAC helper, then the gated write tool runs immediately.
        """
        attempt = 1 if prior_simulation else max_attempts
        display = {
            "phase": "real",
            "state": "running",
            "attempt": attempt,
            "max_attempts": 1,
            "mode": "real",
            "verification_level": "V0",
        }
        real_context.update(
            {
                key: value
                for key, value in acquired_hold.items()
                if real_context.get(key) in (None, "")
            }
        )
        real_stage_event(1, "Real flash approved; starting the gated write")
        publish(
            "flash_phase",
            {**display, "label": "Checking Samsung USB driver"},
        )
        driver = _prepare_samsung_host_driver(_state_dir_for(artifacts))
        if driver.get("ok") is not True:
            detail = str(driver.get("detail") or "Samsung USB driver is not ready")
            return 409, {
                "error": (
                    "Samsung USB driver precondition failed before the wipe: "
                    f"{detail}. Reconnect the phone in Download Mode and click "
                    "Approve again; confirm the Windows UAC prompt if it appears."
                ),
                "verification_level": "V0",
                "simulated": False,
                "stage": "host_driver",
                "driver": driver,
            }
        repaired = driver.get("already_winusb") is not True
        publish(
            "flash_phase",
            {
                **display,
                "label": (
                    "WinUSB repaired; starting Samsung factory reset"
                    if repaired
                    else "Samsung USB driver ready; starting factory reset"
                ),
            },
        )
        real_stage_event(10, "Samsung USB driver ready")
        context = dict(real_context)
        context["platform"] = platform_label
        tools = build_tools(context)
        publish(
            "tool_started",
            {
                "step": 1,
                "call_id": "real-write-1",
                "name": required_tool,
                "arguments": {},
                "attempt": attempt,
                "phase": "real",
                "mode": "real",
            },
        )
        parent = current_progress()

        def mapped_report(inner_percent: int, message: str) -> None:
            # Use the captured parent state so the nested binding never recurses.
            real_percent = 10 + int(max(0, min(int(inner_percent), 100)) * 0.88)
            real_stage_event(real_percent, message, state=parent)

        nested_events = parent.report_event if parent is not None else lambda _kind, _payload: None
        nested_cancel = parent.cancel_event if parent is not None else threading.Event()
        nested = ProgressState(
            reporter=mapped_report,
            event_reporter=nested_events,
            cancel_event=nested_cancel,
        )
        try:
            with bind_progress(nested):
                result = tools.call(required_tool, {}, context)
        except Exception as exc:  # fail closed with a typed error payload
            result = {
                "_status": 500,
                "error": f"{type(exc).__name__}: {exc}",
                "_tool": required_tool,
            }
        status = int(result.get("_status", 200) or 200)
        summary: dict[str, object] = {}
        for index, (key, value) in enumerate(result.items()):
            if index >= 24:
                summary["_truncated"] = True
                break
            if isinstance(value, (str, int, float, bool)) or value is None:
                summary[str(key)] = value if not isinstance(value, str) else value[:500]
            else:
                summary[str(key)] = json.dumps(value, ensure_ascii=False, default=str)[:500]
        publish(
            "tool_finished",
            {
                "step": 1,
                "call_id": "real-write-1",
                "name": required_tool,
                "status": status,
                "ok": status < 400,
                "result": summary,
                "attempt": attempt,
                "phase": "real",
                "mode": "real",
            },
        )
        if status < 400:
            real_stage_event(100, "Samsung factory reset completed")
        return status, dict(result)

    def run_real(real_body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if direct_samsung_real:
            return run_real_direct()
        real_context.update(
            {
                key: value
                for key, value in acquired_hold.items()
                if real_context.get(key) in (None, "")
            }
        )
        context = dict(real_context)
        context["platform"] = platform_label
        tools = build_tools(context)

        def on_real_activity(event: dict[str, Any]) -> None:
            activity = str(event.get("type", "activity"))
            step = int(event.get("step", 0) or 0)
            enriched = dict(event)
            enriched["attempt"] = 1 if prior_simulation else max_attempts
            enriched["phase"] = "real"
            enriched["mode"] = "real"
            if activity == "agent_started":
                report_progress(80, "Real phase: AI is preparing the gated write")
            elif activity == "thinking":
                report_progress(min(92, 82 + step), "Real phase: AI is reasoning about the gate")
            elif activity == "assistant":
                calls = event.get("calls") or event.get("tool_calls") or []
                label = (
                    "Real phase: AI planned the next action"
                    if calls
                    else "Real phase: AI is forming a conclusion"
                )
                report_progress(min(92, 83 + step), label)
            elif activity == "tool_started":
                report_progress(
                    min(92, 83 + step), f"Real phase: calling tool {event.get('name', '')}"
                )
            elif activity == "tool_finished":
                state = "succeeded" if event.get("ok") else "failed"
                report_progress(
                    min(94, 84 + step), f"Real phase: tool {event.get('name', '')} {state}"
                )
            report_event(activity, enriched)

        loop = AgentLoop(
            provider,
            tools,
            limits=AgentLimits(max_steps=max_steps, max_time_s=max_time_s),
            cancel_check=cancel_requested,
            on_event=on_real_activity,
            mind=mind,
        )
        if required_tool == "samsung_wipe":
            tool_instruction = (
                "First call samsung_driver_check. If WinUSB is not bound, call "
                "samsung_driver_repair once; the operator confirms the Windows UAC prompt. "
                "Then call samsung_wipe once with empty arguments (erase userdata)."
            )
        elif required_tool == "samsung_execute":
            tool_instruction = (
                "First call samsung_driver_check. If WinUSB is not bound, call "
                "samsung_driver_repair once; the operator confirms the Windows UAC prompt. "
                "Then call samsung_execute once with empty arguments."
            )
        else:
            tool_instruction = "Call execute once with empty arguments."
        prompt = (
            "The simulation succeeded and the operator approved this gated real phase. "
            f"{tool_instruction} The flow supplies the operator's inputs and approval "
            "material; never invent, request, or supply a confirmation phrase, consent "
            "sentence, token, key, session, package, or binary path. Deterministic gates "
            "decide. If a gate refuses, report its exact reason and stop. State a "
            "verification level with every claim."
        )
        result = loop.run(prompt, context=context)
        return real_tool_evidence(result, required_tool=required_tool)

    safe_simulate = body.get("simulate")
    simulate_name = Path(str(safe_simulate)).name if safe_simulate not in (None, "") else None
    device_facts: dict[str, Any] = {
        "platform": platform_label,
        "strategy": "samsung" if platform_label == "samsung" else "fastboot",
        "operation": operation,
        "required_tool": required_tool,
        "simulate_file": simulate_name,
        "has_simulate": bool(safe_simulate),
        "has_package": bool(body.get("package")),
        "has_session": bool(body.get("state")),
        "has_approval_material": bool(body.get("token") and body.get("key")),
        "has_samsung_plan": bool(body.get("plan")),
        "has_samsung_pit": bool(body.get("pit")),
        "max_attempts": max_attempts,
    }
    for key in ("product", "device_class", "device_model"):
        if isinstance(body.get(key), str) and body[key].strip():
            device_facts[key] = body[key].strip().lower()

    if required_tool == "samsung_wipe":
        prompt = (
            "Complete a simulated Samsung factory reset end to end so the operator can "
            "approve the real phase. Work like a careful engineer: inspect state and "
            "evidence, then call samsung_wipe once with empty arguments. The flow supplies "
            "the operator's plan, PIT, device readings, typed wipe consent (simulation "
            "default), and approval paths and forces real execution off. In this simulation "
            "phase do not call samsung_driver_repair; host driver repair belongs only to "
            "the approved real phase. If a tool fails, treat the error as evidence, reason "
            "about the cause, and choose a different safe action so the simulation "
            "completes. Do not attempt any real write. State a verification level with "
            "every claim."
        )
    elif required_tool == "samsung_execute":
        prompt = (
            "Complete a simulated Samsung flash end to end so the operator can approve "
            "the real phase. Inspect state and evidence, then call samsung_execute once "
            "with empty arguments. The flow supplies the operator's plan, PIT, device "
            "readings, and approval paths and forces real execution off. In this simulation "
            "phase do not call samsung_driver_repair; host driver repair belongs only to "
            "the approved real phase. If a tool fails, treat the error as evidence, reason "
            "about the cause, and choose a different safe action so the simulation "
            "completes. Do not attempt any real write. State a verification level with "
            "every claim."
        )
    else:
        prompt = (
            "Complete a simulated Android flash end to end so the operator can approve "
            "the real phase. Inspect state and evidence, then call execute once with "
            "empty arguments. The flow supplies the configured transcript, package, "
            "index, session, and approval paths and forces real execution off. If a tool "
            "fails, treat the error as evidence, reason about the cause, and choose a "
            "different safe action so the simulation completes. Do not attempt any real "
            "write. State a verification level with every claim."
        )

    flow = FlashFlow(
        run_agent=run_agent,
        real_runner=run_real,
        deterministic_simulation=run_deterministic_simulation,
        experience_store=store,
        learning_engine=engine,
        model_path=model_path,
        max_attempts=max_attempts,
        epochs=epochs,
        emit=emit,
        progress=progress,
        cancel_check=cancel_requested,
        mind=mind,
        strategy="samsung" if platform_label == "samsung" else "fastboot",
        device_class=(
            device_facts.get("device_class")
            or device_facts.get("device_model")
            or device_facts.get("product")
        ),
        required_tool=required_tool,
        software_runner=_software_runner,
        software_needed=_software_needed,
    )
    try:
        result = flow.run(
            base_prompt=prompt,
            context=simulation_context,
            device_facts=device_facts,
            real_requested=real_requested,
            real_context=body,
            prior_simulation=prior_simulation,
        )
    finally:
        if store is not None:
            store.close()

    issued_simulation_id: str | None = None
    issued_expires_at: str | None = None
    if not real_requested and result.simulated_succeeded and platform_label == "samsung":
        grants = SimulationGrantStore(_state_dir_for(artifacts))
        try:
            grant = grants.issue(
                _flash_fingerprint(body),
                {
                    "platform": platform_label,
                    "operation": operation,
                    "required_tool": required_tool,
                },
            )
        except SimulationGrantError as exc:
            raise ServiceError(str(exc), status=500) from exc
        issued_simulation_id = grant.simulation_id
        issued_expires_at = grant.expires_at

    if result.real_succeeded:
        mode = "real"
    elif result.real_attempted:
        mode = "blocked"
    elif result.simulated_succeeded:
        mode = "simulation"
    else:
        mode = "blocked"
    mind_snapshot = mind.snapshot()
    resolution = mind_snapshot.get("next_action")
    final_text = result.final
    if not final_text:
        if result.real_succeeded:
            final_text = "Real phase completed through the gated transport (V0)."
        elif result.real_attempted and result.real_error:
            final_text = f"Real phase blocked: {result.real_error}"
    if result.real_attempted and not result.real_succeeded and mind.active_blocker is not None:
        blocker = mind.active_blocker
        citations = ", ".join(str(item) for item in blocker.get("citations", []))
        if isinstance(resolution, Mapping):
            final_text = (
                f"Real phase blocked: {blocker.get('summary')} "
                f"Next safe action: {resolution.get('title')} "
                f"(citations: {citations})."
            )
        else:
            final_text = f"Real phase blocked: {blocker.get('summary')} (citations: {citations})."
    payload = result.to_dict() | {
        "mode": mode,
        "final": final_text,
        "mind": mind_snapshot,
        "resolution": resolution,
        "model": config.model,
        "provider": config.provider,
        "advisory_only": True,
        "verification_level": "V0",
        "simulated": not result.real_succeeded,
        "learning_model_path": str(model_path) if model_path is not None else None,
        "operation": operation,
        "required_tool": required_tool,
    }
    if issued_simulation_id is not None:
        payload["simulation_id"] = issued_simulation_id
        payload["simulation_expires_at"] = issued_expires_at
    if consumed_simulation_id is not None:
        payload["consumed_simulation_id"] = consumed_simulation_id
    return payload


# ---------------------------------------------------------------- dispatch

_ENDPOINTS: dict[tuple[str, str], Callable[[dict[str, Any]], dict[str, object]]] = {
    ("POST", "state"): _state,
    ("POST", "doctor"): _doctor,
    ("POST", "probe"): _probe,
    ("POST", "screenshot"): lambda body: _screenshot(body, None),
    ("POST", "control"): _control,
    ("POST", "plan"): _plan,
    ("POST", "sessions"): _sessions,
    ("POST", "avb"): _avb,
    ("POST", "rollback"): _rollback,
    ("POST", "vab"): _vab,
    ("POST", "catalog"): _catalog,
    ("POST", "recovery"): _recovery,
    ("POST", "explain"): _explain,
}


def dispatch(
    method: str,
    name: str,
    body: dict[str, Any],
    *,
    artifacts: ArtifactStore | None = None,
    policy: RealExecutionPolicy | None = None,
) -> tuple[int, dict[str, object]]:
    """Run one service operation; returns (status, JSON payload)."""
    handler: Callable[[dict[str, Any]], dict[str, object]] | None
    if (method, name) == ("POST", "screenshot"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _screenshot(_body, artifacts)

    elif (method, name) == ("POST", "approval"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _approval(_body, artifacts)

    elif (method, name) == ("POST", "devices"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _devices(_body, artifacts)

    elif (method, name) == ("POST", "flash_auto"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _flash_auto(_body, artifacts, policy)

    elif (method, name) == ("POST", "wizard"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _wizard(_body, artifacts)

    elif (method, name) == ("POST", "execute"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _execute(_body, policy)

    elif (method, name) == ("POST", "samsung"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _samsung(_body, artifacts, policy)

    elif (method, name) == ("POST", "flash_flow"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _flash_flow(_body, artifacts, policy)

    elif (method, name) == ("POST", "software"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _software(_body, artifacts)

    elif (method, name) == ("POST", "policy"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _policy(policy)

    elif (method, name) == ("POST", "advisor"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _advisor(_body, artifacts)

    elif (method, name) == ("POST", "flash_now"):

        def handler(_body: dict[str, Any]) -> dict[str, object]:
            return _flash_now(_body, artifacts)

    else:
        handler = _ENDPOINTS.get((method, name))
    if handler is None:
        return 404, {"error": f"no such endpoint: {method} /api/{name}"}
    try:
        resolved = resolve_artifacts(body, artifacts)
        return 200, handler(resolved)
    except ServiceError as exc:
        return exc.status, {"error": str(exc)}
    except (OSError, ValueError, TypeError) as exc:
        return 400, {"error": str(exc)}
    except Exception as exc:  # unexpected: fail closed with the message
        return 500, {"error": f"{type(exc).__name__}: {exc}"}


# ---------------------------------------------------------------- jobs

JOB_KINDS: frozenset[str] = frozenset(
    {"doctor", "probe", "plan", "wizard", "execute", "samsung", "flash_now", "flash_flow"}
)


def job_device_key(request: Mapping[str, object]) -> str | None:
    """A stable, non-reversible key for serializing work on one device."""
    for field in ("device_fingerprint", "device_model", "product", "serial"):
        value = request.get(field)
        if isinstance(value, str) and value.strip():
            text = value.strip()
            if field == "serial":
                return "serial:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:24]
            return f"{field}:{text.lower()}"
    simulate = request.get("simulate")
    if isinstance(simulate, str) and simulate.strip():
        return "simulate:" + hashlib.sha256(simulate.encode("utf-8")).hexdigest()[:24]
    return None


def _validate_queued_real_policy(
    kind: str,
    request: Mapping[str, object],
    policy: RealExecutionPolicy | None,
) -> None:
    """Fail closed before a destructive job enters the queue.

    The worker repeats every check; this early gate avoids storing a request that
    can never run and gives the operator a deterministic error at submit time.
    """
    if kind not in {"execute", "samsung"} or request.get("real") is not True:
        return
    active = policy if policy is not None else RealExecutionPolicy.from_env()
    if not active.enabled:
        raise ServiceError(
            "real-device execution is disabled by local policy; set "
            "CAIRN_ENABLE_REAL_EXECUTION=1 or start cairn ui with "
            "--enable-real-execution, and remember the KU-032 reviews remain open",
            status=403,
        )
    confirmation = request.get("confirmation")
    if not isinstance(confirmation, str) or confirmation.strip() != active.confirmation_phrase:
        raise ServiceError(
            "real-device execution requires the exact confirmation phrase: "
            f"{active.confirmation_phrase}",
            status=400,
        )


def submit_job(
    manager: JobManager,
    body: Mapping[str, object],
    *,
    artifacts: ArtifactStore | None = None,
    policy: RealExecutionPolicy | None = None,
) -> Job:
    kind = body.get("kind")
    if not isinstance(kind, str) or kind not in JOB_KINDS:
        raise ServiceError(f"job kind must be one of {', '.join(sorted(JOB_KINDS))}")
    raw_request = body.get("request", {})
    if not isinstance(raw_request, dict):
        raise ServiceError("job request must be a JSON object")
    request = resolve_artifacts(
        {str(key): value for key, value in raw_request.items()},
        artifacts,
    )
    _validate_queued_real_policy(kind, request, policy)
    if kind == "flash_flow" and request.get("real") is True and request.get("use_profile") is True:
        active = policy if policy is not None else RealExecutionPolicy.from_env()
        merged = _merge_flash_profile(dict(request), artifacts)
        _validate_real_grant_request(merged, active)
    try:
        return manager.submit(kind, request, device_key=job_device_key(request))
    except JobError as exc:
        raise ServiceError(str(exc), status=409) from exc
