"""Service-layer approval, session, and device endpoints.

These endpoints reuse the audited approval core; the tests pin that approval
issuance works from a reloaded READY session, that artifacts stay opaque URLs,
and that device enumeration never returns raw serials.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from cairn.executor import Journal, JournalKind, staged_image_path
from cairn.package.archive import load_package
from cairn.plan.planner import PlanFacts, PlanOptions, build_plan
from cairn.provenance.hash_index import load_hash_index, verify_manifest
from cairn.service.app import dispatch
from cairn.service.policy import CONFIRMATION_PHRASE, ENABLE_ENV, RealExecutionPolicy
from cairn.sim.transcript import Transcript, TranscriptStep, dump_transcript
from cairn.tools.runner import ToolResult
from cairn.wizard.session import (
    STAGE_TITLES,
    ApprovalBundle,
    DeviceRecord,
    SessionOutcome,
    StageOutcome,
    StageRecord,
    new_session,
    save_session,
)
from cairn.workspace.artifacts import ArtifactStore

INFO_TEXT = """\
version 1
flash boot boot.img
erase cache
reboot bootloader
"""
_BOOT_BYTES = b"boot-image-bytes"
_NONCE = "b" * 32
_FINGERPRINT = hashlib.sha256(b"service-device").hexdigest()


def _hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _package(path: Path) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("boot.img", _BOOT_BYTES)
        archive.writestr("fastboot-info.txt", INFO_TEXT)
    return path


def _index(path: Path, package: Path) -> Path:
    manifest = load_package(package, hash_files=True, hash_archive=True)
    payload = {
        "schema_version": 1,
        "packages": [
            {
                "id": "service-approval-test",
                "archive_sha256": manifest.archive_sha256,
                "entries": {entry.name: entry.sha256 for entry in manifest.entries},
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _plan(package: Path, index: Path):
    manifest = load_package(package, hash_files=True, hash_archive=True)
    provenance = verify_manifest(load_hash_index(index), manifest)
    return build_plan(manifest, provenance, options=PlanOptions(), facts=PlanFacts())


def _ready_session(
    path: Path,
    package: Path,
    index: Path,
    *,
    outcome: SessionOutcome = SessionOutcome.READY,
) -> Path:
    manifest = load_package(package, hash_files=True, hash_archive=True)
    plan = _plan(package, index)
    snapshot = _hex("snapshot")
    pre_safety = {
        "can_proceed": True,
        "evidence_snapshot_sha256": snapshot,
        "verdict": "TRUE",
        "blocking": [],
    }
    now = datetime.now(UTC)
    device = DeviceRecord(
        source="probed",
        simulated=False,
        nonce=_NONCE,
        fingerprint_sha256=_FINGERPRINT,
        probed_at=now,
        max_age_s=600,
    )
    bundle = ApprovalBundle(
        plan_sha256=plan.plan_sha256,
        evidence_snapshot_sha256=snapshot,
        archive_sha256=manifest.archive_sha256,
        package_hashes=tuple(sorted((entry.name, entry.sha256) for entry in manifest.entries)),
        tools=(),
        pre_safety=pre_safety,
        plan_options=plan.options.to_dict(),
        plan_facts=plan.facts.to_dict(),
    )
    stages = (
        *(
            StageRecord(
                stage=name,
                title=STAGE_TITLES[name],
                outcome=(
                    StageOutcome.SIMULATED
                    if outcome is SessionOutcome.SIMULATED and name == "probe"
                    else StageOutcome.PASS
                ),
                detail="test pass",
                at=now,
                duration_ms=0,
            )
            for name in (
                "doctor",
                "inspect",
                "provenance",
                "probe",
                "avb",
                "rollback",
                "vab",
                "recovery",
                "plan",
            )
        ),
        StageRecord(
            stage="approval",
            title=STAGE_TITLES["approval"],
            outcome=StageOutcome.SKIPPED,
            detail="awaiting approval token",
            at=now,
            duration_ms=0,
        ),
    )
    session = new_session(
        package_path=package,
        index_path=index,
        cairn_version="test",
        now=now,
        session_id="d" * 32,
    ).replace(
        stages=stages,
        device=device,
        bundle=bundle,
        archive_sha256=manifest.archive_sha256,
        index_sha256=hashlib.sha256(index.read_bytes()).hexdigest(),
        plan=plan.to_dict(),
        pre_safety=pre_safety,
        outcome=outcome,
    )
    save_session(path, session)
    return path


def _fixture(tmp_path: Path) -> tuple[Path, Path, ArtifactStore]:
    package = _package(tmp_path / "factory.zip")
    index = _index(tmp_path / "index.json", package)
    session = _ready_session(tmp_path / "session.json", package, index)
    artifacts = ArtifactStore(tmp_path / "state")
    return package, session, artifacts


def test_approval_artifact_round_trip_from_a_ready_session(tmp_path: Path) -> None:
    _package_path, session, artifacts = _fixture(tmp_path)
    try:
        status, key_payload = dispatch(
            "POST", "approval", {"action": "keygen"}, artifacts=artifacts
        )
        assert status == 200
        assert key_payload["bytes"] == 32
        assert len(str(key_payload["key_id"])) == 16
        assert "key" not in key_payload
        key_artifact = key_payload["key_artifact"]
        assert isinstance(key_artifact, dict)
        assert str(key_artifact["url"]).startswith("/api/artifacts/")
        assert str(tmp_path) not in json.dumps(key_payload)

        status, issued = dispatch(
            "POST",
            "approval",
            {
                "action": "issue",
                "key_artifact": key_artifact["id"],
                "session": str(session),
                "operator": "op",
                "reason": "service approval test",
            },
            artifacts=artifacts,
        )
        assert status == 200, issued
        assert issued["key_id"] == key_payload["key_id"]
        assert issued["device_source"] == "probed"
        assert "token" not in issued
        token_artifact = issued["token_artifact"]
        assert isinstance(token_artifact, dict)
        assert str(token_artifact["url"]).startswith("/api/artifacts/")
        assert str(tmp_path) not in json.dumps(issued)

        status, inspected = dispatch(
            "POST",
            "approval",
            {
                "action": "inspect",
                "key_artifact": key_artifact["id"],
                "token_artifact": token_artifact["id"],
            },
            artifacts=artifacts,
        )
        assert status == 200, inspected
        assert inspected["key_id"] == key_payload["key_id"]
        assert inspected["token_sha256"] == issued["token_sha256"]

        status, verdict = dispatch(
            "POST",
            "approval",
            {
                "action": "verify",
                "key_artifact": key_artifact["id"],
                "token_artifact": token_artifact["id"],
                "session": str(session),
            },
            artifacts=artifacts,
        )
        assert status == 200, verdict
        assert verdict["state"] == "TRUE"
        assert verdict["mismatches"] == []
        assert verdict["plan_sha256"] == issued["plan_sha256"]

        status, mismatched = dispatch(
            "POST",
            "approval",
            {
                "action": "verify",
                "key_artifact": key_artifact["id"],
                "token_artifact": token_artifact["id"],
                "nonce": _NONCE,
                "device_fingerprint": _FINGERPRINT,
                "package": str(_package_path),
                "index": str(tmp_path / "index.json"),
            },
            artifacts=artifacts,
        )
        assert status == 200, mismatched
        assert mismatched["state"] == "FALSE"
        assert "device.source" in mismatched["mismatches"]
    finally:
        artifacts.close()


def test_approval_endpoint_supports_file_outputs_and_refuses_overwrite(tmp_path: Path) -> None:
    _package_path, session, artifacts = _fixture(tmp_path)
    try:
        key_path = tmp_path / "approval.key"
        status, key_payload = dispatch(
            "POST", "approval", {"action": "keygen", "out": str(key_path)}
        )
        assert status == 200
        assert key_payload["key"] == str(key_path)
        assert key_path.is_file()

        status, error = dispatch("POST", "approval", {"action": "keygen", "out": str(key_path)})
        assert status == 400
        assert "already exists" in str(error["error"])

        token_path = tmp_path / "approval.json"
        status, issued = dispatch(
            "POST",
            "approval",
            {
                "action": "issue",
                "key": str(key_path),
                "session": str(session),
                "operator": "op",
                "reason": "file output approval test",
                "out": str(token_path),
            },
        )
        assert status == 200, issued
        assert issued["token"] == str(token_path)
        assert token_path.is_file()
        assert "token_artifact" not in issued

        status, verdict = dispatch(
            "POST",
            "approval",
            {
                "action": "verify",
                "key": str(key_path),
                "token": str(token_path),
                "session": str(session),
            },
        )
        assert status == 200
        assert verdict["state"] == "TRUE"
    finally:
        artifacts.close()


def test_approval_endpoint_rejects_session_conflicts_and_non_ready_sessions(
    tmp_path: Path,
) -> None:
    package, session, artifacts = _fixture(tmp_path)
    key_path = tmp_path / "approval.key"
    try:
        status, _key_payload = dispatch(
            "POST", "approval", {"action": "keygen", "out": str(key_path)}
        )
        assert status == 200
        status, error = dispatch(
            "POST",
            "approval",
            {
                "action": "issue",
                "key": str(key_path),
                "session": str(session),
                "package": str(package),
                "operator": "op",
                "reason": "conflict should be refused",
            },
            artifacts=artifacts,
        )
        assert status == 400
        assert "session cannot be combined with package" in str(error["error"])

        simulated = _ready_session(
            tmp_path / "simulated.json",
            package,
            tmp_path / "index.json",
            outcome=SessionOutcome.SIMULATED,
        )
        status, error = dispatch(
            "POST",
            "approval",
            {
                "action": "issue",
                "key": str(key_path),
                "session": str(simulated),
                "operator": "op",
                "reason": "non-ready session refusal",
            },
            artifacts=artifacts,
        )
        assert status == 400
        assert "requires a READY wizard session" in str(error["error"])
    finally:
        artifacts.close()


def test_approval_artifact_actions_require_a_workspace_when_no_out_is_supplied(
    tmp_path: Path,
) -> None:
    status, error = dispatch("POST", "approval", {"action": "keygen"})
    assert status == 503
    assert "requires out or an artifact workspace" in str(error["error"])
    status, error = dispatch(
        "POST",
        "approval",
        {
            "action": "issue",
            "key": str(tmp_path / "missing.key"),
            "session": str(tmp_path / "missing-session.json"),
            "operator": "op",
            "reason": "no workspace available",
        },
    )
    assert status == 400


def test_sessions_inspect_reloads_the_recorded_session(tmp_path: Path) -> None:
    _package_path, session, artifacts = _fixture(tmp_path)
    try:
        status, payload = dispatch("POST", "sessions", {"action": "inspect", "state": str(session)})
        assert status == 200
        assert payload["outcome"] == "ready"
        assert payload["exit_code"] == 3
        assert payload["bundle"] is not None

        status, error = dispatch(
            "POST", "sessions", {"action": "inspect", "state": str(tmp_path / "absent.json")}
        )
        assert status == 400
        assert "error" in error

        status, error = dispatch("POST", "sessions", {"action": "delete", "state": str(session)})
        assert status == 400
        assert "unknown sessions action" in str(error["error"])
    finally:
        artifacts.close()


def test_devices_endpoint_returns_opaque_ids_and_never_raw_serials(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    transcript = Transcript(
        schema_version=1,
        device={"product": "device-list-test"},
        steps=(
            TranscriptStep(argv=("devices",), stdout="RAW-SERIAL-123\tfastboot\n"),
            TranscriptStep(
                argv=("flash", "boot", str(staged_image_path(staging, "boot.img"))),
                stdout="OKAY",
            ),
        ),
    )
    transcript_path = tmp_path / "devices.json"
    dump_transcript(transcript, transcript_path)
    status, payload = dispatch("POST", "devices", {"simulate": str(transcript_path)})
    assert status == 200, payload
    assert payload["simulated"] is True
    assert payload["ok"] is True
    assert payload["raw_serials_returned"] is False
    devices = payload["devices"]
    assert isinstance(devices, list)
    assert len(devices) == 1
    device = devices[0]
    assert isinstance(device, dict)
    assert str(device["id"]).startswith("fastboot:")
    assert device["state"] == "fastboot"
    assert device["serial_sha256"] == hashlib.sha256(b"RAW-SERIAL-123").hexdigest()
    assert "RAW-SERIAL-123" not in json.dumps(payload)


def test_wizard_without_state_uses_a_managed_session_artifact(tmp_path: Path) -> None:
    package = _package(tmp_path / "factory.zip")
    index = _index(tmp_path / "index.json", package)
    artifacts = ArtifactStore(tmp_path / "state")
    transcript = Path(__file__).parent / "fixtures" / "fastboot" / "pixel8_getvar_all.json"
    try:
        status, payload = dispatch(
            "POST",
            "wizard",
            {
                "package": str(package),
                "index": str(index),
                "simulate": str(transcript),
            },
            artifacts=artifacts,
        )
        assert status == 200, payload
        artifact = payload["session_artifact"]
        assert isinstance(artifact, dict)
        assert artifact["kind"] == "session"
        assert str(artifact["url"]).startswith("/api/artifacts/")
        assert artifact["id"] in [stored.id for stored in artifacts.list()]

        status, inspected = dispatch(
            "POST",
            "sessions",
            {"action": "inspect", "state_artifact": artifact["id"]},
            artifacts=artifacts,
        )
        assert status == 200, inspected
        assert inspected["outcome"] == payload["outcome"]

        status, error = dispatch(
            "POST",
            "wizard",
            {"package": str(package), "index": str(index), "simulate": str(transcript)},
        )
        assert status == 503
        assert "artifact workspace" in str(error["error"])
    finally:
        artifacts.close()


class _FakeRealTransport:
    simulated = False

    def __init__(self) -> None:
        self.written: list[tuple[str, ...]] = []

    def run_write(self, step, *, image_path, timeout_s):
        argv = (step.action.value, step.partition or "", str(image_path or ""))
        self.written.append(argv)
        return ToolResult(argv=argv, exit_code=0, stdout="OKAY", stderr="", duration_s=0.0)

    def read_var(self, name: str, *, timeout_s: float):
        value = "a" if name == "current-slot" else "none"
        return ToolResult(
            argv=("fastboot", "getvar", name),
            exit_code=0,
            stdout=f"(bootloader) {name}: {value}\nOKAY\n",
            stderr="",
            duration_s=0.0,
        )


def _file_token(tmp_path: Path, session: Path) -> tuple[Path, Path]:
    key_path = tmp_path / "approval.key"
    token_path = tmp_path / "approval.json"
    status, created = dispatch("POST", "approval", {"action": "keygen", "out": str(key_path)})
    assert status == 200, created
    status, issued = dispatch(
        "POST",
        "approval",
        {
            "action": "issue",
            "key": str(key_path),
            "session": str(session),
            "operator": "op",
            "reason": "service real execution test",
            "out": str(token_path),
        },
    )
    assert status == 200, issued
    return key_path, token_path


def test_real_execution_is_disabled_by_default_and_requires_the_phrase(tmp_path: Path) -> None:
    _package_path, session, _artifacts = _fixture(tmp_path)
    key_path, token_path = _file_token(tmp_path, session)
    base = {
        "state": str(session),
        "token": str(token_path),
        "key": str(key_path),
        "real": True,
    }
    status, error = dispatch("POST", "execute", base, policy=RealExecutionPolicy())
    assert status == 403
    assert "disabled by local policy" in str(error["error"])

    status, error = dispatch(
        "POST",
        "execute",
        base | {"confirmation": "yes"},
        policy=RealExecutionPolicy(enabled=True),
    )
    assert status == 400
    assert CONFIRMATION_PHRASE in str(error["error"])

    status, error = dispatch("POST", "execute", base | {"confirmation": CONFIRMATION_PHRASE})
    assert status == 403
    assert "disabled by local policy" in str(error["error"])

    status, error = dispatch(
        "POST",
        "execute",
        {"state": str(session), "token": str(token_path), "key": str(key_path)},
    )
    assert status == 400
    assert "simulator only" in str(error["error"])


def test_policy_endpoint_and_env_reflect_the_local_choice(
    monkeypatch,
) -> None:
    monkeypatch.delenv(ENABLE_ENV, raising=False)
    status, payload = dispatch("POST", "policy", {})
    assert status == 200
    assert payload["real_execution"]["enabled"] is False
    assert RealExecutionPolicy.from_env().enabled is False

    monkeypatch.setenv(ENABLE_ENV, "1")
    status, payload = dispatch("POST", "policy", {})
    assert status == 200
    assert payload["real_execution"]["enabled"] is True
    assert RealExecutionPolicy.from_env().enabled is True

    status, payload = dispatch("POST", "policy", {}, policy=RealExecutionPolicy(enabled=False))
    assert status == 200
    assert payload["real_execution"]["enabled"] is False


def test_real_execution_requires_true_verdict_and_a_probed_ready_session(
    tmp_path: Path, monkeypatch
) -> None:
    import cairn.service.app as service_app

    package, session, _artifacts = _fixture(tmp_path)
    key_path, token_path = _file_token(tmp_path, session)
    policy = RealExecutionPolicy(enabled=True)
    base = {
        "state": str(session),
        "token": str(token_path),
        "key": str(key_path),
        "real": True,
        "confirmation": CONFIRMATION_PHRASE,
    }

    def fail_prepare(**_kw):
        raise AssertionError("real preparation must not run for refused sessions")

    monkeypatch.setattr(service_app, "prepare_fastboot", fail_prepare)
    simulated = _ready_session(
        tmp_path / "simulated.json",
        package,
        tmp_path / "index.json",
        outcome=SessionOutcome.SIMULATED,
    )
    status, error = dispatch("POST", "execute", base | {"state": str(simulated)}, policy=policy)
    assert status == 409
    assert "READY or CLEARED" in str(error["error"])

    from dataclasses import replace as dc_replace

    from cairn.wizard.session import load_session

    unknown = load_session(session)
    pre_safety = dict(unknown.pre_safety or {}) | {"verdict": "UNKNOWN"}
    bundle = unknown.bundle
    assert bundle is not None
    save_session(
        session,
        unknown.replace(
            pre_safety=pre_safety,
            bundle=dc_replace(bundle, pre_safety=pre_safety),
        ),
    )
    status, error = dispatch("POST", "execute", base, policy=policy)
    assert status == 409
    assert "TRUE safety verdict" in str(error["error"])


def test_real_execution_runs_with_policy_phrase_and_verified_token(
    tmp_path: Path, monkeypatch
) -> None:
    import cairn.service.app as service_app
    from cairn.adapters.prepare import PreparedFastboot

    package, session, _artifacts = _fixture(tmp_path)
    del package
    key_path, token_path = _file_token(tmp_path, session)
    transport = _FakeRealTransport()

    class _FakeRealTransportFactory:
        @classmethod
        def from_prepared(cls, prepared):
            assert prepared.simulated is False
            return transport

    prepared = PreparedFastboot(
        client=None,  # type: ignore[arg-type]
        tool_payload={"kind": "fastboot", "simulated": False},
        tool_report=None,
        simulated=False,
        prefix=(str(tmp_path / "fastboot.exe"),),
        extra_env=None,
        label="fake real fastboot",
    )
    monkeypatch.setattr(service_app, "prepare_fastboot", lambda **_kw: prepared)
    monkeypatch.setattr(service_app, "RealFastbootTransport", _FakeRealTransportFactory)

    journal_path = tmp_path / "real.journal"
    status, result = dispatch(
        "POST",
        "execute",
        {
            "state": str(session),
            "token": str(token_path),
            "key": str(key_path),
            "real": True,
            "confirmation": CONFIRMATION_PHRASE,
            "staging_dir": str(tmp_path / "stage"),
            "journal": str(journal_path),
        },
        policy=RealExecutionPolicy(enabled=True),
    )
    assert status == 200, result
    assert result["verdict"] == "TRUE"
    assert result["completed"] is True
    assert result["simulated"] is False
    assert result["mode"] == "real"
    assert CONFIRMATION_PHRASE not in json.dumps(result)
    journal = Journal.load(journal_path)
    assert journal.records[0].payload["simulated"] is False
    assert journal.records[-1].kind is JournalKind.COMPLETED
    assert transport.written

    status, error = dispatch(
        "POST",
        "execute",
        {
            "state": str(session),
            "token": str(token_path),
            "key": str(key_path),
            "real": True,
            "confirmation": CONFIRMATION_PHRASE,
            "staging_dir": str(tmp_path / "stage"),
        },
    )
    assert status == 403
    assert "disabled by local policy" in str(error["error"])
