from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cairn.approval import encode_approval_key, generate_approval_key
from cairn.cli import EXIT_FAILED, EXIT_UNKNOWN, EXIT_USAGE, main
from cairn.core.evidence import Evidence, EvidenceSource
from cairn.core.tristate import Tri
from cairn.package.archive import load_package, sha256_file
from cairn.plan.planner import PlanFacts, PlanOptions, build_plan
from cairn.provenance.hash_index import load_hash_index, verify_manifest
from cairn.wizard.session import (
    STAGE_TITLES,
    ApprovalBundle,
    DeviceRecord,
    SessionOutcome,
    StageOutcome,
    StageRecord,
    WizardError,
    load_session,
    new_session,
    save_session,
)

TRANSCRIPT = Path(__file__).parent / "fixtures" / "fastboot" / "pixel8_getvar_all.json"
INFO = Path(__file__).parent / "fixtures" / "fastboot" / "fastboot-info.txt"


def _hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _package(path: Path) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("boot.img", b"boot")
        archive.writestr("fastboot-info.txt", INFO.read_text(encoding="utf-8"))
    return path


def _index(path: Path, package: Path) -> Path:
    manifest = load_package(package, hash_files=True, hash_archive=True)
    payload = {
        "schema_version": 1,
        "packages": [
            {
                "id": "test-build",
                "archive_sha256": manifest.archive_sha256,
                "entries": {entry.name: entry.sha256 for entry in manifest.entries},
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _ready_session(path: Path, package: Path, index_path: Path) -> Path:
    manifest = load_package(package, hash_files=True, hash_archive=True)
    provenance = verify_manifest(load_hash_index(index_path), manifest)
    assert provenance.state is Tri.TRUE
    plan = build_plan(
        manifest,
        provenance,
        options=PlanOptions(),
        facts=PlanFacts(),
    )
    assert manifest.archive_sha256 is not None
    snapshot = _hex("snapshot")
    now = datetime.now(UTC)
    device = DeviceRecord(
        source="probed",
        simulated=False,
        nonce="a" * 32,
        fingerprint_sha256=_hex("device"),
        probed_at=now,
        max_age_s=600,
    )
    bundle = ApprovalBundle(
        plan_sha256=plan.plan_sha256,
        evidence_snapshot_sha256=snapshot,
        archive_sha256=manifest.archive_sha256,
        package_hashes=tuple(sorted((entry.name, entry.sha256) for entry in manifest.entries)),
        tools=(),
        pre_safety={"can_proceed": True, "evidence_snapshot_sha256": snapshot},
        plan_options=plan.options.to_dict(),
        plan_facts=plan.facts.to_dict(),
    )
    stages = (
        *(
            StageRecord(
                stage=name,
                title=STAGE_TITLES[name],
                outcome=StageOutcome.PASS,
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
        index_path=index_path,
        cairn_version="test",
        now=now,
        session_id="b" * 32,
    ).replace(
        stages=stages,
        device=device,
        bundle=bundle,
        archive_sha256=manifest.archive_sha256,
        index_sha256=sha256_file(index_path),
        plan=plan.to_dict(),
        pre_safety={"can_proceed": True, "evidence_snapshot_sha256": snapshot},
        outcome=SessionOutcome.READY,
    )
    save_session(path, session)
    return path


def test_wizard_simulation_persists_a_non_device_evidence_session(tmp_path, capsys) -> None:
    package = _package(tmp_path / "factory.zip")
    index = _index(tmp_path / "index.json", package)
    state = tmp_path / "wizard.json"

    exit_code = main(
        [
            "wizard",
            str(package),
            "--index",
            str(index),
            "--state",
            str(state),
            "--simulate",
            str(TRANSCRIPT),
            "--serial",
            "SIM123",
            "--soak",
            "0",
            "--json",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert exit_code == EXIT_UNKNOWN
    assert payload["outcome"] == "simulated"
    assert payload["device"]["simulated"] is True
    assert state.is_file()
    assert load_session(state).state_sha256 == payload["state_sha256"]


def test_session_load_rejects_tampering_and_duplicate_keys(tmp_path) -> None:
    package = _package(tmp_path / "factory.zip")
    index = _index(tmp_path / "index.json", package)
    state = _ready_session(tmp_path / "wizard.json", package, index)

    text = state.read_text(encoding="utf-8")
    state.write_text(text.replace('"outcome": "ready"', '"outcome": "blocked"'), encoding="utf-8")
    with pytest.raises(WizardError, match="state hash"):
        load_session(state)

    state.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
    with pytest.raises(WizardError, match="repeats JSON key"):
        load_session(state)


def test_approval_session_issue_and_verify_reloads_current_inputs(tmp_path, capsys) -> None:
    package = _package(tmp_path / "factory.zip")
    index = _index(tmp_path / "index.json", package)
    state = _ready_session(tmp_path / "wizard.json", package, index)
    key = tmp_path / "approval.key"
    key.write_text(encode_approval_key(generate_approval_key()) + "\n", encoding="ascii")
    token = tmp_path / "approval.json"

    assert (
        main(
            [
                "approval",
                "issue",
                "--session",
                str(state),
                "--key",
                str(key),
                "--operator",
                "test operator",
                "--reason",
                "session test approval",
                "--out",
                str(token),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "approval",
                "verify",
                str(token),
                "--session",
                str(state),
                "--key",
                str(key),
                "--json",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["state"] == "TRUE"

    package.write_bytes(package.read_bytes() + b"session-drift")
    assert (
        main(
            [
                "approval",
                "verify",
                str(token),
                "--session",
                str(state),
                "--key",
                str(key),
            ]
        )
        == EXIT_FAILED
    )
    assert "archive hash changed" in capsys.readouterr().err


def test_session_approval_refuses_non_ready_or_conflicting_inputs(tmp_path, capsys) -> None:
    package = _package(tmp_path / "factory.zip")
    index = _index(tmp_path / "index.json", package)
    state = _ready_session(tmp_path / "wizard.json", package, index)
    key = tmp_path / "approval.key"
    key.write_text(encode_approval_key(generate_approval_key()) + "\n", encoding="ascii")
    blocked = load_session(state).replace(outcome=SessionOutcome.BLOCKED)
    save_session(state, blocked)

    assert (
        main(
            [
                "approval",
                "issue",
                "--session",
                str(state),
                "--key",
                str(key),
                "--operator",
                "test operator",
                "--reason",
                "session test approval",
            ]
        )
        == EXIT_FAILED
    )
    assert "requires a READY" in capsys.readouterr().err

    assert (
        main(
            [
                "approval",
                "issue",
                str(package),
                "--session",
                str(state),
                "--key",
                str(key),
                "--operator",
                "test operator",
                "--reason",
                "session test approval",
            ]
        )
        == EXIT_USAGE
    )
    assert "cannot be combined" in capsys.readouterr().err


def test_hash_index_helper_is_equivalent_to_manifest_verification(tmp_path) -> None:
    package = _package(tmp_path / "factory.zip")
    index_path = _index(tmp_path / "index.json", package)
    manifest = load_package(package, hash_files=True, hash_archive=True)
    index = load_hash_index(index_path)

    from cairn.provenance.hash_index import verify_manifest, verify_package_hashes

    assert verify_package_hashes(
        index,
        manifest.archive_sha256,
        {entry.name: entry.sha256 for entry in manifest.entries},
    ) == verify_manifest(index, manifest)


def _catalog_file(tmp_path, fingerprint: str, *, with_key: bool = True) -> Path:
    import base64

    from cairn.catalog import CATALOG_SCHEMA_VERSION

    key = (Path(__file__).parent / "fixtures" / "avb" / "signed_vbmeta.avbpubkey").read_bytes()
    document = {
        "kind": "cairn.catalog",
        "schema_version": CATALOG_SCHEMA_VERSION,
        "devices": [
            {
                "product": "pixel8",
                "fingerprint_sha256": fingerprint,
                "serial_sha256": None,
                "trusted_key_sha256": hashlib.sha256(key).hexdigest(),
                "trusted_key_b64": base64.b64encode(key).decode("ascii") if with_key else None,
                "expected_lock_state": "locked",
                "rollback_bounds": None,
                "source": "HF-0001",
                "notes": None,
            }
        ],
        "packages": [],
    }
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _avb_run(tmp_path: Path, *, catalog: Path | None, fingerprint: str | None):
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_avb

    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        device_fingerprint=fingerprint,
        vbmeta=Path(__file__).parent / "fixtures" / "avb" / "signed_vbmeta.img",
        catalog=catalog,
    )
    run = WizardRun(options=options)
    return run, stage_avb(run, now=datetime.now(UTC))


def _lock_evidence(
    *,
    unlocked: bool,
    now: datetime,
    observed_at: datetime | None = None,
    max_age: timedelta = timedelta(minutes=10),
) -> Evidence[str]:
    return Evidence(
        state=Tri.TRUE if unlocked else Tri.FALSE,
        source=EvidenceSource.PROBED,
        observed_at=now if observed_at is None else observed_at,
        value="yes" if unlocked else "no",
        max_age=max_age,
        detail="probed unlock state",
    )


def test_wizard_avb_stage_anchors_the_key_from_a_catalog(tmp_path) -> None:
    fingerprint = _hex("device")
    catalog = _catalog_file(tmp_path, fingerprint)
    _run, result = _avb_run(tmp_path, catalog=catalog, fingerprint=fingerprint)

    assert result.outcome is StageOutcome.PASS
    assert result.payload["trusted_key_source"] == "HF-0001"
    assert result.payload["catalog_sha256"] == hashlib.sha256(catalog.read_bytes()).hexdigest()
    assert any("catalog entry" in w for w in result.warnings)


def test_wizard_avb_stage_anchors_by_the_probed_device_fingerprint(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_avb

    fingerprint = _hex("probed-device")
    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        vbmeta=Path(__file__).parent / "fixtures" / "avb" / "signed_vbmeta.img",
        catalog=_catalog_file(tmp_path, fingerprint),
    )
    run = WizardRun(options=options)
    run.device = DeviceRecord(
        source="probed",
        simulated=False,
        nonce="a" * 32,
        fingerprint_sha256=fingerprint,
        probed_at=datetime.now(UTC),
        max_age_s=600,
    )
    result = stage_avb(run, now=datetime.now(UTC))
    assert result.outcome is StageOutcome.PASS
    assert result.payload["trusted_key_source"] == "HF-0001"


def test_wizard_avb_stage_warns_when_the_catalog_entry_has_no_key(tmp_path) -> None:
    fingerprint = _hex("device")
    catalog = _catalog_file(tmp_path, fingerprint, with_key=False)
    _run, result = _avb_run(tmp_path, catalog=catalog, fingerprint=fingerprint)

    assert result.outcome is StageOutcome.BLOCKED
    assert any("no key was anchored" in w for w in result.warnings)


def test_wizard_avb_stage_warns_when_the_catalog_has_no_matching_device(tmp_path) -> None:
    catalog = _catalog_file(tmp_path, _hex("another-device"))
    _run, result = _avb_run(tmp_path, catalog=catalog, fingerprint=_hex("device"))

    assert result.outcome is StageOutcome.BLOCKED
    assert result.payload["catalog_sha256"] == hashlib.sha256(catalog.read_bytes()).hexdigest()
    assert any("no key was anchored" in w for w in result.warnings)


def test_wizard_avb_stage_ignores_the_catalog_without_a_fingerprint(tmp_path) -> None:
    catalog = _catalog_file(tmp_path, _hex("device"))
    _run, result = _avb_run(tmp_path, catalog=catalog, fingerprint=None)

    assert result.outcome is StageOutcome.BLOCKED
    assert "trusted_key_source" not in result.payload
    assert "catalog_sha256" not in result.payload


def test_wizard_avb_stage_builds_a_lock_key_check_for_a_locked_match(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_avb

    fingerprint = _hex("probed-device")
    now = datetime.now(UTC)
    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        vbmeta=Path(__file__).parent / "fixtures" / "avb" / "signed_vbmeta.img",
        catalog=_catalog_file(tmp_path, fingerprint),
    )
    run = WizardRun(options=options)
    run.device = DeviceRecord(
        source="probed",
        simulated=False,
        nonce="a" * 32,
        fingerprint_sha256=fingerprint,
        probed_at=now,
        max_age_s=600,
    )
    run.lock_evidence = _lock_evidence(unlocked=False, now=now)
    result = stage_avb(run, now=now)

    assert result.outcome is StageOutcome.PASS
    assert run.lock_key_check is not None
    assert run.lock_key_check.state is Tri.TRUE
    assert "locked device" in run.lock_key_check.detail
    assert run.lock_evidence is not None
    assert run.lock_evidence.evidence_id in run.lock_key_check.evidence_ids
    assert any("caller-supplied catalog" in w for w in run.lock_key_check.warnings)
    assert result.payload["lock_key"]["state"] == "TRUE"


def test_wizard_avb_stage_builds_a_false_lock_key_check_for_a_locked_mismatch(
    tmp_path,
) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_avb

    now = datetime.now(UTC)
    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        vbmeta=Path(__file__).parent / "fixtures" / "avb" / "signed_vbmeta.img",
        key=Path(__file__).parent / "fixtures" / "avb" / "chain" / "top.avbpubkey",
    )
    run = WizardRun(options=options)
    run.lock_evidence = _lock_evidence(unlocked=False, now=now)
    result = stage_avb(run, now=now)

    assert result.outcome is StageOutcome.FAIL
    assert run.lock_key_check is not None
    assert run.lock_key_check.state is Tri.FALSE
    assert "does not match" in run.lock_key_check.detail


def test_wizard_avb_stage_treats_an_unlocked_mismatch_as_unknown(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_avb

    now = datetime.now(UTC)
    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        vbmeta=Path(__file__).parent / "fixtures" / "avb" / "signed_vbmeta.img",
        key=Path(__file__).parent / "fixtures" / "avb" / "chain" / "top.avbpubkey",
    )
    run = WizardRun(options=options)
    run.lock_evidence = _lock_evidence(unlocked=True, now=now)
    result = stage_avb(run, now=now)

    assert result.outcome is StageOutcome.FAIL
    assert run.lock_key_check is not None
    assert run.lock_key_check.state is Tri.UNKNOWN
    assert any("unlocked" in w for w in run.lock_key_check.warnings)


def test_wizard_avb_stage_lock_key_check_is_unknown_without_lock_evidence(tmp_path) -> None:
    fingerprint = _hex("probed-device")
    _run, result = _avb_run(
        tmp_path, catalog=_catalog_file(tmp_path, fingerprint), fingerprint=fingerprint
    )

    assert result.outcome is StageOutcome.PASS
    assert _run.lock_key_check is not None
    assert _run.lock_key_check.state is Tri.UNKNOWN
    assert "lock state is unavailable" in _run.lock_key_check.detail


def test_wizard_avb_stage_lock_key_check_is_unknown_for_stale_lock_evidence(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_avb

    fingerprint = _hex("probed-device")
    now = datetime.now(UTC)
    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        vbmeta=Path(__file__).parent / "fixtures" / "avb" / "signed_vbmeta.img",
        catalog=_catalog_file(tmp_path, fingerprint),
    )
    run = WizardRun(options=options)
    run.device = DeviceRecord(
        source="probed",
        simulated=False,
        nonce="a" * 32,
        fingerprint_sha256=fingerprint,
        probed_at=now,
        max_age_s=600,
    )
    run.lock_evidence = _lock_evidence(
        unlocked=False,
        now=now,
        observed_at=now - timedelta(minutes=10),
        max_age=timedelta(minutes=5),
    )
    result = stage_avb(run, now=now)

    assert result.outcome is StageOutcome.PASS
    assert run.lock_key_check is not None
    assert run.lock_key_check.state is Tri.UNKNOWN
    assert "stale" in run.lock_key_check.detail


def test_wizard_plan_stage_feeds_a_probed_lock_and_key_match_to_sr013(tmp_path) -> None:
    from cairn.tools.runner import ToolRunner
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_avb, stage_plan

    package = _package(tmp_path / "factory.zip")
    index_path = _index(tmp_path / "index.json", package)
    manifest = load_package(package, hash_files=True, hash_archive=True)
    provenance = verify_manifest(load_hash_index(index_path), manifest)
    assert provenance.state is Tri.TRUE
    fingerprint = _hex("probed-device")
    now = datetime.now(UTC)
    options = WizardOptions(
        package=package,
        index=index_path,
        state=tmp_path / "wizard.json",
        vbmeta=Path(__file__).parent / "fixtures" / "avb" / "signed_vbmeta.img",
        catalog=_catalog_file(tmp_path, fingerprint),
    )
    run = WizardRun(options=options)
    run.manifest = manifest
    run.index = load_hash_index(index_path)
    run.provenance = provenance
    run.device = DeviceRecord(
        source="probed",
        simulated=False,
        nonce="a" * 32,
        fingerprint_sha256=fingerprint,
        probed_at=now,
        max_age_s=600,
    )
    run.lock_evidence = _lock_evidence(unlocked=False, now=now)
    assert stage_avb(run, now=now).outcome is StageOutcome.PASS
    stage_plan(run, runner=ToolRunner(), now=now)

    assert run.pre_safety is not None
    result = run.pre_safety.rule("SR-013")
    assert result is not None
    assert result.state is Tri.TRUE
    assert any("caller-supplied catalog" in w for w in result.warnings)


class _FakeVabClient:
    def __init__(self, results: dict[str, object]) -> None:
        self._results = results

    def getvar(self, name: str, *, serial: str | None = None) -> object:
        return self._results[name]


class _PreparedStub:
    """Minimal stand-in for PreparedFastboot with a scripted read-only client."""

    def __init__(self, results: dict[str, object], *, simulated: bool = False) -> None:
        self.client = _FakeVabClient(results)  # type: ignore[arg-type]
        self.simulated = simulated
        self.tool_report = None
        self.tool_payload = {}
        self.prefix = None
        self.extra_env = None
        self.label = "test"


def _vab_result(stderr: str) -> object:
    from cairn.tools.runner import ToolResult

    return ToolResult(
        argv=("fastboot", "getvar"),
        exit_code=0,
        stdout="",
        stderr=stderr,
        duration_s=0.01,
    )


def _vab_run(tmp_path: Path, results: dict[str, object], *, mode: str | None = None):
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_vab

    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        mode=mode,
    )
    run = WizardRun(options=options)
    run.prepared = _PreparedStub(results)  # type: ignore[assignment]
    return run, stage_vab(run, runner=None, now=datetime.now(UTC))


def test_wizard_vab_stage_passes_on_a_clean_ab_device(tmp_path) -> None:
    results = {
        "snapshot-update-status": _vab_result("(bootloader) snapshot-update-status:none\n"),
        "is-userspace": _vab_result("(bootloader) is-userspace:no\n"),
        "dynamic-partition": _vab_result("(bootloader) dynamic-partition:no\n"),
        "super-partition-name": _vab_result("(bootloader) super-partition-name:super\n"),
    }
    run, result = _vab_run(tmp_path, results)

    assert result.outcome is StageOutcome.PASS
    assert run.merge_state is not None
    assert run.merge_state.state is Tri.TRUE
    assert run.dynpart_mode is not None
    assert run.dynpart_mode.state is Tri.TRUE


def test_wizard_vab_stage_fails_on_a_mid_merge_device(tmp_path) -> None:
    results = {
        "snapshot-update-status": _vab_result("(bootloader) snapshot-update-status:merging\n"),
        "is-userspace": _vab_result("(bootloader) is-userspace:no\n"),
        "dynamic-partition": _vab_result("(bootloader) dynamic-partition:no\n"),
        "super-partition-name": _vab_result("(bootloader) super-partition-name:super\n"),
    }
    run, result = _vab_run(tmp_path, results)

    assert result.outcome is StageOutcome.FAIL
    assert run.merge_state is not None
    assert run.merge_state.state is Tri.FALSE


def test_wizard_vab_stage_fails_on_a_fastbootd_job_from_the_bootloader(tmp_path) -> None:
    results = {
        "snapshot-update-status": _vab_result("(bootloader) snapshot-update-status:none\n"),
        "is-userspace": _vab_result("(bootloader) is-userspace:no\n"),
        "dynamic-partition": _vab_result("(bootloader) dynamic-partition:yes\n"),
        "super-partition-name": _vab_result("(bootloader) super-partition-name:super\n"),
    }
    _run, result = _vab_run(tmp_path, results, mode="fastbootd")

    assert result.outcome is StageOutcome.FAIL
    assert _run.dynpart_mode is not None
    assert _run.dynpart_mode.state is Tri.FALSE


def test_wizard_vab_stage_blocks_when_facts_are_unreadable(tmp_path) -> None:
    results = {
        "snapshot-update-status": _vab_result("(bootloader) snapshot-update-status:none\n"),
        "is-userspace": _vab_result("(bootloader) is-userspace:no\n"),
        "dynamic-partition": _vab_result("FAILED (remote: not supported)\n"),
        "super-partition-name": _vab_result("(bootloader) super-partition-name:super\n"),
    }
    _run, result = _vab_run(tmp_path, results)

    assert result.outcome is StageOutcome.BLOCKED


def test_wizard_vab_stage_blocks_without_fastboot(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_vab

    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
    )
    run = WizardRun(options=options)
    result = stage_vab(run, runner=None, now=datetime.now(UTC))

    assert result.outcome is StageOutcome.BLOCKED
    assert run.merge_state is None
    assert run.dynpart_mode is None


def test_wizard_plan_stage_feeds_vab_checks_to_sr010_and_sr011(tmp_path) -> None:
    from cairn.tools.runner import ToolRunner
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_plan, stage_vab

    package = _package(tmp_path / "factory.zip")
    index_path = _index(tmp_path / "index.json", package)
    manifest = load_package(package, hash_files=True, hash_archive=True)
    provenance = verify_manifest(load_hash_index(index_path), manifest)
    assert provenance.state is Tri.TRUE
    now = datetime.now(UTC)
    options = WizardOptions(
        package=package,
        index=index_path,
        state=tmp_path / "wizard.json",
    )
    run = WizardRun(options=options)
    run.manifest = manifest
    run.provenance = provenance
    run.device = DeviceRecord(
        source="probed",
        simulated=False,
        nonce="a" * 32,
        fingerprint_sha256=_hex("device"),
        probed_at=now,
        max_age_s=600,
    )
    run.prepared = _PreparedStub(
        {
            "snapshot-update-status": _vab_result("(bootloader) snapshot-update-status:none\n"),
            "is-userspace": _vab_result("(bootloader) is-userspace:no\n"),
            "dynamic-partition": _vab_result("(bootloader) dynamic-partition:no\n"),
            "super-partition-name": _vab_result("(bootloader) super-partition-name:super\n"),
        }
    )  # type: ignore[assignment]
    stage_vab(run, runner=ToolRunner(), now=now)
    stage_plan(run, runner=ToolRunner(), now=now)

    assert run.pre_safety is not None
    sr010 = run.pre_safety.rule("SR-010")
    sr011 = run.pre_safety.rule("SR-011")
    assert sr010 is not None
    assert sr010.state is Tri.TRUE
    assert sr011 is not None
    assert sr011.state is Tri.TRUE


def _recovery_device(tmp_path: Path, now: datetime, *, product: str = "pixel-test") -> DeviceRecord:
    return DeviceRecord(
        source="probed",
        simulated=False,
        nonce="a" * 32,
        fingerprint_sha256=_hex(f"fp-{product}"),
        serial_sha256=_hex(f"serial-{product}"),
        probed_at=now,
        max_age_s=600,
        facts={"product": product},
    )


def _bound_vault(
    tmp_path: Path,
    product: str = "pixel-test",
) -> Path:
    from cairn.recovery.vault import VaultDevice, create_vault, save_vault

    vault = create_vault(
        device=VaultDevice(
            product=product,
            serial_sha256=_hex(f"serial-{product}"),
            fingerprint_sha256=_hex(f"fp-{product}"),
        ),
        entries={"persist": b"persist-partition-content-0123456789"},
        passphrase="recovery-passphrase-1234",
    )
    path = tmp_path / f"vault-{product}.json"
    save_vault(path, vault, passphrase="recovery-passphrase-1234")
    return path


def test_wizard_recovery_stage_blocks_without_evidence(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_recovery

    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
    )
    run = WizardRun(options=options)
    result = stage_recovery(run, now=datetime.now(UTC))

    assert result.outcome is StageOutcome.BLOCKED
    assert "SR-008" in result.detail
    assert run.recovery_readiness is None
    assert run.vault_backup is None


def test_wizard_recovery_stage_passes_with_asset_and_bound_vault(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_recovery

    asset = tmp_path / "persist.img"
    data = b"persist-partition-content-0123456789"
    asset.write_bytes(data)
    now = datetime.now(UTC)
    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        recovery_asset=asset,
        recovery_sha256=hashlib.sha256(data).hexdigest(),
        last_resort="EDL 9008 entry via test point, service only",
        vault=_bound_vault(tmp_path),
        vault_passphrase_file=_passphrase_file(tmp_path),
    )
    run = WizardRun(options=options)
    run.device = _recovery_device(tmp_path, now)
    result = stage_recovery(run, now=now)

    assert result.outcome is StageOutcome.PASS, result.detail
    assert run.recovery_readiness is not None
    assert run.recovery_readiness.state is Tri.TRUE
    assert run.vault_backup is not None
    assert run.vault_backup.state is Tri.TRUE


def _passphrase_file(tmp_path: Path) -> Path:
    path = tmp_path / "passphrase.txt"
    path.write_text("recovery-passphrase-1234", encoding="utf-8")
    return path


def test_wizard_recovery_stage_fails_on_a_hash_mismatch(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_recovery

    asset = tmp_path / "persist.img"
    asset.write_bytes(b"persist-partition-content-0123456789")
    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        recovery_asset=asset,
        recovery_sha256=hashlib.sha256(b"different").hexdigest(),
        last_resort="EDL entry",
    )
    run = WizardRun(options=options)
    result = stage_recovery(run, now=datetime.now(UTC))

    assert result.outcome is StageOutcome.FAIL
    assert run.recovery_readiness is not None
    assert run.recovery_readiness.state is Tri.FALSE


def test_wizard_recovery_stage_fails_on_a_foreign_vault(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_recovery

    now = datetime.now(UTC)
    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        vault=_bound_vault(tmp_path, product="other-phone"),
        vault_passphrase_file=_passphrase_file(tmp_path),
    )
    run = WizardRun(options=options)
    run.device = _recovery_device(tmp_path, now)
    result = stage_recovery(run, now=now)

    assert result.outcome is StageOutcome.FAIL
    assert run.vault_backup is not None
    assert run.vault_backup.state is Tri.FALSE


def test_wizard_recovery_stage_blocks_on_an_unreadable_vault(tmp_path) -> None:
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_recovery

    now = datetime.now(UTC)
    bad = tmp_path / "vault.json"
    bad.write_text('{"schema_version": 999}', encoding="utf-8")
    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        vault=bad,
        vault_passphrase_file=_passphrase_file(tmp_path),
    )
    run = WizardRun(options=options)
    run.device = _recovery_device(tmp_path, now)
    result = stage_recovery(run, now=now)

    assert result.outcome is StageOutcome.BLOCKED
    assert run.vault_backup is not None
    assert run.vault_backup.state is Tri.UNKNOWN


def test_wizard_plan_stage_feeds_recovery_checks_to_sr008_and_sr009(tmp_path) -> None:
    from cairn.tools.runner import ToolRunner
    from cairn.wizard.stages import (
        WizardOptions,
        WizardRun,
        stage_plan,
        stage_recovery,
        stage_vab,
    )

    package = _package(tmp_path / "factory.zip")
    index_path = _index(tmp_path / "index.json", package)
    manifest = load_package(package, hash_files=True, hash_archive=True)
    provenance = verify_manifest(load_hash_index(index_path), manifest)
    assert provenance.state is Tri.TRUE
    asset = tmp_path / "persist.img"
    data = b"persist-partition-content-0123456789"
    asset.write_bytes(data)
    now = datetime.now(UTC)
    options = WizardOptions(
        package=package,
        index=index_path,
        state=tmp_path / "wizard.json",
        recovery_asset=asset,
        recovery_sha256=hashlib.sha256(data).hexdigest(),
        last_resort="EDL entry",
        vault=_bound_vault(tmp_path),
        vault_passphrase_file=_passphrase_file(tmp_path),
    )
    run = WizardRun(options=options)
    run.manifest = manifest
    run.provenance = provenance
    run.device = _recovery_device(tmp_path, now)
    run.prepared = _PreparedStub(
        {
            "snapshot-update-status": _vab_result("(bootloader) snapshot-update-status:none\n"),
            "is-userspace": _vab_result("(bootloader) is-userspace:no\n"),
            "dynamic-partition": _vab_result("(bootloader) dynamic-partition:no\n"),
            "super-partition-name": _vab_result("(bootloader) super-partition-name:super\n"),
        }
    )  # type: ignore[assignment]
    stage_vab(run, runner=ToolRunner(), now=now)
    stage_recovery(run, now=now)
    stage_plan(run, runner=ToolRunner(), now=now)

    assert run.pre_safety is not None
    sr008 = run.pre_safety.rule("SR-008")
    sr009 = run.pre_safety.rule("SR-009")
    assert sr008 is not None
    assert sr008.state is Tri.TRUE
    assert sr009 is not None
    assert sr009.state is Tri.TRUE


def test_wizard_rollback_stage_applies_catalog_bounds(tmp_path) -> None:
    from cairn.provenance.avb import load_vbmeta
    from cairn.wizard.stages import WizardOptions, WizardRun, stage_rollback

    fingerprint = _hex("device")
    catalog = _catalog_file(tmp_path, fingerprint)
    vbmeta = Path(__file__).parent / "fixtures" / "avb" / "signed_vbmeta.img"
    package_index = load_vbmeta(vbmeta).header.rollback_index
    # rewrite the catalog with a bound that proves safety for this package
    document = json.loads(catalog.read_text(encoding="utf-8"))
    document["devices"][0]["rollback_bounds"] = {"0": {"maximum": package_index}}
    catalog.write_text(json.dumps(document), encoding="utf-8")

    options = WizardOptions(
        package=tmp_path / "factory.zip",
        index=tmp_path / "index.json",
        state=tmp_path / "wizard.json",
        device_fingerprint=fingerprint,
        vbmeta=vbmeta,
        catalog=catalog,
    )
    run = WizardRun(options=options)
    run.vbmeta = load_vbmeta(vbmeta)
    result = stage_rollback(run, runner=None, now=datetime.now(UTC))

    assert result.outcome is StageOutcome.PASS
    assert result.payload["rollback_bounds_source"] == "HF-0001"
    assert any("catalog entry" in w for w in result.warnings)
