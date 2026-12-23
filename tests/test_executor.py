"""Journal, executor gates, idempotency, resume, and crash-at-every-point tests.

The crash harness kills the executor after every journal record and proves that a
resumed run reaches exactly the same final state as an uninterrupted run. All
execution here is simulator or in-memory transport; no real device is touched.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from cairn.approval import (
    ApprovalInputs,
    ApprovalVerdict,
    DeviceBinding,
    DeviceBindingSource,
    generate_approval_key,
    issue_approval,
)
from cairn.core.progress import OperationCancelled, ProgressState, bind_progress
from cairn.core.tristate import Tri
from cairn.executor import (
    ExecutionRequest,
    ExecutorRefused,
    Idempotency,
    Journal,
    JournalCorruptError,
    JournalKind,
    JournalWriteError,
    SafetyGate,
    execute_plan,
    idempotency_of,
    staged_image_path,
)
from cairn.executor.executor import SimulatedCrash, WriteTransport
from cairn.package.archive import PackageManifest, load_package
from cairn.plan.planner import Plan, PlanAction, PlanFacts, PlanOptions, build_plan
from cairn.provenance.hash_index import load_hash_index, verify_manifest
from cairn.safety.engine import SafetyReport
from cairn.tools.runner import ToolResult

INFO_TEXT = """\
version 1
flash boot boot.img
erase cache
reboot bootloader
"""

_BOOT_BYTES = b"boot-image-bytes"


def _hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _package(path: Path, images: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, blob in images.items():
            archive.writestr(name, blob)
        archive.writestr("fastboot-info.txt", INFO_TEXT)
    return path


def _index(path: Path, package: Path) -> Path:
    manifest = load_package(package, hash_files=True, hash_archive=True)
    payload = {
        "schema_version": 1,
        "packages": [
            {
                "id": "executor-test",
                "archive_sha256": manifest.archive_sha256,
                "entries": {entry.name: entry.sha256 for entry in manifest.entries},
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _manifest(package: Path) -> PackageManifest:
    return load_package(package, hash_files=True, hash_archive=True)


def _plan(package: Path, index: Path) -> Plan:
    manifest = _manifest(package)
    provenance = verify_manifest(load_hash_index(index), manifest)
    plan = build_plan(manifest, provenance, options=PlanOptions(), facts=PlanFacts())
    assert plan.executable
    return plan


def _entry_hashes(package: Path) -> dict[str, str]:
    return {entry.name: (entry.sha256 or "").lower() for entry in _manifest(package).entries}


def _safety_report() -> SafetyReport:
    return SafetyReport(
        rules=(),
        overrides=(),
        verdict=Tri.TRUE,
        can_proceed=True,
        blocking=(),
        evidence_snapshot_sha256=_hex("snapshot"),
        report_text="test report",
    )


def _token(package: Path, plan: Plan, nonce: str, fingerprint: str) -> tuple[bytes, str]:
    key = generate_approval_key()
    inputs = ApprovalInputs.from_manifest(
        _manifest(package),
        plan,
        _safety_report(),
        DeviceBinding(
            nonce=nonce,
            fingerprint_sha256=fingerprint,
            source=DeviceBindingSource.CALLER,
        ),
    )
    return key, issue_approval(inputs, key, operator="op", reason="executor test run").to_json()


def _verdict(state: Tri) -> ApprovalVerdict:
    return ApprovalVerdict(
        state=state,
        reasons=("ok",) if state is Tri.TRUE else ("refused",),
        mismatches=(),
        token_sha256=_hex("token"),
    )


def _request(
    env: tuple[Plan, Path, dict[str, str], Path],
    transport: WriteTransport,
    approval_state: Tri = Tri.TRUE,
    *,
    hashes_override: dict[str, str] | None = None,
    safety: SafetyGate | None = None,
) -> ExecutionRequest:
    plan, package, hashes, tmp_path = env
    return ExecutionRequest(
        plan=plan,
        package_path=package,
        expected_entry_hashes=hashes_override if hashes_override is not None else hashes,
        safety=safety if safety is not None else SafetyGate(verdict=Tri.TRUE),
        approval=_verdict(approval_state),
        transport=transport,
        staging_dir=tmp_path / "staging",
    )


class FakeDevice:
    """In-memory stand-in for device state across crashes in one test process."""

    def __init__(self) -> None:
        self.flashed: dict[str, bytes] = {}
        self.erased: set[str] = set()
        self.reboots: list[str] = []


class FakeTransport(WriteTransport):
    def __init__(
        self,
        device: FakeDevice,
        *,
        fail_partitions: frozenset[str] = frozenset(),
        simulated: bool = True,
    ) -> None:
        self.device = device
        self.fail_partitions = fail_partitions
        self.simulated = simulated
        self.calls: list[tuple[str, ...]] = []

    def run_write(self, step: object, *, image_path: Path | None, timeout_s: float) -> ToolResult:
        from cairn.plan.planner import PlanStep

        assert isinstance(step, PlanStep)
        argv = (step.action.value, step.partition or "", str(image_path or ""))
        self.calls.append(argv)
        if step.partition in self.fail_partitions:
            return ToolResult(
                argv=argv,
                exit_code=1,
                stdout="",
                stderr="FAILED (remote: 'simulated failure')",
                duration_s=0.0,
            )
        if step.action is PlanAction.FLASH:
            assert image_path is not None
            self.device.flashed[step.partition] = image_path.read_bytes()
        elif step.action is PlanAction.ERASE:
            assert step.partition is not None
            self.device.erased.add(step.partition)
        elif step.action is PlanAction.REBOOT:
            assert step.target is not None
            self.device.reboots.append(step.target)
        return ToolResult(argv=argv, exit_code=0, stdout="OKAY", stderr="", duration_s=0.0)


@pytest.fixture
def env(tmp_path: Path) -> tuple[Plan, Path, dict[str, str], Path]:
    package = _package(tmp_path / "factory.zip", {"boot.img": _BOOT_BYTES})
    index = _index(tmp_path / "index.json", package)
    plan = _plan(package, index)
    hashes = _entry_hashes(package)
    return plan, package, hashes, tmp_path


# ---------------------------------------------------------------------------
# Journal
# ---------------------------------------------------------------------------


def test_journal_chain_survives_reload(tmp_path: Path) -> None:
    path = tmp_path / "journal.jsonl"
    journal = Journal.create(path, {"plan_sha256": _hex("p")})
    journal.append(JournalKind.STEP_STARTED, {"number": 1})
    journal.append(JournalKind.STEP_DONE, {"number": 1})

    loaded = Journal.load(path)
    assert not loaded.torn_tail
    assert [record.seq for record in loaded.records] == [0, 1, 2]
    assert loaded.records[0].kind is JournalKind.SESSION
    assert loaded.records[2].prev_sha256 == loaded.records[1].record_sha256


def test_journal_refuses_duplicate_creation_and_corruption(tmp_path: Path) -> None:
    path = tmp_path / "journal.jsonl"
    Journal.create(path, {"plan_sha256": _hex("p")})
    with pytest.raises(JournalWriteError):
        Journal.create(path, {"plan_sha256": _hex("p")})

    lines = path.read_text(encoding="utf-8").splitlines()
    document = json.loads(lines[0])
    document["payload"]["plan_sha256"] = _hex("tampered")
    lines[0] = json.dumps(document)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(JournalCorruptError):
        Journal.load(path)


def test_journal_torn_tail_is_reported_and_earlier_records_survive(tmp_path: Path) -> None:
    path = tmp_path / "journal.jsonl"
    journal = Journal.create(path, {"plan_sha256": _hex("p")})
    journal.append(JournalKind.STEP_STARTED, {"number": 1})
    with open(path, "ab") as handle:
        handle.write(b'{"seq":2,"kind":"step_d')  # torn write, no newline

    loaded = Journal.load(path)
    assert loaded.torn_tail
    assert len(loaded.records) == 2
    resumed = Journal.resume(path)
    record = resumed.append(JournalKind.STEP_DONE, {"number": 1})
    assert record.seq == 2
    reloaded = Journal.load(path)
    assert not reloaded.torn_tail
    assert reloaded.records[2].prev_sha256 == loaded.records[1].record_sha256


# ---------------------------------------------------------------------------
# Executor gates and happy path
# ---------------------------------------------------------------------------


def test_execute_happy_path_records_every_step(env) -> None:
    _, _, _, tmp_path = env
    device = FakeDevice()
    result = execute_plan(_request(env, FakeTransport(device)), tmp_path / "journal.jsonl")

    assert result.verdict is Tri.TRUE
    assert result.completed
    assert result.simulated
    assert device.flashed["boot"] == _BOOT_BYTES
    assert "cache" in device.erased
    assert device.reboots == ["bootloader"]
    journal = Journal.load(tmp_path / "journal.jsonl")
    kinds = [record.kind for record in journal.records]
    assert kinds == [
        JournalKind.SESSION,
        JournalKind.RECONCILED,
        JournalKind.STEP_STARTED,
        JournalKind.STEP_DONE,
        JournalKind.STEP_STARTED,
        JournalKind.STEP_DONE,
        JournalKind.STEP_STARTED,
        JournalKind.STEP_DONE,
        JournalKind.COMPLETED,
    ]


def test_execute_refuses_unverified_plan_hash(env) -> None:
    plan, package, hashes, tmp_path = env
    from dataclasses import replace

    tampered = replace(plan, plan_sha256="0" * 64)
    device = FakeDevice()
    request = ExecutionRequest(
        plan=tampered,
        package_path=package,
        expected_entry_hashes=hashes,
        safety=SafetyGate(verdict=Tri.TRUE),
        approval=_verdict(Tri.TRUE),
        transport=FakeTransport(device),
        staging_dir=tmp_path / "staging",
    )
    with pytest.raises(ExecutorRefused, match="plan hash"):
        execute_plan(request, tmp_path / "journal.jsonl")
    assert device.flashed == {}


def test_execute_refuses_false_safety_and_unverified_approval(env) -> None:
    _, _, _, tmp_path = env
    device = FakeDevice()

    with pytest.raises(ExecutorRefused, match="FALSE"):
        execute_plan(
            _request(
                env,
                FakeTransport(device),
                safety=SafetyGate(verdict=Tri.FALSE, blocking=("SR-004",)),
            ),
            tmp_path / "journal.jsonl",
        )
    with pytest.raises(ExecutorRefused, match="approval"):
        execute_plan(
            _request(env, FakeTransport(device), approval_state=Tri.UNKNOWN),
            tmp_path / "journal.jsonl",
        )
    assert device.flashed == {}


def test_execute_refuses_image_that_changed_after_approval(env) -> None:
    _, _, _, tmp_path = env
    tampered = {"boot.img": _hex("different-bytes")}
    device = FakeDevice()
    request = _request(env, FakeTransport(device), hashes_override=tampered)
    with pytest.raises(ExecutorRefused, match="changed after approval"):
        execute_plan(request, tmp_path / "journal.jsonl")
    assert device.flashed == {}
    assert list((tmp_path / "staging").glob("*")) == []


def test_execute_refuses_image_not_covered_by_binding(env) -> None:
    _, _, _, tmp_path = env
    device = FakeDevice()
    request = _request(env, FakeTransport(device), hashes_override={"other.img": _hex("x")})
    with pytest.raises(ExecutorRefused, match="not covered by the approval binding"):
        execute_plan(request, tmp_path / "journal.jsonl")
    assert device.flashed == {}


def test_execute_stops_on_failed_step_and_resume_does_not_blindly_retry(env) -> None:
    _, _, _, tmp_path = env
    journal_path = tmp_path / "journal.jsonl"
    device = FakeDevice()
    failing = FakeTransport(device, fail_partitions=frozenset({"cache"}))
    result = execute_plan(_request(env, failing), journal_path)
    assert result.verdict is Tri.FALSE
    assert result.aborted_step == 2
    assert device.flashed == {"boot": _BOOT_BYTES}

    # Resume refuses to retry the failed step; the fallback demands a human.
    healthy = FakeTransport(device)
    resumed = execute_plan(_request(env, healthy), journal_path)
    assert resumed.verdict is Tri.UNKNOWN
    assert resumed.aborted_step == 2
    assert healthy.calls == []  # nothing was re-executed


def test_idempotency_classification(env) -> None:
    plan, _, _, _ = env
    flash, erase, reboot = plan.steps
    assert idempotency_of(flash) is Idempotency.IDEMPOTENT
    assert idempotency_of(erase) is Idempotency.IDEMPOTENT
    assert idempotency_of(reboot) is Idempotency.NON_IDEMPOTENT


# ---------------------------------------------------------------------------
# Resume semantics
# ---------------------------------------------------------------------------


def _run_until(
    env: tuple[Plan, Path, dict[str, str], Path],
    device: FakeDevice,
    journal_path: Path,
    *,
    kill_after: int,
) -> tuple[str, dict[str, object]]:
    """Kill execution after ``kill_after`` hook calls; return the killed record."""
    counter = {"n": 0}
    killed: dict[str, object] = {}

    def hook(record: object) -> None:
        from cairn.executor import JournalRecord

        assert isinstance(record, JournalRecord)
        counter["n"] += 1
        killed["kind"] = record.kind.value
        killed["payload"] = dict(record.payload)
        if counter["n"] >= kill_after:
            raise SimulatedCrash()

    with pytest.raises(SimulatedCrash):
        execute_plan(_request(env, FakeTransport(device)), journal_path, crash_hook=hook)
    return str(killed["kind"]), dict(killed["payload"])


def test_resume_after_interrupted_idempotent_step_reruns_it(env) -> None:
    _, _, _, tmp_path = env
    journal_path = tmp_path / "journal.jsonl"
    device = FakeDevice()
    # session + started(step1) = 2 durable records, then die before the write.
    _run_until(env, device, journal_path, kill_after=2)
    assert device.flashed == {}

    resumed = execute_plan(_request(env, FakeTransport(device)), journal_path)
    assert resumed.verdict is Tri.TRUE
    assert resumed.completed
    assert device.flashed["boot"] == _BOOT_BYTES
    assert {step.number: step.state for step in resumed.steps} == {
        1: "done",
        2: "done",
        3: "done",
    }


def test_resume_after_interrupted_reboot_refuses_to_rerun(env) -> None:
    _, _, _, tmp_path = env
    journal_path = tmp_path / "journal.jsonl"
    device = FakeDevice()
    # session + reconciled + 2 full steps + started(reboot) = 7 records, then
    # die before the reboot is issued.
    _run_until(env, device, journal_path, kill_after=7)
    assert device.reboots == []

    resumed = execute_plan(_request(env, FakeTransport(device)), journal_path)
    assert resumed.verdict is Tri.UNKNOWN
    assert resumed.aborted_step == 3
    assert device.reboots == []  # the reboot was NOT blindly repeated
    assert "stop-and-reprobe" in resumed.reason


def test_resume_rejects_journal_for_a_different_plan(env) -> None:
    _, _, hashes, tmp_path = env
    journal_path = tmp_path / "journal.jsonl"
    device = FakeDevice()
    execute_plan(_request(env, FakeTransport(device)), journal_path)

    other = _package(tmp_path / "other.zip", {"boot.img": b"other"})
    other_plan = _plan(other, _index(tmp_path / "other-index.json", other))
    request = ExecutionRequest(
        plan=other_plan,
        package_path=other,
        expected_entry_hashes=hashes,
        safety=SafetyGate(verdict=Tri.TRUE),
        approval=_verdict(Tri.TRUE),
        transport=FakeTransport(device),
        staging_dir=tmp_path / "staging",
    )
    with pytest.raises(ExecutorRefused, match="different plan"):
        execute_plan(request, journal_path)


# ---------------------------------------------------------------------------
# Crash harness: kill at every journal point
# ---------------------------------------------------------------------------


def test_crash_at_every_journal_point_reaches_the_same_final_state(env) -> None:
    _, _, _, tmp_path = env
    reference_device = FakeDevice()
    reference = execute_plan(
        _request(env, FakeTransport(reference_device)), tmp_path / "reference.jsonl"
    )
    assert reference.verdict is Tri.TRUE
    reference_records = len(Journal.load(tmp_path / "reference.jsonl").records)

    for kill_after in range(1, reference_records + 1):
        workdir = tmp_path / f"crash-{kill_after}"
        workdir.mkdir()
        device = FakeDevice()
        killed_kind, killed_payload = _run_until(
            env, device, workdir / "journal.jsonl", kill_after=kill_after
        )
        resumed = execute_plan(_request(env, FakeTransport(device)), workdir / "journal.jsonl")

        if killed_kind == "step_started" and killed_payload.get("action") == "reboot":
            # An interrupted non-idempotent step must abort, not resume to completion.
            assert resumed.verdict is Tri.UNKNOWN
            assert not resumed.completed
            assert resumed.aborted_step == killed_payload.get("number")
            assert device.reboots == []
            assert device.flashed == {"boot": _BOOT_BYTES}
            assert "cache" in device.erased
            continue

        assert resumed.completed, f"crash after {kill_after} records did not resume"
        assert resumed.verdict is Tri.TRUE
        assert device.flashed == {"boot": _BOOT_BYTES}
        assert "cache" in device.erased
        assert device.reboots == ["bootloader"]
        assert Journal.load(workdir / "journal.jsonl").torn_tail is False


# ---------------------------------------------------------------------------
# Real simulator transport (subprocess) end to end
# ---------------------------------------------------------------------------


def test_simulated_transport_runs_against_the_fastboot_simulator(env, tmp_path) -> None:
    from cairn.adapters.prepare import prepare_fastboot
    from cairn.sim.transcript import Transcript, TranscriptStep, dump_transcript

    plan, package, hashes, _ = env
    staging = tmp_path / "stage"
    transcript = Transcript(
        schema_version=1,
        device={"product": "executor-test"},
        steps=(
            TranscriptStep(
                argv=("flash", "boot", str(staged_image_path(staging, "boot.img"))),
                stdout="OKAY",
            ),
            TranscriptStep(argv=("erase", "cache"), stdout="OKAY"),
            TranscriptStep(argv=("reboot", "bootloader"), stdout="OKAY"),
        ),
    )
    transcript_path = tmp_path / "writes.json"
    dump_transcript(transcript, transcript_path)

    prepared = prepare_fastboot(fastboot=None, simulate=transcript_path)
    assert prepared.simulated
    transport = __import__(
        "cairn.executor", fromlist=["SimulatedFastbootTransport"]
    ).SimulatedFastbootTransport.from_prepared(prepared)

    request = ExecutionRequest(
        plan=plan,
        package_path=package,
        expected_entry_hashes=hashes,
        safety=SafetyGate(verdict=Tri.TRUE),
        approval=_verdict(Tri.TRUE),
        transport=transport,
        staging_dir=staging,
    )
    result = execute_plan(request, tmp_path / "journal.jsonl")
    assert result.verdict is Tri.TRUE
    assert result.completed
    assert all(step.exit_code == 0 for step in result.steps)


class ReconcilingTransport(FakeTransport):
    """FakeTransport with a read seam reporting a configurable merge state."""

    def __init__(
        self,
        device: FakeDevice,
        *,
        merge_state: str = "none",
        current_slot: str = "a",
        readable: bool = True,
        simulated: bool = True,
    ) -> None:
        super().__init__(device, simulated=simulated)
        self._merge_state = merge_state
        self._current_slot = current_slot
        self._readable = readable
        self.read_calls: list[str] = []

    def read_var(self, name: str, *, timeout_s: float) -> ToolResult:
        self.read_calls.append(name)
        if not self._readable:
            return ToolResult(
                argv=("getvar", name),
                exit_code=1,
                stdout="",
                stderr="FAILED (remote: 'not supported')",
                duration_s=0.0,
            )
        value = self._current_slot if name == "current-slot" else self._merge_state
        stdout = f"(bootloader) {name}: {value}\nOKAY\n" if value else "OKAY\n"
        return ToolResult(
            argv=("getvar", name), exit_code=0, stdout=stdout, stderr="", duration_s=0.0
        )


def test_reconciliation_refuses_a_mid_merge_device_before_any_write(env) -> None:
    _, _, _, tmp_path = env
    device = FakeDevice()
    journal_path = tmp_path / "journal.jsonl"

    result = execute_plan(
        _request(env, ReconcilingTransport(device, merge_state="merging")), journal_path
    )

    assert result.verdict is Tri.FALSE
    assert not result.completed
    assert device.flashed == {}
    assert device.reboots == []
    journal = Journal.load(journal_path)
    kinds = [record.kind for record in journal.records]
    assert JournalKind.RECONCILED in kinds
    assert kinds[-1] == JournalKind.ABORTED
    recon = next(r for r in journal.records if r.kind is JournalKind.RECONCILED)
    status = recon.payload["checks"]["snapshot-update-status"]
    assert isinstance(status, dict)
    assert status["state"] == "FALSE"


def test_reconciliation_records_slot_and_proceeds_when_none(env) -> None:
    _, _, _, tmp_path = env
    device = FakeDevice()
    transport = ReconcilingTransport(device, merge_state="none", current_slot="b")
    journal_path = tmp_path / "journal.jsonl"

    result = execute_plan(_request(env, transport), journal_path)

    assert result.verdict is Tri.TRUE
    assert set(transport.read_calls) == {"current-slot", "snapshot-update-status"}
    journal = Journal.load(journal_path)
    recon = next(r for r in journal.records if r.kind is JournalKind.RECONCILED)
    checks = recon.payload["checks"]
    assert checks["current-slot"] == {"ok": True, "value": "b"}
    assert isinstance(checks["snapshot-update-status"], dict)
    assert checks["snapshot-update-status"]["state"] == "TRUE"


def test_reconciliation_treats_an_unreadable_merge_state_as_unknown(env) -> None:
    _, _, _, tmp_path = env
    device = FakeDevice()
    transport = ReconcilingTransport(device, readable=False)
    journal_path = tmp_path / "journal.jsonl"

    result = execute_plan(_request(env, transport), journal_path)

    # UNKNOWN does not block the simulator-only executor (SafetyGate semantics);
    # the fact is journaled, not swallowed.
    assert result.verdict is Tri.TRUE
    journal = Journal.load(journal_path)
    recon = next(r for r in journal.records if r.kind is JournalKind.RECONCILED)
    status = recon.payload["checks"]["snapshot-update-status"]
    assert isinstance(status, dict)
    assert status["state"] == "UNKNOWN"


def test_transport_without_read_seam_records_skipped_reconciliation(env) -> None:
    _, _, _, tmp_path = env
    device = FakeDevice()
    journal_path = tmp_path / "journal.jsonl"

    result = execute_plan(_request(env, FakeTransport(device)), journal_path)

    assert result.verdict is Tri.TRUE
    journal = Journal.load(journal_path)
    recon = next(r for r in journal.records if r.kind is JournalKind.RECONCILED)
    assert "no read seam" in str(recon.payload["checks"]["transport"])


def test_resume_rotates_a_journal_past_the_growth_threshold(
    env: tuple[Plan, Path, dict[str, str], Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    import cairn.executor.executor as executor_module

    _, _, _, tmp_path = env
    journal_path = tmp_path / "journal.jsonl"
    device = FakeDevice()
    assert execute_plan(_request(env, FakeTransport(device)), journal_path).completed

    monkeypatch.setattr(executor_module, "ROTATE_THRESHOLD_BYTES", 1)
    device2 = FakeDevice()
    resumed = execute_plan(_request(env, FakeTransport(device2)), journal_path)

    successor = journal_path.with_name("journal.r1.jsonl")
    assert successor.exists()
    assert resumed.journal_path == successor
    assert resumed.verdict is Tri.TRUE
    # every step was already done in the predecessor, so nothing was re-written
    assert device2.flashed == {}
    assert device2.reboots == []
    # the predecessor is intact evidence
    assert journal_path.exists()
    chain = Journal.load_chain(journal_path)
    assert chain.records[-1].kind is JournalKind.COMPLETED
    # a second resume lands no further rotation now that the threshold is back:
    # the successor is the live tip and is small
    monkeypatch.undo()
    resumed2 = execute_plan(_request(env, FakeTransport(FakeDevice())), journal_path)
    assert resumed2.journal_path == successor


def test_rotation_detects_a_broken_continuation(
    env: tuple[Plan, Path, dict[str, str], Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    import cairn.executor.executor as executor_module

    _, _, _, tmp_path = env
    journal_path = tmp_path / "journal.jsonl"
    assert execute_plan(_request(env, FakeTransport(FakeDevice())), journal_path).completed

    monkeypatch.setattr(executor_module, "ROTATE_THRESHOLD_BYTES", 1)
    assert execute_plan(_request(env, FakeTransport(FakeDevice())), journal_path).completed
    successor = journal_path.with_name("journal.r1.jsonl")

    # break the predecessor's last record so the continuation no longer verifies
    raw = journal_path.read_bytes().splitlines()
    last = json.loads(raw[-1])
    last["record_sha256"] = "f" * 64
    raw[-1] = json.dumps(last, sort_keys=True, separators=(",", ":")).encode("utf-8")
    journal_path.write_bytes(b"\n".join(raw) + b"\n")

    with pytest.raises((JournalCorruptError, JournalWriteError)):
        execute_plan(_request(env, FakeTransport(FakeDevice())), successor)


def test_journal_append_refuses_to_grow_past_the_byte_limit(tmp_path: Path) -> None:
    import cairn.executor.journal as journal_module

    journal = Journal.create(tmp_path / "j.jsonl", {"plan_sha256": "x"})
    monkey_limit = 1
    original = journal_module.MAX_JOURNAL_BYTES
    journal_module.MAX_JOURNAL_BYTES = monkey_limit
    try:
        with pytest.raises(JournalWriteError, match="byte limit"):
            journal.append(JournalKind.STEP_DONE, {"number": 1})
    finally:
        journal_module.MAX_JOURNAL_BYTES = original


# ---------------------------------------------------------------------------
# Real fastboot transport (ADR-032)
# ---------------------------------------------------------------------------


class _RecordingRunner:
    """Stand-in for ToolRunner that records argv and returns scripted results."""

    def __init__(self, ok: bool = True) -> None:
        self.argvs: list[tuple[str, ...]] = []
        self._ok = ok

    def run(self, argv, *, timeout_s, **_kwargs):
        self.argvs.append(tuple(argv))
        return ToolResult(
            argv=tuple(argv),
            exit_code=0 if self._ok else 1,
            stdout="OKAY" if self._ok else "",
            stderr="" if self._ok else "FAILED (remote: 'test')",
            duration_s=0.0,
        )


def test_real_transport_refuses_a_simulated_prepared() -> None:
    from cairn.adapters.prepare import PreparedFastboot
    from cairn.executor.real_transport import RealFastbootTransport

    prepared = PreparedFastboot(
        client=None,  # type: ignore[arg-type]
        tool_payload={"simulated": True},
        tool_report=None,
        simulated=True,
        prefix=("python", "-m", "cairn.sim.fastboot_sim"),
        extra_env=None,
        label="simulated transcript",
    )
    with pytest.raises(ExecutorRefused, match="real fastboot"):
        RealFastbootTransport.from_prepared(prepared)


def test_real_transport_builds_fastboot_argv_with_serial(env) -> None:
    from cairn.executor.real_transport import RealFastbootTransport

    plan, _, _, _ = env
    runner = _RecordingRunner()
    transport = RealFastbootTransport(
        fastboot=Path("tools/fastboot.exe"),
        serial="SERIAL123",
        runner=runner,  # type: ignore[arg-type]
    )
    flash_step = next(step for step in plan.steps if step.action is PlanAction.FLASH)
    image = Path("stage/boot.img")
    result = transport.run_write(flash_step, image_path=image, timeout_s=10.0)

    assert result.exit_code == 0
    assert runner.argvs[0][0] == str(Path("tools/fastboot.exe"))
    assert runner.argvs[0][1:3] == ("-s", "SERIAL123")
    assert ("flash", flash_step.partition, str(image))[0] == "flash"

    read = transport.read_var("current-slot", timeout_s=5.0)
    assert read.exit_code == 0
    assert runner.argvs[-1] == (
        str(Path("tools/fastboot.exe")),
        "-s",
        "SERIAL123",
        "getvar",
        "current-slot",
    )

    with pytest.raises(ExecutorRefused, match="invalid getvar name"):
        transport.read_var("bad name", timeout_s=5.0)


def test_real_run_requires_a_true_safety_verdict(env, tmp_path) -> None:
    _, _, _, tmp_path = env
    request = _request(
        env,
        FakeTransport(FakeDevice()),
        safety=SafetyGate(verdict=Tri.UNKNOWN, blocking=("SR-013",)),
    )
    real_request = replace(request, simulated=True)
    assert execute_plan(real_request, tmp_path / "j1.jsonl").verdict is Tri.TRUE

    real_request = replace(
        request,
        transport=FakeTransport(FakeDevice(), simulated=False),
        simulated=False,
    )
    with pytest.raises(ExecutorRefused, match="TRUE safety verdict"):
        execute_plan(real_request, tmp_path / "j2.jsonl")


def test_transport_simulation_mismatch_is_refused(env, tmp_path) -> None:
    _, _, _, tmp_path = env
    simulated_request = _request(env, FakeTransport(FakeDevice(), simulated=False))
    with pytest.raises(ExecutorRefused, match="transport declares simulated=False"):
        execute_plan(simulated_request, tmp_path / "j1.jsonl")

    real_request = replace(
        _request(env, FakeTransport(FakeDevice(), simulated=True)),
        simulated=False,
    )
    with pytest.raises(ExecutorRefused, match="transport declares simulated=True"):
        execute_plan(real_request, tmp_path / "j2.jsonl")


def test_real_transport_refuses_to_be_labelled_simulated(env, tmp_path) -> None:
    from cairn.executor.real_transport import RealFastbootTransport

    _, _, _, tmp_path = env
    transport = RealFastbootTransport(fastboot=Path("tools/fastboot.exe"))
    request = _request(env, transport)
    with pytest.raises(ExecutorRefused, match="transport declares simulated=False"):
        execute_plan(request, tmp_path / "j.jsonl")


def test_real_run_labels_results_and_journal_as_real(env, tmp_path) -> None:
    _, _, _, tmp_path = env
    transport = ReconcilingTransport(
        FakeDevice(), merge_state="none", current_slot="a", simulated=False
    )
    journal_path = tmp_path / "journal.jsonl"
    request = replace(_request(env, transport), simulated=False)

    result = execute_plan(request, journal_path)

    assert result.verdict is Tri.TRUE
    assert result.completed
    assert result.simulated is False
    assert "V0" in result.reason
    assert "V2" not in result.reason
    assert all(step.detail == "write completed" for step in result.steps)
    journal = Journal.load(journal_path)
    session = journal.records[0]
    assert session.payload["simulated"] is False


def test_real_run_aborts_on_an_unreadable_merge_state_before_any_write(env, tmp_path) -> None:
    _, _, _, tmp_path = env
    device = FakeDevice()
    transport = ReconcilingTransport(device, readable=False, simulated=False)
    journal_path = tmp_path / "journal.jsonl"
    request = replace(_request(env, transport), simulated=False)

    result = execute_plan(request, journal_path)

    assert result.verdict is Tri.FALSE
    assert not result.completed
    assert device.flashed == {}
    journal = Journal.load(journal_path)
    assert journal.records[-1].kind is JournalKind.ABORTED


def test_cancellation_stops_between_steps_and_resume_skips_completed(env, tmp_path) -> None:
    device = FakeDevice()
    state = ProgressState()
    seen: list[tuple[int, str]] = []
    state.reporter = lambda percent, message: seen.append((percent, message))
    cancelled_once = False

    class CancelAfterFirstWrite(FakeTransport):
        def run_write(self, step, *, image_path, timeout_s):
            nonlocal cancelled_once
            result = super().run_write(step, image_path=image_path, timeout_s=timeout_s)
            if not cancelled_once:
                cancelled_once = True
                state.cancel_event.set()
            return result

    transport = CancelAfterFirstWrite(device)
    request = _request(env, transport)
    journal_path = tmp_path / "cancel.jsonl"
    with bind_progress(state), pytest.raises(OperationCancelled):
        execute_plan(request, journal_path)
    assert device.flashed
    assert not device.erased
    assert not device.reboots
    records = Journal.load(journal_path).records
    assert records[-1].kind is JournalKind.ABORTED
    assert "operator" in str(records[-1].payload.get("reason"))
    assert any(message.startswith("executor: step") for _, message in seen)

    state.cancel_event.clear()
    with bind_progress(state):
        resumed = execute_plan(request, journal_path)
    assert resumed.completed
    assert resumed.verdict is Tri.TRUE
    assert resumed.steps[0].state == "skipped"
    assert any(step.state == "done" for step in resumed.steps[1:])
