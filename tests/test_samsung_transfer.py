"""Tests for the HF-0003 transfer-budget planner and Heimdall failure classifier."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from cairn.cli import EXIT_FAILED, EXIT_OK, EXIT_UNKNOWN, main
from cairn.samsung.execute import SamsungRefused, execute_samsung
from cairn.samsung.failures import classify_heimdall_output, parse_uploaded_partitions
from cairn.samsung.heimdall import HeimdallFlashResult, SimulatedHeimdall
from cairn.samsung.pit import parse_pit_text
from cairn.samsung.plan import FlashEntry, SamsungFlashPlan, write_plan
from cairn.samsung.transfer import (
    MIB,
    SEQUENCE_BYTES,
    TransferBudget,
    analyze_entries,
    next_session,
    over_budget,
)
from cairn.service.app import dispatch

FIXTURES = Path(__file__).parent / "fixtures" / "samsung"


def _entry(tmp_path: Path, partition: str, size: int) -> FlashEntry:
    path = tmp_path / f"{partition}.img"
    path.write_bytes(b"image-" + partition.encode("ascii"))
    return FlashEntry(
        partition=partition,
        image_path=path,
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        size=size,
        from_role="AP",
        member_name=f"{partition}.img",
    )


def _pit():
    return parse_pit_text(FIXTURES.joinpath("a06_pit.txt").read_text(encoding="utf-8"))


def _plan(tmp_path: Path, entries: tuple[FlashEntry, ...]) -> SamsungFlashPlan:
    return SamsungFlashPlan(
        model="A065F",
        pda_version="A065FXXS7BYJ1",
        csc_version="A065FOJM7BYJ1",
        binary_version=7,
        wipe=False,
        entries=entries,
        skipped=(),
        images_dir=tmp_path,
        heimdall_version="v2.1.0",
        pit_sha256=_pit().digest(),
    )


# --- transfer budget -------------------------------------------------------


def test_transfer_budget_sequence_math() -> None:
    budget = TransferBudget()
    assert budget.sequence_bytes == 30 * MIB
    assert budget.session_bytes == 90 * MIB
    assert budget.sequences_for(0) == 1
    assert budget.sequences_for(SEQUENCE_BYTES) == 1
    assert budget.sequences_for(SEQUENCE_BYTES + 1) == 2
    assert budget.fits_session(3 * SEQUENCE_BYTES) is True
    assert budget.fits_session(3 * SEQUENCE_BYTES + 1) is False


def test_analyze_routes_entries_per_hf_0003(tmp_path: Path) -> None:
    entries = (
        _entry(tmp_path, "boot", 64 * MIB),
        _entry(tmp_path, "super", 4 * SEQUENCE_BYTES),
        _entry(tmp_path, "userdata", 17179869184),
    )
    analysis = analyze_entries(entries)
    by_name = {entry.partition: entry for entry in analysis.entries}
    assert by_name["boot"].fits_heimdall is True
    assert by_name["boot"].sequences == 3
    assert by_name["super"].route == "vendor-tool"
    assert by_name["super"].fits_heimdall is False
    assert by_name["super"].citations == ("HF-0003",)
    assert by_name["super"].sequences == 4
    assert by_name["userdata"].route == "recovery-wipe"
    assert "factory reset" in by_name["userdata"].reason
    assert [e.partition for e in analysis.unflashable] == ["super", "userdata"]
    assert [e.partition for e in over_budget(entries)] == ["super", "userdata"]


def test_next_session_flashes_one_partition_per_entry(tmp_path: Path) -> None:
    entries = (
        _entry(tmp_path, "boot", 64 * MIB),
        _entry(tmp_path, "cache", 8 * MIB),
        _entry(tmp_path, "super", 4 * SEQUENCE_BYTES),
    )
    advice = next_session(analyze_entries(entries))
    assert advice.flash_now == ("boot",)
    assert advice.deferred_flashable == ("cache",)
    assert [e.partition for e in advice.unflashable] == ["super"]
    assert advice.next_already_flashed == ("boot",)

    after = next_session(analyze_entries(entries), advice.next_already_flashed)
    assert after.flash_now == ("cache",)
    assert after.next_already_flashed == ("boot", "cache")
    assert [e.partition for e in after.unflashable] == ["super"]


def test_execute_refuses_over_budget_before_any_transport_call(tmp_path: Path) -> None:
    plan = _plan(
        tmp_path,
        (
            _entry(tmp_path, "boot", 64 * MIB),
            _entry(tmp_path, "super", 4 * SEQUENCE_BYTES),
        ),
    )
    sim = SimulatedHeimdall()
    with pytest.raises(SamsungRefused, match="transfer budget") as excinfo:
        execute_samsung(
            plan,
            transport=sim,
            real=False,
            journal_path=tmp_path / "over.jsonl",
            consent=None,
            device_model="SM-A065F",
            device_binary_floor=5,
            live_pit=_pit(),
            pit_digest_check=True,
        )
    assert sim.issued == []
    assert "HF-0003" in str(excinfo.value)
    assert "super" in str(excinfo.value)
    records = [
        json.loads(line)
        for line in (tmp_path / "over.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    budget_records = [r for r in records if r.get("payload", {}).get("step") == "transfer-budget"]
    assert budget_records
    assert budget_records[-1]["payload"]["unflashable"][0]["partition"] == "super"
    assert any(r["kind"] == "aborted" for r in records)
    assert not any(r["kind"] == "completed" for r in records)


class _FailingHeimdall(SimulatedHeimdall):
    def __init__(self, output: str) -> None:
        super().__init__()
        self._output = output

    def flash(self, entries, **kwargs) -> HeimdallFlashResult:
        return HeimdallFlashResult(ok=False, output=self._output, duration_s=1.0, exit_code=1)


def test_execute_journals_failure_diagnosis(tmp_path: Path) -> None:
    plan = _plan(tmp_path, (_entry(tmp_path, "boot", 64 * MIB),))
    transport = _FailingHeimdall(
        "Uploading boot\n[boot part 1 begin]\n"
        "ERROR: [HF-0002] bulk send failed, libusb error -7 (transferred 0/1048576)\n"
        "ERROR: [HF-0002] part send timeout seq 2 part 1, patiently retrying (1/40)\n"
    )
    with pytest.raises(SamsungRefused, match="TRANSFER_PART_TIMEOUT") as excinfo:
        execute_samsung(
            plan,
            transport=transport,
            real=False,
            journal_path=tmp_path / "failed.jsonl",
            consent=None,
            device_model="SM-A065F",
            device_binary_floor=5,
            live_pit=_pit(),
            pit_digest_check=True,
        )
    assert "power-cycle" in str(excinfo.value)
    records = [
        json.loads(line)
        for line in (tmp_path / "failed.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    failed = [r for r in records if r["kind"] == "step_failed"]
    assert failed
    diagnosis = failed[-1]["payload"]["diagnosis"]
    assert diagnosis["code"] == "TRANSFER_PART_TIMEOUT"
    assert diagnosis["citations"] == ["HF-0002", "HF-0003"]


# --- failure classifier ----------------------------------------------------


def test_classifier_reads_upload_evidence() -> None:
    output = "boot upload successful\nvbmeta upload successful\nboot upload successful\n"
    assert parse_uploaded_partitions(output) == ("boot", "vbmeta")


def test_classifier_clean_success_is_ok() -> None:
    diagnosis = classify_heimdall_output("boot upload successful\n", exit_code=0, partition="boot")
    assert diagnosis.ok is True
    assert diagnosis.code == "OK"
    assert diagnosis.uploaded_partitions == ("boot",)


def test_classifier_seq4_timeout_is_the_loke_budget() -> None:
    """Golden snippet from journal_real62 (super attempt): seq 4 data NAKed."""
    output = (
        "Session begun.\nUploading super\n"
        "[HF-0002] seq 4 part 1 begin\n"
        "ERROR: [HF-0002] bulk send failed, libusb error -7 (transferred 0/1048576)\n"
        "ERROR: [HF-0002] part send timeout seq 4 part 1, patiently retrying (5/40)\n"
    )
    diagnosis = classify_heimdall_output(output, exit_code=1, partition="super")
    assert diagnosis.code == "TRANSFER_BUDGET_EXCEEDED"
    assert diagnosis.retryable is False
    assert diagnosis.citations == ("HF-0003",)
    assert diagnosis.route == "vendor-tool"
    userdata = classify_heimdall_output(output, exit_code=1, partition="userdata")
    assert userdata.route == "recovery-wipe"


def test_classifier_driver_missing_confirm_and_unknown() -> None:
    driver = classify_heimdall_output(
        "Claiming interface...\nERROR: libusb error -12\n", exit_code=1
    )
    assert driver.code == "HEIMDALL_DRIVER_UNBOUND"
    assert driver.citations == ("HF-0005",)

    end = classify_heimdall_output(
        "boot upload successful\nERROR: Failed to confirm end of file transfer sequence!\n",
        exit_code=1,
        partition="boot",
    )
    assert end.code == "END_CONFIRM_MISSING"
    assert end.uploaded_partitions == ("boot",)
    assert end.citations == ("HF-0002", "HF-0003")

    unknown = classify_heimdall_output("something odd happened\n", exit_code=1)
    assert unknown.code == "UNKNOWN_FAILURE"
    assert unknown.citations == ("UNKNOWN",)
    assert unknown.retryable is False


# --- CLI -------------------------------------------------------------------


def test_cli_budget_lists_routes_and_next_session(tmp_path: Path, capsys) -> None:
    plan = _plan(
        tmp_path,
        (
            _entry(tmp_path, "boot", 64 * MIB),
            _entry(tmp_path, "super", 4 * SEQUENCE_BYTES),
        ),
    )
    plan_path = tmp_path / "plan.json"
    write_plan(plan, plan_path)
    assert main(["samsung", "budget", "--plan", str(plan_path), "--json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["flash_now"] == ["boot"]
    assert payload["unflashable"][0]["partition"] == "super"

    assert main(["samsung", "budget", "--plan", str(plan_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "NOT VIA HEIMDALL super" in out
    assert "Next Download-Mode session" in out
    assert "boot" in out

    assert (
        main(
            [
                "samsung",
                "budget",
                "--plan",
                str(plan_path),
                "--already-flashed",
                "not_a_partition",
            ]
        )
        == 2
    )
    capsys.readouterr()


def test_service_samsung_budget_reports_routes_and_next_session(tmp_path: Path) -> None:
    plan = _plan(
        tmp_path,
        (
            _entry(tmp_path, "boot", 64 * MIB),
            _entry(tmp_path, "cache", 8 * MIB),
            _entry(tmp_path, "super", 4 * SEQUENCE_BYTES),
        ),
    )
    plan_path = tmp_path / "plan.json"
    write_plan(plan, plan_path)
    status, payload = dispatch(
        "POST",
        "samsung",
        {"action": "budget", "plan": str(plan_path), "already_flashed": "boot"},
    )
    assert status == 200, payload
    assert payload["already_flashed"] == ["boot"]
    assert payload["flashable"] == ["boot", "cache"]
    assert [entry["partition"] for entry in payload["unflashable"]] == ["super"]
    assert payload["next_session"]["flash_now"] == ["cache"]
    assert payload["next_session"]["next_already_flashed"] == ["boot", "cache"]

    status, error = dispatch(
        "POST",
        "samsung",
        {"action": "budget", "plan": str(plan_path), "already_flashed": ["nope"]},
    )
    assert status == 400
    assert "not in this plan" in str(error.get("error"))

    status, error = dispatch(
        "POST",
        "samsung",
        {"action": "budget", "plan": str(tmp_path / "missing.json")},
    )
    assert status == 400


def test_cli_diagnose_classifies_saved_log(tmp_path: Path, capsys) -> None:
    log = tmp_path / "run.log"
    log.write_text(
        "Uploading super\n[HF-0002] seq 4 part 1 begin\n"
        "ERROR: [HF-0002] part send timeout seq 4 part 1, patiently retrying (1/40)\n",
        encoding="utf-8",
    )
    assert (
        main(
            [
                "samsung",
                "diagnose",
                "--log",
                str(log),
                "--partition",
                "super",
                "--json",
            ]
        )
        == EXIT_FAILED
    )
    diagnosis = json.loads(capsys.readouterr().out)
    assert diagnosis["code"] == "TRANSFER_BUDGET_EXCEEDED"
    assert diagnosis["route"] == "vendor-tool"

    dirver_log = tmp_path / "driver.log"
    dirver_log.write_text("ERROR: libusb error -12\n", encoding="utf-8")
    assert main(["samsung", "diagnose", "--log", str(dirver_log)]) == EXIT_FAILED
    assert "HEIMDALL_DRIVER_UNBOUND" in capsys.readouterr().out

    unknown_log = tmp_path / "unknown.log"
    unknown_log.write_text("ERROR: mysterious\n", encoding="utf-8")
    assert main(["samsung", "diagnose", "--log", str(unknown_log)]) == EXIT_UNKNOWN
    capsys.readouterr()

    missing = tmp_path / "missing.log"
    assert main(["samsung", "diagnose", "--log", str(missing)]) == EXIT_FAILED
    capsys.readouterr()
