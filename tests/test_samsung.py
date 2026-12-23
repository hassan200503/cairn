"""Samsung slice: PIT parsing, tar.md5 inspection, planning, and the gated
execute path.

The PIT fixture is real `heimdall print-pit` output from a Galaxy A06
(HF-0002), so the parser is differential-tested against Heimdall's own
printout (repo rule 9). The tar.md5 fixtures are synthetic Odin-style archives
built by the helpers below; their layout was validated against Samsung's
format by MD5 verification, and the A06 firmware package is the pending
real-package differential test (KU-035).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cairn.approval import generate_approval_key
from cairn.cli import EXIT_FAILED, EXIT_OK, main
from cairn.core.errors import ProtocolError, VerificationError
from cairn.core.tristate import Tri
from cairn.safety.engine import SAMSUNG_RULES
from cairn.samsung.approval import (
    SamsungApprovalError,
    issue_samsung_approval,
    parse_samsung_approval_token,
    samsung_approval_inputs,
    validate_samsung_issue_context,
    verify_samsung_approval,
)
from cairn.samsung.execute import (
    SamsungRefused,
    execute_samsung,
    wipe_consent_sentence,
)
from cairn.samsung.heimdall import HeimdallFlashResult, HeimdallTool, SimulatedHeimdall
from cairn.samsung.package import (
    PROTECTED_PARTITIONS,
    inspect_package,
    inspect_tar_md5,
    parse_version,
)
from cairn.samsung.pit import Pit, parse_pit_text
from cairn.samsung.plan import (
    SamsungFlashPlan,
    build_flash_entries,
    load_plan,
    write_plan,
)
from cairn.service.app import dispatch
from cairn.service.policy import CONFIRMATION_PHRASE, RealExecutionPolicy
from cairn.workspace.artifacts import ArtifactStore

FIXTURES = Path(__file__).parent / "fixtures" / "samsung"
NOW = datetime(2026, 11, 28, tzinfo=UTC)


# --- helpers ---------------------------------------------------------------


def _octal(value: int) -> bytes:
    return f"{value:011o}\x00".encode("ascii")


def _tar_header(name: str, size: int) -> bytes:
    header = bytearray(b"\x00" * 512)
    header[0 : len(name)] = name.encode("ascii")
    header[100:108] = b"0000644\x00"
    header[108:116] = b"0000000\x00"
    header[116:124] = b"0000000\x00"
    header[124:136] = _octal(size)
    header[136:148] = _octal(0)
    header[148:156] = b"        "  # checksum placeholder
    header[156:157] = b"0"
    header[257:263] = b"ustar\x00"
    header[263:265] = b"00"
    checksum = sum(header)
    header[148:156] = f"{checksum:06o}\x00 ".encode("ascii")
    return bytes(header)


def _member_tar_md5(name: str, data: bytes) -> bytes:
    """One tar member: header, data, 512-byte padding."""
    import io

    stream = io.BytesIO()
    stream.write(_tar_header(name, len(data)))
    stream.write(data)
    padded = (len(data) + 511) // 512 * 512
    stream.write(b"\x00" * (padded - len(data)))
    return stream.getvalue()


def _make_tar_md5(path: Path, members: dict[str, bytes]) -> None:
    """Real Samsung layout (HF-0002): plain tar, end-of-archive blocks, then a
    md5sum-format line covering the whole archive."""
    import io

    stream = io.BytesIO()
    for name, data in members.items():
        stream.write(_member_tar_md5(name, data))
    stream.write(b"\x00" * 1024)  # end-of-archive blocks
    digest = hashlib.md5(stream.getvalue())  # noqa: S324 - Samsung format
    archive_name = path.name.removesuffix(".md5")
    stream.write(f"{digest.hexdigest()}  {archive_name}\n".encode("ascii"))
    path.write_bytes(stream.getvalue())


BOOT_BYTES = b"\x01" * 700
VBMETA_BYTES = b"\x02" * 300


def _a06_pit() -> Pit:
    return parse_pit_text(FIXTURES.joinpath("a06_pit.txt").read_text(encoding="utf-8"))


def _write_package(tmp_path: Path, *, with_csc: bool = True) -> dict[str, Path]:
    files: dict[str, Path] = {}
    bl = tmp_path / "BL_A065FXXSGCZK3.tar.md5"
    _make_tar_md5(bl, {"preloader.img": b"\x03" * 200})
    files["bl"] = bl
    ap = tmp_path / "AP_A065FXXSGCZK3_CL1234.tar.md5"
    _make_tar_md5(
        ap,
        {
            "boot.img": BOOT_BYTES,
            "vendor_boot.img": b"\x05" * 200,
            "vbmeta.img": VBMETA_BYTES,
            "super.img": b"\x06" * 900,
        },
    )
    files["ap"] = ap
    cp = tmp_path / "CP_A065FXXSGCZK3.tar.md5"
    _make_tar_md5(cp, {"md1img.img": b"\x07" * 150})
    files["cp"] = cp
    csc_name = "CSC_" if with_csc else "HOME_CSC_"
    csc = tmp_path / f"{csc_name}A065FOJMGCZK3.tar.md5"
    _make_tar_md5(csc, {"omr.img": b"\x08" * 100, "cache.img": b"\x09" * 64})
    files["home_csc" if not with_csc else "csc"] = csc
    return files


_MINIMAL_ENTRY = (
    "Binary Type: 0 (AP)\n"
    "Device Type: 2 (MMC)\n"
    "Identifier: 80\n"
    "Attributes: 5 (Read/Write)\n"
    "Update Attributes: 1 (FOTA)\n"
    "Partition Block Size/Offset: 0\n"
    "Partition Block Count: 8\n"
    "Flash Filename: boot.img\n"
)


# --- PIT -------------------------------------------------------------------


def test_pit_parses_the_real_a06_dump() -> None:
    pit = _a06_pit()
    assert pit.entry_count == 57
    by_partition = pit.by_partition()
    assert by_partition["boot"].flash_filename == "boot.img"
    assert by_partition["bootloader"].flash_filename == "preloader.img"
    assert by_partition["super"].block_count > 0
    assert pit.digest() == pit.digest()


def test_pit_refuses_duplicate_names() -> None:
    text = (
        "Entry Count: 2\n"
        "--- Entry #0 ---\n" + _MINIMAL_ENTRY + "Partition Name: boot\n"
        "--- Entry #1 ---\n" + _MINIMAL_ENTRY + "Partition Name: boot\n"
    )
    with pytest.raises(ProtocolError, match="duplicate partition name"):
        parse_pit_text(text)


def test_pit_refuses_count_mismatch() -> None:
    text = "Entry Count: 3\n--- Entry #0 ---\n" + _MINIMAL_ENTRY + "Partition Name: boot\n"
    with pytest.raises(ProtocolError, match="count mismatch"):
        parse_pit_text(text)


def test_pit_refuses_missing_name() -> None:
    text = "--- Entry #0 ---\nBinary Type: 0 (AP)\n"
    with pytest.raises(ProtocolError, match="invalid partition name"):
        parse_pit_text(text)


# --- version grammar --------------------------------------------------------


def test_version_grammar_letters_continue_digits() -> None:
    assert parse_version("A065FXXSGCZK3") == ("A065F", 16)
    assert parse_version("A065FXXU5BYG6") == ("A065F", 5)
    assert parse_version("A065FOJMGCZK3") == ("A065F", 16)
    assert parse_version("not-a-version") is None
    assert parse_version("A065FXXS") is None


# --- tar.md5 ---------------------------------------------------------------


def test_inspect_tar_md5_verifies_members(tmp_path: Path) -> None:
    files = _write_package(tmp_path)
    inspected = inspect_tar_md5(files["ap"])
    assert inspected.role == "AP"
    assert inspected.version == "A065FXXSGCZK3"
    names = [m.name for m in inspected.members]
    assert names == ["boot.img", "vendor_boot.img", "vbmeta.img", "super.img"]
    boot = inspected.members[0]
    assert boot.size == len(BOOT_BYTES)
    assert boot.md5 == hashlib.md5(BOOT_BYTES).hexdigest()  # noqa: S324 - format fixture
    assert boot.sha256 == hashlib.sha256(BOOT_BYTES).hexdigest()


def test_inspect_tar_md5_refuses_corrupt_member(tmp_path: Path) -> None:
    bad = tmp_path / "AP_A065FXXSGCZK3.tar.md5"
    _make_tar_md5(bad, {"boot.img": BOOT_BYTES})
    blob = bytearray(bad.read_bytes())
    blob[600] ^= 0xFF  # flip one data byte under the appended whole-archive MD5
    bad.write_bytes(bytes(blob))
    with pytest.raises(VerificationError, match="appended MD5 does not match"):
        inspect_tar_md5(bad)


def test_inspect_plain_tar_requires_publisher_md5(tmp_path: Path) -> None:
    """HF-0002: some distributors ship plain tars; flashable only with the
    publisher's whole-file MD5, and the plan builder refuses unverified files."""
    plain = tmp_path / "AP_A065FXXSGCZK3.tar.md5"
    _make_tar_md5(plain, {"boot.img": BOOT_BYTES})
    blob = plain.read_bytes()
    end = blob.rfind(b"\n")
    # the md5sum line is preceded only by zero padding; walk back over it
    start = end
    while start > 0 and 0x20 <= blob[start - 1] <= 0x7E:
        start -= 1
    plain.write_bytes(blob[:start])
    unverified = inspect_tar_md5(plain)
    assert unverified.integrity == "unverified"
    import hashlib as _h

    whole = _h.md5(plain.read_bytes()).hexdigest()  # noqa: S324 - publisher md5
    ok = inspect_tar_md5(plain, expected_md5=whole)
    assert ok.integrity == "external-md5"
    with pytest.raises(VerificationError, match="MD5 mismatch"):
        inspect_tar_md5(plain, expected_md5="0" * 32)


def test_inspect_tar_md5_refuses_wrong_prefix(tmp_path: Path) -> None:
    path = tmp_path / "XX_A065FXXSGCZK3.tar.md5"
    _make_tar_md5(path, {"boot.img": BOOT_BYTES})
    with pytest.raises(VerificationError, match="Odin slot"):
        inspect_tar_md5(path)


def test_inspect_package_rejects_mixed_models(tmp_path: Path) -> None:
    files = _write_package(tmp_path)
    foreign = tmp_path / "AP_A066BXXSGCZK3.tar.md5"
    _make_tar_md5(foreign, {"boot.img": BOOT_BYTES})
    with pytest.raises(VerificationError, match="mixes models"):
        inspect_package(bl=files["bl"], ap=foreign, cp=files["cp"], csc=files["csc"])


def test_inspect_package_rejects_both_csc(tmp_path: Path) -> None:
    files = _write_package(tmp_path)
    home = tmp_path / "HOME_CSC_A065FOJMGCZK3.tar.md5"
    _make_tar_md5(home, {"omr.img": b"" * 100})
    with pytest.raises(VerificationError, match="either CSC or HOME_CSC"):
        inspect_package(bl=files["bl"], csc=files["csc"], home_csc=home)


# --- planning ---------------------------------------------------------------


def test_plan_maps_members_to_pit_partitions(tmp_path: Path) -> None:
    files = _write_package(tmp_path)
    package = inspect_package(**files)
    pit = _a06_pit()
    entries = build_flash_entries(package, pit, images_dir=tmp_path / "images").entries
    partitions = {e.partition for e in entries}
    assert {"boot", "vendor_boot", "vbmeta", "super", "omr", "cache"} <= partitions
    boot = next(e for e in entries if e.partition == "boot")
    assert boot.sha256 == hashlib.sha256(BOOT_BYTES).hexdigest()
    assert boot.size == len(BOOT_BYTES)


def test_plan_refuses_unmapped_member(tmp_path: Path) -> None:
    files = _write_package(tmp_path)
    package = inspect_package(**files)
    pit_text = (
        FIXTURES.joinpath("a06_pit.txt")
        .read_text(encoding="utf-8")
        .replace("Partition Name: super", "Partition Name: super_renamed")
        .replace("Flash Filename: super.img", "Flash Filename: super_renamed.img")
    )
    renamed = parse_pit_text(pit_text)
    with pytest.raises(VerificationError, match="refusing to guess"):
        build_flash_entries(package, renamed, images_dir=tmp_path / "images")


def test_plan_skips_protected_partition_with_record(tmp_path: Path) -> None:
    """SR-023: a member mapping to a protected partition is recorded as a
    deliberate skip, never written (real BL tars carry efuse.img, HF-0002)."""
    files = _write_package(tmp_path)
    ap = tmp_path / "AP_A065FXXSGCZK3.tar.md5"
    _make_tar_md5(ap, {"efs.img": b"\x0a" * 100, "boot.img": BOOT_BYTES})
    package = inspect_package(bl=files["bl"], ap=ap, cp=files["cp"], csc=files["csc"])
    built = build_flash_entries(package, _a06_pit(), images_dir=tmp_path / "images")
    partitions = {e.partition for e in built.entries}
    assert "efs" not in partitions
    assert "boot" in partitions
    assert any(s.member_name == "efs.img" and "SR-023" in s.reason for s in built.skipped)


def test_plan_round_trip_and_hash_reverification(tmp_path: Path) -> None:
    files = _write_package(tmp_path)
    package = inspect_package(**files)
    plan = SamsungFlashPlan(
        model=package.model,
        pda_version=package.pda_version,
        csc_version=package.csc_version,
        binary_version=package.binary_version,
        wipe=package.wipe,
        entries=build_flash_entries(package, _a06_pit(), images_dir=tmp_path / "images").entries,
        skipped=build_flash_entries(package, _a06_pit(), images_dir=tmp_path / "images").skipped,
        images_dir=tmp_path / "images",
        heimdall_version="v2.1.0",
        pit_sha256=_a06_pit().digest(),
    )
    out = tmp_path / "plan.json"
    write_plan(plan, out)
    loaded = load_plan(out)
    assert loaded.plan_sha256 == plan.plan_sha256
    assert loaded.wipe is True
    assert loaded.binary_version == 16

    # Tampering with an image breaks re-verification at load time.
    target = next(e for e in loaded.entries if e.partition == "boot")
    target.image_path.write_bytes(b"tampered")
    with pytest.raises(VerificationError, match="re-verification"):
        load_plan(out)

    # Tampering with the plan hash breaks the plan hash check.
    raw = json.loads(out.read_text(encoding="utf-8"))
    raw["model"] = "SM-A066B"
    out.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(VerificationError, match="plan hash mismatch"):
        load_plan(out)


# --- safety engine ----------------------------------------------------------


def test_samsung_rule_engine_covers_the_samsung_subset() -> None:
    rule_ids = {spec.rule_id for spec, _ in SAMSUNG_RULES}
    assert rule_ids == {"SR-001", "SR-021", "SR-022", "SR-023"}


def _plan_for(tmp_path: Path, *, wipe: bool = True) -> SamsungFlashPlan:
    files = _write_package(tmp_path, with_csc=wipe)
    package = inspect_package(**files)
    pit = _a06_pit()
    return SamsungFlashPlan(
        model=package.model,
        pda_version=package.pda_version,
        csc_version=package.csc_version,
        binary_version=package.binary_version,
        wipe=package.wipe,
        entries=build_flash_entries(package, pit, images_dir=tmp_path / "images").entries,
        skipped=build_flash_entries(package, pit, images_dir=tmp_path / "images").skipped,
        images_dir=tmp_path / "images",
        heimdall_version="v2.1.0",
        pit_sha256=pit.digest(),
    )


def _execute(
    plan: SamsungFlashPlan,
    tmp_path: Path,
    *,
    real: bool = False,
    consent: str | None = None,
    device_model: str | None = "SM-A065F",
    device_binary_floor: int | None = 5,
    live_pit: Pit | None = None,
    transport: HeimdallTool | SimulatedHeimdall | None = None,
    already_flashed: frozenset[str] = frozenset(),
    resumed_from: str | None = None,
    pinned_pit: Pit | None = None,
    stop_after: int | None = None,
) -> object:
    return execute_samsung(
        plan,
        transport=transport if transport is not None else SimulatedHeimdall(),
        real=False,
        journal_path=tmp_path / "journal.jsonl",
        consent=consent,
        device_model=device_model,
        device_binary_floor=device_binary_floor,
        live_pit=live_pit,
        already_flashed=already_flashed,
        pit_digest_check=live_pit is not None,
        resumed_from=resumed_from,
        pinned_pit=pinned_pit,
        stop_after=stop_after,
    )


def test_execute_simulated_flows_when_every_gate_passes(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    live = _a06_pit()
    result = _execute(
        plan,
        tmp_path,
        consent=wipe_consent_sentence(plan.model, plan.csc_version),
        live_pit=live,
    )
    assert result.ok is True  # type: ignore[attr-defined]
    assert result.simulated is True  # type: ignore[attr-defined]
    assert "boot" in result.flashed  # type: ignore[attr-defined]


def test_execute_flashes_whole_write_set_in_one_session(tmp_path: Path) -> None:
    """HF-0002: this Loke accepts only one protocol initialisation per
    Download-Mode entry, so the executor issues a single --resume invocation
    covering the whole write set."""
    sim = SimulatedHeimdall()
    plan = _plan_for(tmp_path)
    result = _execute(
        plan,
        tmp_path,
        consent=wipe_consent_sentence(plan.model, plan.csc_version),
        live_pit=_a06_pit(),
        transport=sim,
    )
    assert result.ok is True  # type: ignore[attr-defined]
    assert len(sim.issued) == 1
    argv = sim.issued[0]
    assert argv[0:2] == ("heimdall", "flash")
    assert "--resume" in argv
    assert all(f"--{e.partition.lower()}" in argv for e in plan.entries)


def test_execute_resumed_run_flashes_without_resume_flag(tmp_path: Path) -> None:
    """HF-0002: a resumed run skips the live-PIT read, so its flash is the
    Download-Mode entry's FIRST action — and this Loke fails a first action
    sent with --resume (observed on-device)."""
    sim = SimulatedHeimdall()
    plan = _plan_for(tmp_path)
    result = _execute(
        plan,
        tmp_path,
        consent=wipe_consent_sentence(plan.model, plan.csc_version),
        transport=sim,
        resumed_from="prior.jsonl",
        pinned_pit=_a06_pit(),
    )
    assert result.ok is True  # type: ignore[attr-defined]
    assert len(sim.issued) == 1
    assert "--resume" not in sim.issued[0]


def test_execute_rejects_already_flashed_outside_plan(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    with pytest.raises(SamsungRefused, match="not in this plan"):
        _execute(
            plan,
            tmp_path,
            consent=wipe_consent_sentence(plan.model, plan.csc_version),
            live_pit=_a06_pit(),
            already_flashed=frozenset({"not_a_partition"}),
        )


def test_execute_skips_already_flashed_partitions(tmp_path: Path) -> None:
    sim = SimulatedHeimdall()
    plan = _plan_for(tmp_path)
    boot_partition = plan.entries[0].partition
    result = _execute(
        plan,
        tmp_path,
        consent=wipe_consent_sentence(plan.model, plan.csc_version),
        live_pit=_a06_pit(),
        transport=sim,
        already_flashed=frozenset({boot_partition}),
    )
    assert result.ok is True  # type: ignore[attr-defined]
    assert boot_partition in result.flashed  # type: ignore[attr-defined]
    assert len(sim.issued) == 1
    assert f"--{boot_partition.lower()}" not in sim.issued[0]
    # heimdall flash --resume --skip-size-check --pit <bin> + one flag per
    # remaining partition
    assert len(sim.issued[0]) == len(plan.entries) - 1 + 6


def test_execute_refuses_without_the_wipe_consent(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    with pytest.raises(SamsungRefused, match="I ACCEPT THE FULL WIPE"):
        _execute(plan, tmp_path)


def test_execute_refuses_paraphrased_consent(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    with pytest.raises(SamsungRefused, match="I ACCEPT THE FULL WIPE"):
        _execute(plan, tmp_path, consent="I accept the full wipe of device A065F")


def test_execute_refuses_downgrade_below_floor(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    with pytest.raises(SamsungRefused, match="SR-022"):
        _execute(
            plan,
            tmp_path,
            device_binary_floor=20,
            consent=wipe_consent_sentence(plan.model, plan.csc_version),
        )


def test_execute_refuses_unknown_floor_without_consent_of_risk(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    # UNKNOWN SR-022 blocks unless overridden; the Samsung path does not wire
    # overrides, so an unstated floor always blocks.
    with pytest.raises(SamsungRefused, match="SR-022"):
        _execute(
            plan,
            tmp_path,
            device_binary_floor=None,
            consent=wipe_consent_sentence(plan.model, plan.csc_version),
        )


def test_execute_refuses_model_mismatch(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    with pytest.raises(SamsungRefused, match="SR-001"):
        _execute(
            plan,
            tmp_path,
            device_model="SM-A065M",
            consent=wipe_consent_sentence(plan.model, plan.csc_version),
        )


def test_execute_accepts_model_in_either_form(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    result = _execute(
        plan,
        tmp_path,
        device_model="A065F",
        consent=wipe_consent_sentence(plan.model, plan.csc_version),
        live_pit=_a06_pit(),
    )
    assert result.ok is True  # type: ignore[attr-defined]


def test_execute_refuses_pit_mismatch(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    other = parse_pit_text(
        FIXTURES.joinpath("a06_pit.txt")
        .read_text(encoding="utf-8")
        .replace("Partition Name: super", "Partition Name: super_x")
        .replace("Flash Filename: super.img", "Flash Filename: super_x.img")
    )
    with pytest.raises(SamsungRefused, match="PIT"):
        _execute(
            plan,
            tmp_path,
            consent=wipe_consent_sentence(plan.model, plan.csc_version),
            live_pit=other,
        )


def test_execute_refuses_simulated_transport_with_real(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    with pytest.raises(SamsungRefused, match="--real"):
        execute_samsung(
            plan,
            transport=SimulatedHeimdall(),
            real=True,
            journal_path=tmp_path / "journal.jsonl",
            consent=None,
            device_model=None,
            device_binary_floor=None,
        )


def test_simulated_heimdall_records_argv(tmp_path: Path) -> None:
    sim = SimulatedHeimdall()
    images = tmp_path / "images"
    images.mkdir()
    boot = images / "boot.img"
    boot.write_bytes(BOOT_BYTES)
    sim.flash({"boot": boot})
    assert sim.issued[0][0:3] == ("heimdall", "flash", "--boot")


def test_protected_partition_set_is_fail_closed() -> None:
    # The protected set must always include the identity and secure-state
    # partitions; a regression that drops one of these is a safety defect.
    for partition in ("efs", "sec_efs", "frp", "nvdata", "proinfo", "metadata"):
        assert partition in PROTECTED_PARTITIONS


def test_execute_stop_after_caps_the_write_set(tmp_path: Path) -> None:
    """HF-0002: this Loke confirms at most two uploads per entry; stop-after
    caps the run and journals it as interrupted, not completed."""
    sim = SimulatedHeimdall()
    plan = _plan_for(tmp_path)
    result = _execute(
        plan,
        tmp_path,
        consent=wipe_consent_sentence(plan.model, plan.csc_version),
        live_pit=_a06_pit(),
        transport=sim,
        stop_after=2,
    )
    assert result.ok is False  # type: ignore[attr-defined]
    assert len(result.flashed) == 2  # type: ignore[attr-defined]
    assert len(sim.issued) == 1
    records = [
        json.loads(line)
        for line in (tmp_path / "journal.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert any(r["kind"] == "aborted" for r in records)
    assert not any(r["kind"] == "completed" for r in records)


def test_execute_refuses_stop_after_zero(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    with pytest.raises(SamsungRefused, match="stop-after"):
        _execute(
            plan,
            tmp_path,
            consent=wipe_consent_sentence(plan.model, plan.csc_version),
            live_pit=_a06_pit(),
            stop_after=0,
        )


def test_pit_binary_round_trip_through_heimdall(tmp_path: Path) -> None:
    """The packed binary PIT must parse back to the identical entry layout via
    the real pinned heimdall (offline: print-pit --file touches no device)."""
    binary_text = os.environ.get("CAIRN_HEIMDALL") or shutil.which("heimdall")
    if binary_text is None:
        pytest.skip("pinned heimdall binary not available on this host")
    binary = Path(binary_text)
    if not binary.is_file():
        pytest.skip("pinned heimdall binary not available on this host")
    pit = _a06_pit()
    packed = tmp_path / "packed.bin"
    packed.write_bytes(pit.to_binary())
    result = subprocess.run(
        (str(binary), "print-pit", "--file", str(packed)),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr[:400]
    unpacked = parse_pit_text(result.stdout)
    assert unpacked.digest() == pit.digest()
    assert unpacked.entry_count == pit.entry_count


# --- Samsung approval tokens (ADR-039, KU-036) -----------------------------


def _samsung_token_text(
    plan: SamsungFlashPlan,
    key: bytes,
    *,
    device_model: str = "SM-A065F",
    device_binary_floor: int = 5,
    consent: str | None = None,
) -> str:
    if consent is None and plan.wipe:
        consent = wipe_consent_sentence(plan.model, plan.csc_version)
    validate_samsung_issue_context(
        plan,
        device_model=device_model,
        device_binary_floor=device_binary_floor,
        wipe_consent=consent,
    )
    inputs = samsung_approval_inputs(
        plan,
        device_model=device_model,
        device_binary_floor=device_binary_floor,
        wipe_consent=consent,
    )
    token = issue_samsung_approval(
        inputs,
        key,
        operator="op",
        reason="Samsung approval binding test",
    )
    return token.to_json()


def test_samsung_approval_round_trip_and_bindings(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    key = generate_approval_key()
    consent = wipe_consent_sentence(plan.model, plan.csc_version)
    token_text = _samsung_token_text(plan, key, consent=consent)
    assert str(tmp_path) not in token_text

    parsed = parse_samsung_approval_token(token_text, key)
    inputs = samsung_approval_inputs(
        plan,
        device_model="A065F",
        device_binary_floor=5,
        wipe_consent=consent,
    )
    assert parsed.inputs == inputs
    verdict = verify_samsung_approval(token_text, key, inputs)
    assert verdict.state is Tri.TRUE
    assert verdict.mismatches == ()
    assert verdict.token_sha256 is not None
    assert any("operator-supplied" in warning for warning in verdict.warnings)

    other_floor = samsung_approval_inputs(
        plan,
        device_model="A065F",
        device_binary_floor=6,
        wipe_consent=consent,
    )
    flipped = verify_samsung_approval(token_text, key, other_floor)
    assert flipped.state is Tri.FALSE
    assert "device_binary_floor" in flipped.mismatches

    other_model = samsung_approval_inputs(
        plan,
        device_model="SM-A065M",
        device_binary_floor=5,
        wipe_consent=consent,
    )
    assert "device_model" in verify_samsung_approval(token_text, key, other_model).mismatches

    changed_plan = replace(
        plan,
        entries=(
            replace(plan.entries[0], sha256="0" * 64),
            *plan.entries[1:],
        ),
    )
    changed_inputs = samsung_approval_inputs(
        changed_plan,
        device_model="SM-A065F",
        device_binary_floor=5,
        wipe_consent=consent,
    )
    changed_verdict = verify_samsung_approval(token_text, key, changed_inputs)
    assert changed_verdict.state is Tri.FALSE
    assert "plan_sha256" in changed_verdict.mismatches
    assert "entries" in changed_verdict.mismatches

    wrong_key = verify_samsung_approval(token_text, generate_approval_key(), inputs)
    assert wrong_key.state is Tri.FALSE
    assert wrong_key.mismatches == ("token",)

    raw = json.loads(token_text)
    raw["reason"] = "tampered approval reason"
    tampered = verify_samsung_approval(json.dumps(raw), key, inputs)
    assert tampered.state is Tri.FALSE
    assert tampered.mismatches == ("token",)


def test_samsung_issue_context_refuses_unsafe_or_mismatched_contexts(tmp_path: Path) -> None:
    plan = _plan_for(tmp_path)
    consent = wipe_consent_sentence(plan.model, plan.csc_version)
    key = generate_approval_key()

    with pytest.raises(SamsungApprovalError, match="SR-001"):
        _samsung_token_text(plan, key, device_model="SM-A065M", consent=consent)
    with pytest.raises(SamsungApprovalError, match="SR-022"):
        _samsung_token_text(plan, key, device_binary_floor=20, consent=consent)
    with pytest.raises(SamsungApprovalError, match="binary floor"):
        validate_samsung_issue_context(
            plan,
            device_model="SM-A065F",
            device_binary_floor=None,
            wipe_consent=consent,
        )
    with pytest.raises(SamsungApprovalError, match="wipe-consent"):
        validate_samsung_issue_context(
            plan,
            device_model="SM-A065F",
            device_binary_floor=5,
            wipe_consent="yes wipe it",
        )

    home_dir = tmp_path / "home"
    home_dir.mkdir()
    home = _plan_for(home_dir, wipe=False)
    validate_samsung_issue_context(
        home,
        device_model="SM-A065F",
        device_binary_floor=5,
        wipe_consent=None,
    )
    home_inputs = samsung_approval_inputs(
        home,
        device_model="SM-A065F",
        device_binary_floor=5,
        wipe_consent=None,
    )
    assert home_inputs.wipe is False
    assert home_inputs.wipe_consent_sha256 is None


def test_samsung_cli_approval_lifecycle(tmp_path: Path, capsys) -> None:
    plan = _plan_for(tmp_path)
    plan_path = tmp_path / "plan.json"
    write_plan(plan, plan_path)
    key_path = tmp_path / "samsung.key"
    token_path = tmp_path / "samsung-token.json"
    consent = wipe_consent_sentence(plan.model, plan.csc_version)

    assert main(["samsung", "approval", "keygen", "--out", str(key_path), "--json"]) == EXIT_OK
    assert (
        main(
            [
                "samsung",
                "approval",
                "issue",
                str(plan_path),
                "--key",
                str(key_path),
                "--operator",
                "op",
                "--reason",
                "Samsung CLI approval lifecycle test",
                "--device-model",
                "SM-A065F",
                "--device-binary-floor",
                "5",
                "--consent",
                consent,
                "--out",
                str(token_path),
                "--json",
            ]
        )
        == EXIT_OK
    )
    assert (
        main(
            [
                "samsung",
                "approval",
                "inspect",
                str(token_path),
                "--key",
                str(key_path),
                "--json",
            ]
        )
        == EXIT_OK
    )
    assert (
        main(
            [
                "samsung",
                "approval",
                "verify",
                str(token_path),
                str(plan_path),
                "--key",
                str(key_path),
                "--device-model",
                "A065F",
                "--device-binary-floor",
                "5",
                "--consent",
                consent,
                "--json",
            ]
        )
        == EXIT_OK
    )
    assert (
        main(
            [
                "samsung",
                "approval",
                "verify",
                str(token_path),
                str(plan_path),
                "--key",
                str(key_path),
                "--device-model",
                "SM-A065F",
                "--device-binary-floor",
                "6",
                "--consent",
                consent,
            ]
        )
        == EXIT_FAILED
    )
    capsys.readouterr()
    assert (
        main(
            [
                "samsung",
                "approval",
                "issue",
                str(plan_path),
                "--key",
                str(key_path),
                "--operator",
                "op",
                "--reason",
                "Samsung CLI approval lifecycle test",
                "--device-model",
                "SM-A065M",
                "--device-binary-floor",
                "5",
                "--consent",
                consent,
            ]
        )
        == EXIT_FAILED
    )
    err = capsys.readouterr().err
    assert "SR-001" in err


class _FakeRealHeimdall:
    def __init__(self, version: str = "v2.1.0") -> None:
        self._version = version
        self.calls: list[tuple[tuple[str, ...], dict[str, object]]] = []

    def require_pinned_version(self) -> str:
        return self._version

    def flash(self, entries, **kwargs) -> HeimdallFlashResult:
        names = tuple(sorted(entries))
        self.calls.append((names, kwargs))
        output = "\n".join(f"{name} upload successful" for name in names)
        return HeimdallFlashResult(ok=True, output=output, duration_s=0.0, exit_code=0)


def test_execute_real_samsung_requires_verified_token(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("cairn.samsung.execute._SESSION_SETTLE_S", 0.0)
    plan = _plan_for(tmp_path)
    consent = wipe_consent_sentence(plan.model, plan.csc_version)
    key = generate_approval_key()
    token_text = _samsung_token_text(plan, key, consent=consent)
    journal_path = tmp_path / "real.journal"

    with pytest.raises(SamsungRefused, match="approval token"):
        execute_samsung(
            plan,
            transport=_FakeRealHeimdall(),  # type: ignore[arg-type]
            real=True,
            journal_path=journal_path,
            consent=consent,
            device_model="SM-A065F",
            device_binary_floor=5,
            live_pit=_a06_pit(),
        )

    wrong_error = None
    with pytest.raises(SamsungRefused) as excinfo:
        execute_samsung(
            plan,
            transport=_FakeRealHeimdall(),  # type: ignore[arg-type]
            real=True,
            journal_path=tmp_path / "wrong.journal",
            consent=consent,
            device_model="SM-A065F",
            device_binary_floor=6,
            live_pit=_a06_pit(),
            approval_token=token_text,
            approval_key=key,
        )
    wrong_error = str(excinfo.value)
    assert "Samsung approval verdict is FALSE" in wrong_error
    raw_journal = (tmp_path / "wrong.journal").read_text(encoding="utf-8")
    assert token_text not in raw_journal
    assert key.hex() not in raw_journal

    fake = _FakeRealHeimdall()
    result = execute_samsung(
        plan,
        transport=fake,  # type: ignore[arg-type]
        real=True,
        journal_path=journal_path,
        consent=consent,
        device_model="SM-A065F",
        device_binary_floor=5,
        live_pit=_a06_pit(),
        approval_token=token_text,
        approval_key=key,
    )
    assert result.ok is True
    assert result.simulated is False
    assert fake.calls
    journal_text = journal_path.read_text(encoding="utf-8")
    assert token_text not in journal_text
    assert key.hex() not in journal_text
    records = [json.loads(line) for line in journal_text.splitlines() if line.strip()]
    approvals = [
        r["payload"]
        for r in records
        if r.get("kind") == "reconciled" and r["payload"].get("step") == "samsung-approval"
    ]
    assert approvals
    assert approvals[-1]["state"] == "TRUE"

    version_error = None
    try:
        execute_samsung(
            plan,
            transport=_FakeRealHeimdall("v1.4.2"),  # type: ignore[arg-type]
            real=True,
            journal_path=tmp_path / "version.journal",
            consent=consent,
            device_model="SM-A065F",
            device_binary_floor=5,
            live_pit=_a06_pit(),
            approval_token=token_text,
            approval_key=key,
        )
    except SamsungRefused as exc:
        version_error = str(exc)
    assert version_error is not None
    assert "rebuild the plan" in version_error


# --- service API (Samsung) --------------------------------------------------


def test_service_samsung_detect_pit_and_inspect_are_read_only(tmp_path: Path) -> None:
    status, detected = dispatch("POST", "samsung", {"action": "detect", "simulated": True})
    assert status == 200, detected
    assert detected["simulated"] is True
    assert detected["detected"] is True

    status, pit_payload = dispatch(
        "POST",
        "samsung",
        {"action": "pit", "pit": str(FIXTURES / "a06_pit.txt")},
    )
    assert status == 200, pit_payload
    assert pit_payload["entry_count"] == 57
    assert pit_payload["digest"] == _a06_pit().digest()

    files = _write_package(tmp_path)
    status, inspected = dispatch(
        "POST",
        "samsung",
        {
            "action": "inspect",
            **{role: str(path) for role, path in files.items()},
        },
    )
    assert status == 200, inspected
    assert inspected["model"] == "A065F"
    assert inspected["wipe"] is True
    assert len(inspected["files"]) == 4  # type: ignore[arg-type]


def test_service_samsung_plan_approval_and_simulated_execute_round_trip(
    tmp_path: Path,
) -> None:
    artifacts = ArtifactStore(tmp_path / "state")
    try:
        files = _write_package(tmp_path)
        status, planned = dispatch(
            "POST",
            "samsung",
            {
                "action": "plan",
                **{role: str(path) for role, path in files.items()},
                "pit": str(FIXTURES / "a06_pit.txt"),
                "heimdall_version": "v2.1.0",
            },
            artifacts=artifacts,
        )
        assert status == 200, planned
        assert planned["wipe"] is True
        consent = str(planned["consent_sentence"])
        plan_artifact = planned["plan_artifact"]
        assert isinstance(plan_artifact, dict)

        status, key_payload = dispatch(
            "POST",
            "samsung",
            {"action": "approval", "approval_action": "keygen"},
            artifacts=artifacts,
        )
        assert status == 200, key_payload
        key_artifact = key_payload["key_artifact"]
        assert isinstance(key_artifact, dict)

        status, issued = dispatch(
            "POST",
            "samsung",
            {
                "action": "approval",
                "approval_action": "issue",
                "plan_artifact": plan_artifact["id"],
                "key_artifact": key_artifact["id"],
                "operator": "technician",
                "reason": "service Samsung approval round trip",
                "device_model": "SM-A065F",
                "device_binary_floor": 5,
                "consent": consent,
            },
            artifacts=artifacts,
        )
        assert status == 200, issued
        token_artifact = issued["token_artifact"]
        assert isinstance(token_artifact, dict)

        status, verdict = dispatch(
            "POST",
            "samsung",
            {
                "action": "approval",
                "approval_action": "verify",
                "plan_artifact": plan_artifact["id"],
                "key_artifact": key_artifact["id"],
                "token_artifact": token_artifact["id"],
                "device_model": "SM-A065F",
                "device_binary_floor": 5,
                "consent": consent,
            },
            artifacts=artifacts,
        )
        assert status == 200, verdict
        assert verdict["state"] == "TRUE"

        status, executed = dispatch(
            "POST",
            "samsung",
            {
                "action": "execute",
                "plan_artifact": plan_artifact["id"],
                "pit": str(FIXTURES / "a06_pit.txt"),
                "token_artifact": token_artifact["id"],
                "key_artifact": key_artifact["id"],
                "device_model": "SM-A065F",
                "device_binary_floor": 5,
                "consent": consent,
            },
            artifacts=artifacts,
        )
        assert status == 200, executed
        assert executed["simulated"] is True
        assert executed["mode"] == "simulated"
        assert executed["verification_level"] == "SIMULATED"
        assert executed["ok"] is True
        assert executed["flashed"]
        assert "journal_path" in executed
    finally:
        artifacts.close()


def test_service_samsung_real_execution_is_policy_gated(tmp_path: Path) -> None:
    artifacts = ArtifactStore(tmp_path / "state")
    try:
        files = _write_package(tmp_path)
        _status, planned = dispatch(
            "POST",
            "samsung",
            {
                "action": "plan",
                **{role: str(path) for role, path in files.items()},
                "pit": str(FIXTURES / "a06_pit.txt"),
                "heimdall_version": "v2.1.0",
            },
            artifacts=artifacts,
        )
        plan_id = planned["plan_artifact"]["id"]  # type: ignore[index]
        _status, key_payload = dispatch(
            "POST",
            "samsung",
            {"action": "approval", "approval_action": "keygen"},
            artifacts=artifacts,
        )
        key_id = key_payload["key_artifact"]["id"]  # type: ignore[index]
        base = {
            "action": "execute",
            "plan_artifact": plan_id,
            "pit": str(FIXTURES / "a06_pit.txt"),
            "key_artifact": key_id,
            "device_model": "SM-A065F",
            "device_binary_floor": 5,
            "consent": str(planned["consent_sentence"]),
            "real": True,
        }
        status, refused = dispatch(
            "POST", "samsung", base, artifacts=artifacts, policy=RealExecutionPolicy()
        )
        assert status == 403, refused
        assert "disabled by local policy" in str(refused["error"])

        status, refused = dispatch(
            "POST",
            "samsung",
            base | {"confirmation": "yes"},
            artifacts=artifacts,
            policy=RealExecutionPolicy(enabled=True),
        )
        assert status == 400, refused
        assert CONFIRMATION_PHRASE in str(refused["error"])
    finally:
        artifacts.close()
