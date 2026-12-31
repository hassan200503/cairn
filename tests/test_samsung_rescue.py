"""Samsung Rescue Engine tests: sparse payload format, route planner, plans, CLI, service.

The sparse-image oracle below is an independent decoder written from the
documented Android sparse layout, so the writer and strict parser are checked
against the format rather than against themselves (repo rule 10). The package
helpers create synthetic Odin tar.md5 archives with appended MD5 integrity.
"""

from __future__ import annotations

import hashlib
import io
import json
import struct
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cairn.cli import EXIT_OK, main
from cairn.core.errors import VerificationError
from cairn.core.tristate import Tri
from cairn.samsung.execute import SamsungRefused, execute_samsung
from cairn.samsung.heimdall import SimulatedHeimdall
from cairn.samsung.package import inspect_package
from cairn.samsung.pit import Pit, parse_pit_text
from cairn.samsung.plan import FlashEntry, SamsungFlashPlan, load_plan, write_plan
from cairn.samsung.rescue import (
    STRATEGY_FASTBOOT_UNLOCKED,
    STRATEGY_ODIN_STYLE,
    STRATEGY_OFFICIAL_SERVICE,
    STRATEGY_RECOVERY_REFLASH,
    STRATEGY_RECOVERY_WIPE,
    STRATEGY_SPARSE_USERDATA,
    RescueFacts,
    RescueUnavailable,
    build_recovery_reflash_plan,
    build_rescue_plan,
    evaluate_rescue,
)
from cairn.samsung.sparse import (
    CHUNK_CRC32,
    CHUNK_DONT_CARE,
    CHUNK_FILL,
    CHUNK_RAW,
    FILE_HEADER_BYTES,
    SPARSE_MAGIC,
    build_zero_sparse_image,
    inspect_sparse_image,
    sparse_zero_image_size,
    write_sparse_zero_image,
)
from cairn.service.app import dispatch
from cairn.workspace.artifacts import ArtifactStore

FIXTURES = Path(__file__).parent / "fixtures" / "samsung"
NOW = datetime(2026, 11, 28, tzinfo=UTC)
RECOVERY_BYTES = b"R" * 300
USERDATA_16G = 16 * 1024 * 1024 * 1024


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
    header[148:156] = b"        "
    header[156:157] = b"0"
    header[257:263] = b"ustar\x00"
    header[263:265] = b"00"
    checksum = sum(header)
    header[148:156] = f"{checksum:06o}\x00 ".encode("ascii")
    return bytes(header)


def _member_tar_md5(name: str, data: bytes) -> bytes:
    stream = io.BytesIO()
    stream.write(_tar_header(name, len(data)))
    stream.write(data)
    padded = (len(data) + 511) // 512 * 512
    stream.write(b"\x00" * (padded - len(data)))
    return stream.getvalue()


def _make_tar_md5(path: Path, members: dict[str, bytes]) -> None:
    stream = io.BytesIO()
    for name, data in members.items():
        stream.write(_member_tar_md5(name, data))
    stream.write(b"\x00" * 1024)
    digest = hashlib.md5(stream.getvalue())  # noqa: S324 - Samsung format fixture
    archive_name = path.name.removesuffix(".md5")
    stream.write(f"{digest.hexdigest()}  {archive_name}\n".encode("ascii"))
    path.write_bytes(stream.getvalue())


def _write_package(tmp_path: Path) -> dict[str, Path]:
    ap = tmp_path / "AP_A065FXXSGCZK3_CL1234.tar.md5"
    _make_tar_md5(
        ap,
        {
            "recovery.img": RECOVERY_BYTES,
            "boot.img": b"\x01" * 700,
            "vbmeta.img": b"\x02" * 300,
        },
    )
    csc = tmp_path / "CSC_A065FOJMGCZK3.tar.md5"
    _make_tar_md5(csc, {"omr.img": b"\x08" * 100})
    bl = tmp_path / "BL_A065FXXSGCZK3.tar.md5"
    _make_tar_md5(bl, {"preloader.img": b"\x03" * 200})
    return {"ap": ap, "csc": csc, "bl": bl}


def _a06_pit() -> Pit:
    return parse_pit_text((FIXTURES / "a06_pit.txt").read_text(encoding="utf-8"))


def _package(tmp_path: Path):
    files = _write_package(tmp_path)
    return inspect_package(ap=files["ap"], csc=files["csc"], bl=files["bl"])


def _decode_sparse(payload: bytes) -> bytes:
    """Independent sparse decoder used only as a test oracle."""
    (
        magic,
        major,
        minor,
        file_hdr_sz,
        _chunk_hdr_sz,
        block_size,
        total_blocks,
        total_chunks,
        _checksum,
    ) = struct.unpack("<IHHHHIIII", payload[:FILE_HEADER_BYTES])
    assert magic == SPARSE_MAGIC
    assert (major, minor) == (1, 0)
    offset = file_hdr_sz
    out = bytearray()
    seen_blocks = 0
    for _ in range(total_chunks):
        chunk_type, _reserved, chunk_sz, total_sz = struct.unpack(
            "<HHII", payload[offset : offset + 12]
        )
        offset += 12
        offset += total_sz - 12
        if chunk_type == CHUNK_FILL:
            assert payload[offset - 4 : offset] == b"\x00\x00\x00\x00"
            out.extend(b"\x00" * (chunk_sz * block_size))
        elif chunk_type == CHUNK_DONT_CARE:
            out.extend(b"\x00" * (chunk_sz * block_size))
        else:
            raise AssertionError(f"unexpected chunk type in oracle: {chunk_type}")
        seen_blocks += chunk_sz
    assert offset == len(payload)
    assert seen_blocks == total_blocks
    return bytes(out)


# --- sparse image format ----------------------------------------------------


def test_sparse_golden_layout_and_independent_decode() -> None:
    payload = build_zero_sparse_image(3 * 4096, chunk_blocks=2)
    assert len(payload) == 28 + 2 * 16
    assert payload[:4] == b"\x3a\xff\x26\xed"
    header = struct.unpack("<IHHHHIIII", payload[:28])
    assert header == (SPARSE_MAGIC, 1, 0, 28, 12, 4096, 3, 2, 0)
    assert struct.unpack("<HHII", payload[28:40]) == (CHUNK_FILL, 0, 2, 16)
    assert payload[40:44] == b"\x00\x00\x00\x00"
    assert struct.unpack("<HHII", payload[44:56]) == (CHUNK_FILL, 0, 1, 16)
    assert payload[56:60] == b"\x00\x00\x00\x00"
    assert _decode_sparse(payload) == b"\x00" * (3 * 4096)


def test_sparse_16gib_userdata_image_is_tiny_and_strictly_parsed(tmp_path: Path) -> None:
    path = tmp_path / "userdata.sparse.img"
    info = write_sparse_zero_image(path, USERDATA_16G)
    assert info.expanded_size == USERDATA_16G
    assert info.file_size < 64 * 1024
    assert info.file_size == sparse_zero_image_size(USERDATA_16G)
    assert info.data_chunks == 0
    assert info.fill_chunks == USERDATA_16G // (4096 * 4096)
    assert info.dont_care_chunks == 0
    assert info.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert info.total_blocks * info.block_size == USERDATA_16G
    # Do not materialize 16 GiB; validate chunk coverage with an independent scan.
    payload = path.read_bytes()
    offset = 28
    covered = 0
    for _ in range(info.total_chunks):
        chunk_type, _r, chunk_sz, total_sz = struct.unpack("<HHII", payload[offset : offset + 12])
        assert chunk_type == CHUNK_FILL
        assert total_sz == 16
        assert payload[offset + 12 : offset + 16] == b"\x00\x00\x00\x00"
        covered += chunk_sz
        offset += 16
    assert covered == info.total_blocks
    assert offset == len(payload)


def test_sparse_parser_refuses_malformed_images(tmp_path: Path) -> None:
    good = build_zero_sparse_image(4096)
    bad = tmp_path / "bad.img"
    bad.write_bytes(good[:-1])
    with pytest.raises(VerificationError, match="truncated"):
        inspect_sparse_image(bad)

    bad.write_bytes(b"\x00" * 28)
    with pytest.raises(VerificationError, match="not an Android sparse image"):
        inspect_sparse_image(bad)

    bad.write_bytes(good + b"x")
    with pytest.raises(VerificationError, match="trailing bytes"):
        inspect_sparse_image(bad)

    no_blocks = struct.pack("<IHHHHIIII", SPARSE_MAGIC, 1, 0, 28, 12, 4096, 0, 1, 0)
    bad.write_bytes(no_blocks + struct.pack("<HHII", CHUNK_DONT_CARE, 0, 1, 12))
    with pytest.raises(VerificationError, match="zero blocks"):
        inspect_sparse_image(bad)

    with pytest.raises(VerificationError, match="multiple"):
        build_zero_sparse_image(4097)


def test_sparse_parser_accepts_raw_and_zero_block_crc32_chunk(tmp_path: Path) -> None:
    block = b"\x00" * 4096
    header = struct.pack("<IHHHHIIII", SPARSE_MAGIC, 1, 0, 28, 12, 4096, 1, 2, 0)
    raw = struct.pack("<HHII", CHUNK_RAW, 0, 1, 12 + len(block)) + block
    crc = struct.pack("<HHII", CHUNK_CRC32, 0, 0, 12 + 4) + b"\x00\x00\x00\x00"
    path = tmp_path / "raw-crc.sparse.img"
    path.write_bytes(header + raw + crc)
    info = inspect_sparse_image(path)
    assert info.expanded_size == 4096
    assert info.data_chunks == 1
    assert info.total_chunks == 2
    assert info.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()

    malformed = tmp_path / "bad-crc.sparse.img"
    bad_header = struct.pack("<IHHHHIIII", SPARSE_MAGIC, 1, 0, 28, 12, 4096, 2, 2, 0)
    bad_crc = struct.pack("<HHII", CHUNK_CRC32, 0, 1, 16) + b"\x00" * 4
    malformed.write_bytes(bad_header + raw + bad_crc)
    with pytest.raises(VerificationError, match="CRC32 chunk 1 is malformed"):
        inspect_sparse_image(malformed)


# --- rescue planner ---------------------------------------------------------


def test_rescue_route_matrix_is_cited_and_prefers_stock_recovery(tmp_path: Path) -> None:
    report = evaluate_rescue(
        package=_package(tmp_path),
        pit=_a06_pit(),
        facts=RescueFacts(recovery_factory_reset=Tri.FALSE, samsung_download_mode=Tri.TRUE),
        userdata_size=USERDATA_16G,
        lz4_supplied=True,
    )
    assert report.recommended == STRATEGY_RECOVERY_REFLASH
    reflash = report.candidate(STRATEGY_RECOVERY_REFLASH)
    assert reflash is not None
    assert reflash.state is Tri.TRUE
    assert reflash.evidence_status == "HYPOTHESIS"
    assert "HF-0006" in reflash.citations
    sparse = report.candidate(STRATEGY_SPARSE_USERDATA)
    assert sparse is not None
    assert sparse.state is Tri.TRUE
    assert sparse.evidence_status == "UNKNOWN"
    assert any("UNKNOWN" in reason for reason in sparse.reasons)
    odin = report.candidate(STRATEGY_ODIN_STYLE)
    assert odin is not None
    assert odin.state is Tri.UNKNOWN
    assert "KU-037" in odin.citations
    wipe = report.candidate(STRATEGY_RECOVERY_WIPE)
    assert wipe is not None
    assert wipe.state is Tri.FALSE
    assert any("FALSE" in item or "recovery-wipe" in item for item in report.blockers)
    official = report.candidate(STRATEGY_OFFICIAL_SERVICE)
    assert official is not None
    assert official.state is Tri.TRUE
    assert report.to_dict()["kind"] == "cairn.samsung-rescue"


def test_rescue_fastboot_and_official_fallbacks() -> None:
    report = evaluate_rescue(
        package=None,
        pit=None,
        facts=RescueFacts(
            recovery_factory_reset=Tri.FALSE,
            bootloader_unlocked=Tri.TRUE,
            fastboot_available=Tri.TRUE,
        ),
    )
    assert report.recommended == STRATEGY_FASTBOOT_UNLOCKED
    fastboot = report.candidate(STRATEGY_FASTBOOT_UNLOCKED)
    assert fastboot is not None
    assert fastboot.state is Tri.TRUE
    assert fastboot.buildable is False

    locked = evaluate_rescue(
        package=None,
        pit=None,
        facts=RescueFacts(
            recovery_factory_reset=Tri.FALSE,
            bootloader_unlocked=Tri.FALSE,
            fastboot_available=Tri.TRUE,
        ),
    )
    assert locked.candidate(STRATEGY_FASTBOOT_UNLOCKED).state is Tri.FALSE  # type: ignore[union-attr]
    assert locked.recommended == STRATEGY_OFFICIAL_SERVICE


def test_rescue_rejects_unknown_or_unavailable_strategy(tmp_path: Path) -> None:
    package = _package(tmp_path)
    with pytest.raises(VerificationError, match="unknown rescue strategy"):
        build_rescue_plan(
            package=package,
            pit=_a06_pit(),
            images_dir=tmp_path / "images",
            heimdall_version="v2.1.0",
            strategy="magic",
        )
    with pytest.raises(RescueUnavailable, match="not available"):
        build_rescue_plan(
            package=package,
            pit=_a06_pit(),
            images_dir=tmp_path / "images",
            heimdall_version="v2.1.0",
            strategy=STRATEGY_RECOVERY_WIPE,
            facts=RescueFacts(recovery_factory_reset=Tri.FALSE),
        )


def test_recovery_wipe_route_is_no_plan_only_when_operator_confirms() -> None:
    report = evaluate_rescue(
        package=None,
        pit=None,
        facts=RescueFacts(recovery_factory_reset=Tri.TRUE),
    )
    assert report.recommended == STRATEGY_RECOVERY_WIPE
    assert report.notes


# --- plan builders and executor integration --------------------------------


def test_recovery_reflash_builds_only_the_recovery_partition(tmp_path: Path) -> None:
    package = _package(tmp_path)
    pit = _a06_pit()
    outcome = build_rescue_plan(
        package=package,
        pit=pit,
        images_dir=tmp_path / "images",
        heimdall_version="v2.1.0",
        facts=RescueFacts(recovery_factory_reset=Tri.FALSE, samsung_download_mode=Tri.TRUE),
    )
    assert outcome.selected_strategy == STRATEGY_RECOVERY_REFLASH
    plan = outcome.plan
    assert plan is not None
    assert plan.wipe is False
    assert len(plan.entries) == 1
    entry = plan.entries[0]
    assert entry.partition == "recovery"
    assert entry.from_role == "AP"
    assert entry.member_name == "recovery.img"
    assert entry.image_path.read_bytes() == RECOVERY_BYTES
    assert entry.sha256 == hashlib.sha256(RECOVERY_BYTES).hexdigest()
    assert any(item.member_name == "boot.img" for item in plan.skipped)
    out = tmp_path / "rescue-plan.json"
    write_plan(plan, out)
    loaded = load_plan(out)
    assert loaded.plan_sha256 == plan.plan_sha256

    sim = SimulatedHeimdall()
    result = execute_samsung(
        loaded,
        transport=sim,
        real=False,
        journal_path=tmp_path / "recovery.jsonl",
        consent=None,
        device_model="SM-A065F",
        device_binary_floor=5,
        live_pit=pit,
        pit_digest_check=True,
        now=NOW,
    )
    assert result.ok is True
    assert result.flashed == ("recovery",)
    assert len(sim.issued) == 1
    assert "--recovery" in sim.issued[0]


def test_recovery_reflash_uses_ap_recovery_and_refuses_incomplete_identity(tmp_path: Path) -> None:
    files = _write_package(tmp_path)
    # A later CSC slot containing recovery.img must not supersede the AP member.
    csc_with_recovery = tmp_path / "CSC_A065FOJMGCZK3_DUP.tar.md5"
    _make_tar_md5(
        csc_with_recovery,
        {"recovery.img": b"C" * 300, "omr.img": b"\x08" * 100},
    )
    package = inspect_package(ap=files["ap"], csc=csc_with_recovery, bl=files["bl"])
    plan = build_rescue_plan(
        package=package,
        pit=_a06_pit(),
        images_dir=tmp_path / "images-ap-only",
        heimdall_version="v2.1.0",
        strategy=STRATEGY_RECOVERY_REFLASH,
        facts=RescueFacts(recovery_factory_reset=Tri.FALSE),
    ).plan
    assert plan is not None
    assert plan.entries[0].from_role == "AP"
    assert plan.entries[0].image_path.read_bytes() == RECOVERY_BYTES

    incomplete = replace(package, pda_version=None)
    report = evaluate_rescue(
        package=incomplete,
        pit=_a06_pit(),
        facts=RescueFacts(recovery_factory_reset=Tri.FALSE),
    )
    candidate = report.candidate(STRATEGY_RECOVERY_REFLASH)
    assert candidate is not None
    assert candidate.state is Tri.FALSE
    assert any("identity is incomplete" in reason for reason in candidate.reasons)

    unverified = replace(package, ap=replace(package.ap, integrity="unverified"))
    with pytest.raises(RescueUnavailable, match="no appended MD5"):
        build_rescue_plan(
            package=unverified,
            pit=_a06_pit(),
            images_dir=tmp_path / "images-unverified",
            heimdall_version="v2.1.0",
            strategy=STRATEGY_RECOVERY_REFLASH,
            facts=RescueFacts(recovery_factory_reset=Tri.FALSE),
        )
    with pytest.raises(VerificationError, match="unverified download integrity"):
        build_recovery_reflash_plan(
            package=unverified,
            pit=_a06_pit(),
            images_dir=tmp_path / "images-unverified-builder",
            heimdall_version="v2.1.0",
        )


def test_sparse_userdata_plan_builds_tiny_payload_and_executes_simulated(tmp_path: Path) -> None:
    package = _package(tmp_path)
    pit = _a06_pit()
    outcome = build_rescue_plan(
        package=package,
        pit=pit,
        images_dir=tmp_path / "images",
        heimdall_version="v2.1.0",
        strategy=STRATEGY_SPARSE_USERDATA,
        facts=RescueFacts(recovery_factory_reset=Tri.FALSE),
        userdata_size=USERDATA_16G,
    )
    assert outcome.selected_strategy == STRATEGY_SPARSE_USERDATA
    plan = outcome.plan
    assert plan is not None
    assert plan.wipe is True
    assert len(plan.entries) == 1
    entry = plan.entries[0]
    assert entry.partition == "userdata"
    assert entry.from_role == "RESCUE"
    assert entry.size < 64 * 1024
    info = inspect_sparse_image(entry.image_path)
    assert info.expanded_size == USERDATA_16G
    assert outcome.sparse_image == info
    assert plan.csc_version == "A065FOJMGCZK3"
    assert plan.model == "A065F"
    consent = "I ACCEPT THE FULL WIPE OF DEVICE A065F WITH CSC A065FOJMGCZK3"
    out = tmp_path / "sparse-plan.json"
    write_plan(plan, out)
    loaded = load_plan(out)
    assert loaded.plan_sha256 == plan.plan_sha256

    sim = SimulatedHeimdall()
    result = execute_samsung(
        loaded,
        transport=sim,
        real=False,
        journal_path=tmp_path / "sparse.jsonl",
        consent=consent,
        device_model="SM-A065F",
        device_binary_floor=5,
        live_pit=pit,
        pit_digest_check=True,
        now=NOW,
    )
    assert result.ok is True
    assert result.flashed == ("userdata",)
    assert len(sim.issued) == 1
    assert "--userdata" in sim.issued[0]
    records = [
        json.loads(line)
        for line in (tmp_path / "sparse.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    fit = next(record for record in records if record.get("payload", {}).get("step") == "image-fit")
    assert fit["payload"]["sparse_expanded_sizes"] == {"userdata": USERDATA_16G}


def test_sparse_userdata_requires_csc_and_size_when_pit_is_dynamic(tmp_path: Path) -> None:
    files = _write_package(tmp_path)
    ap_only = inspect_package(ap=files["ap"])
    with pytest.raises(RescueUnavailable, match="CSC or HOME_CSC"):
        build_rescue_plan(
            package=ap_only,
            pit=_a06_pit(),
            images_dir=tmp_path / "images-a",
            heimdall_version="v2.1.0",
            strategy=STRATEGY_SPARSE_USERDATA,
            userdata_size=USERDATA_16G,
        )
    with pytest.raises(RescueUnavailable, match="dynamic"):
        build_rescue_plan(
            package=_package(tmp_path),
            pit=_a06_pit(),
            images_dir=tmp_path / "images-b",
            heimdall_version="v2.1.0",
            strategy=STRATEGY_SPARSE_USERDATA,
        )
    with pytest.raises(RescueUnavailable, match="multiple"):
        build_rescue_plan(
            package=_package(tmp_path),
            pit=_a06_pit(),
            images_dir=tmp_path / "images-c",
            heimdall_version="v2.1.0",
            strategy=STRATEGY_SPARSE_USERDATA,
            userdata_size=4097,
        )


def test_sparse_expanded_size_is_checked_against_known_partition_capacity(
    tmp_path: Path,
) -> None:
    pit = _a06_pit()
    recovery = pit.by_partition()["recovery"]
    capacity = recovery.block_count * 512
    too_big = capacity + 4096
    image = tmp_path / "too-big.sparse.img"
    info = write_sparse_zero_image(image, too_big)
    plan = SamsungFlashPlan(
        model="A065F",
        pda_version="A065FXXS7BYJ1",
        csc_version=None,
        binary_version=7,
        wipe=False,
        entries=(
            FlashEntry(
                partition="recovery",
                image_path=image,
                sha256=info.sha256,
                size=info.file_size,
                from_role="RESCUE",
                member_name="too-big.sparse.img",
            ),
        ),
        skipped=(),
        images_dir=tmp_path,
        heimdall_version="v2.1.0",
        pit_sha256=pit.digest(),
    )
    with pytest.raises(SamsungRefused, match="does not fit"):
        execute_samsung(
            plan,
            transport=SimulatedHeimdall(),
            real=False,
            journal_path=tmp_path / "fit.jsonl",
            consent=None,
            device_model="SM-A065F",
            device_binary_floor=5,
            live_pit=pit,
            pit_digest_check=True,
            now=NOW,
        )


# --- CLI and service --------------------------------------------------------


def test_cli_rescue_builds_and_rehearses_recovery_plan(tmp_path: Path, capsys) -> None:
    files = _write_package(tmp_path)
    plan_path = tmp_path / "rescue-plan.json"
    journal = tmp_path / "rescue.jsonl"
    rc = main(
        [
            "samsung",
            "rescue",
            "--ap",
            str(files["ap"]),
            "--csc",
            str(files["csc"]),
            "--pit",
            str(FIXTURES / "a06_pit.txt"),
            "--images-dir",
            str(tmp_path / "images"),
            "--out",
            str(plan_path),
            "--strategy",
            STRATEGY_RECOVERY_REFLASH,
            "--no-recovery-factory-reset",
            "--simulate",
            "--journal",
            str(journal),
            "--json",
        ]
    )
    assert rc == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["selected_strategy"] == STRATEGY_RECOVERY_REFLASH
    assert payload["simulation"]["verification_level"] == "SIMULATED"
    assert payload["simulation"]["ok"] is True
    assert payload["entries"][0]["partition"] == "recovery"
    assert plan_path.is_file()
    assert load_plan(plan_path).entries[0].partition == "recovery"
    assert journal.is_file()


def test_cli_rescue_sparse_userdata_requires_consent_for_simulation(tmp_path: Path, capsys) -> None:
    files = _write_package(tmp_path)
    base = [
        "samsung",
        "rescue",
        "--ap",
        str(files["ap"]),
        "--csc",
        str(files["csc"]),
        "--pit",
        str(FIXTURES / "a06_pit.txt"),
        "--images-dir",
        str(tmp_path / "images"),
        "--strategy",
        STRATEGY_SPARSE_USERDATA,
        "--userdata-size",
        str(USERDATA_16G),
        "--simulate",
        "--journal",
        str(tmp_path / "sparse.jsonl"),
    ]
    rc = main(base)
    assert rc != EXIT_OK
    assert "exact sentence" in capsys.readouterr().err
    success = list(base)
    success[success.index(str(tmp_path / "sparse.jsonl"))] = str(tmp_path / "sparse-success.jsonl")
    rc = main(
        [
            *success,
            "--consent",
            "I ACCEPT THE FULL WIPE OF DEVICE A065F WITH CSC A065FOJMGCZK3",
            "--json",
        ]
    )
    assert rc == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["entries"][0]["partition"] == "userdata"
    assert payload["wipe"] is True
    assert payload["sparse_image"]["expanded_size"] == USERDATA_16G
    assert payload["simulation"]["verification_level"] == "SIMULATED"


def test_service_samsung_rescue_returns_cited_route_and_stores_plan(tmp_path: Path) -> None:
    files = _write_package(tmp_path)
    artifacts = ArtifactStore(tmp_path / "state")
    try:
        status, payload = dispatch(
            "POST",
            "samsung",
            {
                "action": "rescue",
                "ap": str(files["ap"]),
                "csc": str(files["csc"]),
                "pit": str(FIXTURES / "a06_pit.txt"),
                "strategy": "auto",
                "heimdall_version": "v2.1.0",
                "recovery_factory_reset": False,
                "samsung_download_mode": True,
            },
            artifacts=artifacts,
        )
        assert status == 200, payload
        assert payload["selected_strategy"] == STRATEGY_RECOVERY_REFLASH
        assert payload["recommended"] == STRATEGY_RECOVERY_REFLASH
        assert payload["plan_artifact"]["kind"] == "samsung_plan"
        assert payload["wipe"] is False
        assert payload["entries"][0]["partition"] == "recovery"
        candidates = {item["strategy"]: item for item in payload["candidates"]}  # type: ignore[index]
        assert candidates["odin-style-userdata"]["state"] == "UNKNOWN"
        assert candidates["official-service"]["state"] == "TRUE"
        assert any("HF-0006" in item["citations"] for item in payload["candidates"])  # type: ignore[index]

        status, sparse = dispatch(
            "POST",
            "samsung",
            {
                "action": "rescue",
                "ap": str(files["ap"]),
                "csc": str(files["csc"]),
                "pit": str(FIXTURES / "a06_pit.txt"),
                "strategy": STRATEGY_SPARSE_USERDATA,
                "heimdall_version": "v2.1.0",
                "userdata_size": USERDATA_16G,
            },
            artifacts=artifacts,
        )
        assert status == 200, sparse
        assert sparse["selected_strategy"] == STRATEGY_SPARSE_USERDATA
        assert sparse["wipe"] is True
        assert sparse["entries"][0]["partition"] == "userdata"
        assert sparse["sparse_image"]["expanded_size"] == USERDATA_16G
        assert sparse["plan_artifact"]["kind"] == "samsung_plan"
    finally:
        artifacts.close()
