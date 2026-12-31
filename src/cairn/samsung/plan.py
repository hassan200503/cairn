"""Samsung flash plan: build, hash, and serialize a Download-Mode write job.

A plan maps every package member to a PIT partition and carries the image
hashes the executor re-verifies before any write. Building a plan is where the
package-to-partition mapping is settled, so unknown members fail here — the
executor never invents a mapping.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from cairn.core.errors import VerificationError
from cairn.samsung.package import (
    PROTECTED_PARTITIONS,
    Member,
    SamsungFile,
    SamsungPackage,
)
from cairn.samsung.pit import Pit, PitEntry

PLAN_SCHEMA_VERSION: Final = 1
_PLAN_JSON_KIND: Final = "cairn.samsung-plan"
_PARTITION_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_MAX_LZ4_INPUT = 12 * 1024 * 1024 * 1024
_CONSENT_PREFIX: Final = "I ACCEPT THE FULL WIPE OF DEVICE "


def normalize_model(model: str | None) -> str | None:
    """Normalize a Samsung model string: SM-A065F and A065F are the same device."""
    if model is None:
        return None
    normalized = model.strip().upper()
    if normalized.startswith("SM-"):
        normalized = normalized[3:]
    return normalized or None


def wipe_consent_sentence(model: str | None, csc_version: str | None) -> str:
    """The exact sentence the operator must type for a wiping CSC flash."""
    return f"{_CONSENT_PREFIX}{model or 'UNKNOWN'} WITH CSC {csc_version or 'UNKNOWN'}"


@dataclass(frozen=True, slots=True)
class FlashEntry:
    """One partition write in a Samsung plan."""

    partition: str
    image_path: Path
    sha256: str
    size: int
    from_role: str
    member_name: str


@dataclass(frozen=True, slots=True)
class SkippedMember:
    """A package member deliberately not flashed, with the reason."""

    role: str
    member_name: str
    reason: str


@dataclass(frozen=True, slots=True)
class BuiltPlan:
    """The flash entries plus the members deliberately skipped."""

    entries: tuple[FlashEntry, ...]
    skipped: tuple[SkippedMember, ...]


@dataclass(frozen=True, slots=True)
class SamsungFlashPlan:
    """A checked Samsung Download-Mode write job."""

    model: str | None
    pda_version: str | None
    csc_version: str | None
    binary_version: int | None
    wipe: bool
    entries: tuple[FlashEntry, ...]
    skipped: tuple[SkippedMember, ...]
    images_dir: Path
    heimdall_version: str
    pit_sha256: str

    @property
    def plan_sha256(self) -> str:
        payload = {
            "model": self.model,
            "pda": self.pda_version,
            "csc": self.csc_version,
            "binary_version": self.binary_version,
            "wipe": self.wipe,
            "heimdall_version": self.heimdall_version,
            "pit_sha256": self.pit_sha256,
            "entries": [
                [e.partition, e.sha256, e.size, e.from_role, e.member_name] for e in self.entries
            ],
            "skipped": [[s.role, s.member_name, s.reason] for s in self.skipped],
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": _PLAN_JSON_KIND,
            "schema_version": PLAN_SCHEMA_VERSION,
            "plan_sha256": self.plan_sha256,
            "model": self.model,
            "pda_version": self.pda_version,
            "csc_version": self.csc_version,
            "binary_version": self.binary_version,
            "wipe": self.wipe,
            "images_dir": str(self.images_dir),
            "heimdall_version": self.heimdall_version,
            "pit_sha256": self.pit_sha256,
            "entries": [
                {
                    "partition": e.partition,
                    "image_path": str(e.image_path),
                    "sha256": e.sha256,
                    "size": e.size,
                    "from_role": e.from_role,
                    "member_name": e.member_name,
                }
                for e in self.entries
            ],
            "skipped": [
                {"role": s.role, "member_name": s.member_name, "reason": s.reason}
                for s in self.skipped
            ],
        }


def build_flash_entries(
    package: SamsungPackage,
    pit: Pit,
    *,
    images_dir: Path,
    lz4_binary: Path | None = None,
    skip_partitions: tuple[str, ...] = (),
    only_partitions: tuple[str, ...] | None = None,
) -> BuiltPlan:
    """Extract package members and map them to PIT partitions.

    Every member must map to exactly one PIT partition via its own name or the
    PIT's ``Flash Filename`` for that partition. A member that maps nowhere or
    needs lz4 without a pinned ``lz4`` binary fails the build. A member that
    maps to a protected partition (SR-023) is recorded as a deliberate skip,
    never a write target — real stock tars carry such members (HF-0002: the
    A06's BL tar contains ``efuse.img``). Extraction writes one
    ``<partition>.img`` per entry so the executor can hash-verify before
    writing.
    """
    images_dir = Path(images_dir)
    images_dir.mkdir(parents=True, exist_ok=True)
    for file in package.files():
        if file.integrity == "unverified":
            raise VerificationError(
                f"{file.role} archive {file.path.name} carries no appended MD5 and "
                "no publisher MD5 was supplied; its download integrity is "
                "unverified, so it may not enter a flash plan"
            )
    by_partition = pit.by_partition()
    by_flash_name = {entry.flash_filename: entry for entry in pit.entries if entry.flash_filename}

    entries_by_partition: dict[str, FlashEntry] = {}
    skipped: list[SkippedMember] = []
    targets = None if only_partitions is None else {name.lower() for name in only_partitions}
    for file in package.files():
        for member in file.members:
            if _is_non_flashable(member):
                # Directory entries and OTA payloads (observed in real 2024+
                # packages, HF-0002) are not PIT partitions; Odin ignores them
                # as write targets. Anything else unmapped still fails below.
                continue
            if member.base_name.endswith(".pit"):
                # Stock CSC tars embed the device's binary PIT (Odin uses it
                # to repartition). We never repartition and never write it;
                # the executor's live-PIT digest check at flash time is the
                # guard that the device layout still matches the plan.
                skipped.append(
                    SkippedMember(
                        role=file.role,
                        member_name=member.name,
                        reason=(
                            "embedded binary PIT; repartitioning is not part of "
                            "this plan and the live-PIT check at flash time "
                            "guards layout changes"
                        ),
                    )
                )
                continue
            partition = _map_member(member, file, by_partition, by_flash_name)
            if targets is not None and partition.lower() not in targets:
                skipped.append(
                    SkippedMember(
                        role=file.role,
                        member_name=member.name,
                        reason=(
                            f"partition {partition!r} is outside the targeted extraction set; "
                            "recorded so the plan hash covers the omission"
                        ),
                    )
                )
                continue
            if partition in skip_partitions:
                skipped.append(
                    SkippedMember(
                        role=file.role,
                        member_name=member.name,
                        reason=(
                            f"operator-directed exclusion of partition {partition!r}; "
                            "recorded so the plan hash covers the omission"
                        ),
                    )
                )
                continue
            if partition in PROTECTED_PARTITIONS:
                skipped.append(
                    SkippedMember(
                        role=file.role,
                        member_name=member.name,
                        reason=(
                            f"maps to protected partition {partition!r} (SR-023); "
                            "never a host write target"
                        ),
                    )
                )
                continue
            existing = entries_by_partition.get(partition)
            if existing is not None:
                # Odin's write order is BL -> AP -> CP -> CSC, so the later
                # slot's copy of a shared partition (e.g. vbmeta.img in both
                # BL and AP, HF-0002) is the content that ends up on the
                # device. Keep it; record the superseded copy.
                skipped.append(
                    SkippedMember(
                        role=existing.from_role,
                        member_name=existing.member_name,
                        reason=(
                            f"superseded by {file.role}/{member.name}: Odin writes "
                            "the later slot's copy of this partition"
                        ),
                    )
                )
                entries_by_partition.pop(partition)
            image_path = images_dir / f"{partition}.img"
            _materialize(member, file, image_path, lz4_binary=lz4_binary)
            entries_by_partition[partition] = FlashEntry(
                partition=partition,
                image_path=image_path,
                sha256=_sha256_file(image_path),
                size=image_path.stat().st_size,
                from_role=file.role,
                member_name=member.name,
            )
    entries = list(entries_by_partition.values())
    if not entries:
        raise VerificationError("the package produced no flashable entries")
    entries.sort(key=lambda e: e.partition)
    return BuiltPlan(entries=tuple(entries), skipped=tuple(skipped))


def _is_non_flashable(member: Member) -> bool:
    """Directory entries and OTA metadata payloads are never PIT write targets.

    Cited: real SM-A065F package layout (HF-0002) — ``meta-data/`` and
    ``meta-data/fota.zip`` ride inside the AP/CSC tars but are not flashable
    images; Odin likewise ignores them.
    """
    return member.name.endswith("/") or member.name.startswith("meta-data/")


def _map_member(
    member: Member,
    file: SamsungFile,
    by_partition: dict[str, PitEntry],
    by_flash_name: dict[str, PitEntry],
) -> str:
    base = member.base_name
    if base in by_partition:
        return base
    entry = by_flash_name.get(base)
    if entry is not None:
        return entry.partition_name
    raise VerificationError(
        f"{file.role} member {member.name!r} does not match any PIT partition "
        "name or flash filename; refusing to guess (KU-035)"
    )


def _materialize(
    member: Member,
    file: SamsungFile,
    image_path: Path,
    *,
    lz4_binary: Path | None,
) -> None:
    tmp_path = image_path.with_suffix(".img.partial")
    with file.path.open("rb") as source, tmp_path.open("wb") as target:
        source.seek(member.data_offset)
        remaining = member.size
        while remaining > 0:
            chunk = source.read(min(remaining, 1024 * 1024))
            if not chunk:
                raise VerificationError(f"{file.path.name}: member {member.name!r} truncated")
            target.write(chunk)
            remaining -= len(chunk)
        target.flush()
    if member.compressed:
        _lz4_decompress(tmp_path, image_path, lz4_binary=lz4_binary)
        tmp_path.unlink()
    else:
        tmp_path.replace(image_path)


def _lz4_decompress(src: Path, dst: Path, *, lz4_binary: Path | None) -> None:
    if lz4_binary is None:
        raise VerificationError(
            f"{src.name}: member is lz4-compressed and no pinned lz4 binary was "
            "supplied; decompression needs an explicit --lz4 path (repo rule 7)"
        )
    result = subprocess.run(  # noqa: S603 - pinned lz4 binary on our own temp paths
        [str(lz4_binary), "-d", "-f", str(src), str(dst)],
        capture_output=True,
        timeout=1800,
    )
    if result.returncode != 0:
        raise VerificationError(
            f"lz4 decompression of {src.name} failed: "
            f"{result.stderr.decode('utf-8', errors='replace')[:400]}"
        )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_plan(plan: SamsungFlashPlan, path: Path) -> None:
    path.write_text(json.dumps(plan.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_plan(path: Path) -> SamsungFlashPlan:
    """Load a plan file and re-verify every image hash it carries."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("kind") != _PLAN_JSON_KIND:
        raise VerificationError(f"{path}: not a Samsung flash plan")
    if raw.get("schema_version") != PLAN_SCHEMA_VERSION:
        raise VerificationError(f"{path}: unsupported plan schema version")
    entries = []
    for entry in raw["entries"]:
        entries.append(
            FlashEntry(
                partition=entry["partition"],
                image_path=Path(entry["image_path"]),
                sha256=entry["sha256"],
                size=entry["size"],
                from_role=entry["from_role"],
                member_name=entry["member_name"],
            )
        )
    plan = SamsungFlashPlan(
        model=raw["model"],
        pda_version=raw["pda_version"],
        csc_version=raw["csc_version"],
        binary_version=raw["binary_version"],
        wipe=raw["wipe"],
        entries=tuple(entries),
        skipped=tuple(
            SkippedMember(
                role=item["role"],
                member_name=item["member_name"],
                reason=item["reason"],
            )
            for item in raw.get("skipped", ())
        ),
        images_dir=Path(raw["images_dir"]),
        heimdall_version=raw["heimdall_version"],
        pit_sha256=raw["pit_sha256"],
    )
    if plan.plan_sha256 != raw["plan_sha256"]:
        raise VerificationError(
            f"{path}: plan hash mismatch — the plan file was edited after signing its hash"
        )
    for entry in plan.entries:
        if not entry.image_path.is_file():
            raise VerificationError(f"{path}: image for {entry.partition!r} missing")
        actual = _sha256_file(entry.image_path)
        if actual != entry.sha256:
            raise VerificationError(
                f"{path}: image {entry.image_path.name} fails sha256 re-verification"
            )
    for entry in plan.entries:
        if _PARTITION_RE.fullmatch(entry.partition) is None:
            raise VerificationError(f"{path}: invalid partition name {entry.partition!r}")
    return plan
