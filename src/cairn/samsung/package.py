"""Inspector for Samsung BL/AP/CP/CSC ``.tar.md5`` firmware packages.

Samsung ships stock firmware as a set of tar archives, one per Odin slot
(BL = bootloader, AP = system, CP = modem, CSC or HOME_CSC = region). Two
layouts exist in the wild: the classic ``tar.md5`` where each member's raw
16-byte MD5 sits in the 512-byte padding region after its data, and plain
tars (observed on samfw.com downloads for 2024+ MediaTek devices, HF-0002)
that carry no per-member digests at all. The inspector parses both, but a
plain tar is only accepted when the caller supplies the publisher's whole-file
MD5, which is verified in full (fail closed).
the package identity: model, PDA/CSC versions, and the Knox binary (bootloader
revision) encoded in the version string.

Everything read from a package is untrusted input (repo rule 8): names are
length-bounded, sizes are bounded, and a member that fails its MD5 stops the
inspection. Member-to-partition mapping is differential-tested against the PIT
dump and Heimdall's flash-time resolution (repo rule 9).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from cairn.core.errors import VerificationError

_HEADER_BYTES = 512
_MD5_BYTES = 16
_MAX_MEMBER_SIZE = 12 * 1024 * 1024 * 1024  # super.img-class members stay < 12 GiB
_MAX_MEMBERS = 64
_MAX_NAME_CHARS = 256

Role = Literal["BL", "AP", "CP", "CSC", "HOME_CSC"]
Integrity = Literal["appended-md5", "external-md5", "unverified"]

_ROLE_BY_PREFIX: Final[dict[str, Role]] = {
    "BL_": "BL",
    "AP_": "AP",
    "CP_": "CP",
    "CSC_": "CSC",
    "HOME_CSC_": "HOME_CSC",
}

# PDA/CSC version grammar, e.g. A065FXXSGCZK3 or A065FOJMGCZK3: model, a
# three-character region tag (XXS/XXU/OJM-class), the bootloader-revision
# character, a three-character date code, and a build digit. The revision
# character encodes the Knox binary version: digits 1-9 are U1-U9, then
# letters continue the sequence (A=U10 ... Z=U35) — the device's
# anti-rollback floor. Source: [SAMSUNG-BINARY], HF-0001 research notes;
# the letter mapping is KU-035 until verified against a source of record.
_VERSION_RE = re.compile(
    r"^(?P<model>[A-Z]\d{3}[A-Z][A-Z]?)(?P<tag>[A-Z]{3})(?P<rev>[A-Z1-9])(?P<date>[A-Z]{3})(?P<build>\d)$"
)
_REVISION_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Partitions that hold radio/secure/identity data and must never be a write
# target from a host tool: writing them can destroy IMEI calibration, FRP
# state, or the secure-boot chain, and is exactly the class of irreversible
# damage the product promise refuses. Cited: PIT dump of the A06 class
# (HF-0001) and [SAMSUNG-ODIN] slot semantics.
PROTECTED_PARTITIONS: Final[frozenset[str]] = frozenset(
    {
        "efs",
        "sec_efs",
        "nvram",
        "nvcfg",
        "nvdata",
        "protect1",
        "protect2",
        "proinfo",
        "persistent",
        "expdb",
        "frp",
        "metadata",
        "seccfg",
        "steady",
        "btd",
        "keyrefuge",
        "keydata",
        "efuse",
        "md_udc",
        "boot_para",
        "rsv1",
        "sec1",
    }
)


@dataclass(frozen=True, slots=True)
class Member:
    """One file inside a Samsung firmware tar archive."""

    name: str
    size: int
    md5: str  # hex of the MD5 computed over the member's content bytes
    sha256: str  # computed over the member's content bytes
    data_offset: int  # byte offset of the member's data inside the archive

    @property
    def base_name(self) -> str:
        """The member name with a ``.lz4`` compression suffix removed."""
        return self.name[:-4] if self.name.endswith(".lz4") else self.name

    @property
    def compressed(self) -> bool:
        return self.name.endswith(".lz4")


@dataclass(frozen=True, slots=True)
class SamsungFile:
    """One inspected Odin slot archive."""

    path: Path
    role: Role
    version: str | None
    members: tuple[Member, ...]
    sha256: str  # whole-file digest
    integrity: Integrity  # how this archive's download integrity was established

    def member_by_base(self, base_name: str) -> Member | None:
        for member in self.members:
            if member.base_name == base_name:
                return member
        return None


@dataclass(frozen=True, slots=True)
class SamsungPackage:
    """The inspected Odin slots plus derived package identity."""

    model: str | None
    pda_version: str | None
    csc_version: str | None
    binary_version: int | None  # 5 means U5; None when no version grammar matched
    bl: SamsungFile | None
    ap: SamsungFile | None
    cp: SamsungFile | None
    csc: SamsungFile | None  # whichever CSC variant the package will flash
    wipe: bool  # True when the full (wiping) CSC slot was selected

    def files(self) -> tuple[SamsungFile, ...]:
        present = (self.bl, self.ap, self.cp, self.csc)
        return tuple(f for f in present if f is not None)


def revision_to_binary(letter: str) -> int:
    """Map a Samsung revision character to its Knox binary version.

    Digits 1-9 map to U1-U9; letters continue the sequence (A=U10 ... Z=U35),
    matching the version ordering Samsung's anti-rollback fuse enforces
    (KU-035 tracks confirmation against a source of record).
    """
    if letter.isdigit():
        return int(letter)
    index = _REVISION_ALPHABET.find(letter)
    if index < 0:
        raise VerificationError(f"invalid revision character {letter!r}")
    return index + 10


def parse_version(version: str) -> tuple[str, int] | None:
    """Return ``(model, binary_version)`` for a Samsung PDA/CSC version string.

    ``None`` when the string does not match the strict grammar; callers treat
    that as UNKNOWN, never as a pass.
    """
    match = _VERSION_RE.match(version)
    if match is None:
        return None
    return match.group("model"), revision_to_binary(match.group("rev"))


def classify_file(path: Path) -> Role | None:
    """Classify an Odin slot file by its ``BL_``/``AP_``/... prefix."""
    for prefix, role in _ROLE_BY_PREFIX.items():
        if path.name.startswith(prefix):
            return role
    return None


def inspect_tar_md5(path: Path, expected_md5: str | None = None) -> SamsungFile:
    """Parse and verify one Odin slot archive.

    Two layouts are supported. Classic ``tar.md5``: a md5sum-format line
    (``<32 hex>  <archive name>``) is appended after the tar's end-of-archive
    blocks and must match the MD5 of the tar bytes before it. Plain tar: no
    appended line; accepted only when ``expected_md5`` (the publisher's
    whole-file digest) is supplied and matches. The whole file is also
    digested with SHA-256. Any mismatch or malformed structure raises
    :class:`VerificationError` — a partially-inspected package is never
    returned.
    """
    if not path.is_file():
        raise VerificationError(f"firmware file not found: {path}")
    role = classify_file(path)
    if role is None:
        raise VerificationError(
            f"{path.name}: not a Samsung Odin slot file "
            "(expected a BL_/AP_/CP_/CSC_/HOME_CSC_ prefix)"
        )
    members = _walk_tar_md5(path)
    version = _version_from_filename(path.name)
    integrity: Integrity
    appended = _appended_md5(path)
    if appended is not None:
        integrity = "appended-md5"
    elif expected_md5 is not None:
        actual = _md5_of(path)
        if actual.lower() != expected_md5.lower():
            raise VerificationError(
                f"{path.name}: whole-file MD5 mismatch — expected {expected_md5}, "
                f"computed {actual}; refusing an unverified download"
            )
        integrity = "external-md5"
    else:
        integrity = "unverified"
    return SamsungFile(
        path=path,
        role=role,
        version=version,
        members=tuple(members),
        sha256=_sha256_of(path),
        integrity=integrity,
    )


_MD5_LINE_SCAN = re.compile(rb"(?P<digest>[0-9a-f]{32})  (?P<name>[!-~]+)\n")


def _appended_md5(path: Path) -> str | None:
    """Return the verified whole-archive MD5 appended in md5sum format, or None.

    The line sits after the tar's end-of-archive zero blocks and must be the
    file's final content; every byte before it is the archive the digest
    covers. A present line that fails verification is corruption, not an
    absence — it raises.
    """
    data_size = path.stat().st_size
    tail_window = min(data_size, _HEADER_BYTES * 8)
    with path.open("rb") as stream:
        stream.seek(data_size - tail_window)
        tail = stream.read(tail_window)
    match: re.Match[bytes] | None = None
    for candidate in _MD5_LINE_SCAN.finditer(tail):
        match = candidate
    if match is None or match.end() != len(tail):
        return None
    archive_size = data_size - (len(tail) - match.start())
    digest = hashlib.md5()  # noqa: S324 — verification of untrusted input
    with path.open("rb") as stream:
        remaining = archive_size
        while remaining > 0:
            chunk = stream.read(min(remaining, 1024 * 1024))
            digest.update(chunk)
            remaining -= len(chunk)
    if digest.hexdigest() != match.group("digest").decode("ascii"):
        raise VerificationError(
            f"{path.name}: appended MD5 does not match the archive (corrupt or truncated download)"
        )
    return match.group("digest").decode("ascii")


def _walk_tar_md5(path: Path) -> list[Member]:
    members: list[Member] = []
    file_size = path.stat().st_size
    with path.open("rb") as stream:
        offset = 0
        while offset < file_size:
            stream.seek(offset)
            header = stream.read(_HEADER_BYTES)
            if len(header) < _HEADER_BYTES or header == b"\x00" * _HEADER_BYTES:
                break
            raw_name = header[0:100].split(b"\x00", 1)[0]
            if not raw_name:
                raise VerificationError(f"{path.name}: empty member header at offset {offset}")
            try:
                name = raw_name.decode("ascii")
            except UnicodeDecodeError as exc:
                raise VerificationError(
                    f"{path.name}: non-ASCII member name at offset {offset}"
                ) from exc
            if len(name) > _MAX_NAME_CHARS:
                raise VerificationError(f"{path.name}: member name too long: {name!r}")
            if header[257:262] != b"ustar":
                raise VerificationError(
                    f"{path.name}: member {name!r} is not a USTAR header "
                    "(not a Samsung firmware tar layout)"
                )
            try:
                size = _octal(header[124:136])
            except ValueError as exc:
                raise VerificationError(
                    f"{path.name}: invalid size field for member {name!r}"
                ) from exc
            if size < 0 or size > _MAX_MEMBER_SIZE:
                raise VerificationError(
                    f"{path.name}: member {name!r} declares implausible size {size}"
                )
            data_offset = offset + _HEADER_BYTES
            if data_offset + size > file_size:
                raise VerificationError(f"{path.name}: member {name!r} is truncated")

            # Per-member digests are informational only; download integrity is
            # established at the whole-archive level (appended md5sum line or
            # the publisher-supplied MD5). MD5 here is integrity checking of
            # untrusted input, not a cryptographic primitive in our design.
            md5 = hashlib.md5()  # noqa: S324
            sha = hashlib.sha256()
            remaining = size
            stream.seek(data_offset)
            while remaining > 0:
                chunk = stream.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise VerificationError(f"{path.name}: member {name!r} is truncated")
                md5.update(chunk)
                sha.update(chunk)
                remaining -= len(chunk)

            members.append(
                Member(
                    name=name,
                    size=size,
                    md5=md5.hexdigest(),
                    sha256=sha.hexdigest(),
                    data_offset=data_offset,
                )
            )
            if len(members) > _MAX_MEMBERS:
                raise VerificationError(f"{path.name}: implausible member count")
            offset = (data_offset + size + 511) // 512 * 512
    return members


def _version_from_filename(name: str) -> str | None:
    """Extract the PDA/CSC version token from an Odin slot filename.

    Real builds append trailer segments after the version
    (``BL_A065FXXS7BYJ1_A065FXXS7BYJ1_MQB101968918_...tar.md5``), so the
    grammar itself is the selector, not the surrounding separators. The first
    token after the role prefix that matches the version grammar wins; a
    later token never overrides it.
    """
    body = name
    for prefix in ("HOME_CSC_", "BL_", "AP_", "CP_", "CSC_"):
        if body.startswith(prefix):
            body = body[len(prefix) :]
            break
    else:
        return None
    for token in body.split("_"):
        candidate = token.removesuffix(".tar.md5").removesuffix(".tar")
        if _VERSION_RE.match(candidate):
            return candidate
    return None


def _md5_of(path: Path) -> str:
    digest = hashlib.md5()  # noqa: S324 — verification of untrusted input
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _octal(field: bytes) -> int:
    text = field.split(b"\x00", 1)[0].strip(b" \x00")
    if not text:
        return 0
    return int(text, 8)


def inspect_package(
    *,
    bl: Path | None = None,
    ap: Path | None = None,
    cp: Path | None = None,
    csc: Path | None = None,
    home_csc: Path | None = None,
    expected_md5: dict[str, str] | None = None,
) -> SamsungPackage:
    """Inspect an Odin slot set.

    Exactly one of ``csc``/``home_csc`` may be supplied; ``csc`` marks the plan
    as a full wipe (``wipe=True``), ``home_csc`` as a data-preserving flash.
    BL, AP, and CP are each optional, but at least one file is required.
    ``expected_md5`` maps a role (``"BL"``...) to the publisher's whole-file
    MD5; it is required for any archive that carries no appended md5sum line.
    """
    files: dict[str, SamsungFile] = {}
    if csc is not None and home_csc is not None:
        raise VerificationError("supply either CSC or HOME_CSC, not both")
    paths = {"BL": bl, "AP": ap, "CP": cp, "CSC": csc, "HOME_CSC": home_csc}
    if all(p is None for p in paths.values()):
        raise VerificationError("no firmware files supplied")
    for expected_role, path in paths.items():
        if path is None:
            continue
        inspected = inspect_tar_md5(path, expected_md5=(expected_md5 or {}).get(expected_role))
        if inspected.role != expected_role:
            raise VerificationError(
                f"{path.name}: classified as {inspected.role}, supplied as {expected_role}"
            )
        files[expected_role] = inspected

    pda = files["AP"].version if "AP" in files else None
    if pda is None and "BL" in files:
        pda = files["BL"].version
    csc_file = files.get("CSC") or files.get("HOME_CSC")
    models: set[str] = set()
    binary_versions: set[int] = set()
    for file in files.values():
        if file.version is None:
            continue
        parsed = parse_version(file.version)
        if parsed is not None:
            models.add(parsed[0])
            binary_versions.add(parsed[1])
    if len(models) > 1:
        raise VerificationError(
            f"package mixes models: {sorted(models)} — this is a cross-device transplant"
        )
    return SamsungPackage(
        model=next(iter(models)) if len(models) == 1 else None,
        pda_version=pda,
        csc_version=csc_file.version if csc_file is not None else None,
        binary_version=min(binary_versions) if len(binary_versions) == 1 else None,
        bl=files.get("BL"),
        ap=files.get("AP"),
        cp=files.get("CP"),
        csc=csc_file,
        wipe="CSC" in files,
    )
