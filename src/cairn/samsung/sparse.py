"""Android sparse image encoder and validator for Samsung rescue payloads.

The Galaxy A06 bootloader rejects the Odin erase-userdata command ``0x64/0x07``
(HF-0006), but its Download-Mode file-transfer path already accepts ordinary
partition images one entry per session (HF-0003). A sparse userdata image can
describe a full-partition zero overwrite in a tiny file, so the transfer stays
inside the measured session budget without inventing a new erase command.

This module writes and validates the documented Android sparse format:

* header: magic, version 1.0, header sizes, block size, block count, chunk count
* chunks: RAW, FILL, DONT_CARE, or CRC32 headers

A rescue image uses FILL chunks with a zero fill value, not DONT_CARE chunks:
DONT_CARE lets an implementation skip the blocks, while FILL zero explicitly
tells the writer to overwrite every block with zeros. The parser is strict and
fail-closed because its output feeds a real partition write decision. The
fixture and independent decoder in ``tests/test_samsung_rescue.py`` act as the
format oracle (repo rule 10).
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from cairn.core.errors import VerificationError

SPARSE_MAGIC: Final = 0xED26FF3A
SPARSE_MAJOR_VERSION: Final = 1
SPARSE_MINOR_VERSION: Final = 0
FILE_HEADER_BYTES: Final = 28
CHUNK_HEADER_BYTES: Final = 12
DEFAULT_BLOCK_BYTES: Final = 4096
DEFAULT_CHUNK_BLOCKS: Final = 4096  # 16 MiB per zero-FILL chunk
MAX_EXPANDED_BYTES: Final = 64 * 1024 * 1024 * 1024  # 64 GiB safety cap

CHUNK_RAW: Final = 0xCAC1
CHUNK_FILL: Final = 0xCAC2
CHUNK_DONT_CARE: Final = 0xCAC3
CHUNK_CRC32: Final = 0xCAC4

_HEADER_STRUCT = struct.Struct("<IHHHHIIII")
_CHUNK_STRUCT = struct.Struct("<HHII")


@dataclass(frozen=True, slots=True)
class SparseImageInfo:
    """Validated metadata for one Android sparse image file."""

    path: Path
    file_size: int
    sha256: str
    block_size: int
    total_blocks: int
    total_chunks: int
    expanded_size: int
    data_chunks: int
    fill_chunks: int
    dont_care_chunks: int

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "file_size": self.file_size,
            "sha256": self.sha256,
            "block_size": self.block_size,
            "total_blocks": self.total_blocks,
            "total_chunks": self.total_chunks,
            "expanded_size": self.expanded_size,
            "data_chunks": self.data_chunks,
            "fill_chunks": self.fill_chunks,
            "dont_care_chunks": self.dont_care_chunks,
        }


def sparse_zero_image_size(
    expanded_size: int,
    *,
    block_size: int = DEFAULT_BLOCK_BYTES,
    chunk_blocks: int = DEFAULT_CHUNK_BLOCKS,
) -> int:
    """Return the exact byte size of a generated zero-overwrite sparse image."""
    total_blocks, chunks = _plan_zero_image(
        expanded_size, block_size=block_size, chunk_blocks=chunk_blocks
    )
    del total_blocks
    return FILE_HEADER_BYTES + chunks * (CHUNK_HEADER_BYTES + 4)


def build_zero_sparse_image(
    expanded_size: int,
    *,
    block_size: int = DEFAULT_BLOCK_BYTES,
    chunk_blocks: int = DEFAULT_CHUNK_BLOCKS,
) -> bytes:
    """Encode a full-partition zero overwrite as an Android sparse image.

    Every block is in a FILL chunk with fill value zero, so the writer overwrites
    the whole partition with zeros while the on-disk file stays under 64 KiB even
    for a 16 GiB userdata partition.
    """
    total_blocks, chunks = _plan_zero_image(
        expanded_size, block_size=block_size, chunk_blocks=chunk_blocks
    )
    header = _HEADER_STRUCT.pack(
        SPARSE_MAGIC,
        SPARSE_MAJOR_VERSION,
        SPARSE_MINOR_VERSION,
        FILE_HEADER_BYTES,
        CHUNK_HEADER_BYTES,
        block_size,
        total_blocks,
        chunks,
        0,
    )
    remaining = total_blocks
    encoded_chunks: list[bytes] = []
    zero_fill = b"\x00\x00\x00\x00"
    while remaining > 0:
        chunk_sz = min(chunk_blocks, remaining)
        encoded_chunks.append(
            _CHUNK_STRUCT.pack(CHUNK_FILL, 0, chunk_sz, CHUNK_HEADER_BYTES + len(zero_fill))
            + zero_fill
        )
        remaining -= chunk_sz
    return header + b"".join(encoded_chunks)


def write_sparse_zero_image(
    path: Path,
    expanded_size: int,
    *,
    block_size: int = DEFAULT_BLOCK_BYTES,
    chunk_blocks: int = DEFAULT_CHUNK_BLOCKS,
) -> SparseImageInfo:
    """Write a zero-overwrite sparse image atomically and return its info."""
    path = Path(path)
    payload = build_zero_sparse_image(
        expanded_size, block_size=block_size, chunk_blocks=chunk_blocks
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".partial")
    try:
        temporary.write_bytes(payload)
        temporary.replace(path)
    finally:
        if temporary.exists():
            temporary.unlink(missing_ok=True)
    return inspect_sparse_image(path)


def is_sparse_image(path: Path) -> bool:
    """Whether the file begins with the Android sparse image magic."""
    try:
        with Path(path).open("rb") as stream:
            magic = stream.read(4)
    except OSError:
        return False
    return len(magic) == 4 and struct.unpack("<I", magic)[0] == SPARSE_MAGIC


def inspect_sparse_image(path: Path) -> SparseImageInfo:
    """Strictly parse and validate an Android sparse image file.

    Raises :class:`VerificationError` for any malformed header, chunk, size
    mismatch, or trailing data. The caller gets a fully validated record or no
    record, never a partial parse.
    """
    path = Path(path)
    if not path.is_file():
        raise VerificationError(f"sparse image not found: {path}")
    file_size = path.stat().st_size
    if file_size < FILE_HEADER_BYTES:
        raise VerificationError(f"{path.name}: file is shorter than a sparse header")
    data_chunks = 0
    fill_chunks = 0
    dont_care_chunks = 0
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        header = stream.read(FILE_HEADER_BYTES)
        digest.update(header)
        (
            magic,
            major,
            minor,
            file_hdr_sz,
            chunk_hdr_sz,
            block_size,
            total_blocks,
            total_chunks,
            _checksum,
        ) = _HEADER_STRUCT.unpack(header)
        if magic != SPARSE_MAGIC:
            raise VerificationError(f"{path.name}: not an Android sparse image")
        if (major, minor) != (SPARSE_MAJOR_VERSION, SPARSE_MINOR_VERSION):
            raise VerificationError(f"{path.name}: unsupported sparse version {major}.{minor}")
        if file_hdr_sz < FILE_HEADER_BYTES or chunk_hdr_sz < CHUNK_HEADER_BYTES:
            raise VerificationError(f"{path.name}: invalid sparse header sizes")
        if block_size < 512 or block_size > 65536 or block_size & (block_size - 1):
            raise VerificationError(f"{path.name}: invalid sparse block size {block_size}")
        if total_blocks == 0:
            raise VerificationError(f"{path.name}: sparse image expands to zero blocks")
        expanded = total_blocks * block_size
        if expanded > MAX_EXPANDED_BYTES:
            raise VerificationError(
                f"{path.name}: expanded size {expanded} exceeds the 64 GiB safety cap"
            )
        if total_chunks == 0:
            raise VerificationError(f"{path.name}: sparse image declares no chunks")
        # Extra header bytes are defined by the format; skip them after hashing.
        _read_and_hash(stream, digest, file_hdr_sz - FILE_HEADER_BYTES, path, "header")
        seen_blocks = 0
        for index in range(total_chunks):
            chunk = _read_and_hash(stream, digest, chunk_hdr_sz, path, f"chunk {index} header")
            chunk_type, _reserved, chunk_sz, total_sz = _CHUNK_STRUCT.unpack(
                chunk[:CHUNK_HEADER_BYTES]
            )
            if chunk_type != CHUNK_CRC32 and chunk_sz == 0:
                raise VerificationError(f"{path.name}: sparse chunk {index} has zero blocks")
            if seen_blocks + chunk_sz > total_blocks:
                raise VerificationError(
                    f"{path.name}: sparse chunk {index} overruns the declared block count"
                )
            if total_sz < chunk_hdr_sz:
                raise VerificationError(f"{path.name}: sparse chunk {index} has invalid size")
            payload_bytes = total_sz - chunk_hdr_sz
            if chunk_type == CHUNK_RAW:
                if payload_bytes != chunk_sz * block_size:
                    raise VerificationError(
                        f"{path.name}: RAW chunk {index} payload size does not match its blocks"
                    )
                data_chunks += 1
            elif chunk_type == CHUNK_FILL:
                if payload_bytes != 4:
                    raise VerificationError(f"{path.name}: FILL chunk {index} must be 4 bytes")
                fill_chunks += 1
            elif chunk_type == CHUNK_DONT_CARE:
                if payload_bytes != 0:
                    raise VerificationError(
                        f"{path.name}: DONT_CARE chunk {index} must not carry data"
                    )
                dont_care_chunks += 1
            elif chunk_type == CHUNK_CRC32:
                # Android defines CRC32 as a zero-block trailer with 4 payload bytes.
                if chunk_sz != 0 or payload_bytes != 4:
                    raise VerificationError(f"{path.name}: CRC32 chunk {index} is malformed")
            else:
                raise VerificationError(
                    f"{path.name}: sparse chunk {index} has unknown type 0x{chunk_type:04X}"
                )
            _hash_exact(stream, digest, payload_bytes, path, f"chunk {index} body")
            seen_blocks += chunk_sz
        trailing = stream.read(1)
        if trailing:
            raise VerificationError(f"{path.name}: trailing bytes after the final sparse chunk")
        if seen_blocks != total_blocks:
            raise VerificationError(
                f"{path.name}: sparse chunks cover {seen_blocks} blocks, expected {total_blocks}"
            )
    return SparseImageInfo(
        path=path,
        file_size=file_size,
        sha256=digest.hexdigest(),
        block_size=block_size,
        total_blocks=total_blocks,
        total_chunks=total_chunks,
        expanded_size=expanded,
        data_chunks=data_chunks,
        fill_chunks=fill_chunks,
        dont_care_chunks=dont_care_chunks,
    )


def _read_and_hash(
    stream: Any,
    digest: Any,
    count: int,
    path: Path,
    label: str,
) -> bytes:
    """Read exactly ``count`` bytes, hash them, and fail closed on truncation."""
    if count == 0:
        return b""
    data = bytearray()
    remaining = count
    while remaining > 0:
        chunk = stream.read(min(remaining, 1024 * 1024))
        if not chunk:
            raise VerificationError(f"{path.name}: truncated sparse {label}")
        digest.update(chunk)
        data.extend(chunk)
        remaining -= len(chunk)
    return bytes(data)


def _hash_exact(
    stream: Any,
    digest: Any,
    count: int,
    path: Path,
    label: str,
) -> None:
    """Hash exactly ``count`` bytes without buffering the payload in memory."""
    remaining = count
    while remaining > 0:
        chunk = stream.read(min(remaining, 1024 * 1024))
        if not chunk:
            raise VerificationError(f"{path.name}: truncated sparse {label}")
        digest.update(chunk)
        remaining -= len(chunk)


def _plan_zero_image(
    expanded_size: int,
    *,
    block_size: int,
    chunk_blocks: int,
) -> tuple[int, int]:
    if isinstance(expanded_size, bool) or not isinstance(expanded_size, int):
        raise VerificationError("expanded sparse image size must be an integer")
    if block_size < 512 or block_size > 65536 or block_size & (block_size - 1):
        raise VerificationError(f"invalid sparse block size {block_size}")
    if chunk_blocks < 1:
        raise VerificationError("sparse chunk_blocks must be at least 1")
    if expanded_size <= 0 or expanded_size > MAX_EXPANDED_BYTES:
        raise VerificationError("expanded sparse image size is out of range")
    if expanded_size % block_size != 0:
        raise VerificationError(
            f"expanded size {expanded_size} is not a multiple of the {block_size}-byte block"
        )
    total_blocks = expanded_size // block_size
    chunks = (total_blocks + chunk_blocks - 1) // chunk_blocks
    return total_blocks, chunks
