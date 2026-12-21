"""Parser for the PIT partition table as printed by ``heimdall print-pit``.

The PIT (Partition Information Table) is Samsung's partition layout. Heimdall
retrieves the binary PIT from Loke and prints a human-readable dump; that dump
is the oracle this parser is differential-tested against (repo rule 9): every
fixture records the generating command and device, and the parser must agree
with Heimdall's own flash-time partition resolution on every entry.

The parser consumes only the Heimdall *text* form. The binary PIT layout is
treated as untrusted device input (repo rule 8): field values are bounded and
an entry missing its partition name fails the whole parse rather than
defaulting.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cairn.core.errors import ProtocolError

_MAX_ENTRIES = 4096
_MAX_NAME_CHARS = 128
_INT_FIELDS: Final[tuple[str, ...]] = (
    "Identifier",
    "Partition Block Size/Offset",
    "Partition Block Count",
)


@dataclass(frozen=True, slots=True)
class PitEntry:
    """One PIT partition entry as reported by Heimdall."""

    index: int
    binary_type: str
    device_type: str
    identifier: int
    attributes: str
    update_attributes: str
    block_offset: int
    block_count: int
    partition_name: str
    flash_filename: str
    fota_filename: str

    @property
    def flash_size_bytes(self) -> int:
        return self.block_count * 512


@dataclass(frozen=True, slots=True)
class Pit:
    """A parsed PIT dump: the device's partition layout."""

    entries: tuple[PitEntry, ...]

    @property
    def entry_count(self) -> int:
        return len(self.entries)

    def by_partition(self) -> dict[str, PitEntry]:
        return {entry.partition_name: entry for entry in self.entries}

    def names(self) -> tuple[str, ...]:
        return tuple(entry.partition_name for entry in self.entries)

    def digest(self) -> str:
        """A canonical digest of the layout, stable across Heimdall print runs.

        Two dumps of the same device must produce the same digest; the executor
        refuses to flash a plan whose PIT digest differs from the device's.
        """
        payload = [
            [
                entry.partition_name,
                entry.flash_filename,
                entry.identifier,
                entry.block_offset,
                entry.block_count,
            ]
            for entry in self.entries
        ]
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def to_binary(self) -> bytes:
        """Serialize to Heimdall's PIT v1.0 binary format.

        ``heimdall flash --pit <file>`` accepts only this binary form. The
        header metadata fields (com_tar2, cpu_bl_id, luCount) are not printed
        by ``print-pit`` and are zero-filled; they carry no partition-mapping
        information. Round-trip equality is verified through
        ``heimdall print-pit --file`` in the tests.
        """
        import struct

        chunks = [struct.pack("<2I8s8sH2x", 0x12349876, len(self.entries), b"", b"", 0)]
        for entry in self.entries:
            binary_type = int(entry.binary_type.split(" ")[0])
            device_type = int(entry.device_type.split(" ")[0])
            attributes = int(entry.attributes.split(" ")[0])
            update_attributes = int(entry.update_attributes.split(" ")[0])
            chunks.append(
                struct.pack(
                    "<9I32s32s32s",
                    binary_type,
                    device_type,
                    entry.identifier,
                    attributes,
                    update_attributes,
                    entry.block_offset,
                    entry.block_count,
                    0,  # file offset (obsolete)
                    0,  # file size (obsolete)
                    entry.partition_name.encode("ascii"),
                    entry.flash_filename.encode("ascii"),
                    entry.fota_filename.encode("ascii"),
                )
            )
        return b"".join(chunks)


_HEADER_RE = re.compile(r"^--- Entry #(\d+) ---$")
_KV_RE = re.compile(r"^([A-Z][A-Za-z /0-9()]*?):\s*(.*)$")
_ENTRY_COUNT_RE = re.compile(r"^Entry Count:\s*(\d+)$")


def parse_pit_text(text: str, *, source: str = "heimdall print-pit") -> Pit:
    """Parse the human-readable output of ``heimdall print-pit``.

    Raises :class:`ProtocolError` on a malformed dump, a duplicate partition
    name, or an entry count that disagrees with the parsed entries.
    """
    declared_count: int | None = None
    entries: list[PitEntry] = []
    current: dict[str, str] = {}
    index: int | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        header = _HEADER_RE.match(line)
        if header is not None:
            if current:
                entries.append(_entry_from_fields(current, index, source))
            current = {}
            index = int(header.group(1))
            if index >= _MAX_ENTRIES:
                raise ProtocolError(
                    f"PIT dump declares implausible entry index {index}",
                    hint="treat the PIT dump as untrusted input",
                )
            continue
        count = _ENTRY_COUNT_RE.match(line)
        if count is not None:
            declared_count = int(count.group(1))
            continue
        kv = _KV_RE.match(line)
        if kv is not None and index is not None:
            current[kv.group(1)] = kv.group(2)

    if current or index is not None:
        entries.append(_entry_from_fields(current, index, source))

    if not entries:
        raise ProtocolError(
            "PIT dump contained no entries",
            hint="run heimdall print-pit and check the device is in Download Mode",
        )
    if declared_count is not None and declared_count != len(entries):
        raise ProtocolError(
            f"PIT entry count mismatch: header says {declared_count}, parsed {len(entries)}"
        )
    seen: set[str] = set()
    for entry in entries:
        if entry.partition_name in seen:
            raise ProtocolError(f"PIT dump has a duplicate partition name {entry.partition_name!r}")
        seen.add(entry.partition_name)
    return Pit(entries=tuple(entries))


def parse_pit_file(path: Path) -> Pit:
    """Parse a saved ``heimdall print-pit`` dump."""
    return parse_pit_text(path.read_text(encoding="utf-8", errors="strict"))


def _entry_from_fields(fields: dict[str, str], index: int | None, source: str) -> PitEntry:
    if index is None:
        raise ProtocolError(f"{source}: entry fields appeared before an entry header")
    name = fields.get("Partition Name", "")
    if not name or len(name) > _MAX_NAME_CHARS:
        raise ProtocolError(f"{source}: entry #{index} has an invalid partition name {name!r}")
    ints: dict[str, int] = {}
    for field in _INT_FIELDS:
        raw = fields.get(field, "")
        try:
            ints[field] = int(raw)
        except ValueError as exc:
            raise ProtocolError(
                f"{source}: entry #{index} ({name}) has invalid {field}: {raw!r}"
            ) from exc
    binary_type = fields.get("Binary Type", "")
    if not binary_type:
        raise ProtocolError(f"{source}: entry #{index} ({name}) has no Binary Type")
    return PitEntry(
        index=index,
        binary_type=binary_type,
        device_type=fields.get("Device Type", ""),
        identifier=ints["Identifier"],
        attributes=fields.get("Attributes", ""),
        update_attributes=fields.get("Update Attributes", ""),
        block_offset=ints["Partition Block Size/Offset"],
        block_count=ints["Partition Block Count"],
        partition_name=name,
        flash_filename=fields.get("Flash Filename", ""),
        fota_filename=fields.get("FOTA Filename", ""),
    )
