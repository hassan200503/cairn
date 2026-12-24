"""Heimdall transfer-budget analysis for Samsung Download-Mode plans.

Heimdall (the pinned Odin-protocol client) moves a file in 1 MiB parts grouped
into 30 MiB sequences. Observation HF-0003 on the Galaxy A06's Loke bootloader
measured a bounded budget per Download-Mode entry: one cleanly confirmed file
transfer and about three sequences (~90 MiB) per flash session; a fourth
sequence's begin is confirmed but its data is NAKed forever. That cap is the
device's, not a tuning knob, so a partition image above it can never pass
through Heimdall no matter how many times a client retries.

This module makes that finding executable. It classifies every plan entry into
one of three routes and computes the next Download-Mode session, so the
executor refuses impossible writes before a single USB packet is sent and the
operator does not have to rediscover the cadence by trial and error:

``heimdall``
    The image fits the measured session budget and goes through Heimdall.
``recovery-wipe``
    ``userdata`` is dynamically sized (16 GiB, ~573 sequences). HF-0003
    completed it with the standard recovery factory reset, which reformats the
    partition without any host write.
``vendor-tool``
    Any other image above the budget (``super``: 9.65 GiB, ~322 sequences) is
    routed per HF-0003 to the vendor's emergency-recovery tool; retrying it
    through Heimdall only burns a Download-Mode entry.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Protocol

MIB: Final = 1024 * 1024

# Pinned Heimdall v2.1.0 transfer parameters (Odin-like): 30 parts of 1 MiB.
PACKET_SIZE_BYTES: Final = 1 * MIB
SEQUENCE_PARTS: Final = 30
SEQUENCE_BYTES: Final = PACKET_SIZE_BYTES * SEQUENCE_PARTS

# HF-0003: at most ~3 sequences (~90 MiB) per flash session; sequence 4 is
# accepted at begin and then its part 1 is USB-NAKed forever.
MAX_SEQUENCES_PER_SESSION: Final = 3
# HF-0003: at most one cleanly confirmed file transfer per Download-Mode entry.
MAX_FILES_PER_SESSION: Final = 1

_ROUTE_HEIMDALL: Final = "heimdall"
_ROUTE_RECOVERY_WIPE: Final = "recovery-wipe"
_ROUTE_VENDOR_TOOL: Final = "vendor-tool"


@dataclass(frozen=True, slots=True)
class TransferBudget:
    """The measured per-session transfer budget of a device class (HF-0003)."""

    packet_size: int = PACKET_SIZE_BYTES
    sequence_parts: int = SEQUENCE_PARTS
    max_sequences_per_session: int = MAX_SEQUENCES_PER_SESSION
    max_files_per_session: int = MAX_FILES_PER_SESSION

    @property
    def sequence_bytes(self) -> int:
        return self.packet_size * self.sequence_parts

    @property
    def session_bytes(self) -> int:
        return self.sequence_bytes * self.max_sequences_per_session

    def sequences_for(self, size: int) -> int:
        """Sequences needed to send ``size`` bytes (at least one for any bytes)."""
        if size < 0:
            raise ValueError("size must not be negative")
        if size == 0:
            return 1
        return math.ceil(size / self.sequence_bytes)

    def fits_session(self, size: int) -> bool:
        return self.sequences_for(size) <= self.max_sequences_per_session


DEFAULT_BUDGET: Final = TransferBudget()


@dataclass(frozen=True, slots=True)
class EntryBudget:
    """Route decision for one plan entry."""

    partition: str
    size: int
    sequences: int
    route: str
    reason: str
    citations: tuple[str, ...]

    @property
    def fits_heimdall(self) -> bool:
        return self.route == _ROUTE_HEIMDALL

    def to_dict(self) -> dict[str, object]:
        return {
            "partition": self.partition,
            "size": self.size,
            "sequences": self.sequences,
            "route": self.route,
            "reason": self.reason,
            "citations": list(self.citations),
        }


@dataclass(frozen=True, slots=True)
class TransferAnalysis:
    """The route decision for every entry of a plan, in plan order."""

    entries: tuple[EntryBudget, ...]

    @property
    def flashable(self) -> tuple[EntryBudget, ...]:
        return tuple(e for e in self.entries if e.fits_heimdall)

    @property
    def unflashable(self) -> tuple[EntryBudget, ...]:
        return tuple(e for e in self.entries if not e.fits_heimdall)

    @property
    def total_sequences(self) -> int:
        return sum(e.sequences for e in self.entries)

    def to_dict(self) -> dict[str, object]:
        return {
            "entries": [e.to_dict() for e in self.entries],
            "flashable": [e.partition for e in self.flashable],
            "unflashable": [e.to_dict() for e in self.unflashable],
            "total_sequences": self.total_sequences,
        }


@dataclass(frozen=True, slots=True)
class SessionAdvice:
    """What the next Download-Mode entry can flash (HF-0003 cadence)."""

    flash_now: tuple[str, ...]
    deferred_flashable: tuple[str, ...]
    unflashable: tuple[EntryBudget, ...]
    already_flashed: tuple[str, ...]

    @property
    def next_already_flashed(self) -> tuple[str, ...]:
        """The ``--already-flashed`` value after the advised session runs."""
        return tuple(sorted(set(self.already_flashed) | set(self.flash_now)))

    def to_dict(self) -> dict[str, object]:
        return {
            "flash_now": list(self.flash_now),
            "deferred_flashable": list(self.deferred_flashable),
            "unflashable": [e.to_dict() for e in self.unflashable],
            "already_flashed": list(self.already_flashed),
            "next_already_flashed": list(self.next_already_flashed),
        }


def _classify(partition: str, size: int, budget: TransferBudget) -> EntryBudget:
    sequences = budget.sequences_for(size)
    if sequences <= budget.max_sequences_per_session:
        return EntryBudget(
            partition=partition,
            size=size,
            sequences=sequences,
            route=_ROUTE_HEIMDALL,
            reason=(
                f"{sequences} sequence(s) of "
                f"{budget.sequence_bytes // MIB} MiB fit one download session"
            ),
            citations=("HF-0003",),
        )
    if partition.lower() == "userdata":
        return EntryBudget(
            partition=partition,
            size=size,
            sequences=sequences,
            route=_ROUTE_RECOVERY_WIPE,
            reason=(
                "userdata exceeds the session budget; HF-0003 completed it with the "
                "standard recovery factory reset, which reformats the partition "
                "without a host write"
            ),
            citations=("HF-0003",),
        )
    return EntryBudget(
        partition=partition,
        size=size,
        sequences=sequences,
        route=_ROUTE_VENDOR_TOOL,
        reason=(
            f"{sequences} sequence(s) exceed the measured "
            f"{budget.max_sequences_per_session}-sequence "
            f"(~{budget.session_bytes // MIB} MiB) session budget; HF-0003 routes this "
            "partition to the vendor emergency-recovery tool, not Heimdall retries"
        ),
        citations=("HF-0003",),
    )


class SizedEntry(Protocol):
    """The two plan-entry attributes the budget classifier needs."""

    @property
    def partition(self) -> str: ...

    @property
    def size(self) -> int: ...


def analyze_entries(
    entries: Iterable[SizedEntry],
    budget: TransferBudget = DEFAULT_BUDGET,
) -> TransferAnalysis:
    """Classify every entry that exposes ``partition`` and ``size``.

    Accepts :class:`cairn.samsung.plan.FlashEntry` objects (or any object with
    the same two attributes) and keeps the input order.
    """
    results: list[EntryBudget] = []
    for entry in entries:
        results.append(_classify(entry.partition, entry.size, budget))
    return TransferAnalysis(entries=tuple(results))


def next_session(
    analysis: TransferAnalysis,
    already_flashed: Iterable[str] = (),
    budget: TransferBudget = DEFAULT_BUDGET,
) -> SessionAdvice:
    """Compute the next Download-Mode session under the HF-0003 cadence.

    At most ``budget.max_files_per_session`` (one) flashable pending partition
    runs per session, and the session only starts with partitions whose images
    fit the sequence budget; everything else is reported so the operator can
    act on it instead of retrying a doomed write.
    """
    already = set(already_flashed)
    pending = [e for e in analysis.entries if e.partition not in already]
    flashable = [e for e in pending if e.fits_heimdall]
    unflashable = tuple(e for e in pending if not e.fits_heimdall)
    flash_now = tuple(e.partition for e in flashable[: budget.max_files_per_session])
    deferred = tuple(e.partition for e in flashable[budget.max_files_per_session :])
    return SessionAdvice(
        flash_now=flash_now,
        deferred_flashable=deferred,
        unflashable=unflashable,
        already_flashed=tuple(sorted(already)),
    )


def over_budget(
    entries: Iterable[SizedEntry], budget: TransferBudget = DEFAULT_BUDGET
) -> tuple[EntryBudget, ...]:
    """Return the entries that cannot pass Heimdall on this device class."""
    return analyze_entries(entries, budget).unflashable
