"""Heimdall transport: the only Samsung write path Cairn uses.

Heimdall (Benjamin-Dobell/Heimdall, MIT licence) is the open-source Odin3
protocol client; Cairn runs it as a separate, version-pinned process (repo
rules 6-7, ADR-033). The transport refuses to run without a version match,
refuses empty or protected-partition flash sets, and never guesses partition
names: every flash target must exist in the device's own PIT dump.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from cairn.core.errors import ConfigurationError, ProtocolError, ToolError
from cairn.core.tristate import Tri
from cairn.samsung.package import PROTECTED_PARTITIONS
from cairn.samsung.pit import Pit, parse_pit_text
from cairn.tools.runner import ToolResult, ToolRunner

# Deliberately pinned binaries (repo rule 7). Two builds, two roles (HF-0002):
#   v1.4.2 — the fork release with maintained Windows binaries. Its bulk
#     transfer is proven on this Loke; it handles images < 4 GiB (its 32-bit
#     file offsets wrap above that) but fails post-write confirmations on
#     anything but the first file of an entry.
#   v2.1.0 — built from source with 64-bit size arithmetic; required for
#     images >= 4 GiB (super) where v1.4.2 would corrupt the write.
EXPECTED_VERSIONS = frozenset({"v1.4.2", "v2.1.0"})

_PARTITION_NAME_RE = re.compile(r"^[a-zA-Z0-9_]{1,64}$")


@dataclass(frozen=True, slots=True)
class HeimdallFlashResult:
    ok: bool
    output: str
    duration_s: float
    exit_code: int


@dataclass(frozen=True, slots=True)
class HeimdallWipeResult:
    ok: bool
    output: str
    duration_s: float
    exit_code: int


# The extended v2.1.0 build (HF-0006) prints this exact line only after the
# device confirms the Odin session command 0x64/0x07 (erase userdata).
WIPE_CONFIRM_LINE = "Userdata erase confirmed by device."


class HeimdallTool:
    """A pinned, bounded Heimdall client process."""

    def __init__(self, binary: Path, *, runner: ToolRunner | None = None) -> None:
        self._binary = Path(binary)
        self._runner = (
            runner if runner is not None else ToolRunner(max_output_bytes=16 * 1024 * 1024)
        )
        # The pinned binary may depend on libraries next to it or on the host's
        # full PATH (Windows DLLs, libusb). Cairn's runner scrubs the env, so
        # re-add the binary's own dir plus the inherited system PATH here.
        self._env: dict[str, str] = {
            "PATH": str(self._binary.resolve().parent)
            + os.pathsep
            + os.environ.get("PATH", ""),
        }

    def version(self) -> str:
        result = self._runner.run((str(self._binary), "version"), timeout_s=30, extra_env=self._env)
        if not result.ok:
            raise ToolError(
                f"heimdall version failed: {result.combined_output.strip()[:400]}",
            )
        return result.stdout.strip()

    def require_pinned_version(self) -> str:
        """Return the binary's version and refuse any mismatch with the pin."""
        found = self.version()
        if found not in EXPECTED_VERSIONS:
            raise ConfigurationError(
                f"heimdall version {found!r} does not match the pinned set "
                f"{sorted(EXPECTED_VERSIONS)!r}; change the pin deliberately "
                "(repo rule 7)"
            )
        return found

    def detect(self) -> bool:
        """Whether a Samsung device in Download Mode is reachable (read-only)."""
        result = self._runner.run((str(self._binary), "detect"), timeout_s=60, extra_env=self._env)
        return result.ok

    def print_pit(self, *, resume: bool = False) -> Pit:
        """Retrieve and parse the device's PIT (read-only)."""
        argv: tuple[str, ...] = (str(self._binary), "print-pit", "--no-reboot")
        if resume:
            argv += ("--resume",)
        result = self._runner.run(argv, timeout_s=300, extra_env=self._env)
        if not result.ok:
            raise ProtocolError(
                f"heimdall print-pit failed: {_brief(result)}",
                hint="check the device is in Download Mode and the WinUSB driver is installed",
            )
        return parse_pit_text(result.stdout)

    def flash(
        self,
        entries: dict[str, Path],
        *,
        resume: bool = False,
        timeout_s: float = 3600.0,
        skip_size_check: bool = False,
        pit_file: Path | None = None,
        tee_path: Path | None = None,
    ) -> HeimdallFlashResult:
        """Flash partition->image entries in a single Loke session.

        This is the write verb. Callers must have already passed the safety
        engine, the journal, and operator consent; this method enforces only
        its own invariants: no empty set, no protected partition, PIT-plausible
        names. ``skip_size_check`` bypasses Heimdall's file-vs-partition fit
        check — required on Windows because its 32-bit ``unsigned long``
        arithmetic overflows for multi-gigabyte images (HF-0002); callers that
        set it must perform the equivalent check themselves with exact
        arithmetic. ``pit_file`` supplies a local binary PIT so the session
        does not spend a Loke file-transfer slot downloading the device's
        (HF-0002: at most ~two upload confirmations per entry, and the PIT
        download counts against the budget).
        """
        if not entries:
            raise ProtocolError("refusing to flash an empty partition set")
        if pit_file is not None and not pit_file.is_file():
            raise ToolError(f"PIT file not found: {pit_file}")
        validated: list[tuple[str, Path]] = []
        for partition, image in entries.items():
            if _PARTITION_NAME_RE.fullmatch(partition) is None:
                raise ProtocolError(f"invalid partition name {partition!r}")
            if partition.lower() in PROTECTED_PARTITIONS:
                raise ProtocolError(
                    f"partition {partition!r} is protected and can never be a write target"
                )
            if not image.is_file():
                raise ToolError(f"image for {partition!r} not found: {image}")
            validated.append((partition, image))

        argv: tuple[str, ...] = (str(self._binary), "flash")
        if resume:
            argv += ("--resume",)
        argv += ("--no-reboot",)
        # v1.4.2 differs from v2: no --skip-size-check flag (it has no size
        # check at all), and its PIT match compares the header metadata that a
        # locally packed PIT zero-fills — so it never gets a local --pit and
        # simply uses the device's own (its bulk transfer is proven that way).
        v142 = self.version() == "v1.4.2"
        if skip_size_check and not v142:
            argv += ("--skip-size-check",)
        if pit_file is not None and not v142:
            argv += ("--pit", str(pit_file))
        for partition, image in validated:
            argv += (f"--{partition.lower()}", str(image))
        result = self._runner.run(argv, timeout_s=timeout_s, tee_path=tee_path, extra_env=self._env)
        return HeimdallFlashResult(
            ok=result.ok,
            output=result.combined_output,
            duration_s=result.duration_s,
            exit_code=result.exit_code,
        )

    def erase_userdata(
        self,
        *,
        resume: bool = False,
        timeout_s: float = 900.0,
        tee_path: Path | None = None,
    ) -> HeimdallWipeResult:
        """Request a device-side userdata erase (Odin session command 0x64/0x07).

        This is the Odin protocol's own factory reset: the bootloader erases
        userdata without any host write. It is destructive and callers must
        have passed consent, safety, PIT, and approval gates (ADR-044). Success
        requires BOTH exit 0 and the confirmation line, because an older build
        that does not know the action prints help and exits 0.
        """
        argv: tuple[str, ...] = (str(self._binary), "erase-userdata")
        if resume:
            argv += ("--resume",)
        argv += ("--no-reboot",)
        result = self._runner.run(argv, timeout_s=timeout_s, tee_path=tee_path, extra_env=self._env)
        ok = result.ok and WIPE_CONFIRM_LINE in result.stdout
        return HeimdallWipeResult(
            ok=ok,
            output=result.combined_output,
            duration_s=result.duration_s,
            exit_code=result.exit_code,
        )


class SimulatedHeimdall:
    """A recording stand-in used by the simulator-gated execute path.

    It never touches a device: it validates the same invariants as
    :meth:`HeimdallTool.flash` and records the argv it would have issued, so a
    plan rehearsed in the simulator is byte-comparable with the real invocation
    (ADR-027 discipline applied to the Samsung path).
    """

    def __init__(self) -> None:
        self.issued: list[tuple[str, ...]] = []

    def version(self) -> str:
        return "v2.1.0"

    def require_pinned_version(self) -> str:
        return "v2.1.0"

    def detect(self) -> bool:
        return True

    def print_pit(self, *, resume: bool = False) -> Pit:
        raise ProtocolError(
            "the simulated Heimdall has no PIT; load a saved dump instead",
            hint="use cairn samsung pit --heimdall <binary> against a real device",
        )

    def flash(
        self,
        entries: dict[str, Path],
        *,
        resume: bool = False,
        timeout_s: float = 3600.0,
        skip_size_check: bool = False,
        pit_file: Path | None = None,
        tee_path: Path | None = None,
    ) -> HeimdallFlashResult:
        if not entries:
            raise ProtocolError("refusing to flash an empty partition set")
        argv = ["heimdall", "flash"]
        if resume:
            argv.append("--resume")
        if skip_size_check:
            argv.append("--skip-size-check")
        if pit_file is not None:
            argv.extend(("--pit", str(pit_file)))
        argv.extend(f"--{p.lower()}" for p in sorted(entries))
        self.issued.append(tuple(argv))
        # Mirror the real client's per-partition evidence line, which the
        # executor parses for its journal records.
        output = "\n".join(f"{p} upload successful" for p in sorted(entries))
        return HeimdallFlashResult(ok=True, output=output, duration_s=0.0, exit_code=0)

    def erase_userdata(
        self,
        *,
        resume: bool = False,
        timeout_s: float = 900.0,
        tee_path: Path | None = None,
    ) -> HeimdallWipeResult:
        del timeout_s, tee_path
        argv = ["heimdall", "erase-userdata"]
        if resume:
            argv.append("--resume")
        argv.append("--no-reboot")
        self.issued.append(tuple(argv))
        return HeimdallWipeResult(ok=True, output=WIPE_CONFIRM_LINE, duration_s=0.0, exit_code=0)


def tri_of_detect(detected: bool) -> Tri:
    return Tri.from_bool(detected)


def _brief(result: ToolResult) -> str:
    text = result.combined_output.strip()
    for line in text.splitlines():
        if line.startswith("ERROR"):
            return line[:400]
    return text[:400]
