"""Operator-gated control of a connected device through adb or fastboot.

Control actions change device state, so every action needs the exact operator
confirmation phrase ``I AUTHORIZE CAIRN DEVICE CONTROL``. The model cannot
supply that phrase or enable this layer by itself; the flow or CLI sets the
explicit authorization context. Every command is explicit argv, no shell, with a
scrubbed environment and a timeout.

USB cannot power on a phone that is fully off, and fastboot/Download mode have
no standard command to switch into Samsung Download mode. Those requests fail
closed with a clear blocker instead of pretending success.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from cairn.adapters.screenshot import parse_adb_devices, resolve_adb
from cairn.core.errors import CairnError
from cairn.tools.runner import ToolResult, ToolRunner

CONTROL_CONFIRMATION: Final = "I AUTHORIZE CAIRN DEVICE CONTROL"
ADB_ACTIONS: Final = ("reboot", "recovery", "bootloader", "download", "power-off", "boot")
FASTBOOT_ACTIONS: Final = ("reboot", "recovery", "bootloader")


class DeviceControlError(CairnError):
    code = "DEVICE_CONTROL_ERROR"


class DeviceControlBlocker(DeviceControlError):
    def __init__(self, code: str, detail: str, *, remedy: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.remedy = remedy

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "blocker": self.code,
            "detail": self.detail,
            "remedy": self.remedy,
            "read_only": False,
        }


def require_confirmation(confirmation: str | None) -> str:
    if confirmation != CONTROL_CONFIRMATION:
        raise DeviceControlBlocker(
            "CONFIRMATION_REQUIRED",
            "device control needs the exact operator confirmation phrase",
            remedy=f"Re-run with the exact phrase: {CONTROL_CONFIRMATION}",
        )
    return CONTROL_CONFIRMATION


@dataclass(frozen=True, slots=True)
class ControlResult:
    action: str
    transport: str
    ok: bool
    detail: str
    argv: tuple[str, ...]
    exit_code: int
    stdout: str
    stderr: str
    simulated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "action": self.action,
            "transport": self.transport,
            "detail": self.detail,
            "exit_code": self.exit_code,
            "stdout": self.stdout[:500],
            "stderr": self.stderr[:500],
            "simulated": self.simulated,
            "operator_confirmed": True,
            "read_only": False,
        }


class AdbDeviceController:
    """Explicit adb reboot/power controls on an authorized Android device."""

    def __init__(
        self,
        adb_prefix: Sequence[str],
        *,
        runner: ToolRunner | None = None,
        timeout_s: float = 20.0,
    ) -> None:
        if not adb_prefix:
            raise DeviceControlError("adb prefix must not be empty")
        self._prefix = tuple(adb_prefix)
        self._runner = runner if runner is not None else ToolRunner()
        self._timeout_s = timeout_s

    def _run(self, args: Sequence[str]) -> ToolResult:
        return self._runner.run((*self._prefix, *args), timeout_s=self._timeout_s)

    def devices(self) -> list[dict[str, str]]:
        result = self._run(("devices", "-l"))
        if not result.ok:
            raise DeviceControlBlocker(
                "ADB_UNAVAILABLE",
                f"adb devices failed: {result.stderr.strip()[:200]}",
                remedy="Check adb and the USB cable, then retry",
            )
        return [device.public() for device in parse_adb_devices(result.stdout)]

    def _select(self, serial: str | None) -> str:
        result = self._run(("devices", "-l"))
        if not result.ok:
            raise DeviceControlBlocker(
                "ADB_UNAVAILABLE",
                f"adb devices failed: {result.stderr.strip()[:200]}",
                remedy="Check adb and the USB cable, then retry",
            )
        devices = [d for d in parse_adb_devices(result.stdout) if d.state == "device"]
        if serial is not None:
            match = next((d for d in devices if d.serial == serial), None)
            if match is None:
                raise DeviceControlBlocker(
                    "DEVICE_NOT_READY",
                    "the requested device is not in authorized Android state",
                    remedy=(
                        "Confirm USB debugging on the phone or use fastboot for bootloader actions"
                    ),
                )
            return match.serial
        if len(devices) == 1:
            return devices[0].serial
        if not devices:
            raise DeviceControlBlocker(
                "NO_ADB_DEVICE",
                "no booted Android device with authorized USB debugging is connected",
                remedy=(
                    "Connect a booted device with USB debugging authorized. "
                    "Fastboot/Download mode actions need the fastboot transport; "
                    "a fully off phone cannot be powered on over USB"
                ),
            )
        raise DeviceControlBlocker(
            "AMBIGUOUS_DEVICE",
            f"{len(devices)} authorized devices are connected",
            remedy="Pass --serial to choose the target device",
        )

    def execute(self, action: str, *, serial: str | None = None) -> ControlResult:
        target = self._select(serial)
        args: tuple[str, ...]
        if action == "power-off":
            args = ("-s", target, "reboot", "-p")
        elif action == "reboot" or action == "boot":
            args = ("-s", target, "reboot")
        elif action in {"recovery", "bootloader", "download"}:
            args = ("-s", target, "reboot", action)
        else:
            raise DeviceControlBlocker(
                "UNSUPPORTED_ACTION",
                f"adb cannot perform action {action!r}",
                remedy=f"Use one of: {', '.join(ADB_ACTIONS)}",
            )
        result = self._run(args)
        if not result.ok:
            raise DeviceControlBlocker(
                "CONTROL_COMMAND_FAILED",
                f"adb action failed (exit {result.exit_code}): "
                f"{result.stderr.strip()[:200] or 'no stderr'}",
                remedy="Check the device screen and USB link; some firmware rejects this action",
            )
        return ControlResult(
            action=action,
            transport="adb",
            ok=True,
            detail=f"adb accepted {action}; the device may disconnect while it changes state",
            argv=result.argv,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
        )


class FastbootDeviceController:
    """Explicit fastboot reboot controls while the device is in bootloader."""

    def __init__(
        self,
        fastboot_prefix: Sequence[str],
        *,
        runner: ToolRunner | None = None,
        timeout_s: float = 20.0,
    ) -> None:
        if not fastboot_prefix:
            raise DeviceControlError("fastboot prefix must not be empty")
        self._prefix = tuple(fastboot_prefix)
        self._runner = runner if runner is not None else ToolRunner()
        self._timeout_s = timeout_s

    def _run(self, args: Sequence[str]) -> ToolResult:
        return self._runner.run((*self._prefix, *args), timeout_s=self._timeout_s)

    def devices(self) -> list[str]:
        result = self._run(("devices",))
        if not result.ok:
            raise DeviceControlBlocker(
                "FASTBOOT_UNAVAILABLE",
                f"fastboot devices failed: {result.stderr.strip()[:200]}",
                remedy="Check fastboot and the USB cable, then retry",
            )
        serials: list[str] = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if parts:
                serials.append(parts[0])
        return serials

    def _select(self, serial: str | None) -> str:
        serials = self.devices()
        if serial is not None:
            if serial in serials:
                return serial
            raise DeviceControlBlocker(
                "DEVICE_NOT_READY",
                "the requested device is not in fastboot mode",
                remedy="Check `fastboot devices` or use the adb transport",
            )
        if len(serials) == 1:
            return serials[0]
        if not serials:
            raise DeviceControlBlocker(
                "NO_FASTBOOT_DEVICE",
                "no device in fastboot mode is connected",
                remedy=(
                    "Boot the device into fastboot/bootloader first. A phone in Samsung "
                    "Download mode needs its physical key combination (for example hold "
                    "Volume Down + Power) to exit; USB has no standard reboot command there"
                ),
            )
        raise DeviceControlBlocker(
            "AMBIGUOUS_DEVICE",
            f"{len(serials)} fastboot devices are connected",
            remedy="Pass --serial to choose the target device",
        )

    def execute(self, action: str, *, serial: str | None = None) -> ControlResult:
        if action not in FASTBOOT_ACTIONS:
            remedy = (
                "Fastboot cannot enter Samsung Download mode; use adb reboot download "
                "from booted Android or the phone's Download-mode key combination"
            )
            if action == "power-off":
                remedy = "Fastboot has no standard power-off; use adb reboot -p from booted Android"
            raise DeviceControlBlocker(
                "UNSUPPORTED_FASTBOOT_ACTION",
                f"fastboot cannot perform action {action!r}",
                remedy=remedy,
            )
        target = self._select(serial)
        args = ("-s", target, "reboot") if action == "reboot" else ("-s", target, "reboot", action)
        result = self._run(args)
        if not result.ok:
            raise DeviceControlBlocker(
                "CONTROL_COMMAND_FAILED",
                f"fastboot action failed (exit {result.exit_code}): "
                f"{result.stderr.strip()[:200] or 'no stderr'}",
                remedy="Check the device screen and USB link; some bootloaders reject this action",
            )
        return ControlResult(
            action=action,
            transport="fastboot",
            ok=True,
            detail=f"fastboot accepted {action}",
            argv=result.argv,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
        )


def resolve_fastboot_binary(
    explicit: Path | None = None, *, env: dict[str, str] | None = None
) -> Path | None:
    source = os.environ if env is None else env
    if explicit is not None:
        return Path(explicit) if Path(explicit).is_file() else None
    configured = (source.get("CAIRN_FASTBOOT") or "").strip()
    if configured and Path(configured).is_file():
        return Path(configured)
    names = ("fastboot.exe", "fastboot") if os.name == "nt" else ("fastboot",)
    roots: list[Path] = []
    for variable in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        raw = (source.get(variable) or "").strip()
        if raw:
            roots.append(Path(raw) / "platform-tools")
    roots.extend(
        (
            Path.home() / "platform-tools",
            Path.home() / "Android" / "Sdk" / "platform-tools",
        )
    )
    local_app_data = (source.get("LOCALAPPDATA") or "").strip()
    if local_app_data:
        roots.append(Path(local_app_data) / "Android" / "Sdk" / "platform-tools")
    for root in roots:
        for name in names:
            candidate = root / name
            if candidate.is_file():
                return candidate
    for name in names:
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def run_control(
    action: str,
    *,
    transport: str = "auto",
    serial: str | None = None,
    confirmation: str | None = None,
    adb: Path | None = None,
    fastboot: Path | None = None,
    runner: ToolRunner | None = None,
) -> ControlResult:
    """Validate confirmation, pick a transport, and run one control action."""
    require_confirmation(confirmation)
    if action == "power-on":
        raise DeviceControlBlocker(
            "POWER_ON_NOT_POSSIBLE",
            "a fully off phone cannot be powered on through a USB cable with standard protocols",
            remedy=(
                "Press the phone's power button, or connect a device that supports "
                "a vendor wake command; Cairn does not pretend to power on an off phone"
            ),
        )
    if transport in {"auto", "adb"}:
        resolved_adb = resolve_adb(adb)
        if resolved_adb is not None:
            try:
                return AdbDeviceController((str(resolved_adb),), runner=runner).execute(
                    action, serial=serial
                )
            except DeviceControlBlocker as blocker:
                if transport == "adb" or blocker.code not in {"NO_ADB_DEVICE", "ADB_UNAVAILABLE"}:
                    raise
        elif transport == "adb":
            raise DeviceControlBlocker(
                "ADB_NOT_FOUND",
                "adb was not found",
                remedy="Pass --adb, set CAIRN_ADB, or install Android platform-tools",
            )
    if transport in {"auto", "fastboot"}:
        resolved_fastboot = fastboot if fastboot is not None else resolve_fastboot_binary()
        if resolved_fastboot is None:
            raise DeviceControlBlocker(
                "FASTBOOT_NOT_FOUND",
                "fastboot was not found",
                remedy="Pass --fastboot, set CAIRN_FASTBOOT, or install Android platform-tools",
            )
        return FastbootDeviceController((str(resolved_fastboot),), runner=runner).execute(
            action, serial=serial
        )
    raise DeviceControlBlocker(
        "UNKNOWN_TRANSPORT",
        f"unknown transport {transport!r}",
        remedy="Use auto, adb, or fastboot",
    )
