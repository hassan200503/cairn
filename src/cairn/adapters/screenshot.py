"""Read-only screen capture for a connected Android device.

A screen image is captured from a booted Android device that has USB debugging
authorized (``adb exec-out screencap -p``). Capture is read-only: it never sends
input, unlocks a lock screen, or bypasses USB-debugging authorization. When the
device is in fastboot or Samsung Download mode there is no standard Android
framebuffer API, so the tool reports that blocker with remedies instead of
inventing an image.

Additional capture paths plug into the same backend chain:

- ``external-inbox``: frames produced by any legitimate external method (HDMI
  capture card, camera script, operator copy) and dropped as PNG files into a
  configured inbox directory.
- ``simulated``: a supplied PNG used only in explicit simulator calls.

The backend registry is a plain protocol, so another transport can be added
without changing the tool, service, or CLI contract.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Protocol

from cairn.core.errors import CairnError
from cairn.tools.runner import BinaryToolResult, ToolResult, ToolRunner

PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"
MAX_IMAGE_BYTES: Final = 25 * 1024 * 1024
MAX_DIMENSION: Final = 20000
DEFAULT_TIMEOUT_S: Final = 20.0
_CAPTURE_ADB_STATES: Final = frozenset({"device", "recovery"})
_SAFE_SERIAL_RE: Final = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_KEEP_CHUNKS: Final = frozenset(
    {
        b"IHDR",
        b"PLTE",
        b"IDAT",
        b"IEND",
        b"tRNS",
        b"gAMA",
        b"cHRM",
        b"sRGB",
        b"iCCP",
        b"cICP",
        b"mDCv",
        b"cLLi",
        b"bKGD",
        b"sBIT",
        b"pHYs",
    }
)


class ScreenshotError(CairnError):
    code = "SCREENSHOT_ERROR"


class ScreenshotBlocker(ScreenshotError):
    """A capture path failed with an operator-actionable blocker."""

    def __init__(self, code: str, detail: str, *, remedy: str, backend: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.remedy = remedy
        self.backend = backend

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "blocker": self.code,
            "detail": self.detail,
            "remedy": self.remedy,
        }


class ScreenshotBlockers(ScreenshotError):
    """All capture backends failed; carries every actionable blocker."""

    def __init__(
        self,
        blockers: Sequence[ScreenshotBlocker],
        *,
        backends: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__("no capture backend produced a screen image")
        self.blockers = tuple(blockers)
        self.backends = dict(backends) if backends is not None else {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "error": "no capture backend produced a screen image",
            "blockers": [blocker.to_dict() for blocker in self.blockers],
            "advisory_only": True,
            "read_only": True,
        }
        if self.backends:
            payload["capture_backends"] = self.backends
        return payload


@dataclass(frozen=True, slots=True)
class AdbDevice:
    serial: str
    state: str
    product: str | None = None
    model: str | None = None
    device: str | None = None

    def public(self) -> dict[str, Any]:
        return {
            "serial_sha256": hash_serial(self.serial),
            "state": self.state,
            "product": self.product,
            "model": self.model,
            "device": self.device,
        }


@dataclass(frozen=True, slots=True)
class ScreenshotResult:
    backend: str
    simulated: bool
    image: bytes = field(repr=False)
    width: int
    height: int
    sha256: str
    chunks_removed: int
    captured_at: str
    serial_sha256: str | None
    device: dict[str, Any]
    tool: dict[str, Any]

    def to_dict(self, *, image_path: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": True,
            "backend": self.backend,
            "simulated": self.simulated,
            "read_only": True,
            "format": "png",
            "width": self.width,
            "height": self.height,
            "bytes": len(self.image),
            "sha256": self.sha256,
            "metadata_chunks_removed": self.chunks_removed,
            "captured_at": self.captured_at,
            "serial_sha256": self.serial_sha256,
            "device": dict(self.device),
            "tool": dict(self.tool),
        }
        if image_path is not None:
            payload["image_path"] = image_path
        if self.simulated:
            payload["note"] = "SIMULATED image; not a real device capture"
        return payload


def hash_serial(serial: str) -> str:
    return hashlib.sha256(serial.encode("utf-8")).hexdigest()[:16]


def resolve_adb(
    explicit: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
) -> Path | None:
    """Find adb from an explicit path, environment, PATH, or common SDK dirs."""
    source = os.environ if env is None else env
    if explicit is not None:
        path = Path(explicit)
        if path.is_file():
            return path
        raise ScreenshotBlocker(
            "ADB_NOT_FOUND",
            "the supplied adb path does not exist",
            remedy="Pass --adb with the full path to adb, or set CAIRN_ADB",
            backend="adb",
        )
    configured = (source.get("CAIRN_ADB") or "").strip()
    if configured:
        path = Path(configured)
        if path.is_file():
            return path
    names = ("adb.exe", "adb") if os.name == "nt" else ("adb",)
    roots: list[Path] = []
    for variable in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        raw = (source.get(variable) or "").strip()
        if raw:
            roots.append(Path(raw) / "platform-tools")
    home_dir = Path.home() if home is None else home
    roots.extend(
        (
            home_dir / "platform-tools",
            home_dir / "Android" / "Sdk" / "platform-tools",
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


def resolve_ffmpeg(
    explicit: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path | None:
    """Find ffmpeg for UVC/HDMI camera frame capture."""
    source = os.environ if env is None else env
    if explicit is not None:
        path = Path(explicit)
        if path.is_file():
            return path
        raise ScreenshotBlocker(
            "FFMPEG_NOT_FOUND",
            "the supplied ffmpeg path does not exist",
            remedy="Pass --ffmpeg with the full path to ffmpeg, or set CAIRN_FFMPEG",
            backend="camera",
        )
    configured = (source.get("CAIRN_FFMPEG") or "").strip()
    if configured and Path(configured).is_file():
        return Path(configured)
    names = ("ffmpeg.exe", "ffmpeg") if os.name == "nt" else ("ffmpeg",)
    for name in names:
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def parse_adb_devices(output: str) -> list[AdbDevice]:
    devices: list[AdbDevice] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("*", "List of devices", "adb server")):
            continue
        tokens = line.split()
        if len(tokens) < 2:
            continue
        fields: dict[str, str] = {}
        for token in tokens[2:]:
            if ":" in token:
                key, value = token.split(":", 1)
                fields[key] = value
        devices.append(
            AdbDevice(
                serial=tokens[0],
                state=tokens[1],
                product=fields.get("product"),
                model=fields.get("model"),
                device=fields.get("device"),
            )
        )
    return devices


def parse_png_dimensions(data: bytes) -> tuple[int, int]:
    if len(data) < 33 or data[:8] != PNG_SIGNATURE:
        raise ScreenshotError("captured data is not a PNG image")
    length = struct.unpack(">I", data[8:12])[0]
    chunk_type = data[12:16]
    if chunk_type != b"IHDR" or length != 13:
        raise ScreenshotError("PNG image has no valid IHDR header")
    width, height = struct.unpack(">II", data[16:24])
    if not (0 < width <= MAX_DIMENSION and 0 < height <= MAX_DIMENSION):
        raise ScreenshotError(f"PNG dimensions are out of bounds: {width}x{height}")
    return width, height


def strip_png_metadata(data: bytes) -> tuple[bytes, int]:
    """Remove text/time/EXIF chunks while preserving the image pixels."""
    parse_png_dimensions(data)
    offset = 8
    rebuilt = bytearray(PNG_SIGNATURE)
    removed = 0
    saw_iend = False
    while offset + 12 <= len(data):
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        end = offset + 12 + length
        if end > len(data):
            raise ScreenshotError("PNG chunk is truncated")
        chunk_type = data[offset + 4 : offset + 8]
        if chunk_type in _KEEP_CHUNKS:
            rebuilt.extend(data[offset:end])
            if chunk_type == b"IEND":
                saw_iend = True
                break
        else:
            removed += 1
        offset = end
    if not saw_iend:
        raise ScreenshotError("PNG image has no IEND chunk")
    return bytes(rebuilt), removed


def _validate_serial(serial: str | None) -> str | None:
    if serial is None:
        return None
    text = serial.strip()
    if not text or not _SAFE_SERIAL_RE.match(text):
        raise ScreenshotError("device serial contains unsupported characters")
    return text


class ScreenCaptureBackend(Protocol):
    name: str

    def capture(self, serial: str | None = None) -> ScreenshotResult: ...

    def describe(self) -> dict[str, Any]: ...


class AdbScreenshotTransport:
    """Real read-only capture through an authorized adb connection."""

    name = "adb"

    def __init__(
        self,
        adb_prefix: Sequence[str],
        *,
        runner: ToolRunner | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_bytes: int = MAX_IMAGE_BYTES,
    ) -> None:
        if not adb_prefix:
            raise ScreenshotError("adb argv prefix must not be empty")
        self._prefix = tuple(adb_prefix)
        self._runner = runner if runner is not None else ToolRunner(max_output_bytes=max_bytes)
        self._timeout_s = timeout_s
        self._max_bytes = max_bytes

    def describe(self) -> dict[str, Any]:
        return {"backend": self.name, "kind": "real", "read_only": True, "prefix": self._prefix[0]}

    def _run(self, args: Sequence[str], *, timeout_s: float | None = None) -> ToolResult:
        return self._runner.run(
            (*self._prefix, *args),
            timeout_s=self._timeout_s if timeout_s is None else timeout_s,
        )

    def devices(self) -> tuple[bool, list[AdbDevice], str]:
        result = self._run(("devices", "-l"))
        if not result.ok:
            return False, [], result.stderr.strip() or "adb devices failed"
        return True, parse_adb_devices(result.stdout), ""

    def adb_version(self) -> str:
        try:
            result = self._run(("version",), timeout_s=5.0)
        except CairnError:
            return "unknown"
        if not result.ok:
            return "unknown"
        for line in result.stdout.splitlines():
            if line.strip():
                return line.strip()[:80]
        return "unknown"

    def _device_identity(self, serial: str) -> dict[str, Any]:
        identity: dict[str, Any] = {
            "model": None,
            "android_release": None,
            "sdk": None,
            "wakefulness": None,
        }
        for prop, key in (
            ("ro.product.model", "model"),
            ("ro.build.version.release", "android_release"),
            ("ro.build.version.sdk", "sdk"),
        ):
            try:
                result = self._run(("-s", serial, "shell", "getprop", prop), timeout_s=5.0)
            except CairnError:
                continue
            if result.ok and result.stdout.strip():
                identity[key] = result.stdout.strip()[:80]
        power_result: ToolResult | None
        try:
            power_result = self._run(("-s", serial, "shell", "dumpsys", "power"), timeout_s=5.0)
        except CairnError:
            power_result = None
        if power_result is not None and power_result.ok:
            for line in power_result.stdout.splitlines():
                text = line.strip()
                if "mWakefulness=" in text:
                    identity["wakefulness"] = text.split("mWakefulness=", 1)[1].strip()[:32]
                    break
                if "Display Power: state=" in text:
                    identity["wakefulness"] = "Awake" if "state=ON" in text else "Asleep"
                    break
        return identity

    def capture(self, serial: str | None = None) -> ScreenshotResult:
        wanted = _validate_serial(serial)
        ok, devices, error = self.devices()
        if not ok:
            raise ScreenshotBlocker(
                "ADB_UNAVAILABLE",
                f"adb devices failed: {error[:200]}",
                remedy="Check the adb installation and USB cable, then retry",
                backend=self.name,
            )
        if wanted is None:
            ready = [device for device in devices if device.state in _CAPTURE_ADB_STATES]
            if not ready and any(device.state == "offline" for device in devices):
                self._reconnect_offline()
                ok, devices, _error = self.devices()
                if ok:
                    ready = [device for device in devices if device.state in _CAPTURE_ADB_STATES]
            if len(ready) > 1:
                raise ScreenshotBlocker(
                    "AMBIGUOUS_DEVICE",
                    f"{len(ready)} authorized devices are connected",
                    remedy="Pass the target device serial to select one device",
                    backend=self.name,
                )
            if not ready:
                raise self._no_device_blocker(devices)
            wanted = ready[0].serial
        target = next((device for device in devices if device.serial == wanted), None)
        if target is None:
            if any(device.state == "offline" for device in devices):
                self._reconnect_offline()
                ok, devices, error = self.devices()
                target = next((device for device in devices if device.serial == wanted), None)
            if target is None:
                raise ScreenshotBlocker(
                    "DEVICE_NOT_FOUND",
                    "the requested device is not listed by adb",
                    remedy=(
                        "Reconnect the device; if it is in fastboot or Download mode, "
                        "boot Android with USB debugging enabled or use the external-inbox backend"
                    ),
                    backend=self.name,
                )
        if target.state == "offline":
            self._reconnect_offline()
            ok, devices, _ = self.devices()
            target = next((device for device in devices if device.serial == wanted), None)
        if target is None:
            raise ScreenshotBlocker(
                "DEVICE_OFFLINE",
                "the device is offline after an adb reconnect attempt",
                remedy="Open the phone screen and confirm the USB debugging prompt, then retry",
                backend=self.name,
            )
        if target.state == "unauthorized":
            raise ScreenshotBlocker(
                "ADB_UNAUTHORIZED",
                "USB debugging is not authorized on the device",
                remedy=(
                    "Unlock the phone and tap Allow on the USB debugging prompt. "
                    "If the lock is forgotten, use an external-inbox frame or a "
                    "recovery-authorized adb connection; lock bypass is not supported"
                ),
                backend=self.name,
            )
        if target.state not in _CAPTURE_ADB_STATES:
            raise ScreenshotBlocker(
                "DEVICE_NOT_IN_ANDROID",
                f"adb reports state {target.state!r}, not a capture-capable Android state",
                remedy=(
                    "Screen capture needs a booted Android device or an authorized "
                    "recovery adb daemon. Fastboot, Samsung Download mode, and side-load "
                    "states have no screen API. Configure a UVC/HDMI camera, use the "
                    "external-inbox backend, or boot Android, then retry"
                ),
                backend=self.name,
            )

        result: BinaryToolResult = self._runner.run_bytes(
            (*self._prefix, "-s", wanted, "exec-out", "screencap", "-p"),
            timeout_s=self._timeout_s,
        )
        if not result.ok:
            stderr = result.stderr.strip().lower()
            if "unauthorized" in stderr:
                raise ScreenshotBlocker(
                    "ADB_UNAUTHORIZED",
                    "adb refused the capture because USB debugging is not authorized",
                    remedy=(
                        "Unlock the phone and tap Allow on the USB debugging prompt; "
                        "otherwise use an external-inbox frame"
                    ),
                    backend=self.name,
                )
            if result.timed_out:
                raise ScreenshotBlocker(
                    "CAPTURE_TIMEOUT",
                    "screencap did not finish before the timeout",
                    remedy="Check the device screen and USB link, then retry",
                    backend=self.name,
                )
            raise ScreenshotBlocker(
                "SCREENCAP_FAILED",
                f"screencap exited with code {result.exit_code}: "
                f"{result.stderr.strip()[:200] or 'no stderr'}",
                remedy="Confirm the booted device can run screencap; otherwise use external-inbox",
                backend=self.name,
            )
        if result.stdout_truncated:
            raise ScreenshotBlocker(
                "CAPTURE_TOO_LARGE",
                f"screen image exceeded the {self._max_bytes} byte limit",
                remedy="Use a smaller display resolution or the external-inbox backend",
                backend=self.name,
            )
        width, height = parse_png_dimensions(result.stdout_bytes)
        image, removed = strip_png_metadata(result.stdout_bytes)
        return ScreenshotResult(
            backend=self.name,
            simulated=False,
            image=image,
            width=width,
            height=height,
            sha256=hashlib.sha256(image).hexdigest(),
            chunks_removed=removed,
            captured_at=datetime.now(UTC).isoformat(),
            serial_sha256=hash_serial(wanted),
            device=self._device_identity(wanted)
            | {
                "adb_state": target.state,
                "product": target.product,
                "adb_device_model": target.model,
            },
            tool={"name": "adb", "path": self._prefix[0], "version": self.adb_version()},
        )

    def _reconnect_offline(self) -> None:
        try:
            self._runner.run((*self._prefix, "reconnect", "offline"), timeout_s=5.0)
            time.sleep(0.5)
        except CairnError:
            return

    def _no_device_blocker(self, devices: Sequence[AdbDevice]) -> ScreenshotBlocker:
        if devices:
            states = sorted({device.state for device in devices})
            if "unauthorized" in states:
                return ScreenshotBlocker(
                    "ADB_UNAUTHORIZED",
                    "the connected device has not authorized USB debugging",
                    remedy=(
                        "Unlock the phone and tap Allow on the USB debugging prompt; "
                        "if the lock is forgotten, use an external-inbox frame or a "
                        "recovery-authorized adb connection (lock bypass is not supported)"
                    ),
                    backend=self.name,
                )
            return ScreenshotBlocker(
                "DEVICE_NOT_READY",
                f"adb sees device state(s): {', '.join(states)}",
                remedy=(
                    "A screen image needs a booted Android device (or authorized recovery) "
                    "with USB debugging. Fastboot and Download mode have no screen API; "
                    "use a UVC/HDMI camera or the external-inbox backend"
                ),
                backend=self.name,
            )
        return ScreenshotBlocker(
            "NO_DEVICE",
            "adb lists no connected device",
            remedy=(
                "Connect the phone with USB debugging authorized, configure a UVC/HDMI "
                "camera, or drop an external PNG into the inbox directory. Fastboot and "
                "Samsung Download mode do not expose a screen capture API; lock bypass "
                "is not supported"
            ),
            backend=self.name,
        )


class ExternalInboxTransport:
    """Consume the newest PNG frame produced by an external capture method."""

    name = "external-inbox"

    def __init__(self, inbox_dir: Path, *, max_bytes: int = MAX_IMAGE_BYTES) -> None:
        self._inbox = Path(inbox_dir)
        self._max_bytes = max_bytes

    def describe(self) -> dict[str, Any]:
        return {"backend": self.name, "kind": "external", "inbox": str(self._inbox)}

    def capture(self, serial: str | None = None) -> ScreenshotResult:
        del serial
        if not self._inbox.is_dir():
            raise ScreenshotBlocker(
                "INBOX_MISSING",
                "the external capture inbox directory does not exist",
                remedy=(
                    f"Create {self._inbox} and place a PNG frame there from a camera "
                    "or capture card"
                ),
                backend=self.name,
            )
        candidates = sorted(
            (path for path in self._inbox.glob("*.png") if path.is_file()),
            key=lambda path: (path.stat().st_mtime, path.name),
            reverse=True,
        )
        if not candidates:
            raise ScreenshotBlocker(
                "INBOX_EMPTY",
                "no PNG frame is waiting in the external capture inbox",
                remedy=(
                    "Point a camera/HDMI capture workflow at the phone and write a PNG "
                    f"into {self._inbox}. This path works when USB debugging is off"
                ),
                backend=self.name,
            )
        latest = candidates[0]
        try:
            data = latest.read_bytes()
        except OSError as exc:
            raise ScreenshotBlocker(
                "INBOX_READ_FAILED",
                f"cannot read the newest inbox frame: {type(exc).__name__}",
                remedy="Check file permissions and rewrite the PNG frame",
                backend=self.name,
            ) from exc
        if len(data) > self._max_bytes:
            raise ScreenshotBlocker(
                "FRAME_TOO_LARGE",
                "the inbox frame exceeds the byte limit",
                remedy="Save a smaller PNG frame",
                backend=self.name,
            )
        width, height = parse_png_dimensions(data)
        image, removed = strip_png_metadata(data)
        return ScreenshotResult(
            backend=self.name,
            simulated=False,
            image=image,
            width=width,
            height=height,
            sha256=hashlib.sha256(image).hexdigest(),
            chunks_removed=removed,
            captured_at=datetime.now(UTC).isoformat(),
            serial_sha256=None,
            device={"source": "external-inbox", "frame_name_sha256": hash_serial(latest.name)},
            tool={"name": "external-inbox", "path": str(self._inbox), "version": "file"},
        )


class SimulatedScreenshotTransport:
    """Explicit simulator backend: reads a supplied PNG and labels it simulated."""

    name = "simulated"

    def __init__(self, png_path: Path) -> None:
        self._path = Path(png_path)

    def describe(self) -> dict[str, Any]:
        return {"backend": self.name, "kind": "simulated", "simulated": True}

    def capture(self, serial: str | None = None) -> ScreenshotResult:
        del serial
        try:
            data = self._path.read_bytes()
        except OSError as exc:
            raise ScreenshotBlocker(
                "SIMULATED_FRAME_MISSING",
                f"cannot read the simulated PNG: {type(exc).__name__}",
                remedy="Pass an existing PNG path with --simulate",
                backend=self.name,
            ) from exc
        width, height = parse_png_dimensions(data)
        image, removed = strip_png_metadata(data)
        return ScreenshotResult(
            backend=self.name,
            simulated=True,
            image=image,
            width=width,
            height=height,
            sha256=hashlib.sha256(image).hexdigest(),
            chunks_removed=removed,
            captured_at=datetime.now(UTC).isoformat(),
            serial_sha256=None,
            device={"source": "simulated-file"},
            tool={"name": "simulated", "path": str(self._path), "version": "file"},
        )


class FfmpegCameraTransport:
    """Capture one PNG frame from a UVC/HDMI camera through pinned ffmpeg.

    Works while the phone is in Download mode, fastboot, or on a lock screen
    because it views the physical screen through an external camera or capture
    card. It never touches the device protocol or its security state.
    """

    name = "uvc-camera"

    def __init__(
        self,
        ffmpeg_prefix: Sequence[str],
        device: str,
        *,
        camera_format: str | None = None,
        runner: ToolRunner | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_bytes: int = MAX_IMAGE_BYTES,
    ) -> None:
        if not ffmpeg_prefix or not device.strip():
            raise ScreenshotError("ffmpeg prefix and camera device must not be empty")
        self._prefix = tuple(ffmpeg_prefix)
        self._device = device.strip()
        self._format = camera_format
        self._runner = runner if runner is not None else ToolRunner(max_output_bytes=max_bytes)
        self._timeout_s = timeout_s

    def describe(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "kind": "external-camera",
            "works_when_locked": True,
            "works_in_download_mode": True,
            "device": self._device,
        }

    def _input_args(self) -> list[str]:
        if self._format:
            return ["-f", self._format, "-i", self._device]
        if os.name == "nt":
            return ["-f", "dshow", "-i", f"video={self._device}"]
        if sys.platform == "darwin":
            return ["-f", "avfoundation", "-i", self._device]
        return ["-f", "v4l2", "-i", self._device]

    def capture(self, serial: str | None = None) -> ScreenshotResult:
        del serial
        argv = (
            *self._prefix,
            "-hide_banner",
            "-loglevel",
            "error",
            "-nostdin",
            *self._input_args(),
            "-frames:v",
            "1",
            "-f",
            "image2pipe",
            "-vcodec",
            "png",
            "pipe:1",
        )
        try:
            result = self._runner.run_bytes(argv, timeout_s=self._timeout_s)
        except CairnError as exc:
            raise ScreenshotBlocker(
                "CAMERA_START_FAILED",
                f"could not start the camera capture tool: {exc}",
                remedy="Check the ffmpeg path and camera device name",
                backend=self.name,
            ) from exc
        if not result.ok:
            raise ScreenshotBlocker(
                "CAMERA_CAPTURE_FAILED",
                f"camera capture failed (exit {result.exit_code}): "
                f"{result.stderr.strip()[:200] or 'no stderr'}",
                remedy=(
                    "Check the camera is connected and not used by another app, "
                    "then pass the exact device name with --camera"
                ),
                backend=self.name,
            )
        if result.stdout_truncated:
            raise ScreenshotBlocker(
                "CAPTURE_TOO_LARGE",
                "camera frame exceeded the byte limit",
                remedy="Lower the camera resolution or use the external-inbox backend",
                backend=self.name,
            )
        width, height = parse_png_dimensions(result.stdout_bytes)
        image, removed = strip_png_metadata(result.stdout_bytes)
        version = "unknown"
        try:
            version_result = self._runner.run((*self._prefix, "-version"), timeout_s=5.0)
            if version_result.ok and version_result.stdout.strip():
                version = version_result.stdout.splitlines()[0].strip()[:80]
        except CairnError:
            pass
        return ScreenshotResult(
            backend=self.name,
            simulated=False,
            image=image,
            width=width,
            height=height,
            sha256=hashlib.sha256(image).hexdigest(),
            chunks_removed=removed,
            captured_at=datetime.now(UTC).isoformat(),
            serial_sha256=None,
            device={
                "source": "uvc-camera",
                "camera_sha256": hash_serial(self._device),
                "works_when_locked": True,
                "works_in_download_mode": True,
            },
            tool={"name": "ffmpeg", "path": self._prefix[0], "version": version},
        )


class HttpCameraTransport:
    """Pull one PNG snapshot from an operator-configured IP/HTTP camera."""

    name = "http-camera"

    def __init__(self, url: str, *, timeout_s: float = DEFAULT_TIMEOUT_S) -> None:
        text = url.strip()
        if not re.match(r"^https?://", text, re.IGNORECASE):
            raise ScreenshotBlocker(
                "CAMERA_URL_INVALID",
                "the HTTP camera URL must start with http:// or https://",
                remedy="Set CAIRN_CAMERA_URL to the camera snapshot endpoint",
                backend=self.name,
            )
        self._url = text
        self._timeout_s = timeout_s

    def describe(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "kind": "network-camera",
            "works_when_locked": True,
            "works_in_download_mode": True,
            "url_sha256": hash_serial(self._url),
        }

    def capture(self, serial: str | None = None) -> ScreenshotResult:
        del serial
        # The URL scheme was restricted to http/https above.
        request = urllib.request.Request(  # noqa: S310
            self._url, headers={"User-Agent": "CairnScreenshot/1", "Accept": "image/png"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout_s) as response:  # noqa: S310
                length = response.headers.get("Content-Length")
                if length is not None and int(length) > MAX_IMAGE_BYTES:
                    raise ScreenshotBlocker(
                        "FRAME_TOO_LARGE",
                        "the camera snapshot exceeds the byte limit",
                        remedy="Reduce the camera snapshot size",
                        backend=self.name,
                    )
                data = response.read(MAX_IMAGE_BYTES + 1)
        except ScreenshotBlocker:
            raise
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ScreenshotBlocker(
                "HTTP_CAMERA_FAILED",
                f"HTTP camera snapshot failed: {type(exc).__name__}",
                remedy="Check the camera URL and local network connectivity, then retry",
                backend=self.name,
            ) from exc
        if len(data) > MAX_IMAGE_BYTES:
            raise ScreenshotBlocker(
                "FRAME_TOO_LARGE",
                "the camera snapshot exceeds the byte limit",
                remedy="Reduce the camera snapshot size",
                backend=self.name,
            )
        width, height = parse_png_dimensions(data)
        image, removed = strip_png_metadata(data)
        return ScreenshotResult(
            backend=self.name,
            simulated=False,
            image=image,
            width=width,
            height=height,
            sha256=hashlib.sha256(image).hexdigest(),
            chunks_removed=removed,
            captured_at=datetime.now(UTC).isoformat(),
            serial_sha256=None,
            device={
                "source": "http-camera",
                "camera_url_sha256": hash_serial(self._url),
                "works_when_locked": True,
                "works_in_download_mode": True,
            },
            tool={"name": "http-camera", "path": "configured-url", "version": "http"},
        )


class _MissingFfmpegBackend:
    name = "uvc-camera"

    def describe(self) -> dict[str, Any]:
        return {"backend": self.name, "kind": "unavailable", "reason": "ffmpeg not found"}

    def capture(self, serial: str | None = None) -> ScreenshotResult:
        del serial
        raise ScreenshotBlocker(
            "FFMPEG_NOT_FOUND",
            "ffmpeg was not found for UVC/HDMI camera capture",
            remedy="Pass --ffmpeg, set CAIRN_FFMPEG, or install ffmpeg",
            backend=self.name,
        )


class CaptureManager:
    """Try each capture backend in order and return all blockers on failure."""

    def __init__(
        self,
        backends: Sequence[ScreenCaptureBackend],
        *,
        inbox_dir: Path | None = None,
    ) -> None:
        self._backends = tuple(backends)
        self._inbox_dir = inbox_dir

    def describe(self) -> dict[str, Any]:
        return {
            "backends": [backend.describe() for backend in self._backends],
            "inbox_dir": None if self._inbox_dir is None else str(self._inbox_dir),
            "policy": (
                "read-only; no lock-screen bypass, no FRP circumvention, no "
                "authorization bypass; fastboot/Download mode have no screen API"
            ),
        }

    def capture(self, serial: str | None = None) -> ScreenshotResult:
        blockers: list[ScreenshotBlocker] = []
        for backend in self._backends:
            try:
                return backend.capture(serial)
            except ScreenshotBlocker as blocker:
                blockers.append(blocker)
            except ScreenshotError as exc:
                blockers.append(
                    ScreenshotBlocker(
                        "CAPTURE_ERROR",
                        str(exc),
                        remedy="Check the capture inputs and retry",
                        backend=getattr(backend, "name", "unknown"),
                    )
                )
        if not blockers:
            raise ScreenshotBlockers(
                [
                    ScreenshotBlocker(
                        "NO_BACKEND",
                        "no capture backend is configured",
                        remedy=(
                            "Configure adb, a UVC/HDMI camera, an HTTP camera, or "
                            "the external-inbox backend"
                        ),
                        backend="manager",
                    )
                ],
                backends=self.describe(),
            )
        raise ScreenshotBlockers(blockers, backends=self.describe())


def default_capture_manager(
    *,
    adb: Path | None = None,
    serial: str | None = None,
    inbox_dir: Path | None = None,
    simulate: Path | None = None,
    camera: str | None = None,
    camera_format: str | None = None,
    ffmpeg: Path | None = None,
    http_camera: str | None = None,
    env: Mapping[str, str] | None = None,
) -> CaptureManager:
    """Build the capture chain. Simulated mode never touches hardware."""
    del serial
    if simulate is not None:
        return CaptureManager([SimulatedScreenshotTransport(simulate)])
    source = os.environ if env is None else env
    camera_device = camera if camera is not None else (source.get("CAIRN_CAMERA") or "").strip()
    camera_input = (
        camera_format
        if camera_format is not None
        else (source.get("CAIRN_CAMERA_FORMAT") or "").strip()
    )
    camera_url = (
        http_camera if http_camera is not None else (source.get("CAIRN_CAMERA_URL") or "").strip()
    )
    backends: list[ScreenCaptureBackend] = []
    resolved = resolve_adb(adb, env=source)
    if resolved is not None:
        backends.append(AdbScreenshotTransport((str(resolved),)))
    else:
        backends.append(_MissingAdbBackend())
    if inbox_dir is not None:
        backends.append(ExternalInboxTransport(inbox_dir))
    if camera_device:
        resolved_ffmpeg = resolve_ffmpeg(ffmpeg, env=source)
        if resolved_ffmpeg is not None:
            backends.append(
                FfmpegCameraTransport(
                    (str(resolved_ffmpeg),),
                    camera_device,
                    camera_format=camera_input or None,
                )
            )
        else:
            backends.append(_MissingFfmpegBackend())
    if camera_url:
        backends.append(HttpCameraTransport(camera_url))
    return CaptureManager(backends, inbox_dir=inbox_dir)


class _MissingAdbBackend:
    name = "adb"

    def describe(self) -> dict[str, Any]:
        return {"backend": self.name, "kind": "unavailable", "reason": "adb not found"}

    def capture(self, serial: str | None = None) -> ScreenshotResult:
        del serial
        raise ScreenshotBlocker(
            "ADB_NOT_FOUND",
            "adb was not found on this host",
            remedy="Pass --adb, set CAIRN_ADB, or install Android platform-tools",
            backend=self.name,
        )


def write_screenshot(result: ScreenshotResult, out_dir: Path) -> Path:
    """Write the scrubbed PNG under a serial-free filename; never overwrite."""
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    name = f"screen-{stamp}-{result.sha256[:12]}.png"
    target = directory / name
    if target.resolve().parent != directory.resolve():
        raise ScreenshotError("refusing to write outside the output directory")
    temp = target.with_suffix(".png.tmp")
    temp.write_bytes(result.image)
    temp.replace(target)
    return target
