import json
import struct
import urllib.error
import zlib
from pathlib import Path
from typing import Any

import pytest

from cairn.adapters.screenshot import (
    AdbScreenshotTransport,
    CaptureManager,
    ExternalInboxTransport,
    FfmpegCameraTransport,
    HttpCameraTransport,
    ScreenshotBlocker,
    ScreenshotBlockers,
    ScreenshotError,
    default_capture_manager,
    parse_adb_devices,
    parse_png_dimensions,
    strip_png_metadata,
    write_screenshot,
)
from cairn.agent.tools import build_tools
from cairn.cli import EXIT_OK, main
from cairn.service.app import dispatch
from cairn.tools.runner import BinaryToolResult, ToolResult


def _chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def make_png(width: int = 2, height: int = 2) -> bytes:
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    row = b"\x00" + b"\x10\x20\x30" * width
    raw = row * height
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", header)
        + _chunk(b"tEXt", b"Comment\x00SECRET-SERIAL-1234")
        + _chunk(b"IDAT", zlib.compress(raw))
        + _chunk(b"IEND", b"")
    )


class FakeRunner:
    def __init__(
        self,
        *,
        devices: list[str] | None = None,
        png: bytes | None = None,
        reconnect_clears_offline: bool = False,
    ) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.devices = (
            devices
            if devices is not None
            else ["SER123 device product:a05m model:SM_A055F device:a05m transport_id:1"]
        )
        self.png = png if png is not None else make_png()
        self.offline = any("offline" in line for line in self.devices)
        self.reconnected = False
        self.reconnect_clears_offline = reconnect_clears_offline
        self.bytes_calls: list[tuple[str, ...]] = []
        self.binary_result: BinaryToolResult | None = None

    def run(self, argv: Any, **_kwargs: Any) -> ToolResult:
        args = tuple(str(item) for item in argv)
        self.calls.append(args)
        stdout = ""
        if "devices" in args:
            if self.offline and not self.reconnected:
                stdout = "List of devices attached\nSER123 offline transport_id:1\n"
            elif self.reconnect_clears_offline:
                stdout = "List of devices attached\nSER123 device transport_id:1\n"
            else:
                stdout = "List of devices attached\n" + "\n".join(self.devices) + "\n"
        elif "reconnect" in args:
            self.reconnected = True
            if self.reconnect_clears_offline:
                self.offline = False
        elif "version" in args:
            stdout = "Android Debug Bridge version 1.0.41\nVersion 37.0.3-16887417\n"
        elif "getprop" in args:
            prop = args[-1]
            if prop == "ro.product.model":
                stdout = "SM-A055F\n"
            elif prop == "ro.build.version.release":
                stdout = "15\n"
            elif prop == "ro.build.version.sdk":
                stdout = "35\n"
        elif "dumpsys" in args:
            stdout = "mWakefulness=Awake\n"
        elif "-version" in args:
            stdout = "ffmpeg version 7.1 test\n"
        return ToolResult(
            argv=args,
            exit_code=0,
            stdout=stdout,
            stderr="",
            duration_s=0.01,
        )

    def run_bytes(self, argv: Any, **_kwargs: Any) -> BinaryToolResult:
        args = tuple(str(item) for item in argv)
        self.bytes_calls.append(args)
        if self.binary_result is not None:
            return self.binary_result
        return BinaryToolResult(
            argv=args,
            exit_code=0,
            stdout_bytes=self.png,
            stderr="",
            duration_s=0.01,
        )


def test_png_validation_and_metadata_stripping() -> None:
    png = make_png(3, 4)
    assert parse_png_dimensions(png) == (3, 4)
    cleaned, removed = strip_png_metadata(png)
    assert removed == 1
    assert b"SECRET-SERIAL" not in cleaned
    assert parse_png_dimensions(cleaned) == (3, 4)
    with pytest.raises(ScreenshotError, match="not a PNG"):
        parse_png_dimensions(b"not a png")


def test_parse_adb_devices_masks_serial_in_public() -> None:
    devices = parse_adb_devices(
        "List of devices attached\n"
        "R92Y device product:a05m model:SM_A055F device:a05m transport_id:2\n"
    )
    assert len(devices) == 1
    public = devices[0].public()
    assert "R92Y" not in json.dumps(public)
    assert public["state"] == "device"
    assert public["model"] == "SM_A055F"


def test_adb_capture_success_is_scrubbed_and_read_only() -> None:
    runner = FakeRunner()
    transport = AdbScreenshotTransport(("adb",), runner=runner)  # type: ignore[arg-type]
    result = transport.capture()
    assert result.backend == "adb"
    assert result.simulated is False
    assert (result.width, result.height) == (2, 2)
    assert result.chunks_removed == 1
    assert result.serial_sha256 is not None
    payload = result.to_dict()
    assert "SER123" not in json.dumps(payload)
    assert payload["read_only"] is True
    assert payload["device"]["model"] == "SM-A055F"
    assert payload["device"]["wakefulness"] == "Awake"
    assert runner.bytes_calls[-1][-1] == "pipe:1" or runner.bytes_calls[-1][-3:] == (
        "exec-out",
        "screencap",
        "-p",
    )
    assert any("screencap" in call for call in runner.bytes_calls)


def test_adb_capture_allows_recovery_state() -> None:
    runner = FakeRunner(devices=["SER123 recovery transport_id:1"])
    transport = AdbScreenshotTransport(("adb",), runner=runner)  # type: ignore[arg-type]
    result = transport.capture()
    assert result.backend == "adb"
    assert result.device["adb_state"] == "recovery"


def test_adb_unauthorized_gives_actionable_blocker() -> None:
    runner = FakeRunner(devices=["SER123 unauthorized transport_id:1"])
    transport = AdbScreenshotTransport(("adb",), runner=runner)  # type: ignore[arg-type]
    with pytest.raises(ScreenshotBlocker) as caught:
        transport.capture()
    assert caught.value.code == "ADB_UNAUTHORIZED"
    assert "lock bypass is not supported" in caught.value.remedy
    assert "SER123" not in caught.value.detail


def test_adb_offline_retries_reconnect() -> None:
    runner = FakeRunner(devices=["SER123 offline transport_id:1"], reconnect_clears_offline=True)
    transport = AdbScreenshotTransport(("adb",), runner=runner)  # type: ignore[arg-type]
    result = transport.capture()
    assert result.backend == "adb"
    assert any("reconnect" in call for call in runner.calls)


def test_manager_falls_back_to_external_inbox_for_locked_download_mode(
    tmp_path: Path,
) -> None:
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "frame.png").write_bytes(make_png(5, 6))
    runner = FakeRunner(devices=["SER123 unauthorized transport_id:1"])
    adb = AdbScreenshotTransport(("adb",), runner=runner)  # type: ignore[arg-type]
    manager = CaptureManager([adb, ExternalInboxTransport(inbox)], inbox_dir=inbox)
    result = manager.capture()
    assert result.backend == "external-inbox"
    assert result.simulated is False
    assert (result.width, result.height) == (5, 6)
    assert result.device["source"] == "external-inbox"


def test_manager_failure_reports_all_backends_and_no_bypass() -> None:
    runner = FakeRunner(
        devices=[
            "SER123 unauthorized transport_id:1",
            "SER456 unauthorized transport_id:2",
        ]
    )
    adb = AdbScreenshotTransport(("adb",), runner=runner)  # type: ignore[arg-type]
    manager = CaptureManager([adb])
    with pytest.raises(ScreenshotBlockers) as caught:
        manager.capture()
    payload = caught.value.to_dict()
    assert payload["ok"] is False
    assert payload["blockers"][0]["blocker"] in {"ADB_UNAUTHORIZED", "AMBIGUOUS_DEVICE"}
    assert "no lock-screen bypass" in payload["capture_backends"]["policy"]
    assert "no FRP" in payload["capture_backends"]["policy"]


def test_ffmpeg_camera_capture_works_without_device_protocol() -> None:
    runner = FakeRunner()
    camera = FfmpegCameraTransport(
        ("ffmpeg",),
        "USB Camera",
        runner=runner,  # type: ignore[arg-type]
    )
    result = camera.capture()
    assert result.backend == "uvc-camera"
    assert result.device["works_in_download_mode"] is True
    assert result.device["works_when_locked"] is True
    assert result.simulated is False
    argv = runner.bytes_calls[-1]
    assert "-frames:v" in argv
    assert "pipe:1" in argv
    assert any("USB Camera" in item for item in argv)
    assert camera.describe()["works_in_download_mode"] is True


def test_http_camera_capture_and_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    png = make_png(4, 5)

    class FakeResponse:
        def __init__(self) -> None:
            self.headers: dict[str, str] = {}

        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self, _limit: int) -> bytes:
            return png

    monkeypatch.setattr("urllib.request.urlopen", lambda *_args, **_kwargs: FakeResponse())
    result = HttpCameraTransport("http://192.168.1.50/capture.png").capture()
    assert result.backend == "http-camera"
    assert (result.width, result.height) == (4, 5)
    assert result.device["works_in_download_mode"] is True

    def fail(*_args: object, **_kwargs: object) -> None:
        raise urllib.error.URLError("offline")

    monkeypatch.setattr("urllib.request.urlopen", fail)
    with pytest.raises(ScreenshotBlocker) as caught:
        HttpCameraTransport("http://192.168.1.50/capture.png").capture()
    assert caught.value.code == "HTTP_CAMERA_FAILED"


def test_write_screenshot_has_no_serial_in_name(tmp_path: Path) -> None:
    runner = FakeRunner()
    transport = AdbScreenshotTransport(("adb",), runner=runner)  # type: ignore[arg-type]
    result = transport.capture()
    path = write_screenshot(result, tmp_path / "shots")
    assert path.exists()
    assert "SER123" not in path.name
    assert path.read_bytes() == result.image
    assert path.read_bytes().find(b"SECRET-SERIAL") == -1


def test_cli_screenshot_simulated_and_inbox_fallback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    png_path = tmp_path / "fixture.png"
    png_path.write_bytes(make_png())
    out_dir = tmp_path / "out"
    code = main(["screenshot", "--simulate", str(png_path), "--out", str(out_dir), "--json"])
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["simulated"] is True
    assert "SIMULATED" in payload["note"]
    assert Path(payload["image_path"]).exists()

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "camera.png").write_bytes(make_png(6, 7))
    monkeypatch.setattr("cairn.cli.resolve_adb", lambda *_args, **_kwargs: None)
    code = main(
        [
            "screenshot",
            "--inbox",
            str(inbox),
            "--out",
            str(tmp_path / "real_out"),
            "--json",
        ]
    )
    assert code == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["simulated"] is False
    assert payload["backend"] == "external-inbox"
    assert (payload["width"], payload["height"]) == (6, 7)


def test_service_screenshot_simulated(tmp_path: Path) -> None:
    png_path = tmp_path / "fixture.png"
    png_path.write_bytes(make_png())
    status, payload = dispatch(
        "POST",
        "screenshot",
        {
            "simulate": str(png_path),
            "out_dir": str(tmp_path / "out"),
        },
    )
    assert status == 200
    assert payload["ok"] is True
    assert payload["simulated"] is True


def test_agent_capture_screenshot_tool_is_read_only_and_restricts_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, object]] = []

    def fake_service(context: object, method: str, endpoint: str, body: object) -> dict[str, Any]:
        captured.append({"method": method, "endpoint": endpoint, "body": dict(body)})  # type: ignore[arg-type]
        return {"_status": 200, "ok": True}

    monkeypatch.setattr("cairn.agent.tools._service", fake_service)
    tools = build_tools({})
    kinds = {tool.name: tool.kind for tool in tools.tools}
    assert kinds["capture_screenshot"] == "read"
    result = tools.call(
        "capture_screenshot",
        {"serial": "SER123", "out_dir": "C:/evil", "simulate": "fake.png"},
        {},
    )
    assert result["_status"] == 200
    assert captured == [{"method": "POST", "endpoint": "screenshot", "body": {"serial": "SER123"}}]
    assert default_capture_manager(simulate=None, env={})
