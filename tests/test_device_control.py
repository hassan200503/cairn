import json
from pathlib import Path
from typing import Any

import pytest

from cairn.adapters.device_control import (
    CONTROL_CONFIRMATION,
    AdbDeviceController,
    DeviceControlBlocker,
    FastbootDeviceController,
    run_control,
)
from cairn.agent.tools import build_tools
from cairn.cli import EXIT_FAILED, main
from cairn.tools.runner import ToolResult


class FakeRunner:
    def __init__(self, *, adb_devices: str = "", fastboot_devices: str = "") -> None:
        self.calls: list[tuple[str, ...]] = []
        self.adb_devices = adb_devices
        self.fastboot_devices = fastboot_devices

    def run(self, argv: Any, **_kwargs: Any) -> ToolResult:
        args = tuple(str(item) for item in argv)
        self.calls.append(args)
        stdout = ""
        if "devices" in args:
            stdout = self.fastboot_devices if "fastboot" in args else self.adb_devices
        return ToolResult(argv=args, exit_code=0, stdout=stdout, stderr="", duration_s=0.01)


ADB_READY = "List of devices attached\nR92Y device product:a05m model:SM_A055F transport_id:1\n"


def test_control_requires_exact_confirmation(tmp_path: Path) -> None:
    runner = FakeRunner(adb_devices=ADB_READY)
    adb = tmp_path / "adb"
    adb.write_text("fake")
    with pytest.raises(DeviceControlBlocker) as caught:
        run_control("reboot", adb=adb, confirmation="yes", runner=runner)  # type: ignore[arg-type]
    assert caught.value.code == "CONFIRMATION_REQUIRED"
    assert not runner.calls


def test_adb_actions_map_to_explicit_argv() -> None:
    runner = FakeRunner(adb_devices=ADB_READY)
    controller = AdbDeviceController(("adb",), runner=runner)  # type: ignore[arg-type]
    for action, suffix in (
        ("reboot", ("reboot",)),
        ("boot", ("reboot",)),
        ("recovery", ("reboot", "recovery")),
        ("bootloader", ("reboot", "bootloader")),
        ("download", ("reboot", "download")),
        ("power-off", ("reboot", "-p")),
    ):
        result = controller.execute(action)
        assert result.ok is True
        assert result.action == action
        assert result.argv[-len(suffix) :] == suffix  # type: ignore[comparison-overlap]
    assert all(call[0] == "adb" for call in runner.calls)
    assert not any("shell" in call for call in runner.calls)


def test_fastboot_reboot_and_download_refusal() -> None:
    runner = FakeRunner(fastboot_devices="R92Y\tfastboot\n")
    controller = FastbootDeviceController(("fastboot",), runner=runner)  # type: ignore[arg-type]
    result = controller.execute("bootloader")
    assert result.ok is True
    assert result.argv == ("fastboot", "-s", "R92Y", "reboot", "bootloader")
    with pytest.raises(DeviceControlBlocker) as caught:
        controller.execute("download")
    assert caught.value.code == "UNSUPPORTED_FASTBOOT_ACTION"
    assert "Download mode" in caught.value.remedy
    with pytest.raises(DeviceControlBlocker) as caught:
        controller.execute("power-off")
    assert "no standard power-off" in caught.value.remedy


def test_power_on_is_refused_honestly() -> None:
    with pytest.raises(DeviceControlBlocker) as caught:
        run_control("power-on", confirmation=CONTROL_CONFIRMATION)
    assert caught.value.code == "POWER_ON_NOT_POSSIBLE"
    assert "power button" in caught.value.remedy


def test_run_control_uses_adb_when_ready(tmp_path: Any) -> None:
    adb = tmp_path / "adb"
    adb.write_text("fake")
    runner = FakeRunner(adb_devices=ADB_READY)
    result = run_control(
        "download",
        adb=adb,
        confirmation=CONTROL_CONFIRMATION,
        runner=runner,  # type: ignore[arg-type]
    )
    assert result.ok is True
    assert result.transport == "adb"
    assert result.argv[-2:] == ("reboot", "download")


def test_cli_control_refuses_without_confirmation_and_reports_power_on(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["control", "--action", "reboot", "--json"])
    assert code == EXIT_FAILED
    payload = json.loads(capsys.readouterr().out)
    assert payload["blocker"] == "CONFIRMATION_REQUIRED"
    assert CONTROL_CONFIRMATION in payload["remedy"]

    code = main(
        [
            "control",
            "--action",
            "power-on",
            "--confirm",
            CONTROL_CONFIRMATION,
            "--json",
        ]
    )
    assert code == EXIT_FAILED
    payload = json.loads(capsys.readouterr().out)
    assert payload["blocker"] == "POWER_ON_NOT_POSSIBLE"


def test_agent_device_control_tool_requires_session_grant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, object]] = []

    def fake_service(context: object, method: str, endpoint: str, body: object) -> dict[str, Any]:
        captured.append({"endpoint": endpoint, "body": dict(body)})  # type: ignore[arg-type]
        return {"_status": 200, "ok": True}

    monkeypatch.setattr("cairn.agent.tools._service", fake_service)
    tools = build_tools({})
    kinds = {tool.name: tool.kind for tool in tools.tools}
    assert kinds["device_control"] == "write"
    refused = tools.call("device_control", {"action": "download"}, {})
    assert refused["_status"] == 403
    assert "not authorized" in refused["error"]

    result = tools.call(
        "device_control",
        {"action": "download", "confirm": "FORGED"},
        {
            "control_authorized": True,
            "control_confirmation": CONTROL_CONFIRMATION,
        },
    )
    assert result["_status"] == 200
    assert captured == [
        {
            "endpoint": "control",
            "body": {
                "action": "download",
                "transport": "auto",
                "confirm": CONTROL_CONFIRMATION,
            },
        }
    ]
