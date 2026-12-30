from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from cairn.agent.tools import build_tools
from cairn.samsung.driver import (
    _ELEVATED_SCRIPT,
    DriverRepairError,
    DriverStatus,
    _elevate_driver_command,
    _matches_download_interface,
    _parse_check_output,
    _windows_arg,
    check_download_driver,
    repair_download_driver,
)
from cairn.service.app import dispatch
from cairn.service.policy import RealExecutionPolicy


def _status(*, present: bool, service: str | None) -> DriverStatus:
    return DriverStatus(
        platform="win32",
        supported=True,
        present=present,
        service=service,
        inf="oem243.inf",
        description="SAMSUNG USB",
        is_admin=False,
        is_winusb=present and (service or "").lower() == "winusb",
        detail="fixture",
    )


def test_check_output_marks_dg_ssudbus_as_not_winusb() -> None:
    payload = {
        "present": True,
        "service": "dg_ssudbus",
        "inf": "oem6.inf",
        "description": "SAMSUNG Mobile USB CDC Composite Device",
        "is_admin": False,
    }
    status = _parse_check_output(json.dumps(payload), admin=False)
    assert status.is_winusb is False
    assert status.service == "dg_ssudbus"
    assert "HF-0005" in status.detail


def test_check_output_marks_winusb_ready() -> None:
    status = _parse_check_output(
        json.dumps({"present": True, "service": "WinUSB", "is_admin": True}),
        admin=False,
    )
    assert status.is_winusb is True
    assert status.is_admin is True


def test_check_output_rejects_invalid_json() -> None:
    with pytest.raises(DriverRepairError):
        _parse_check_output("not json", admin=False)


def test_download_interface_match_excludes_mi_children() -> None:
    assert _matches_download_interface("USB\\VID_04E8&PID_685D\\5&24507B3E&0&4")
    assert not _matches_download_interface("USB\\VID_04E8&PID_685D&MI_02\\5&24507B3E&0&4")
    assert not _matches_download_interface("USB\\VID_04E8&PID_685E\\5&24507B3E&0&4")


def test_elevate_command_quotes_argument_list_and_paths() -> None:
    script = Path(r"C:\Users\a b\Cairn\repair script.ps1")
    result = Path(r"C:\Temp\cairn driver\result.json")
    command = _elevate_driver_command(r"C:\Windows\powershell.exe", script, result)
    assert "-ArgumentList '@(" not in command
    assert "-ArgumentList '-NoProfile -ExecutionPolicy Bypass -File " in command
    assert _windows_arg(str(script)) in command
    assert _windows_arg(str(result)) in command
    assert "-Verb RunAs -Wait -WindowStyle Hidden" in command


def test_repair_uses_quoted_elevation_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "win32")
    monkeypatch.setattr(
        "cairn.samsung.driver.check_download_driver",
        lambda: _status(present=True, service="dg_ssudbus"),
    )
    monkeypatch.setattr("cairn.samsung.driver._powershell_exe", lambda: "powershell.exe")
    captured: dict[str, Any] = {}

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr("cairn.samsung.driver.subprocess.run", fake_run)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    with pytest.raises(DriverRepairError) as excinfo:
        repair_download_driver(tmp_path)
    assert "returned no result" in str(excinfo.value)
    assert "exit code 0" in str(excinfo.value)
    argv = captured["argv"]
    command = argv[argv.index("-Command") + 1]
    assert "@(" not in command
    assert "-ArgumentList '" in command
    assert "-Verb RunAs -Wait -WindowStyle Hidden" in command
    assert "$ErrorActionPreference = 'Stop'" in command
    assert "exit $p.ExitCode" in command


def test_elevated_helper_signs_generated_inf_package() -> None:
    assert "CatalogFile = cairn_winusb_04e8_685d.cat" in _ELEVATED_SCRIPT
    assert "New-FileCatalog -Path $packageDir" in _ELEVATED_SCRIPT
    assert "Set-AuthenticodeSignature -FilePath $catalogPath" in _ELEVATED_SCRIPT
    assert "'Cert:\\LocalMachine\\My'" in _ELEVATED_SCRIPT
    assert "'Root', 'TrustedPublisher'" in _ELEVATED_SCRIPT
    assert "Windows rejected the INF signature" in _ELEVATED_SCRIPT
    assert "New-CairnWinUsbCatalog" in _ELEVATED_SCRIPT


def test_repair_reports_elevation_refusal_from_stderr(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "win32")
    monkeypatch.setattr(
        "cairn.samsung.driver.check_download_driver",
        lambda: _status(present=True, service="dg_ssudbus"),
    )
    monkeypatch.setattr("cairn.samsung.driver._powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(time, "sleep", lambda _s: None)

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            argv, 1, stdout="", stderr="The operation was canceled by the user."
        )

    monkeypatch.setattr("cairn.samsung.driver.subprocess.run", fake_run)
    result = repair_download_driver(tmp_path)
    assert result["ok"] is False
    assert "Windows elevation was not completed" in str(result["detail"])
    assert "canceled by the user" in str(result["detail"])


def test_repair_reads_helper_result_when_winusb_is_bound(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "win32")
    statuses = iter(
        [_status(present=True, service="dg_ssudbus"), _status(present=True, service="WinUSB")]
    )
    monkeypatch.setattr("cairn.samsung.driver.check_download_driver", lambda: next(statuses))
    monkeypatch.setattr("cairn.samsung.driver._powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(time, "sleep", lambda _s: None)

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        result_path = tmp_path / "flash" / "driver_repair_result.json"
        result_path.write_text(
            json.dumps(
                {
                    "ok": True,
                    "detail": "WinUSB is now bound to the Samsung Download Mode interface.",
                    "inf_source": "generated",
                }
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr("cairn.samsung.driver.subprocess.run", fake_run)
    result = repair_download_driver(tmp_path)
    assert result["ok"] is True
    assert result["already_winusb"] is False
    assert "WinUSB is now bound" in str(result["detail"])


def test_repair_accepts_missing_result_when_binding_is_verified(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "win32")
    statuses = iter(
        [_status(present=True, service="dg_ssudbus"), _status(present=True, service="WinUSB")]
    )
    monkeypatch.setattr("cairn.samsung.driver.check_download_driver", lambda: next(statuses))
    monkeypatch.setattr("cairn.samsung.driver._powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    monkeypatch.setattr(
        "cairn.samsung.driver.subprocess.run",
        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, stdout="", stderr=""),
    )
    result = repair_download_driver(tmp_path)
    assert result["ok"] is True
    assert "result file was not delivered" in str(result["detail"])


def test_check_download_driver_uses_powershell_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "win32")
    monkeypatch.setattr("cairn.samsung.driver._fast_driver_probe", lambda: None)
    monkeypatch.setattr(
        "cairn.samsung.driver._run_powershell",
        lambda script, timeout_s: subprocess.CompletedProcess(
            ["powershell.exe"], 0, stdout='{"present":true,"service":"WinUSB"}', stderr=""
        ),
    )
    status = check_download_driver()
    assert status.is_winusb is True


def test_check_download_driver_uses_fast_probe_without_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "win32")
    monkeypatch.setattr(
        "cairn.samsung.driver._fast_driver_probe",
        lambda: {
            "present": True,
            "service": "dg_ssudbus",
            "inf": None,
            "description": "SAMSUNG Mobile USB CDC Composite Device",
            "is_admin": False,
            "probe": "setupapi",
        },
    )

    def fail_shell(script: str, timeout_s: int) -> subprocess.CompletedProcess[str]:
        raise AssertionError("the fast SetupAPI probe must not launch PowerShell")

    monkeypatch.setattr("cairn.samsung.driver._run_powershell", fail_shell)
    status = check_download_driver()
    assert status.present is True
    assert status.service == "dg_ssudbus"
    assert status.is_winusb is False
    assert "HF-0005" in status.detail


def test_check_download_driver_retries_one_transient_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "win32")
    monkeypatch.setattr("cairn.samsung.driver._fast_driver_probe", lambda: None)
    calls = {"count": 0}

    def flaky(script: str, timeout_s: int) -> subprocess.CompletedProcess[str]:
        calls["count"] += 1
        if calls["count"] == 1:
            raise subprocess.TimeoutExpired(["powershell.exe"], timeout_s)
        return subprocess.CompletedProcess(
            ["powershell.exe"], 0, stdout='{"present":true,"service":"WinUSB"}', stderr=""
        )

    monkeypatch.setattr("cairn.samsung.driver._run_powershell", flaky)
    status = check_download_driver()
    assert status.is_winusb is True
    assert calls["count"] == 2


def test_check_download_driver_is_unsupported_off_windows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "linux")
    status = check_download_driver()
    assert status.supported is False
    assert status.is_winusb is False


def test_repair_returns_ok_when_already_winusb(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "win32")
    monkeypatch.setattr(
        "cairn.samsung.driver.check_download_driver",
        lambda: _status(present=True, service="WinUSB"),
    )
    result = repair_download_driver(tmp_path)
    assert result["ok"] is True
    assert result["already_winusb"] is True


def test_repair_returns_no_device_without_elevation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("cairn.samsung.driver.sys.platform", "win32")
    monkeypatch.setattr(
        "cairn.samsung.driver.check_download_driver",
        lambda: _status(present=False, service=None),
    )
    result = repair_download_driver(tmp_path)
    assert result["ok"] is False
    assert result["already_winusb"] is False


def test_samsung_driver_check_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "cairn.service.app.check_download_driver",
        lambda: _status(present=True, service="WinUSB"),
    )
    status, payload = dispatch("POST", "samsung", {"action": "driver_check"})
    assert status == 200
    assert payload["is_winusb"] is True


def test_driver_repair_requires_policy_and_real_phase(monkeypatch: pytest.MonkeyPatch) -> None:
    status, payload = dispatch(
        "POST",
        "samsung",
        {"action": "driver_repair"},
        policy=RealExecutionPolicy(enabled=True),
    )
    assert status == 403
    assert "real phase" in str(payload["error"])

    status, payload = dispatch(
        "POST",
        "samsung",
        {"action": "driver_repair", "real": True},
        policy=RealExecutionPolicy(enabled=False),
    )
    assert status == 403
    assert "policy" in str(payload["error"])


def test_driver_repair_tool_is_blocked_in_simulation() -> None:
    tools = build_tools()
    result = tools.call("samsung_driver_repair", {}, {"simulation_only": True})
    assert result["_status"] == 403
    assert "real phase" in str(result["error"])
    result = tools.call("samsung_driver_repair", {}, {"real_authorized": False})
    assert result["_status"] == 403


def test_driver_repair_tool_invokes_service_in_real_phase(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: dict[str, Any] = {}

    def fake_dispatch(
        method: str,
        endpoint: str,
        body: dict[str, Any],
        **kwargs: Any,
    ) -> tuple[int, dict[str, Any]]:
        called.update(body)
        return 200, {"ok": True, "detail": "WinUSB bound"}

    monkeypatch.setattr("cairn.agent.tools.dispatch", fake_dispatch)
    tools = build_tools()
    result = tools.call(
        "samsung_driver_repair",
        {"real": False},
        {"real_authorized": True, "policy": RealExecutionPolicy(enabled=True)},
    )
    assert result["ok"] is True
    assert called == {"action": "driver_repair", "real": True}
