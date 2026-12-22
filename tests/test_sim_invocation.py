from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

from cairn.adapters.prepare import prepare_fastboot
from cairn.sim import fastboot_sim, invocation


def _load_launch() -> ModuleType:
    path = Path(__file__).resolve().parent.parent / "tools" / "installer" / "launch.py"
    spec = importlib.util.spec_from_file_location("cairn_installer_launch", path)
    assert spec is not None
    assert spec.loader is not None
    module = ModuleType(spec.name)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module


def test_simulator_prefix_uses_module_in_a_source_checkout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(sys, "frozen", raising=False)

    assert invocation.fastboot_simulator_prefix() == (
        sys.executable,
        "-m",
        "cairn.sim.fastboot_sim",
    )


def test_simulator_prefix_uses_dispatcher_when_frozen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert invocation.fastboot_simulator_prefix() == (sys.executable, invocation.SIMULATOR_FLAG)


def test_prepare_fastboot_uses_the_frozen_prefix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    prepared = prepare_fastboot(fastboot=None, simulate=tmp_path / "probe.json")
    assert prepared.client.argv_prefix == (sys.executable, invocation.SIMULATOR_FLAG)
    assert prepared.simulated is True


def test_launch_entry_dispatches_the_simulator_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    launch = _load_launch()
    seen: list[list[str]] = []

    def fake_simulator(argv: list[str] | None = None) -> int:
        seen.append(list(argv or []))
        return 7

    monkeypatch.setattr(fastboot_sim, "main", fake_simulator)
    monkeypatch.setattr(
        sys,
        "argv",
        ["cairn.exe", invocation.SIMULATOR_FLAG, "-s", "SIM123", "getvar", "all"],
    )
    assert launch.entry() == 7
    assert seen == [["-s", "SIM123", "getvar", "all"]]


def test_launch_entry_dispatches_the_cli_without_the_simulator_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    launch = _load_launch()
    seen: list[list[str]] = []

    def fake_cli() -> int:
        seen.append(list(sys.argv))
        return 0

    monkeypatch.setattr("cairn.cli.main", fake_cli)
    monkeypatch.setattr(sys, "argv", ["cairn.exe", "version"])
    assert launch.entry() == 0
    assert seen == [["cairn.exe", "version"]]
