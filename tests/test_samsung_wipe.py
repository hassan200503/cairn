"""Samsung Download-Mode factory reset (Odin command 0x64/0x07) tests.

The wipe path reuses the full Samsung gate stack; these tests cover the new
session command transport (confirmation-line evidence), the simulated
rehearsal argv, consent/PIT refusal, real-run approval requirement, and the
journal's V0 evidence record (ADR-044).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cairn.samsung.execute import SamsungRefused, wipe_samsung
from cairn.samsung.heimdall import WIPE_CONFIRM_LINE, HeimdallTool, SimulatedHeimdall
from cairn.samsung.pit import Pit, parse_pit_text
from cairn.samsung.plan import SamsungFlashPlan, wipe_consent_sentence
from cairn.tools.runner import ToolResult

FIXTURES = Path(__file__).parent / "fixtures" / "samsung"
NOW = datetime(2026, 11, 28, tzinfo=UTC)
CONSENT = wipe_consent_sentence("A065F", "A065FOJM7BYJ1")


def _pit() -> Pit:
    return parse_pit_text((FIXTURES / "a06_pit.txt").read_text(encoding="utf-8"))


def _plan(tmp_path: Path, *, pit: Pit | None = None) -> SamsungFlashPlan:
    return SamsungFlashPlan(
        model="A065F",
        pda_version="A065FXXS7BYJ1",
        csc_version="A065FOJM7BYJ1",
        binary_version=7,
        wipe=True,
        entries=(),
        skipped=(),
        images_dir=tmp_path,
        heimdall_version="v2.1.0",
        pit_sha256=(pit or _pit()).digest(),
    )


class _StubTransport:
    """Minimal real-transport stand-in for gate-order tests."""

    def require_pinned_version(self) -> str:
        return "v2.1.0"


def _wipe(
    plan: SamsungFlashPlan,
    tmp_path: Path,
    *,
    transport: object | None = None,
    real: bool = False,
    consent: str | None = CONSENT,
    live_pit: Pit | None = None,
    approval_token: str | None = None,
    approval_key: bytes | None = None,
    journal_name: str = "wipe.jsonl",
) -> object:
    return wipe_samsung(
        plan,
        transport=transport if transport is not None else SimulatedHeimdall(),  # type: ignore[arg-type]
        real=real,
        journal_path=tmp_path / journal_name,
        consent=consent,
        device_model="SM-A065F",
        device_binary_floor=5,
        live_pit=live_pit,
        pit_digest_check=live_pit is not None,
        approval_token=approval_token,
        approval_key=approval_key,
        now=NOW,
    )


def _records(tmp_path: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in (tmp_path / "wipe.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_wipe_simulated_flows_when_every_gate_passes(tmp_path: Path) -> None:
    sim = SimulatedHeimdall()
    plan = _plan(tmp_path)
    result = _wipe(plan, tmp_path, transport=sim, live_pit=_pit())
    assert result.ok is True  # type: ignore[attr-defined]
    assert sim.issued == [("heimdall", "erase-userdata", "--no-reboot")]
    records = _records(tmp_path)
    kinds = [r["kind"] for r in records]
    assert "completed" in kinds
    done = next(r for r in records if r["kind"] == "step_done")
    payload = done["payload"]
    assert payload["operation"] == "erase-userdata"  # type: ignore[index]
    assert payload["verification_level"] == "V0"  # type: ignore[index]
    completed = next(r for r in records if r["kind"] == "completed")
    assert completed["payload"]["max_verification_level"] == "V0"  # type: ignore[index]


def test_wipe_refuses_missing_or_paraphrased_consent(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    with pytest.raises(SamsungRefused, match="exact typed sentence"):
        _wipe(plan, tmp_path, consent=None, live_pit=_pit(), journal_name="missing.jsonl")
    with pytest.raises(SamsungRefused, match="exact typed sentence"):
        _wipe(
            plan,
            tmp_path,
            consent="I accept the wipe",
            live_pit=_pit(),
            journal_name="paraphrased.jsonl",
        )


def test_wipe_refuses_pit_mismatch(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    foreign = parse_pit_text(
        (FIXTURES / "a06_pit.txt").read_text(encoding="utf-8").replace("boot.img", "other.img")
    )
    assert foreign.digest() != plan.pit_sha256
    with pytest.raises(SamsungRefused, match="live PIT does not match"):
        _wipe(plan, tmp_path, live_pit=foreign)


def test_wipe_refuses_real_without_approval_token(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    with pytest.raises(SamsungRefused, match="approval token"):
        _wipe(plan, tmp_path, transport=_StubTransport(), real=True, live_pit=_pit())


def test_wipe_refuses_simulated_transport_with_real(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    with pytest.raises(SamsungRefused, match="simulated transport"):
        _wipe(plan, tmp_path, transport=SimulatedHeimdall(), real=True, live_pit=_pit())


class _FakeRunner:
    def __init__(self, stdout: str, exit_code: int = 0) -> None:
        self._stdout = stdout
        self._exit_code = exit_code
        self.calls: list[tuple[str, ...]] = []

    def run(
        self,
        argv: tuple[str, ...],
        *,
        timeout_s: float,
        tee_path: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> ToolResult:
        del timeout_s, tee_path, extra_env
        self.calls.append(argv)
        return ToolResult(
            argv=argv,
            exit_code=self._exit_code,
            stdout=self._stdout,
            stderr="",
            duration_s=0.1,
        )


def test_erase_userdata_requires_confirmation_line(tmp_path: Path) -> None:
    binary = tmp_path / "heimdall.exe"
    binary.write_bytes(b"stub")
    # An older build prints help and exits 0: no confirmation line -> not ok.
    help_runner = _FakeRunner("Action: flash\n...\n")
    help_tool = HeimdallTool(binary, runner=help_runner)  # type: ignore[arg-type]
    refused = help_tool.erase_userdata()
    assert refused.ok is False
    assert help_runner.calls[0][1:] == ("erase-userdata", "--no-reboot")

    good_runner = _FakeRunner(f"Requesting userdata erase...\n{WIPE_CONFIRM_LINE}\n")
    good_tool = HeimdallTool(binary, runner=good_runner)  # type: ignore[arg-type]
    confirmed = good_tool.erase_userdata(resume=True)
    assert confirmed.ok is True
    assert good_runner.calls[0][1:] == ("erase-userdata", "--resume", "--no-reboot")


def test_wipe_refuses_mismatched_heimdall_version(tmp_path: Path) -> None:
    plan = _plan(tmp_path)

    class _OldTransport:
        def require_pinned_version(self) -> str:
            return "v1.4.2"

    with pytest.raises(SamsungRefused, match="built for Heimdall"):
        _wipe(
            plan,
            tmp_path,
            transport=_OldTransport(),
            real=True,
            live_pit=_pit(),
            approval_token="x",
            approval_key=b"k",
        )


def test_wipe_cli_simulate_with_pit_does_not_touch_a_device(tmp_path: Path, capsys) -> None:
    from cairn.cli import EXIT_OK, main
    from cairn.samsung.plan import write_plan

    plan = _plan(tmp_path)
    plan_path = tmp_path / "plan.json"
    write_plan(plan, plan_path)
    pit_path = tmp_path / "pit.txt"
    pit_path.write_text((FIXTURES / "a06_pit.txt").read_text(encoding="utf-8"), encoding="utf-8")
    rc = main(
        [
            "samsung",
            "wipe",
            "--plan",
            str(plan_path),
            "--heimdall",
            str(tmp_path / "heimdall.exe"),
            "--pit",
            str(pit_path),
            "--simulate",
            "--journal",
            str(tmp_path / "cli.jsonl"),
            "--consent",
            CONSENT,
            "--device-model",
            "SM-A065F",
            "--device-binary-floor",
            "5",
        ]
    )
    assert rc == EXIT_OK
    assert "SIMULATED" in capsys.readouterr().out


def test_wipe_plan_hash_covers_model_and_csc(tmp_path: Path) -> None:
    plan = _plan(tmp_path)
    other = SamsungFlashPlan(
        model="A066B",
        pda_version=plan.pda_version,
        csc_version=plan.csc_version,
        binary_version=plan.binary_version,
        wipe=True,
        entries=(),
        skipped=(),
        images_dir=plan.images_dir,
        heimdall_version=plan.heimdall_version,
        pit_sha256=plan.pit_sha256,
    )
    assert other.plan_sha256 != plan.plan_sha256
