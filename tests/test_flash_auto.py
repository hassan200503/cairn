from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cairn.agent.providers.base import (
    Completion,
    Message,
    ProviderError,
    ToolCall,
    ToolDefinition,
    Usage,
)
from cairn.approval.token import generate_approval_key, write_approval_key
from cairn.core.progress import ProgressState, bind_progress
from cairn.flash import (
    FlashProfileError,
    FlashProfileStore,
    SimulationGrantError,
    SimulationGrantStore,
    discover_heimdall,
    evaluate_profile,
    probe_download_mode,
)
from cairn.flash.profile import FlashProfile, profile_from_mapping
from cairn.samsung.approval import (
    issue_samsung_approval,
    samsung_approval_inputs,
)
from cairn.samsung.pit import parse_pit_text
from cairn.samsung.plan import FlashEntry, SamsungFlashPlan, wipe_consent_sentence, write_plan
from cairn.service.app import dispatch
from cairn.service.policy import RealExecutionPolicy
from cairn.tools.runner import ToolResult

FIXTURES = Path(__file__).parent / "fixtures" / "samsung"
CONSENT = wipe_consent_sentence("A065F", "A065FOJM7BYJ1")
CONFIRM = "I ACCEPT A REAL DEVICE WRITE"
NOW = datetime(2026, 11, 28, tzinfo=UTC)


def _profile_files(tmp_path: Path) -> dict[str, str]:
    pit_text = (FIXTURES / "a06_pit.txt").read_text(encoding="utf-8")
    pit = parse_pit_text(pit_text)
    image_path = tmp_path / "boot.img"
    image_bytes = b"fixture boot image"
    image_path.write_bytes(image_bytes)
    entry = FlashEntry(
        partition="boot",
        image_path=image_path,
        sha256=hashlib.sha256(image_bytes).hexdigest(),
        size=len(image_bytes),
        from_role="ap",
        member_name="boot.img",
    )
    plan = SamsungFlashPlan(
        model="A065F",
        pda_version="A065FXXS7BYJ1",
        csc_version="A065FOJM7BYJ1",
        binary_version=7,
        wipe=True,
        entries=(entry,),
        skipped=(),
        images_dir=tmp_path / "images",
        heimdall_version="v2.1.0",
        pit_sha256=pit.digest(),
    )
    plan_path = tmp_path / "plan.json"
    write_plan(plan, plan_path)
    pit_path = tmp_path / "pit.txt"
    pit_path.write_text(pit_text, encoding="utf-8")
    key = generate_approval_key()
    key_path = tmp_path / "approval.key"
    write_approval_key(key_path, key, overwrite=True)
    inputs = samsung_approval_inputs(
        plan,
        device_model="A065F",
        device_binary_floor=7,
        wipe_consent=CONSENT,
    )
    token = issue_samsung_approval(inputs, key, operator="op", reason="auto profile test")
    token_path = tmp_path / "approval_token.json"
    token_path.write_text(token.to_json(), encoding="utf-8")
    heimdall_path = tmp_path / "heimdall.exe"
    heimdall_path.write_bytes(b"fake binary placeholder")
    return {
        "heimdall": str(heimdall_path),
        "plan": str(plan_path),
        "pit": str(pit_path),
        "token": str(token_path),
        "key": str(key_path),
    }


def _profile_payload(tmp_path: Path) -> dict[str, object]:
    return {
        "enabled": True,
        "platform": "samsung",
        "operation": "wipe",
        "device_model": "A065F",
        "device_binary_floor": 7,
        **_profile_files(tmp_path),
    }


def test_profile_mapping_rejects_unknown_and_bad_values() -> None:
    with pytest.raises(FlashProfileError, match="unknown flash profile fields"):
        profile_from_mapping({"platform": "samsung", "unknown": 1})
    with pytest.raises(FlashProfileError, match="only the samsung platform"):
        profile_from_mapping({"platform": "fastboot"})
    with pytest.raises(FlashProfileError, match="operation must be one of"):
        profile_from_mapping({"operation": "erase"})
    with pytest.raises(FlashProfileError, match="device_binary_floor must be an integer"):
        profile_from_mapping({"device_binary_floor": "7"})
    with pytest.raises(FlashProfileError, match="heimdall is required"):
        profile_from_mapping({"enabled": True})
    disabled = profile_from_mapping({"enabled": False})
    assert disabled.enabled is False


def test_profile_store_round_trip_and_clear(tmp_path: Path) -> None:
    store = FlashProfileStore(tmp_path)
    assert store.load() is None
    raw = _profile_payload(tmp_path)
    profile = store.save(profile_from_mapping(raw))
    loaded = store.load()
    assert loaded is not None
    assert loaded.operation == "wipe"
    assert loaded.updated_at == profile.updated_at
    assert store.path.exists()
    store.clear()
    assert store.load() is None
    store.clear()


def test_profile_preflight_accepts_matching_plan_pit_and_token(monkeypatch, tmp_path: Path) -> None:
    import cairn.flash.profile as profile_module

    monkeypatch.setattr(
        profile_module.HeimdallTool, "require_pinned_version", lambda self: "v2.1.0"
    )
    profile = profile_from_mapping(_profile_payload(tmp_path))
    result = evaluate_profile(profile)
    assert result["simulation_ready"] is True
    # HF-0006: this exact model/firmware NACKs Download-Mode erase-userdata, so
    # the preflight keeps the simulation path but blocks the real phase with a
    # cited recovery playbook instead of repeating a doomed command.
    assert result["real_ready"] is False
    assert result["approval_state"] == "TRUE"
    assert result["consent_sentence"] == CONSENT
    blocker = result["capability_blocker"]
    assert isinstance(blocker, dict)
    assert blocker["code"] == "ERASE_USERDATA_UNSUPPORTED"
    assert blocker["citation"] == "HF-0006"
    remedy = result["remedy"]
    assert isinstance(remedy, dict)
    assert remedy["code"] == "ERASE_USERDATA_UNSUPPORTED"
    assert remedy["citations"] == ["HF-0006"]
    assert any("capability:ERASE_USERDATA_UNSUPPORTED" in str(item) for item in result["blocking"])
    assert result["plan_model"] == "A065F"

    mismatched = profile_from_mapping({**_profile_payload(tmp_path), "device_model": "A066B"})
    blocked = evaluate_profile(mismatched)
    assert blocked["real_ready"] is False
    assert any(str(item).startswith("device_model:") for item in blocked["blocking"])


def test_profile_store_refuses_corrupt_json(tmp_path: Path) -> None:
    store = FlashProfileStore(tmp_path)
    store.path.parent.mkdir(parents=True, exist_ok=True)
    store.path.write_text("{broken", encoding="utf-8")
    with pytest.raises(FlashProfileError, match="cannot read flash profile"):
        store.load()


def test_grant_is_single_use_bound_and_expires(tmp_path: Path) -> None:
    clock = {"now": NOW}
    store = SimulationGrantStore(tmp_path, ttl_s=60, clock=lambda: clock["now"])
    fingerprint = "a" * 64
    grant = store.issue(fingerprint, {"operation": "wipe"})
    with pytest.raises(SimulationGrantError, match="different inputs"):
        store.consume(grant.simulation_id, "b" * 64)
    used = store.consume(grant.simulation_id, fingerprint)
    assert used.used_at is not None
    with pytest.raises(SimulationGrantError, match="already used"):
        store.consume(grant.simulation_id, fingerprint)

    second = store.issue(fingerprint, {"operation": "wipe"})
    clock["now"] = NOW + timedelta(seconds=61)
    with pytest.raises(SimulationGrantError, match="expired"):
        store.consume(second.simulation_id, fingerprint)
    with pytest.raises(SimulationGrantError, match="invalid shape"):
        store.consume("../escape", fingerprint)


class _FakeHeimdallRunner:
    def __init__(self, *, detect_exit: int = 0, version: str = "v2.1.0") -> None:
        self.detect_exit = detect_exit
        self.version = version
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv: Sequence[str], **kwargs: Any) -> ToolResult:
        self.calls.append(tuple(argv))
        command = argv[1] if len(argv) > 1 else ""
        if command == "version":
            return ToolResult(tuple(argv), 0, self.version, "", 0.01)
        if command == "detect":
            return ToolResult(
                tuple(argv),
                self.detect_exit,
                "Device detected" if self.detect_exit == 0 else "",
                "no device",
                0.01,
            )
        return ToolResult(tuple(argv), 1, "", "unsupported", 0.01)


def test_discover_heimdall_prefers_request_then_env_then_profile(tmp_path: Path) -> None:
    request = tmp_path / "request-heimdall.exe"
    env = tmp_path / "env-heimdall.exe"
    profile_bin = tmp_path / "profile-heimdall.exe"
    for path in (request, env, profile_bin):
        path.write_bytes(b"x")
    profile = FlashProfile(heimdall=str(profile_bin))
    assert discover_heimdall(request, env={"CAIRN_HEIMDALL": str(env)}, profile=profile) == request
    assert discover_heimdall(None, env={"CAIRN_HEIMDALL": str(env)}, profile=profile) == env
    assert discover_heimdall(None, env={}, profile=profile) == profile_bin


def test_probe_download_mode_uses_version_and_detect(tmp_path: Path) -> None:
    binary = tmp_path / "heimdall.exe"
    binary.write_bytes(b"x")
    runner = _FakeHeimdallRunner()
    probe = probe_download_mode(binary, runner=runner)  # type: ignore[arg-type]
    assert probe.available is True
    assert probe.detected is True
    assert probe.version == "v2.1.0"
    assert [call[1] for call in runner.calls] == ["version", "detect"]

    missing = probe_download_mode(
        binary,
        runner=_FakeHeimdallRunner(detect_exit=1),  # type: ignore[arg-type]
    )
    assert missing.available is True
    assert missing.detected is False


class _WipeProvider:
    """Calls samsung_wipe once, then ends the turn; real phase ignores forged args."""

    config = type("Config", (), {"provider": "openai", "model": "test-model"})()

    def __init__(self) -> None:
        self.calls = 0

    def complete(
        self,
        messages: Sequence[Message | dict[str, Any]],
        *,
        tools: Sequence[ToolDefinition] | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.0,
        timeout_s: float | None = None,
    ) -> Completion:
        self.calls += 1
        if self.calls == 1:
            return Completion(
                content="Running the Samsung wipe rehearsal.",
                reasoning="The flow supplied the plan and simulation inputs.",
                tool_calls=(
                    ToolCall(
                        id="c1",
                        name="samsung_wipe",
                        arguments={
                            "confirmation": "FORGED",
                            "consent": "FORGED",
                            "token": "attacker-token.json",
                            "plan": "attacker-plan.json",
                        },
                    ),
                ),
                stop_reason="tool_calls",
                usage=Usage(input_tokens=5, output_tokens=3, total_tokens=8),
            )
        return Completion(
            content="Samsung wipe phase finished.",
            reasoning="The tool returned its deterministic result.",
            stop_reason="end_turn",
            usage=Usage(input_tokens=4, output_tokens=2, total_tokens=6),
        )


def test_service_auto_wipe_simulation_then_grant_real_phase(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    import cairn.agent.providers as providers
    import cairn.agent.tools as agent_tools
    from cairn.workspace.artifacts import ArtifactStore

    artifacts = ArtifactStore(tmp_path)
    policy = RealExecutionPolicy(enabled=True)
    monkeypatch.setattr(providers, "create_provider", lambda config: _WipeProvider())
    monkeypatch.setattr(
        "cairn.service.app._prepare_samsung_host_driver",
        lambda state_dir: {"ok": True, "already_winusb": True, "detail": "WinUSB bound"},
    )

    calls: list[dict[str, Any]] = []

    def fake_service(context: dict[str, Any], method: str, endpoint: str, body: dict[str, Any]):
        calls.append({"endpoint": endpoint, "body": dict(body)})
        real = body.get("real") is True
        assert endpoint == "samsung"
        assert body.get("action") == "wipe"
        return {
            "_status": 200,
            "ok": True,
            "simulated": not real,
            "verification_level": "V0",
            "operation": "erase-userdata",
        }

    monkeypatch.setattr(agent_tools, "_service", fake_service)
    state = ProgressState(event_reporter=lambda kind, payload: None)
    with bind_progress(state):
        status, payload = dispatch(
            "POST",
            "flash_auto",
            {"action": "save", **_profile_payload(tmp_path)},
            artifacts=artifacts,
            policy=policy,
        )
    assert status == 200
    assert payload["configured"] is True

    with bind_progress(state):
        status, sim_payload = dispatch(
            "POST",
            "flash_flow",
            {"use_profile": True, "max_attempts": 2, "max_steps": 4},
            artifacts=artifacts,
            policy=policy,
        )
    assert status == 200
    assert sim_payload["simulated_succeeded"] is True  # type: ignore[index]
    assert sim_payload["mode"] == "simulation"  # type: ignore[index]
    assert isinstance(sim_payload.get("simulation_id"), str)
    assert len(calls) == 1
    sim_body = calls[0]["body"]
    assert sim_body["real"] is False
    assert sim_body["consent"] == CONSENT
    assert "FORGED" not in str(sim_body)
    assert "attacker" not in str(sim_body)
    assert sim_body["plan"] == str(tmp_path / "plan.json")
    simulation_id = str(sim_payload["simulation_id"])

    # Typed confirmation and consent are required before the real phase.
    with bind_progress(state):
        bad_status, bad_payload = dispatch(
            "POST",
            "flash_flow",
            {
                "use_profile": True,
                "real": True,
                "simulation_id": simulation_id,
                "confirmation": "wrong phrase",
                "consent": CONSENT,
            },
            artifacts=artifacts,
            policy=policy,
        )
    assert bad_status == 400
    assert "exact confirmation phrase" in str(bad_payload.get("error"))

    with bind_progress(state):
        status, real_payload = dispatch(
            "POST",
            "flash_flow",
            {
                "use_profile": True,
                "real": True,
                "simulation_id": simulation_id,
                "confirmation": CONFIRM,
                "consent": CONSENT,
                "max_attempts": 2,
                "max_steps": 4,
            },
            artifacts=artifacts,
            policy=policy,
        )
    assert status == 200
    assert real_payload["real_attempted"] is True  # type: ignore[index]
    assert real_payload["real_succeeded"] is True  # type: ignore[index]
    assert real_payload["mode"] == "real"  # type: ignore[index]
    assert len(calls) == 2
    real_body = calls[1]["body"]
    assert real_body["real"] is True
    assert real_body["confirmation"] == CONFIRM
    assert real_body["consent"] == CONSENT
    assert "FORGED" not in str(real_body)
    assert "attacker" not in str(real_body)

    # The grant is consumed exactly once.
    with bind_progress(state):
        again_status, again_payload = dispatch(
            "POST",
            "flash_flow",
            {
                "use_profile": True,
                "real": True,
                "simulation_id": simulation_id,
                "confirmation": CONFIRM,
                "consent": CONSENT,
            },
            artifacts=artifacts,
            policy=policy,
        )
    assert again_status == 400
    assert "already used" in str(again_payload.get("error"))


def test_auto_wipe_falls_back_to_deterministic_simulation_on_provider_timeout(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    import cairn.agent.providers as providers
    import cairn.agent.tools as agent_tools
    from cairn.workspace.artifacts import ArtifactStore

    class _TimeoutProvider:
        config = type("Config", (), {"provider": "nvidia", "model": "z-ai/glm-5.3-flash"})()

        def __init__(self) -> None:
            self.calls = 0

        def complete(
            self,
            messages: Sequence[Message | dict[str, Any]],
            *,
            tools: Sequence[ToolDefinition] | None = None,
            max_tokens: int | None = None,
            temperature: float = 0.0,
            timeout_s: float | None = None,
        ) -> Completion:
            self.calls += 1
            raise ProviderError("provider request timed out after 60 s")

    provider = _TimeoutProvider()
    captured_configs: list[Any] = []

    def fake_create(config: Any) -> _TimeoutProvider:
        captured_configs.append(config)
        return provider

    monkeypatch.setattr(providers, "create_provider", fake_create)
    artifacts = ArtifactStore(tmp_path)
    policy = RealExecutionPolicy(enabled=True)

    calls: list[dict[str, Any]] = []

    def fake_service(context: dict[str, Any], method: str, endpoint: str, body: dict[str, Any]):
        calls.append({"endpoint": endpoint, "body": dict(body)})
        real = body.get("real") is True
        assert endpoint == "samsung"
        assert body.get("action") == "wipe"
        assert real is False
        return {
            "_status": 200,
            "ok": True,
            "simulated": True,
            "verification_level": "SIMULATED",
            "operation": "erase-userdata",
        }

    monkeypatch.setattr(agent_tools, "_service", fake_service)
    events: list[tuple[str, dict[str, Any]]] = []
    state = ProgressState(event_reporter=lambda kind, payload: events.append((kind, payload)))
    with bind_progress(state):
        saved_status, _ = dispatch(
            "POST",
            "flash_auto",
            {"action": "save", **_profile_payload(tmp_path)},
            artifacts=artifacts,
            policy=policy,
        )
    assert saved_status == 200

    with bind_progress(state):
        status, sim_payload = dispatch(
            "POST",
            "flash_flow",
            {"use_profile": True, "max_attempts": 2, "max_steps": 4},
            artifacts=artifacts,
            policy=policy,
        )
    assert status == 200
    assert sim_payload["simulated_succeeded"] is True  # type: ignore[index]
    assert sim_payload["mode"] == "simulation"  # type: ignore[index]
    assert isinstance(sim_payload.get("simulation_id"), str)
    assert provider.calls == 1
    assert captured_configs
    assert captured_configs[0].retries == 0
    assert len(calls) == 1
    assert calls[0]["body"]["real"] is False
    assert calls[0]["body"]["consent"] == CONSENT
    assert sim_payload["attempts"][0]["stopped_reason"] == "deterministic_fallback"  # type: ignore[index]
    kinds = [kind for kind, _ in events]
    assert "provider_error" in kinds
    assert "flash_fallback" in kinds
    assert "flash_learning" in kinds
    assert "tool_finished" in kinds
    fallback = next(payload for kind, payload in events if kind == "flash_fallback")
    assert "timed out after 60 s" in str(fallback.get("reason"))
    assert fallback["verification_level"] == "SIMULATED"


def test_deterministic_fallback_runs_real_simulation_service_without_progress_recursion(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    import cairn.agent.providers as providers
    from cairn.workspace.artifacts import ArtifactStore

    class _TimeoutProvider:
        config = type("Config", (), {"provider": "nvidia", "model": "z-ai/glm-5.3-flash"})()

        def complete(
            self,
            messages: Sequence[Message | dict[str, Any]],
            *,
            tools: Sequence[ToolDefinition] | None = None,
            max_tokens: int | None = None,
            temperature: float = 0.0,
            timeout_s: float | None = None,
        ) -> Completion:
            raise ProviderError("provider request timed out after 60 s")

    provider = _TimeoutProvider()
    monkeypatch.setattr(providers, "create_provider", lambda config: provider)
    artifacts = ArtifactStore(tmp_path)
    policy = RealExecutionPolicy(enabled=True)

    events: list[tuple[str, dict[str, Any]]] = []
    progress: list[tuple[int, str]] = []
    state = ProgressState(
        reporter=lambda percent, message: progress.append((percent, message)),
        event_reporter=lambda kind, payload: events.append((kind, payload)),
    )
    with bind_progress(state):
        saved_status, _ = dispatch(
            "POST",
            "flash_auto",
            {"action": "save", **_profile_payload(tmp_path)},
            artifacts=artifacts,
            policy=policy,
        )
    assert saved_status == 200

    with bind_progress(state):
        status, sim_payload = dispatch(
            "POST",
            "flash_flow",
            {"use_profile": True, "max_attempts": 1, "max_steps": 4},
            artifacts=artifacts,
            policy=policy,
        )
    assert status == 200
    assert sim_payload["simulated_succeeded"] is True  # type: ignore[index]
    assert sim_payload["attempts"][0]["stopped_reason"] == "deterministic_fallback"  # type: ignore[index]
    assert "RecursionError" not in str(sim_payload)
    tool_events = [payload for kind, payload in events if kind == "tool_finished"]
    assert tool_events
    assert tool_events[-1]["ok"] is True
    assert tool_events[-1]["status"] == 200
    assert tool_events[-1]["name"] == "samsung_wipe"
    assert progress
    assert all(0 <= percent <= 100 for percent, _ in progress)


def test_real_profile_flow_refuses_disabled_policy_or_missing_consent(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    from cairn.workspace.artifacts import ArtifactStore

    artifacts = ArtifactStore(tmp_path)
    assert (
        dispatch(
            "POST",
            "flash_auto",
            {"action": "save", **_profile_payload(tmp_path)},
            artifacts=artifacts,
        )[0]
        == 200
    )
    status, payload = dispatch(
        "POST",
        "flash_flow",
        {
            "use_profile": True,
            "real": True,
            "simulation_id": "x" * 32,
            "confirmation": CONFIRM,
            "consent": CONSENT,
        },
        artifacts=artifacts,
        policy=RealExecutionPolicy(enabled=False),
    )
    assert status == 403
    assert "disabled by local policy" in str(payload.get("error"))

    status, payload = dispatch(
        "POST",
        "flash_flow",
        {
            "use_profile": True,
            "real": True,
            "simulation_id": "x" * 32,
            "confirmation": CONFIRM,
            "consent": "I accept the wipe",
        },
        artifacts=artifacts,
        policy=RealExecutionPolicy(enabled=True),
    )
    assert status == 400
    assert "exact wipe consent sentence" in str(payload.get("error"))


def test_devices_endpoint_reports_samsung_download_mode_without_serial(
    monkeypatch, tmp_path: Path
) -> None:
    import cairn.service.app as app_module
    from cairn.flash.device import SamsungDownloadProbe
    from cairn.workspace.artifacts import ArtifactStore

    artifacts = ArtifactStore(tmp_path)
    monkeypatch.setattr(
        app_module,
        "_samsung_detection",
        lambda body, artifacts: {
            "configured": True,
            **SamsungDownloadProbe(True, True, "v2.1.0", "detected").to_dict(),
        },
    )
    status, payload = dispatch(
        "POST",
        "devices",
        {"detect_samsung": True},
        artifacts=artifacts,
    )
    assert status == 200
    devices = payload["devices"]
    assert isinstance(devices, list)
    assert devices == [
        {
            "id": "samsung:download-mode",
            "serial_sha256": None,
            "state": "download",
            "transport": "samsung-download",
            "platform": "samsung",
        }
    ]
    assert payload["ok"] is True
    assert payload["raw_serials_returned"] is False
    samsung = payload["samsung"]
    assert isinstance(samsung, dict)
    assert samsung["detected"] is True


def test_simulation_outcome_requires_expected_tool() -> None:
    from cairn.agent.flash_flow import simulation_outcome
    from cairn.agent.loop import AgentResult, AgentTraceEntry

    result = AgentResult(
        final_text="done",
        steps=1,
        stopped_reason="completed",
        cancelled=False,
        trace=[
            AgentTraceEntry(
                step=1,
                kind="tool",
                payload={
                    "name": "samsung_execute",
                    "status": 200,
                    "result": {"ok": True, "simulated": True},
                },
            )
        ],
        usage_input_tokens=1,
        usage_output_tokens=1,
    )
    wrong = simulation_outcome(result, required_tool="samsung_wipe")
    assert wrong.success is False
    assert "samsung_wipe" in wrong.reason
    right = simulation_outcome(result, required_tool="samsung_execute")
    assert right.success is True


def test_auto_real_failure_is_reported_as_blocked(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    import cairn.agent.providers as providers
    import cairn.agent.tools as agent_tools
    from cairn.workspace.artifacts import ArtifactStore

    artifacts = ArtifactStore(tmp_path)
    policy = RealExecutionPolicy(enabled=True)
    monkeypatch.setattr(providers, "create_provider", lambda config: _WipeProvider())
    monkeypatch.setattr(
        "cairn.service.app._prepare_samsung_host_driver",
        lambda state_dir: {"ok": True, "already_winusb": True, "detail": "WinUSB bound"},
    )
    calls = {"count": 0}

    def fake_service(context: dict[str, Any], method: str, endpoint: str, body: dict[str, Any]):
        calls["count"] += 1
        if body.get("real") is True:
            return {"_status": 409, "error": "transport refused the write", "_tool": "samsung_wipe"}
        return {"_status": 200, "ok": True, "simulated": True, "verification_level": "V0"}

    monkeypatch.setattr(agent_tools, "_service", fake_service)
    state = ProgressState(event_reporter=lambda kind, payload: None)
    with bind_progress(state):
        assert (
            dispatch(
                "POST",
                "flash_auto",
                {"action": "save", **_profile_payload(tmp_path)},
                artifacts=artifacts,
                policy=policy,
            )[0]
            == 200
        )
        status, sim_payload = dispatch(
            "POST",
            "flash_flow",
            {"use_profile": True, "max_attempts": 1, "max_steps": 4},
            artifacts=artifacts,
            policy=policy,
        )
        assert status == 200
        simulation_id = str(sim_payload["simulation_id"])  # type: ignore[index]
        status, real_payload = dispatch(
            "POST",
            "flash_flow",
            {
                "use_profile": True,
                "real": True,
                "simulation_id": simulation_id,
                "confirmation": CONFIRM,
                "consent": CONSENT,
                "max_attempts": 1,
                "max_steps": 4,
            },
            artifacts=artifacts,
            policy=policy,
        )
    assert status == 200
    assert real_payload["real_attempted"] is True  # type: ignore[index]
    assert real_payload["real_succeeded"] is False  # type: ignore[index]
    assert real_payload["mode"] == "blocked"  # type: ignore[index]
    assert "Real phase blocked" in str(real_payload.get("final"))
    assert calls["count"] == 2


def test_real_profile_phase_skips_model_and_emits_stage_progress(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    import cairn.agent.providers as providers
    import cairn.agent.tools as agent_tools
    from cairn.workspace.artifacts import ArtifactStore

    artifacts = ArtifactStore(tmp_path)
    policy = RealExecutionPolicy(enabled=True)
    provider = _WipeProvider()
    monkeypatch.setattr(providers, "create_provider", lambda config: provider)
    monkeypatch.setattr(
        "cairn.service.app._prepare_samsung_host_driver",
        lambda state_dir: {"ok": True, "already_winusb": True, "detail": "WinUSB bound"},
    )

    def fake_service(context: dict[str, Any], method: str, endpoint: str, body: dict[str, Any]):
        real = body.get("real") is True
        return {
            "_status": 200,
            "ok": True,
            "simulated": not real,
            "verification_level": "V0",
            "operation": "erase-userdata",
        }

    monkeypatch.setattr(agent_tools, "_service", fake_service)
    events: list[tuple[str, dict[str, Any]]] = []
    state = ProgressState(event_reporter=lambda kind, payload: events.append((kind, payload)))
    with bind_progress(state):
        assert (
            dispatch(
                "POST",
                "flash_auto",
                {"action": "save", **_profile_payload(tmp_path)},
                artifacts=artifacts,
                policy=policy,
            )[0]
            == 200
        )
        status, sim = dispatch(
            "POST",
            "flash_flow",
            {"use_profile": True, "max_attempts": 1, "max_steps": 4},
            artifacts=artifacts,
            policy=policy,
        )
        assert status == 200
        calls_before_real = provider.calls
        status, real = dispatch(
            "POST",
            "flash_flow",
            {
                "use_profile": True,
                "real": True,
                "simulation_id": str(sim["simulation_id"]),  # type: ignore[index]
                "confirmation": CONFIRM,
                "consent": CONSENT,
                "max_attempts": 1,
                "max_steps": 4,
            },
            artifacts=artifacts,
            policy=policy,
        )
    assert status == 200
    assert real["real_succeeded"] is True  # type: ignore[index]
    assert provider.calls == calls_before_real
    progress_events = [payload for kind, payload in events if kind == "flash_progress"]
    assert any(payload.get("percent") == 100 for payload in progress_events)
    assert all(payload.get("mode") == "real" for payload in progress_events)
    labels = [payload.get("label") for kind, payload in events if kind == "flash_phase"]
    assert "Checking Samsung USB driver" in labels


def test_real_profile_phase_blocks_before_transport_when_driver_fails(
    monkeypatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))
    import cairn.agent.providers as providers
    import cairn.agent.tools as agent_tools
    from cairn.workspace.artifacts import ArtifactStore

    artifacts = ArtifactStore(tmp_path)
    policy = RealExecutionPolicy(enabled=True)
    monkeypatch.setattr(providers, "create_provider", lambda config: _WipeProvider())
    monkeypatch.setattr(
        "cairn.service.app._prepare_samsung_host_driver",
        lambda state_dir: {
            "ok": False,
            "stage": "check",
            "detail": "No Samsung Download Mode USB device (04E8:685D) is present.",
        },
    )
    real_calls: list[dict[str, Any]] = []

    def fake_service(context: dict[str, Any], method: str, endpoint: str, body: dict[str, Any]):
        if body.get("real") is True:
            real_calls.append(dict(body))
        return {"_status": 200, "ok": True, "simulated": True, "verification_level": "V0"}

    monkeypatch.setattr(agent_tools, "_service", fake_service)
    state = ProgressState(event_reporter=lambda kind, payload: None)
    with bind_progress(state):
        assert (
            dispatch(
                "POST",
                "flash_auto",
                {"action": "save", **_profile_payload(tmp_path)},
                artifacts=artifacts,
                policy=policy,
            )[0]
            == 200
        )
        status, sim = dispatch(
            "POST",
            "flash_flow",
            {"use_profile": True, "max_attempts": 1, "max_steps": 4},
            artifacts=artifacts,
            policy=policy,
        )
        assert status == 200
        status, real = dispatch(
            "POST",
            "flash_flow",
            {
                "use_profile": True,
                "real": True,
                "simulation_id": str(sim["simulation_id"]),  # type: ignore[index]
                "confirmation": CONFIRM,
                "consent": CONSENT,
                "max_attempts": 1,
                "max_steps": 4,
            },
            artifacts=artifacts,
            policy=policy,
        )
    assert status == 200
    assert real["real_succeeded"] is False  # type: ignore[index]
    assert real["mode"] == "blocked"  # type: ignore[index]
    assert "WinUSB" in str(real.get("final"))
    assert "HF-0005" in str(real.get("final"))
    assert real_calls == []


def test_job_handler_passes_the_server_artifacts_to_dispatch(monkeypatch, tmp_path: Path) -> None:
    import cairn.ui.server as server_module
    from cairn.workspace.artifacts import ArtifactStore

    artifacts = ArtifactStore(tmp_path)
    captured: dict[str, Any] = {}

    def fake_dispatch(method: str, name: str, body: dict[str, Any], **kwargs: Any):
        captured.update({"method": method, "name": name, "body": body, **kwargs})
        return 200, {"ok": True}

    monkeypatch.setattr(server_module, "dispatch", fake_dispatch)
    policy = RealExecutionPolicy(enabled=True)
    handler = server_module._serve_job_handler(policy, artifacts)
    assert handler("flash_flow", {"use_profile": True}) == (200, {"ok": True})
    assert captured["method"] == "POST"
    assert captured["name"] == "flash_flow"
    assert captured["artifacts"] is artifacts
    assert captured["policy"] is policy
