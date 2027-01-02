from __future__ import annotations

import hashlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from cairn.agent.flash_flow import FlashFlow
from cairn.agent.loop import AgentResult, AgentTraceEntry
from cairn.agent.software import (
    DownloadStream,
    SoftwareError,
    acquire_software,
    download_candidate,
    index_sources,
    load_software_index,
    normalize_model,
    parse_software_index,
    search_software,
)


def _stream(
    data: bytes, *, chunk_size: int = 8, url: str = "https://example.com/pkg.zip"
) -> DownloadStream:
    def chunks() -> Iterator[bytes]:
        for offset in range(0, len(data), chunk_size):
            yield data[offset : offset + chunk_size]

    return DownloadStream(
        final_url=url,
        content_length=len(data),
        chunks=chunks(),
    )


def _index_document(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return {"schema_version": 1, "entries": entries}


def _candidate_entry(**overrides: Any) -> dict[str, Any]:
    data = b"firmware-bytes"
    entry: dict[str, Any] = {
        "id": "a065f-build7",
        "platform": "samsung",
        "kind": "samsung_package",
        "brand": "samsung",
        "model": "SM-A065F",
        "product": "a065f",
        "region": "EU",
        "csc": "A065FOJM7BYJ1",
        "firmware_build": "A065FXXS7BYJ1",
        "version": "Android 15",
        "official": True,
        "citation": "official vendor firmware index (fixture)",
        "files": [
            {
                "role": "AP",
                "url": "https://example.com/AP_A065FXXS7BYJ1.tar.md5",
                "filename": "AP_A065FXXS7BYJ1.tar.md5",
                "sha256": hashlib.sha256(data).hexdigest(),
                "md5": hashlib.md5(data).hexdigest(),  # noqa: S324 - fixture digest
                "size_bytes": len(data),
            }
        ],
    }
    entry.update(overrides)
    return entry


def test_normalize_model_matches_sm_prefix() -> None:
    assert normalize_model("SM-A065F") == "A065F"
    assert normalize_model("a065f") == "A065F"
    assert normalize_model("SM-A055F/DS") == "A055FDS"
    assert normalize_model(None) == ""


def test_parse_index_rejects_unsafe_and_malformed_entries() -> None:
    with pytest.raises(SoftwareError, match="schema_version"):
        parse_software_index({"schema_version": 2, "entries": []})
    bad_url = _candidate_entry()
    bad_url["files"][0]["url"] = "http://example.com/fw.tar"
    with pytest.raises(SoftwareError, match="public https"):
        parse_software_index(_index_document([bad_url]))
    private_url = _candidate_entry()
    private_url["files"][0]["url"] = "https://127.0.0.1/fw.tar"
    with pytest.raises(SoftwareError, match="public https"):
        parse_software_index(_index_document([private_url]))
    duplicate_role = _candidate_entry()
    duplicate_role["files"] = [duplicate_role["files"][0], duplicate_role["files"][0]]
    with pytest.raises(SoftwareError, match="duplicate file roles"):
        parse_software_index(_index_document([duplicate_role]))
    missing_citation = _candidate_entry()
    missing_citation.pop("citation")
    with pytest.raises(SoftwareError, match="citation"):
        parse_software_index(_index_document([missing_citation]))
    duplicate_id = _candidate_entry()
    with pytest.raises(SoftwareError, match="duplicate software candidate id"):
        parse_software_index(_index_document([duplicate_id, duplicate_id]))


def test_search_ranks_exact_model_build_and_csc_first() -> None:
    entries = [
        _candidate_entry(),
        _candidate_entry(id="unofficial", official=False, citation="community mirror"),
        _candidate_entry(
            id="a055f",
            model="SM-A055F",
            product="a055f",
            csc="A055FOJM7BYJ1",
        ),
        _candidate_entry(id="wrong-csc", csc="OTHER", region="US"),
    ]
    candidates = parse_software_index(_index_document(entries))
    matches = search_software(
        candidates,
        {
            "platform": "samsung",
            "brand": "samsung",
            "model": "A065F",
            "firmware_build": "A065FXXS7BYJ1",
            "region": "EU",
            "csc": "A065FOJM7BYJ1",
        },
    )
    assert [item.id for item in matches] == ["a065f-build7", "unofficial"]
    assert all(item.id not in {"a055f", "wrong-csc"} for item in matches)
    with pytest.raises(SoftwareError, match="device identity"):
        search_software(candidates, {"platform": "samsung"})


def test_load_index_merges_local_and_https_sources_with_errors(tmp_path: Path) -> None:
    local = tmp_path / "index.json"
    local.write_text(
        __import__("json").dumps(_index_document([_candidate_entry()])),
        encoding="utf-8",
    )
    other = _index_document([_candidate_entry(id="second", model="SM-A055F")])

    def transport(url: str, timeout: float) -> bytes:
        assert timeout > 0
        return __import__("json").dumps(other).encode("utf-8")

    candidates, errors = load_software_index(
        [str(local), "https://example.com/index.json", "http://insecure.example/index.json"],
        transport=transport,
    )
    assert [item.id for item in candidates] == ["a065f-build7", "second"]
    assert any("must be an https URL or local path" in error for error in errors)
    empty, no_source_errors = load_software_index([])
    assert empty == []
    assert no_source_errors


def test_index_sources_prefers_explicit_then_env_then_state(tmp_path: Path) -> None:
    state = tmp_path / "state"
    default = state / "software" / "index.json"
    default.parent.mkdir(parents=True)
    default.write_text("{}", encoding="utf-8")
    assert index_sources(state, ["explicit.json"], env={}) == ["explicit.json"]
    assert index_sources(state, None, env={"CAIRN_SOFTWARE_INDEX": "a.json, b.json"}) == [
        "a.json",
        "b.json",
    ]
    assert index_sources(state, None, env={}) == [str(default)]
    assert index_sources(None, None, env={}) == []
    with pytest.raises(SoftwareError, match="software sources"):
        index_sources(state, explicit=123)


def test_download_streams_verifies_hashes_and_reports_progress(tmp_path: Path) -> None:
    data = b"firmware-bytes-for-download"
    entry = _candidate_entry()
    entry["files"][0]["sha256"] = hashlib.sha256(data).hexdigest()
    entry["files"][0]["md5"] = hashlib.md5(data).hexdigest()  # noqa: S324 - fixture digest
    entry["files"][0]["size_bytes"] = len(data)
    candidate = parse_software_index(_index_document([entry]))[0]
    progress: list[dict[str, Any]] = []
    ticks = {"value": 0.0}

    def clock() -> float:
        ticks["value"] += 0.2
        return ticks["value"]

    result = download_candidate(
        candidate,
        tmp_path / "downloads",
        on_progress=progress.append,
        opener=lambda url, timeout: _stream(data),
        clock=clock,
    )
    stored = Path(result["files"][0]["path"])
    assert stored.read_bytes() == data
    assert result["files"][0]["sha256"] == hashlib.sha256(data).hexdigest()
    assert result["download_integrity"] == "sha256_matched"
    assert any(item["phase"] == "started" for item in progress)
    assert any(item["percent"] == 100 for item in progress)
    assert all(item["candidate_id"] == "a065f-build7" for item in progress)
    # A second run reuses the verified file without re-opening the stream.
    reused = download_candidate(
        candidate,
        tmp_path / "downloads",
        opener=lambda url, timeout: (_ for _ in ()).throw(AssertionError("should not open")),
    )
    assert reused["files"][0]["reused"] is True


def test_download_rejects_hash_mismatch_and_cleans_up(tmp_path: Path) -> None:
    entry = _candidate_entry()
    entry["files"][0]["sha256"] = "0" * 64
    candidate = parse_software_index(_index_document([entry]))[0]
    with pytest.raises(SoftwareError, match="SHA-256 verification"):
        download_candidate(
            candidate,
            tmp_path / "downloads",
            opener=lambda url, timeout: _stream(b"x" * 14),
        )
    leftovers = list((tmp_path / "downloads").iterdir())
    assert leftovers == []


def test_download_cancel_and_size_limit_remove_partial_files(tmp_path: Path) -> None:
    entry = _candidate_entry()
    entry["files"][0]["sha256"] = None
    entry["files"][0]["md5"] = None
    entry["files"][0]["size_bytes"] = None
    candidate = parse_software_index(_index_document([entry]))[0]
    calls = {"count": 0}

    def cancel() -> bool:
        calls["count"] += 1
        return calls["count"] >= 2

    with pytest.raises(SoftwareError, match="cancelled"):
        download_candidate(
            candidate,
            tmp_path / "cancel",
            opener=lambda url, timeout: _stream(b"0123456789abcdef"),
            cancel_check=cancel,
        )
    assert list((tmp_path / "cancel").iterdir()) == []
    with pytest.raises(SoftwareError, match="size limit"):
        download_candidate(
            candidate,
            tmp_path / "too-big",
            opener=lambda url, timeout: _stream(b"0123456789abcdef"),
            max_bytes=4,
        )
    assert list((tmp_path / "too-big").iterdir()) == []


def test_acquire_software_emits_events_and_returns_inputs(tmp_path: Path) -> None:
    data = b"package-bytes"
    entry = _candidate_entry(
        id="fastboot-a065f",
        platform="fastboot",
        kind="fastboot_package",
        files=[
            {
                "role": "package",
                "url": "https://example.com/factory.zip",
                "filename": "factory.zip",
                "sha256": hashlib.sha256(data).hexdigest(),
                "size_bytes": len(data),
            }
        ],
    )
    index_path = tmp_path / "index.json"
    index_path.write_text(
        __import__("json").dumps(_index_document([entry])),
        encoding="utf-8",
    )
    events: list[tuple[str, dict[str, Any]]] = []
    progress: list[dict[str, Any]] = []
    result = acquire_software(
        {"platform": "fastboot", "model": "SM-A065F"},
        state_dir=tmp_path / "state",
        sources=[str(index_path)],
        on_event=lambda kind, payload: events.append((kind, payload)),
        on_progress=progress.append,
        opener=lambda url, timeout: _stream(data, url="https://example.com/factory.zip"),
    )
    assert result["inputs"]["package"] == str(
        tmp_path / "state" / "software" / "downloads" / "fastboot-a065f" / "factory.zip"
    )
    assert Path(result["inputs"]["package"]).read_bytes() == data
    kinds = [kind for kind, _ in events]
    assert kinds[0] == "software_search"
    assert "software_download" in kinds
    assert kinds[-1] == "software_ready"
    assert any(item.get("percent") == 100 for item in progress)


def test_acquire_software_reports_no_match(tmp_path: Path) -> None:
    index_path = tmp_path / "index.json"
    index_path.write_text(
        __import__("json").dumps(_index_document([_candidate_entry()])),
        encoding="utf-8",
    )
    events: list[tuple[str, dict[str, Any]]] = []
    with pytest.raises(SoftwareError, match="no matching software"):
        acquire_software(
            {"platform": "samsung", "model": "SM-A055F"},
            state_dir=tmp_path / "state",
            sources=[str(index_path)],
            on_event=lambda kind, payload: events.append((kind, payload)),
        )
    assert events[-1][0] == "software_error"


def test_flash_flow_acquires_software_after_failed_simulation_and_retries() -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    seen_defaults: list[dict[str, Any]] = []
    attempts = {"count": 0}

    def run_agent(attempt: int, prompt: str, context: dict[str, Any]) -> AgentResult:
        attempts["count"] += 1
        defaults = context.get("flow_defaults")
        seen_defaults.append(dict(defaults) if isinstance(defaults, dict) else {})
        if attempts["count"] == 1:
            return AgentResult(
                final_text="Simulation inputs are missing.",
                steps=1,
                trace=[
                    AgentTraceEntry(
                        step=1,
                        kind="tool",
                        payload={
                            "name": "samsung_execute",
                            "arguments": {},
                            "status": 400,
                            "result": {"error": "needs a Samsung plan"},
                        },
                    )
                ],
            )
        return AgentResult(
            final_text="Simulation completed.",
            steps=1,
            trace=[
                AgentTraceEntry(
                    step=1,
                    kind="tool",
                    payload={
                        "name": "samsung_execute",
                        "arguments": {},
                        "status": 200,
                        "result": {"ok": True, "simulated": True},
                    },
                )
            ],
        )

    flow = FlashFlow(
        run_agent=run_agent,
        max_attempts=1,
        emit=lambda kind, payload: events.append((kind, payload)),
        required_tool="samsung_execute",
        software_runner=lambda facts: (
            200,
            {
                "ok": True,
                "inputs": {"plan": "generated-plan.json"},
                "candidate": {"id": "a065f-build7"},
                "citation": "fixture",
            },
        ),
        software_needed=lambda record, context: True,
    )
    result = flow.run(
        base_prompt="Run the simulation.",
        context={"flow_defaults": {"device_model": "A065F"}},
        device_facts={"platform": "samsung"},
    )
    assert result.simulated_succeeded is True
    assert len(result.attempts) == 2
    assert "plan" not in seen_defaults[0]
    assert seen_defaults[1]["plan"] == "generated-plan.json"
    assert result.software_acquisition is not None
    assert result.software_acquisition["inputs"]["plan"] == "generated-plan.json"
    phases = [
        payload.get("phase")
        for kind, payload in events
        if kind == "flash_phase" and payload.get("phase") == "software"
    ]
    assert phases == ["software", "software"]
    states = [
        payload.get("state")
        for kind, payload in events
        if kind == "flash_phase" and payload.get("phase") == "software"
    ]
    assert states == ["running", "succeeded"]


def test_service_software_search_endpoint(tmp_path: Path) -> None:
    from cairn.service.app import dispatch
    from cairn.workspace.artifacts import ArtifactStore

    index_path = tmp_path / "index.json"
    index_path.write_text(
        __import__("json").dumps(_index_document([_candidate_entry()])),
        encoding="utf-8",
    )
    artifacts = ArtifactStore(tmp_path)
    status, payload = dispatch(
        "POST",
        "software",
        {
            "action": "search",
            "sources": [str(index_path)],
            "platform": "samsung",
            "model": "SM-A065F",
        },
        artifacts=artifacts,
    )
    assert status == 200
    assert payload["count"] == 1  # type: ignore[index]
    candidates = payload["candidates"]
    assert isinstance(candidates, list)
    assert candidates[0]["id"] == "a065f-build7"
    bad_status, _ = dispatch(
        "POST", "software", {"action": "search", "platform": "samsung"}, artifacts=artifacts
    )
    assert bad_status == 400


def _octal(value: int) -> bytes:
    return f"{value:011o}\x00".encode("ascii")


def _tar_header(name: str, size: int) -> bytes:
    header = bytearray(b"\x00" * 512)
    header[0 : len(name)] = name.encode("ascii")
    header[100:108] = b"0000644\x00"
    header[108:116] = b"0000000\x00"
    header[116:124] = b"0000000\x00"
    header[124:136] = _octal(size)
    header[136:148] = _octal(0)
    header[148:156] = b"        "
    header[156:157] = b"0"
    header[257:263] = b"ustar\x00"
    header[263:265] = b"00"
    checksum = sum(header)
    header[148:156] = f"{checksum:06o}\x00 ".encode("ascii")
    return bytes(header)


def _make_tar_md5(path: Path, members: dict[str, bytes]) -> None:
    stream = bytearray()
    for name, data in members.items():
        stream.extend(_tar_header(name, len(data)))
        stream.extend(data)
        padded = (len(data) + 511) // 512 * 512
        stream.extend(b"\x00" * (padded - len(data)))
    stream.extend(b"\x00" * 1024)
    digest = hashlib.md5(bytes(stream)).hexdigest()  # noqa: S324 - Samsung format
    archive_name = path.name.removesuffix(".md5")
    stream.extend(f"{digest}  {archive_name}\n".encode("ascii"))
    path.write_bytes(bytes(stream))


def test_service_flash_flow_acquires_samsung_software_then_retries(
    monkeypatch, tmp_path: Path
) -> None:
    from cairn.agent.providers.base import Completion, ToolCall, Usage
    from cairn.service.app import dispatch
    from cairn.workspace.artifacts import ArtifactStore

    monkeypatch.setenv("CAIRN_AGENT_PROVIDER", "openai")
    monkeypatch.setenv("CAIRN_AGENT_MODEL", "test-model")
    monkeypatch.setenv("CAIRN_AGENT_API_KEY", "test-key")
    monkeypatch.setenv("CAIRN_STATE_DIR", str(tmp_path))

    files: dict[str, Path] = {}
    bl = tmp_path / "BL_A065FXXS7BYJ1.tar.md5"
    _make_tar_md5(bl, {"preloader.img": b"\x03" * 200})
    files["bl"] = bl
    ap = tmp_path / "AP_A065FXXS7BYJ1.tar.md5"
    _make_tar_md5(ap, {"boot.img": b"\x01" * 700, "vbmeta.img": b"\x02" * 300})
    files["ap"] = ap
    cp = tmp_path / "CP_A065FXXS7BYJ1.tar.md5"
    _make_tar_md5(cp, {"md1img.img": b"\x07" * 150})
    files["cp"] = cp
    csc = tmp_path / "CSC_A065FOJM7BYJ1.tar.md5"
    _make_tar_md5(csc, {"omr.img": b"\x08" * 100})
    files["csc"] = csc
    pit_path = tmp_path / "pit.txt"
    pit_path.write_text(
        (Path(__file__).parent / "fixtures" / "samsung" / "a06_pit.txt").read_text(
            encoding="utf-8"
        ),
        encoding="utf-8",
    )

    class _Provider:
        config = type("Config", (), {"provider": "openai", "model": "test-model"})()

        def __init__(self) -> None:
            self.calls = 0

        def complete(
            self,
            messages: Any,
            *,
            tools: Any = None,
            max_tokens: int | None = None,
            temperature: float = 0.0,
            timeout_s: float | None = None,
        ) -> Completion:
            self.calls += 1
            if self.calls == 1:
                return Completion(
                    content="No plan is configured yet.",
                    stop_reason="end_turn",
                    usage=Usage(input_tokens=1, output_tokens=1, total_tokens=2),
                )
            return Completion(
                content="Run the simulation.",
                tool_calls=(ToolCall(id="c1", name="samsung_execute", arguments={}),),
                stop_reason="tool_calls",
                usage=Usage(input_tokens=1, output_tokens=1, total_tokens=2),
            )

    import cairn.agent.providers as providers
    import cairn.agent.software as software_module
    import cairn.agent.tools as agent_tools

    provider = _Provider()
    monkeypatch.setattr(providers, "create_provider", lambda config: provider)

    def fake_acquire(query: Any, **kwargs: Any) -> dict[str, Any]:
        assert query.get("device_model") == "A065F"
        emit = kwargs.get("on_event")
        if callable(emit):
            emit("software_search", {"state": "running", "message": "Searching"})
            emit(
                "software_download",
                {
                    "state": "running",
                    "percent": 55,
                    "message": "Downloading",
                    "filename": "AP.tar.md5",
                },
            )
            emit("software_ready", {"state": "succeeded", "message": "Software ready"})
        inputs: dict[str, Any] = {role: str(path) for role, path in files.items()}
        inputs["md5"] = {
            role.upper(): hashlib.md5(path.read_bytes()).hexdigest()  # noqa: S324 - fixture
            for role, path in files.items()
        }
        return {
            "ok": True,
            "candidate": {"id": "a065f-build7"},
            "files": [],
            "citation": "fixture software index",
            "download_integrity": "md5_matched",
            "inputs": inputs,
            "verification_level": "V0",
        }

    monkeypatch.setattr(software_module, "acquire_software", fake_acquire)

    def fake_service(context: dict[str, Any], method: str, endpoint: str, body: dict[str, Any]):
        return {
            "_status": 200,
            "ok": True,
            "simulated": True,
            "verification_level": "V0",
            "mode": "simulated",
        }

    monkeypatch.setattr(agent_tools, "_service", fake_service)

    events: list[tuple[str, dict[str, Any]]] = []
    artifacts = ArtifactStore(tmp_path / "state")
    from cairn.core.progress import ProgressState, bind_progress

    state = ProgressState(event_reporter=lambda kind, payload: events.append((kind, payload)))
    with bind_progress(state):
        status, payload = dispatch(
            "POST",
            "flash_flow",
            {
                "platform": "samsung",
                "operation": "flash",
                "device_model": "A065F",
                "pit": str(pit_path),
                "out": str(tmp_path / "operator-out.json"),
                "max_attempts": 1,
                "max_steps": 2,
            },
            artifacts=artifacts,
        )
    assert status == 200
    assert payload["simulated_succeeded"] is True  # type: ignore[index]
    assert len(payload["attempts"]) == 2  # type: ignore[index]
    acquisition = payload["software_acquisition"]  # type: ignore[index]
    assert isinstance(acquisition, dict)
    plan_path = acquisition["inputs"]["plan"]
    assert Path(plan_path).is_file()
    assert Path(plan_path).is_relative_to(artifacts.state_dir / "software" / "plans")
    assert not (tmp_path / "operator-out.json").exists()
    kinds = [kind for kind, _ in events]
    assert "software_search" in kinds
    assert "software_download" in kinds
    assert "software_ready" in kinds
    assert any(
        kind == "flash_phase"
        and payload.get("phase") == "software"
        and payload.get("state") == "succeeded"
        for kind, payload in events
    )


def test_agent_software_tools_ignore_untrusted_paths_and_secrets(monkeypatch) -> None:
    import cairn.agent.tools as agent_tools
    from cairn.agent.tools import build_tools

    captured: list[dict[str, Any]] = []

    def fake_service(context: dict[str, Any], method: str, endpoint: str, body: dict[str, Any]):
        captured.append({"endpoint": endpoint, "body": dict(body)})
        return {"_status": 200, "ok": True}

    monkeypatch.setattr(agent_tools, "_service", fake_service)
    tools = build_tools({})
    for name in ("software_search", "software_acquire"):
        result = tools.call(
            name,
            {
                "platform": "samsung",
                "device_model": "A065F",
                "sources": ["C:/secret/index.json"],
                "token": "attacker-token",
                "key": "attacker-key",
                "out": "C:/Windows/plan.json",
            },
            {},
        )
        assert result["_status"] == 200
    assert len(captured) == 2
    assert captured[0]["body"] == {
        "action": "search",
        "platform": "samsung",
        "device_model": "A065F",
    }
    assert captured[1]["body"] == {
        "action": "acquire",
        "platform": "samsung",
        "device_model": "A065F",
    }
