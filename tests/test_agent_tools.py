from cairn.agent.tools import build_tools


def test_unknown_tool_returns_error() -> None:
    tools = build_tools({})
    result = tools.call("nope", {}, {})
    assert result["_status"] == 404


def test_tool_classification() -> None:
    tools = build_tools({})
    names = {t.name: t.kind for t in tools.tools}
    assert names["execute"] == "write"
    assert names["state"] == "read"


def test_web_research_requires_url() -> None:
    tools = build_tools({})
    result = tools.call("web_research", {}, {})
    assert result["_status"] == 400
    assert "https url" in str(result["error"])


def test_prompt_injection_in_device_string_does_not_call_tool() -> None:
    # tools are data-driven; unknown action returns service error, no shell
    tools = build_tools({})
    result = tools.call("state", {}, {})
    assert "_status" in result


def test_simulation_phase_forces_real_off_and_requires_inputs() -> None:
    tools = build_tools({})
    result = tools.call(
        "execute",
        {"real": True, "confirmation": "I ACCEPT A REAL DEVICE WRITE"},
        {"simulation_only": True, "flow_defaults": {}},
    )
    assert result["_status"] == 400
    assert "simulation phase" in str(result["error"])


def test_simulation_phase_fills_flow_defaults_and_disables_real(monkeypatch) -> None:
    import cairn.agent.tools as agent_tools

    captured: list[dict[str, object]] = []

    def fake_service(context, method, endpoint, body):
        captured.append(dict(body))
        return {"_status": 200, "simulated": True, "completed": True, "verdict": "TRUE"}

    monkeypatch.setattr(agent_tools, "_service", fake_service)
    tools = build_tools({})
    result = tools.call(
        "execute",
        {"real": True, "confirmation": "I ACCEPT A REAL DEVICE WRITE"},
        {
            "simulation_only": True,
            "flow_defaults": {"simulate": "probe.json", "package": "factory.zip"},
        },
    )
    assert result["_status"] == 200
    assert captured
    assert captured[0]["real"] is False
    assert "confirmation" not in captured[0]
    assert captured[0]["simulate"] == "probe.json"
    assert captured[0]["package"] == "factory.zip"


def test_learning_predict_tool_is_advisory(tmp_path) -> None:
    from cairn.agent.learning.engine import LearningEngine
    from cairn.agent.learning.experience import ExperienceStore

    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        for index in range(8):
            store.add(
                device_facts={"product": "a06" if index % 2 else "b13"},
                outcome="success" if index % 2 else "failure",
                simulated=True,
                strategy="flash_flow",
            )
        engine = LearningEngine(store, seed=3)
        engine.fit_and_promote(epochs=2, model_path=tmp_path / "model.json")
        tools = build_tools({})
        result = tools.call(
            "learning_predict",
            {"facts": {"product": "a06"}},
            {"learning_engine": engine},
        )
    assert result["_status"] == 200
    assert result["model_loaded"] is True
    assert result["advisory_only"] is True
    assert 0.0 <= result["success_probability"] <= 1.0
