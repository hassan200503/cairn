from cairn.evolve.policy import is_protected_path, kill_switch_enabled


def test_protected_paths() -> None:
    assert is_protected_path("src/cairn/safety/engine.py")
    assert is_protected_path("AGENTS.md")
    assert not is_protected_path("src/cairn/agent/loop.py")


def test_kill_switch() -> None:
    assert kill_switch_enabled({"CAIRN_EVOLVE_KILL_SWITCH": "1"})
    assert not kill_switch_enabled({})
