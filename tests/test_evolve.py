from pathlib import Path

from cairn.agent.learning.experience import ExperienceStore
from cairn.evolve.features import propose_features
from cairn.evolve.policy import is_protected_path, kill_switch_enabled
from cairn.evolve.runner import analyze_feature_gaps, run_evolution


def test_protected_paths() -> None:
    assert is_protected_path("src/cairn/safety/engine.py")
    assert is_protected_path("AGENTS.md")
    assert not is_protected_path("src/cairn/agent/loop.py")


def test_kill_switch() -> None:
    assert kill_switch_enabled({"CAIRN_EVOLVE_KILL_SWITCH": "1"})
    assert not kill_switch_enabled({})


def test_analyze_feature_gaps_reads_scrubbed_experiences(tmp_path: Path) -> None:
    learning = tmp_path / "agent" / "learning"
    with ExperienceStore(learning / "experiences.sqlite3") as store:
        for index in range(12):
            good = index % 2 == 0
            store.add(
                device_facts={"product": "alpha" if good else "beta", "serial": "SECRET"},
                outcome="success" if good else "failure",
                simulated=True,
            )
    proposal = analyze_feature_gaps(tmp_path)
    assert proposal["samples"] == 12
    assert "product=alpha" in proposal["accepted"]
    assert all("SECRET" not in str(item) for item in proposal["candidates"])
    missing = analyze_feature_gaps(tmp_path / "empty")
    assert missing["samples"] == 0
    assert missing["accepted"] == []


def test_run_evolution_dry_run_reports_feature_gaps(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("CAIRN_EVOLVE_KILL_SWITCH", raising=False)
    monkeypatch.delenv("CAIRN_EVOLVE_ENABLED", raising=False)
    learning = tmp_path / "agent" / "learning"
    with ExperienceStore(learning / "experiences.sqlite3") as store:
        for index in range(8):
            store.add(
                device_facts={"product": "alpha" if index % 2 == 0 else "beta"},
                outcome="success" if index % 2 == 0 else "failure",
                simulated=True,
            )
    result = run_evolution(repo=tmp_path, dry_run=True, state_dir=tmp_path)
    assert result["status"] == "disabled"
    assert result["feature_proposal"]["samples"] == 8
    monkeypatch.setenv("CAIRN_EVOLVE_ENABLED", "1")
    result = run_evolution(repo=tmp_path, dry_run=True, state_dir=tmp_path)
    assert result["status"] == "dry_run"
    assert "feature_proposal" in result


def test_propose_features_rejects_noise() -> None:
    rows = [
        {"device_facts": {"noise": "same"}, "outcome": "success" if i % 2 else "failure"}
        for i in range(6)
    ]
    assert propose_features(rows) == []
