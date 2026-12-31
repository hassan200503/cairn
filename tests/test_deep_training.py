import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from cairn.agent.learning.curriculum import (
    CURRICULUM_VERSION,
    curriculum_rows,
    curriculum_scenarios,
)
from cairn.agent.learning.engine import LearningEngine, sample_weights_for_rows
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.learning.ingest import (
    ingest_all,
    ingest_real_journals,
    parse_real_journal,
    real_seed_rows,
)
from cairn.agent.learning.training import run_deep_training
from cairn.cli import EXIT_OK, EXIT_USAGE, main


def _record(kind: str, payload: dict[str, Any], at: str = "2026-12-30T13:16:22+00:00") -> str:
    return json.dumps({"at": at, "kind": kind, "payload": payload}, sort_keys=True)


def _write_failure_journal(path: Path) -> None:
    lines = [
        _record(
            "session",
            {
                "transport": "heimdall-real",
                "model": "A065F",
                "operation": "erase-userdata",
                "pda_version": "A065FXXS7BYJ1",
                "heimdall_version": "v2.1.0",
                "serial": "R5CXSECRET",
                "plan_sha256": "plan-secret-hash",
                "token_sha256": "token-secret-hash",
            },
        ),
        _record(
            "step_failed",
            {
                "step": "heimdall-wipe",
                "exit_code": 1,
                "output": "RAW SECRET OUTPUT",
                "diagnosis": {
                    "code": "ERASE_USERDATA_UNSUPPORTED",
                    "summary": "the device rejected the erase command with a NACK",
                    "citations": ["HF-0006"],
                    "retryable": False,
                    "remediation": "do not retry; use the cited recovery factory reset (HF-0006)",
                },
            },
            "2026-12-30T13:16:31+00:00",
        ),
        _record("aborted", {"reason": "erase-userdata not confirmed"}),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_success_journal(path: Path) -> None:
    lines = [
        _record(
            "session",
            {"transport": "fastboot-real", "model": "a06", "operation": "flash"},
        ),
        _record("step_done", {"step": "flash", "verification_level": "V2"}),
        _record("completed", {"verification_level": "V2"}),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_experience_store_migrates_provenance_and_dedupes(tmp_path: Path) -> None:
    legacy = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(legacy)
    conn.execute(
        """
        CREATE TABLE experiences (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at REAL NOT NULL,
            device_facts TEXT NOT NULL,
            firmware_hash TEXT,
            plan TEXT,
            steps TEXT,
            errors TEXT,
            hypotheses TEXT,
            fix TEXT,
            outcome TEXT NOT NULL,
            simulated INTEGER NOT NULL,
            strategy TEXT,
            device_class TEXT
        )
        """
    )
    conn.execute(
        "INSERT INTO experiences (created_at, device_facts, outcome, simulated, strategy) "
        "VALUES (?, ?, ?, ?, ?)",
        (1.0, json.dumps({"product": "a06"}), "success", 0, "fastboot"),
    )
    conn.commit()
    conn.close()

    with ExperienceStore(legacy) as store:
        columns = {
            str(row[1]) for row in store._conn.execute("PRAGMA table_info(experiences)").fetchall()
        }
        assert {"source", "source_key"} <= columns
        rows = store.list_outcomes()
        assert rows[0]["source"] == "real_flow"
        row_id, created = store.add_if_new(
            source_key="hf:HF-0006:wipe",
            source="hardware_finding",
            device_facts={"serial": "SECRET-SERIAL", "product": "a065f"},
            errors={"token": "SECRET-TOKEN", "reason": "ERASE_USERDATA_UNSUPPORTED"},
            outcome="failure",
            simulated=False,
        )
        assert created is True
        again_id, again_created = store.add_if_new(
            source_key="hf:HF-0006:wipe",
            source="hardware_finding",
            device_facts={"product": "other"},
            outcome="success",
            simulated=False,
        )
        assert again_id == row_id
        assert again_created is False
        summary = store.summary()
        assert summary["sources"]["hardware_finding"] == 1
        assert summary["sources"]["real_flow"] == 1
        dumped = json.dumps(store.list_outcomes())
        assert "SECRET-SERIAL" not in dumped
        assert "SECRET-TOKEN" not in dumped
        with pytest.raises(ValueError, match="source_key"):
            store.add_if_new(
                source_key="  ",
                device_facts={"product": "a06"},
                outcome="success",
                simulated=False,
            )


def test_curriculum_is_cited_versioned_and_simulated_only() -> None:
    scenarios = curriculum_scenarios()
    ids = [scenario.scenario_id for scenario in scenarios]
    assert len(ids) == len(set(ids))
    assert len(scenarios) >= 45
    covered_sr = {
        citation
        for scenario in scenarios
        for citation in scenario.citations
        if citation[0:2] == "SR"
    }
    assert covered_sr == {f"SR-{index:03d}" for index in range(1, 24)}
    for scenario in scenarios:
        assert scenario.citations
        assert all(citation.startswith(("SR-", "HF-", "ADR-")) for citation in scenario.citations)
        row = scenario.to_row()
        assert row["simulated"] is True
        assert row["source"] == "curriculum"
        assert row["source_key"] == f"curriculum:v{CURRICULUM_VERSION}:{scenario.scenario_id}"
        assert row["outcome"] in {"success", "failure"}
        assert row["device_facts"]["citations"]
    assert len(curriculum_rows()) == len(scenarios)


def _mapping_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key).lower())
            keys |= _mapping_keys(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            keys |= _mapping_keys(item)
    return keys


def test_real_seed_rows_are_cited_and_scrubbed() -> None:
    seeds = real_seed_rows()
    assert seeds
    assert {seed.source for seed in seeds} == {"hardware_finding", "incident"}
    source_keys = [seed.source_key for seed in seeds]
    assert len(source_keys) == len(set(source_keys))
    banned_keys = {"serial", "serial_sha256", "token", "token_sha256", "plan_sha256", "key_id"}
    for seed in seeds:
        assert seed.simulated is False
        assert seed.facts.get("citations")
        keys = _mapping_keys(seed.to_add_kwargs())
        assert not (keys & banned_keys)
        assert not any(key.startswith(("serial_", "token_")) for key in keys)


def test_parse_real_journal_extracts_whitelisted_failure_and_success(tmp_path: Path) -> None:
    path = tmp_path / "SECRETDEVICE-wipe.jsonl"
    _write_failure_journal(path)
    parsed = parse_real_journal(path)
    assert parsed is not None
    assert parsed["simulated"] is False
    assert parsed["source"] == "real_journal"
    assert parsed["outcome"] == "failure"
    assert parsed["errors"]["reason"] == "ERASE_USERDATA_UNSUPPORTED"
    assert parsed["errors"]["citations"] == "HF-0006"
    assert "recovery factory reset" in str(parsed["fix"])
    assert parsed["device_facts"]["platform"] == "samsung"
    assert parsed["device_facts"]["device_class"] == "a065f"
    assert parsed["device_facts"]["writes_performed"] is False
    assert parsed["device_facts"]["max_verification_level"] == "V0"
    assert parsed["source_key"].startswith("real_journal:")
    assert "SECRETDEVICE" not in json.dumps(parsed)
    assert "R5CXSECRET" not in json.dumps(parsed)
    assert "RAW SECRET OUTPUT" not in json.dumps(parsed)
    assert "plan-secret-hash" not in json.dumps(parsed)
    assert parsed["created_at"] is not None
    assert parsed["created_at"] > 0

    success = tmp_path / "fastboot-success.jsonl"
    _write_success_journal(success)
    parsed_success = parse_real_journal(success)
    assert parsed_success is not None
    assert parsed_success["outcome"] == "success"
    assert parsed_success["device_facts"]["platform"] == "fastboot"
    assert parsed_success["device_facts"]["writes_performed"] is True
    assert parsed_success["device_facts"]["max_verification_level"] == "V2"

    simulated = tmp_path / "simulated.jsonl"
    simulated.write_text(
        _record(
            "session",
            {"transport": "heimdall-simulated", "model": "A065F", "operation": "erase-userdata"},
        )
        + "\n",
        encoding="utf-8",
    )
    assert parse_real_journal(simulated) is None

    aborted = tmp_path / "aborted.jsonl"
    aborted.write_text(
        _record("session", {"transport": "heimdall-real", "operation": "wipe"})
        + "\n"
        + _record("aborted", {"reason": "operator stopped"})
        + "\n",
        encoding="utf-8",
    )
    parsed_aborted = parse_real_journal(aborted)
    assert parsed_aborted is not None
    assert parsed_aborted["outcome"] == "failure"
    assert parsed_aborted["errors"]["reason"] == "REAL_JOURNAL_ABORTED"

    malformed = tmp_path / "malformed.jsonl"
    malformed.write_text("{not json}\n", encoding="utf-8")
    assert parse_real_journal(malformed) is None
    assert parse_real_journal(tmp_path / "missing.jsonl") is None


def test_ingest_real_journals_only_real_and_idempotent(tmp_path: Path) -> None:
    journal_dir = tmp_path / "samsung-journals"
    journal_dir.mkdir(parents=True)
    _write_failure_journal(journal_dir / "real.jsonl")
    (journal_dir / "sim.jsonl").write_text(
        _record(
            "session",
            {"transport": "heimdall-simulated", "model": "A065F", "operation": "erase-userdata"},
        )
        + "\n",
        encoding="utf-8",
    )
    (journal_dir / "broken.jsonl").write_text("{broken\n", encoding="utf-8")
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        assert ingest_real_journals(store, tmp_path) == 1
        assert ingest_real_journals(store, tmp_path) == 0
        rows = store.list_outcomes()
        assert len(rows) == 1
        assert rows[0]["source"] == "real_journal"
        assert rows[0]["simulated"] is False
        assert rows[0]["errors"]["reason"] == "ERASE_USERDATA_UNSUPPORTED"
        assert store.summary()["real"]["failure"] == 1


def test_ingest_all_separates_provenance_and_is_idempotent(tmp_path: Path) -> None:
    journal_dir = tmp_path / "samsung-journals"
    journal_dir.mkdir(parents=True)
    _write_failure_journal(journal_dir / "real.jsonl")
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        first = ingest_all(store, state_dir=tmp_path)
        assert first.hardware_findings_added >= 8
        assert first.incidents_added == 3
        assert first.journals_added == 1
        assert first.curriculum_added == len(curriculum_rows())
        assert first.total_added > 0
        second = ingest_all(store, state_dir=tmp_path)
        assert second.total_added == 0
        assert second.journals_added == 0
        summary = store.summary()
        sources = summary["sources"]
        assert sources["hardware_finding"] == first.hardware_findings_added
        assert sources["incident"] == 3
        assert sources["real_journal"] == 1
        assert sources["curriculum"] == len(curriculum_rows())
        assert summary["real"]["failure"] >= 1
        assert summary["simulated"]["failure"] >= 1
        for row in store.list_outcomes():
            if row["source"] == "curriculum":
                assert row["simulated"] is True
            if row["source"] in {"hardware_finding", "incident", "real_journal"}:
                assert row["simulated"] is False


def test_source_weighting_scales_weights_and_validates() -> None:
    rows = [
        {"outcome": "success", "source": "simulated_flow"},
        {"outcome": "failure", "source": "hardware_finding", "errors": {"reason": "X"}},
        {"outcome": "failure", "source": "curriculum", "errors": {"reason": "Y"}},
        {"outcome": "failure", "source": "incident"},
    ]
    assert sample_weights_for_rows(rows) == [1.0, 4.0, 4.0, 2.0]
    weighted = sample_weights_for_rows(
        rows,
        source_multipliers={"hardware_finding": 3.0, "curriculum": 1.5},
    )
    assert weighted == pytest.approx([1.0, 12.0, 6.0, 2.0])
    balanced = sample_weights_for_rows(
        rows,
        source_multipliers={"hardware_finding": 3.0, "curriculum": 1.5},
        class_balance_ratio=1.5,
    )
    assert balanced == pytest.approx([1.0, 2.7, 1.35, 0.45])
    assert sum(balanced[1:]) / 3 == pytest.approx(1.5)
    single_class = sample_weights_for_rows(rows[:1], class_balance_ratio=1.5)
    assert single_class == pytest.approx([1.0])
    with pytest.raises(ValueError, match="finite and non-negative"):
        sample_weights_for_rows(rows, source_multipliers={"simulated_flow": -1.0})
    with pytest.raises(ValueError, match="finite and non-negative"):
        sample_weights_for_rows(rows, source_multipliers={"simulated_flow": float("nan")})
    with pytest.raises(ValueError, match="class_balance_ratio"):
        sample_weights_for_rows(rows, class_balance_ratio=0.0)
    with pytest.raises(ValueError, match="class_balance_ratio"):
        sample_weights_for_rows(rows, class_balance_ratio=float("nan"))


def test_run_deep_training_ingests_trains_saves_candidate_without_promotion(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / ".cairn"
    journal_dir = state_dir / "samsung-journals"
    journal_dir.mkdir(parents=True)
    _write_failure_journal(journal_dir / "SECRETDEVICE-wipe.jsonl")
    payload = run_deep_training(state_dir=state_dir, epochs=1, seed=7)
    assert payload["status"] == "trained"
    assert payload["advisory_only"] is True
    assert payload["promoted"] is False
    assert payload["promotion_reason"] == "not enough data"
    assert payload["real_promotion_gate_unchanged"] is True
    assert payload["ingest"]["journals_added"] == 1
    assert payload["ingest"]["curriculum_added"] == len(curriculum_scenarios())
    assert payload["source_weight_multipliers"]["hardware_finding"] == 3.0
    assert payload["class_balance_ratio"] == 1.5
    assert payload["warm_started"] is False

    summary = payload["store_summary"]
    assert summary["sources"]["curriculum"] == len(curriculum_rows())
    assert summary["sources"]["real_journal"] == 1
    assert summary["sources"]["incident"] == 3
    learning = payload["learning"]
    real_total = sum(summary["real"].values())
    assert learning["real_samples"] == real_total
    # Grouped time-ordered split: the a065f wipe event plus the shared HF-0007
    # event stay together, so the newest group is 4 rows, not a raw 20% slice.
    assert 1 <= learning["holdout_samples"] < real_total
    assert learning["promoted"] is False
    assert payload["provenance"]["dataset_sha256"]
    assert learning["candidate_saved"] is True
    assert learning["class_balance_ratio"] == 1.5
    assert 2.0 <= learning["max_sample_weight"] <= 3.0
    assert learning["weighted_samples"] > 0
    assert learning["source_counts"]["real_journal"] == 1
    assert learning["epochs"] == 1
    assert learning["loss_start"] is not None
    assert learning["loss_end"] is not None

    model_path = Path(str(learning["model_path"]))
    assert model_path.exists()
    raw = model_path.read_text(encoding="utf-8")
    assert "SECRETDEVICE" not in raw
    model_payload = json.loads(raw)
    assert model_payload["format"] == 3
    metadata = model_payload["metadata"]
    assert metadata["format"] == 3
    assert metadata["last_promoted"] is False
    assert metadata["last_reason"] == "not enough data"
    assert metadata["last_source_counts"]["real_journal"] == 1
    assert metadata["sample_weight_policy"]["source_multipliers"]["real_journal"] == 3.0
    assert metadata["sample_weight_policy"]["class_balance_ratio"] == 1.5
    assert metadata["last_warm_started"] is False
    assert metadata["last_holdout_samples"] == learning["holdout_samples"]

    probes = payload["advisory_probes"]
    assert probes is not None
    assert 0.0 <= probes["clean_fastboot_flash"] <= 1.0
    assert 0.0 <= probes["samsung_a06_firmware_limit_wipe"] <= 1.0
    assert "advisory" in probes["note"]

    with ExperienceStore(state_dir / "agent" / "learning" / "experiences.sqlite3") as store:
        repeat = ingest_all(store, state_dir=state_dir)
        assert repeat.total_added == 0


def test_deep_training_respects_kill_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CAIRN_EVOLVE_KILL_SWITCH", "1")
    state_dir = tmp_path / "state"
    payload = run_deep_training(state_dir=state_dir, epochs=1)
    assert payload["status"] == "stopped"
    assert "kill switch" in str(payload["reason"])
    assert payload["advisory_only"] is True
    assert not (state_dir / "agent" / "learning" / "model.json").exists()


def test_cli_evolve_deep_train_wiring_and_bounds(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    def fake_run_deep_training(**kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {
            "status": "trained",
            "promoted": False,
            "promotion_reason": "not enough data",
            "ingest": {
                "hardware_findings_added": 2,
                "incidents_added": 1,
                "journals_added": 1,
                "curriculum_added": 3,
            },
            "store_summary": {
                "real": {"success": 1, "failure": 2, "blocked": 0},
                "simulated": {"success": 1, "failure": 2, "blocked": 0},
            },
            "learning": {
                "training_samples": 10,
                "epochs": 3,
                "weighted_samples": 5,
                "max_sample_weight": 12.0,
                "loss_start": 0.7,
                "loss_end": 0.2,
                "candidate_score": 1.0,
                "baseline_score": 0.5,
                "holdout_correct": 2,
                "holdout_samples": 2,
                "parameter_count": 14849,
                "weights_sha256": "abcdef0123456789",
            },
            "model_path": str(tmp_path / "model.json"),
            "advisory_only": True,
        }

    monkeypatch.setattr(
        "cairn.agent.learning.training.run_deep_training",
        fake_run_deep_training,
    )
    code = main(
        [
            "evolve",
            "--deep-train",
            "--state-dir",
            str(tmp_path),
            "--epochs",
            "3",
            "--seed",
            "9",
            "--json",
        ]
    )
    assert code == EXIT_OK
    assert calls == [{"state_dir": tmp_path, "epochs": 3, "seed": 9, "warm_start": False}]
    payload = json.loads(capsys.readouterr().out)
    assert payload["advisory_only"] is True
    assert payload["promoted"] is False

    text_code = main(
        [
            "evolve",
            "--deep-train",
            "--state-dir",
            str(tmp_path),
            "--epochs",
            "3",
            "--seed",
            "9",
            "--warm-start",
        ]
    )
    assert text_code == EXIT_OK
    output = capsys.readouterr().out
    assert "cairn evolve deep-train: trained" in output
    assert "promoted=false" in output
    assert "advisory only" in output
    assert calls[1] == {"state_dir": tmp_path, "epochs": 3, "seed": 9, "warm_start": True}
    assert len(calls) == 2

    bad_code = main(["evolve", "--deep-train", "--state-dir", str(tmp_path), "--epochs", "401"])
    assert bad_code == EXIT_USAGE
    assert "between 1 and 400" in capsys.readouterr().err
    assert len(calls) == 2


def test_learning_engine_report_includes_source_fields(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        store.add(
            device_facts={"product": "alpha", "bootloader": "unlocked"},
            outcome="success",
            simulated=True,
            source="curriculum",
        )
        store.add(
            device_facts={"product": "beta", "bootloader": "locked"},
            outcome="failure",
            simulated=True,
            source="simulated_flow",
            errors={"reason": "LOCKED_BLOCKER"},
        )
        engine = LearningEngine(store, seed=3)
        report = engine.fit_and_promote(
            epochs=1,
            model_path=tmp_path / "model.json",
            source_weight_multipliers={"curriculum": 1.5},
            class_balance_ratio=1.5,
        )
        assert report.promoted is False
        assert report.source_counts == {"curriculum": 1, "simulated_flow": 1}
        assert report.class_balance_ratio == 1.5
        assert report.weighted_samples == 1
        assert report.max_sample_weight == pytest.approx(1.5)
        assert report.holdout_samples == 0
        metadata = json.loads((tmp_path / "model.json").read_text(encoding="utf-8"))["metadata"]
        assert metadata["format"] == 3
        assert metadata["last_source_counts"] == {"curriculum": 1, "simulated_flow": 1}
        assert metadata["sample_weight_policy"]["class_balance_ratio"] == 1.5
