import json
import random
from pathlib import Path
from typing import Any

import pytest

from cairn.agent.learning.engine import LearningEngine, rows_to_dataset
from cairn.agent.learning.evaluation import (
    LogisticRegression,
    rule_predicts_success,
    run_evaluation,
    simulate_gate,
)
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.learning.ingest import ingest_all
from cairn.agent.learning.policy import (
    entity_group_keys,
    grouped_time_split,
    predecision_facts,
)
from cairn.agent.learning.promotion import evaluate_promotion
from cairn.agent.learning.stats import exact_mcnemar_one_sided, wilson_interval
from cairn.cli import EXIT_OK, main
from cairn.evolve.features import derive_feature_tokens


def _row(
    *,
    facts: dict[str, Any],
    outcome: str = "failure",
    created_at: float = 0.0,
    source_key: str | None = None,
    fix: str | None = None,
    errors: dict[str, Any] | None = None,
    simulated: bool = False,
) -> dict[str, Any]:
    return {
        "id": 1,
        "created_at": created_at,
        "device_facts": facts,
        "errors": errors,
        "fix": fix,
        "firmware_hash": None,
        "outcome": outcome,
        "simulated": simulated,
        "source": "hardware_finding" if not simulated else "curriculum",
        "source_key": source_key,
        "strategy": "samsung",
        "device_class": facts.get("device_class"),
    }


def test_predecision_facts_drops_post_outcome_leak_fields() -> None:
    leaky_facts = {
        "platform": "samsung",
        "operation": "wipe",
        "device_class": "a065f",
        "failure_class": "firmware_limit",
        "citations": "HF-0006",
        "max_verification_level": "V0",
        "writes_performed": False,
        "win32_error": "259",
    }
    cleaned = predecision_facts(leaky_facts)
    assert cleaned == {
        "platform": "samsung",
        "operation": "wipe",
        "device_class": "a065f",
    }
    failure_row = _row(
        facts=leaky_facts,
        outcome="failure",
        fix="do not retry the erase; use recovery (HF-0006)",
        errors={"reason": "ERASE_USERDATA_UNSUPPORTED", "error": "NACK"},
    )
    success_row = _row(
        facts={"platform": "samsung", "operation": "wipe", "device_class": "a065f"},
        outcome="success",
        fix="wipe completed at V2",
    )
    failure_xs, _ = rows_to_dataset([failure_row])
    success_xs, _ = rows_to_dataset([success_row])
    assert failure_xs == success_xs


def test_derived_features_never_use_post_outcome_fields() -> None:
    rows: list[dict[str, Any]] = []
    for index in range(12):
        failed = index % 2 == 1
        rows.append(
            _row(
                facts={
                    "platform": "samsung",
                    "operation": "wipe",
                    "failure_class": "firmware_limit" if failed else "safe_write",
                    "citations": "HF-0006",
                },
                outcome="failure" if failed else "success",
                fix="do not retry the erase" if failed else "completed at V2",
                errors={"reason": "ERASE_USERDATA_UNSUPPORTED"} if failed else None,
            )
        )
    tokens = derive_feature_tokens(rows)
    assert all(
        not token.startswith(("fix", "blocker", "failure_class", "errors", "citations"))
        for token in tokens
    )


def test_grouped_split_keeps_shared_entities_together() -> None:
    rows = [
        _row(
            facts={
                "platform": "samsung",
                "operation": "wipe",
                "device_class": "a065f",
                "firmware_build": "A065FXXS7BYJ1",
            },
            created_at=10.0,
            source_key="hf:HF-0006:wipe-refused",
        ),
        _row(
            facts={
                "platform": "samsung",
                "operation": "wipe",
                "device_class": "a065f",
                "firmware_build": "A065FXXS7BYJ1",
            },
            created_at=20.0,
            source_key="hf:HF-0007:wipe-refused-after-repair",
        ),
        _row(
            facts={
                "platform": "samsung",
                "operation": "wipe",
                "device_class": "a065f",
                "firmware_build": "A065FXXS7BYJ1",
            },
            created_at=30.0,
            source_key="real_journal:abc",
        ),
        _row(
            facts={"platform": "samsung", "operation": "probe", "device_class": "a06"},
            created_at=5.0,
            source_key="hf:HF-0001:no-fastboot",
        ),
        _row(
            facts={"platform": "samsung", "operation": "flash", "device_class": "a06"},
            created_at=1.0,
            source_key="hf:HF-0003:transfer-budget",
        ),
    ]
    train_indices, holdout_indices = grouped_time_split(rows)
    assert holdout_indices == [0, 1, 2]
    assert train_indices == [3, 4]
    train_keys = {key for index in train_indices for key in entity_group_keys(rows[index])}
    holdout_keys = {key for index in holdout_indices for key in entity_group_keys(rows[index])}
    assert not (train_keys & holdout_keys)


def test_wilson_and_mcnemar_exact_values() -> None:
    low, high = wilson_interval(30, 30)
    assert abs(low - 0.8864) < 0.002
    assert high == pytest.approx(1.0)
    low, high = wilson_interval(0, 10)
    assert low == 0.0
    assert abs(high - 0.2775) < 0.001
    assert wilson_interval(0, 0) == (0.0, 1.0)
    assert exact_mcnemar_one_sided(6, 0) == pytest.approx(1 / 64)
    assert exact_mcnemar_one_sided(1, 1) == pytest.approx(0.75)
    assert exact_mcnemar_one_sided(0, 5) == 1.0


def test_gate_refuses_small_or_worse_or_shuffled() -> None:
    small_truth = [True, False, True, False, True]
    small = evaluate_promotion(
        truth=small_truth,
        candidate=list(small_truth),
        baseline=[not label for label in small_truth],
    )
    assert not small.promoted
    assert small.reason == "not enough data"

    rng = random.Random(0)  # noqa: S311 - deterministic test fixture generator
    n = 160
    xs: list[list[float]] = []
    truth: list[bool] = []
    for index in range(n):
        alpha = index % 2 == 0
        xs.append([1.0 if alpha else 0.0] + [0.0] * 127)
        truth.append(index % 3 != 0)
    shuffled = list(truth)
    rng.shuffle(shuffled)
    model = LogisticRegression(epochs=60).fit(xs[:120], shuffled[:120])
    holdout_predictions = [model.predict_probability(x) >= 0.5 for x in xs[120:]]
    decision = evaluate_promotion(
        truth=truth[120:],
        candidate=holdout_predictions,
        baseline=[False] * 40,
    )
    assert decision.holdout_size == 40
    assert not decision.promoted
    assert decision.reason != "not enough data"


def test_gate_refuses_a_model_that_does_not_beat_the_rules_baseline() -> None:
    n = 60
    truth = [index % 2 == 0 for index in range(n)]
    majority = [False] * n
    candidate = [
        label if index not in {0, 2, 4, 50, 52, 54} else not label
        for index, label in enumerate(truth)
    ]
    decision = evaluate_promotion(
        truth=truth,
        candidate=candidate,
        baseline=majority,
        extra_baselines={"rules": truth},
    )
    assert not decision.promoted
    assert "rules" in decision.reason
    assert decision.reference_scores["rules"] == 1.0
    assert decision.reference_p_values["rules"] > decision.alpha


def test_gate_refuses_a_high_costly_error_rate() -> None:
    n = 60
    truth = [index % 2 == 0 for index in range(n)]
    majority = [False] * n
    candidate = [True] * n
    decision = evaluate_promotion(truth=truth, candidate=candidate, baseline=majority)
    assert not decision.promoted
    assert decision.reason == "costly error rate is too high"
    assert decision.costly_errors == 30
    assert decision.costly_error_upper > 0.15


def test_rows_without_facts_stay_aligned_with_labels() -> None:
    rows = [_row(facts={}, outcome="success"), _row(facts={}, outcome="failure")]
    xs, ys = rows_to_dataset(rows)
    assert len(xs) == len(ys) == 2
    assert ys == [[1.0], [0.0]]


def test_planted_post_outcome_leak_cannot_help_the_model(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        for index in range(40):
            failed = index % 2 == 1
            store.add(
                device_facts={
                    "platform": "samsung",
                    "operation": "wipe",
                    "device_class": "a065f",
                    "failure_class": "firmware_limit" if failed else "safe_write",
                    "citations": "HF-0006",
                },
                outcome="failure" if failed else "success",
                simulated=False,
                errors={"reason": "ERASE_USERDATA_UNSUPPORTED"} if failed else None,
                fix="do not retry the erase" if failed else "completed at V2",
                source="hardware_finding",
                created_at=float(index),
            )
        engine = LearningEngine(store, seed=5)
        report = engine.fit_and_promote(epochs=2, model_path=tmp_path / "model.json")
        assert not any(
            token.startswith(("fix", "blocker", "failure_class"))
            for token in report.derived_features or []
        )
        assert report.promoted is False
        # All pre-decision facts are identical, so the model must not depend on
        # the post-outcome strings at prediction time.
        clean = engine.predict_success(
            {"platform": "samsung", "operation": "wipe", "device_class": "a065f"}
        )
        leaky = engine.predict_success(
            {
                "platform": "samsung",
                "operation": "wipe",
                "device_class": "a065f",
                "failure_class": "firmware_limit",
                "fix": "do not retry the erase",
                "errors": {"reason": "ERASE_USERDATA_UNSUPPORTED"},
            }
        )
        assert clean == leaky


def test_run_evaluation_reports_intervals_baselines_and_refuses(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    experience_path = state_dir / "agent" / "learning" / "experiences.sqlite3"
    with ExperienceStore(experience_path) as store:
        ingest_all(store, state_dir=state_dir)
        first = run_evaluation(store, mlp_epochs=2)
        second = run_evaluation(store, mlp_epochs=2)
    assert first["advisory_only"] is True
    data = first["data"]
    assert data["real_rows"] == 13
    assert data["simulated_rows_excluded_from_eval"] == 49
    assert data["shared_entity_keys_across_split"] == []
    assert data["holdout_rows"] >= 1
    assert data["train_rows"] + data["holdout_rows"] == data["real_rows"]
    assert first["promotion_possible"] is False
    for name in ("majority", "rules", "logistic_regression", "candidate_mlp"):
        metric = first["metrics"][name]
        assert metric["n"] == data["holdout_rows"]
        assert metric["correct"] == metric["tp"] + metric["tn"]
        assert metric["n"] == metric["tp"] + metric["tn"] + metric["fp"] + metric["fn"]
        assert 0.0 <= metric["wilson_low"] <= metric["accuracy"] <= metric["wilson_high"] <= 1.0
        assert "paired_vs_baselines" in metric
    assert first["gate"]["candidate_mlp"]["promoted"] is False
    assert first["gate"]["candidate_mlp"]["reason"] == "not enough data"
    provenance = first["provenance"]
    assert len(provenance["dataset_sha256"]) == 64
    assert provenance["seed"] == 7
    assert provenance["config"]["feature_policy_version"] == 2
    assert provenance["config"]["gate"]["min_holdout_samples"] == 30
    assert "python_version" in provenance["environment"]
    assert first["provenance"] == second["provenance"]
    assert first["metrics"] == second["metrics"]
    assert (
        rule_predicts_success({"device_facts": {"platform": "samsung", "operation": "wipe"}})
        is False
    )


def test_gate_simulation_rates() -> None:
    simulation = simulate_gate(trials=120)
    by_n = simulation["by_n"]
    assert {"15", "30", "60", "120", "300"} <= set(by_n)
    for n in (15, 30, 60, 120, 300):
        assert by_n[str(n)]["0.50"]["wrong_promote_rate"] <= 0.10
        if n < 30:
            assert by_n[str(n)]["0.95"]["promotion_rate"] == 0.0
    for n in (60, 120, 300):
        assert by_n[str(n)]["0.95"]["promotion_rate"] >= 0.75
    assert by_n["30"]["0.95"]["promotion_rate"] < 0.95
    assert by_n["300"]["0.50"]["promotion_rate"] <= 0.05


def test_cli_evolve_evaluate_is_deterministic(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state_dir = tmp_path / "state"
    experience_path = state_dir / "agent" / "learning" / "experiences.sqlite3"
    with ExperienceStore(experience_path) as store:
        ingest_all(store, state_dir=state_dir)
    first_code = main(["evolve", "--evaluate", "--state-dir", str(state_dir), "--json"])
    assert first_code == EXIT_OK
    first = json.loads(capsys.readouterr().out)
    second_code = main(["evolve", "--evaluate", "--state-dir", str(state_dir), "--json"])
    assert second_code == EXIT_OK
    second = json.loads(capsys.readouterr().out)
    assert first["provenance"]["dataset_sha256"] == second["provenance"]["dataset_sha256"]
    assert first["metrics"] == second["metrics"]
    assert first["gate"]["candidate_mlp"]["promoted"] is False
    assert "gate_simulation" in first

    text_code = main(["evolve", "--evaluate", "--state-dir", str(state_dir)])
    assert text_code == EXIT_OK
    output = capsys.readouterr().out
    assert "cairn evolve evaluate: real=13" in output
    assert "shared_entity_keys=0" in output
    assert "gate candidate_mlp: promoted=false" in output

    missing_code = main(["evolve", "--evaluate", "--state-dir", str(tmp_path / "missing")])
    assert missing_code != EXIT_OK
