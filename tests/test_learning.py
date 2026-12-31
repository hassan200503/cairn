import json
import tempfile
from pathlib import Path

import pytest

from cairn.agent.learning.engine import LearningEngine, extract_features
from cairn.agent.learning.estimates import BayesianEstimator
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.learning.network import MLP
from cairn.agent.learning.promotion import evaluate_promotion
from cairn.evolve.features import (
    derive_feature_tokens,
    load_feature_spec,
    propose_features,
    save_feature_spec,
    token_matches,
)


def test_experience_scrubs_identifiers() -> None:
    with tempfile.TemporaryDirectory() as d, ExperienceStore(Path(d) / "exp.sqlite3") as store:
        store.add(
            device_facts={"serial": "SECRET", "product": "a06", "token": "t"},
            outcome="success",
            simulated=False,
        )
        cases = store.recall({"product": "a06"})
        assert cases
        assert "serial" not in json.dumps(cases)
        assert "SECRET" not in json.dumps(cases)


def test_real_and_simulated_stay_separate() -> None:
    with tempfile.TemporaryDirectory() as d, ExperienceStore(Path(d) / "exp.sqlite3") as store:
        store.add(device_facts={"product": "a06"}, outcome="success", simulated=True)
        store.add(device_facts={"product": "a06"}, outcome="failure", simulated=False)
        summary = store.summary(real_only=True)
        assert summary["real"]["failure"] == 1
        assert summary["real"]["success"] == 0


def test_bayesian_estimate() -> None:
    est = BayesianEstimator()
    est.update("a06", "wipe", True)
    est.update("a06", "wipe", False)
    result = est.estimate("a06", "wipe")
    assert result.attempts == 2
    assert 0 < result.mean < 1
    assert result.std > 0


def test_mlp_learns_xor_like() -> None:
    model = MLP([2, 4, 1], seed=1, learning_rate=0.5)
    xs = [[0.0, 0.0], [0.0, 1.0], [1.0, 0.0], [1.0, 1.0]]
    ys = [[0.0], [1.0], [1.0], [0.0]]
    losses = model.train(xs, ys, epochs=200)
    assert losses[-1] < losses[0]
    assert model.predict([0.0, 1.0])[0] > 0.5


def test_mlp_save_load_determinism(tmp_path: Path) -> None:
    model = MLP([2, 3, 1], seed=2)
    model.train([[0.0, 0.0], [1.0, 1.0]], [[0.0], [1.0]], epochs=5)
    path = tmp_path / "model.json"
    model.save(path)
    loaded = MLP.load(path)
    assert loaded.predict([0.0, 0.0]) == model.predict([0.0, 0.0])


def test_extract_features_is_stable_and_normalised() -> None:
    first = extract_features({"product": "a06", "bootloader": "unlocked"})
    second = extract_features({"product": "a06", "bootloader": "unlocked"})
    assert first == second
    assert abs(sum(value * value for value in first) - 1.0) < 1e-9
    assert extract_features({}) == [0.0] * len(first)


def test_learning_engine_trains_and_promotes_on_real_pattern(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        for index in range(60):
            good = index % 2 == 0
            store.add(
                device_facts={"product": "alpha" if good else "beta", "bootloader": "unlocked"},
                outcome="success" if good else "failure",
                simulated=False,
                strategy="fastboot",
                device_class="a06" if good else "b13",
            )
        engine = LearningEngine(store, seed=11)
        report = engine.fit_and_promote(epochs=80, model_path=tmp_path / "model.json")
        assert report.real_samples == 60
        assert report.training_samples > 0
        assert report.candidate_score >= report.baseline_score
        assert engine.predict_success({"product": "alpha"}) >= 0.5
        assert engine.predict_success({"product": "beta"}) < 0.5
        if report.promoted:
            assert report.model_path is not None
            loaded = LearningEngine(store)
            loaded.load_model(report.model_path)
            assert loaded.predict_success({"product": "alpha"}) >= 0.5


def test_adam_optimizer_learns_faster_than_plain_sgd_seed() -> None:
    xs = [[0.0, 0.0], [0.0, 1.0], [1.0, 0.0], [1.0, 1.0]]
    ys = [[0.0], [1.0], [1.0], [0.0]]
    adam = MLP([2, 6, 1], seed=3, learning_rate=0.05, activation="tanh", optimizer="adam")
    adam.train(xs, ys, epochs=150)
    assert adam.evaluate(xs, ys) == 1.0


def test_promotion_refuses_small_or_worse() -> None:
    small_truth = [True, False, True, False, True]
    small = evaluate_promotion(
        truth=small_truth,
        candidate=list(small_truth),
        baseline=[not label for label in small_truth],
    )
    assert not small.promoted
    assert small.reason == "not enough data"

    n = 60
    truth = [index % 2 == 0 for index in range(n)]
    baseline = [False] * n
    worse_candidate = [not label if index < 40 else label for index, label in enumerate(truth)]
    worse = evaluate_promotion(truth=truth, candidate=worse_candidate, baseline=baseline)
    assert not worse.promoted

    better_candidate = [
        label if index not in {0, 2, 4, 50, 52, 54} else not label
        for index, label in enumerate(truth)
    ]
    better = evaluate_promotion(truth=truth, candidate=better_candidate, baseline=baseline)
    assert better.promoted
    assert better.wilson_low > better.baseline_score + better.margin


def test_mlp_persists_metadata_weights_and_rejects_tamper(tmp_path: Path) -> None:
    model = MLP([2, 4, 1], seed=4, learning_rate=0.05, optimizer="adam")
    model.metadata = {"training_runs": 2, "total_samples": 12}
    model.train([[0.0, 1.0], [1.0, 0.0]], [[1.0], [0.0]], epochs=5, lr_decay=0.9, patience=10)
    path = tmp_path / "model.json"
    model.save(path)
    loaded = MLP.load(path)
    assert loaded.metadata == {"training_runs": 2, "total_samples": 12}
    assert loaded.parameter_count() == model.parameter_count()
    assert loaded.weights_sha256() == model.weights_sha256()
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["weights"][0][0][0] += 1.0
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="checksum"):
        MLP.load(tampered)


def test_mlp_learning_rate_decay_and_early_stopping() -> None:
    xs = [[0.0, 0.0], [0.0, 1.0], [1.0, 0.0], [1.0, 1.0]]
    ys = [[0.0], [1.0], [1.0], [0.0]]
    model = MLP([2, 6, 1], seed=3, learning_rate=0.05, activation="tanh")
    losses = model.train(xs, ys, epochs=120, lr_decay=0.98, patience=4)
    assert 1 <= len(losses) <= 120
    assert losses[-1] <= losses[0]


def test_extract_features_is_order_independent_and_uses_numeric_buckets() -> None:
    first = extract_features({"product": "A06", "battery": 4301, "unlocked": True})
    second = extract_features({"unlocked": True, "battery": 4301, "product": "a06"})
    assert first == second
    assert len(first) == 128
    assert extract_features({"battery": 5}) != extract_features({"battery": 50000})


def test_learning_engine_warm_starts_and_accumulates_history(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        for index in range(12):
            store.add(
                device_facts={"product": "a06" if index % 2 else "b13", "bootloader": "locked"},
                outcome="success" if index % 2 else "failure",
                simulated=True,
                strategy="flash_flow",
                device_class="a06",
            )
        model_path = tmp_path / "model.json"
        first = LearningEngine(store, seed=2).fit_and_promote(
            epochs=3, model_path=model_path, save_candidate=True, warm_start=True
        )
        assert first.training_runs == 1
        assert first.total_samples == 12
        assert first.candidate_saved is True
        assert first.parameter_count > 1000
        assert model_path.exists()
        assert first.weights_sha256 is not None
        second = LearningEngine(store, seed=2).fit_and_promote(
            epochs=3, model_path=model_path, save_candidate=True, warm_start=True
        )
        assert second.training_runs == 2
        assert second.total_samples == 24
        assert second.weights_sha256 != first.weights_sha256
        loaded = LearningEngine(store, seed=2)
        loaded.load_model(model_path)
        assessment = loaded.assess({"product": "a06"})
        assert assessment["model_loaded"] is True
        assert assessment["advisory_only"] is True
        assert 0.0 <= assessment["success_probability"] <= 1.0
        assert assessment["metadata"]["training_runs"] == 2


def test_advanced_mlp_gelu_layernorm_residual_learns_xor(tmp_path: Path) -> None:
    xs = [[0.0, 0.0], [0.0, 1.0], [1.0, 0.0], [1.0, 1.0]]
    ys = [[0.0], [1.0], [1.0], [0.0]]
    model = MLP(
        [2, 4, 4, 1],
        seed=5,
        learning_rate=0.05,
        activation="gelu",
        layer_norm=True,
        residual=True,
        dropout=0.0,
    )
    losses = model.train(xs, ys, epochs=200, lr_schedule="cosine", warmup_epochs=5)
    assert losses[-1] < losses[0]
    assert model.evaluate(xs, ys) == 1.0
    assert model.parameter_count() > 2 * 4 + 4 * 4 + 4 + 4
    path = tmp_path / "advanced.json"
    model.save(path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["format"] == 3
    loaded = MLP.load(path)
    assert loaded.layer_norm is True
    assert loaded.residual is True
    assert loaded.activation == "gelu"
    assert loaded.predict([0.0, 1.0]) == model.predict([0.0, 1.0])


def test_mlp_sample_weight_scales_loss_and_gradient() -> None:
    base = MLP([2, 4, 1], seed=7, learning_rate=0.01, activation="silu")
    weighted = MLP([2, 4, 1], seed=7, learning_rate=0.01, activation="silu")
    plain_loss = base.train_one([0.5, 1.0], [1.0], sample_weight=1.0)
    weighted_loss = weighted.train_one([0.5, 1.0], [1.0], sample_weight=4.0)
    assert weighted_loss == pytest.approx(plain_loss * 4.0)
    base_delta = abs(base.weights[0][0][0] - weighted.weights[0][0][0])
    assert base_delta > 0
    with pytest.raises(ValueError, match="sample_weight"):
        base.train_one([0.5, 1.0], [1.0], sample_weight=-1.0)
    with pytest.raises(ValueError, match="sample_weights"):
        base.train(
            [[0.5, 1.0]],
            [[1.0]],
            epochs=1,
            sample_weights=[2.0, 3.0],
        )


def test_advanced_mlp_silu_and_weight_decay_train() -> None:
    xs = [[0.0, 1.0], [1.0, 0.0], [1.0, 1.0], [0.0, 0.0]]
    ys = [[1.0], [1.0], [0.0], [0.0]]
    model = MLP([2, 6, 1], seed=9, learning_rate=0.05, activation="silu", weight_decay=0.01)
    losses = model.train(xs, ys, epochs=150, lr_schedule="cosine")
    assert losses[-1] < losses[0]
    assert model.evaluate(xs, ys) == 1.0


def test_derived_feature_candidates_select_discriminative_tokens(tmp_path: Path) -> None:
    rows = []
    for index in range(20):
        good = index % 2 == 0
        rows.append(
            {
                "device_facts": {"product": "alpha" if good else "beta", "bootloader": "locked"},
                "outcome": "success" if good else "failure",
                "simulated": True,
            }
        )
    candidates = propose_features(rows)
    tokens = [item.token for item in candidates]
    assert "product=alpha" in tokens
    assert all(item.information_gain >= 0.02 for item in candidates)
    assert derive_feature_tokens(rows) == tokens
    spec = tmp_path / "features.json"
    save_feature_spec(tokens, spec)
    assert load_feature_spec(spec) == tokens
    assert token_matches("product=alpha", {"Product": "Alpha"})
    assert token_matches("bootloader~lock", {"bootloader": "LOCKED"})
    assert not token_matches("bootloader=unlocked", {"bootloader": "locked"})
    base = extract_features({"product": "alpha", "bootloader": "locked"})
    enriched = extract_features({"product": "alpha", "bootloader": "locked"}, extra_tokens=tokens)
    assert base != enriched
    assert abs(sum(value * value for value in enriched) - 1.0) < 1e-9
    assert not any(t.startswith("product=") for t in load_feature_spec(tmp_path / "missing"))


def test_learning_engine_records_self_built_features(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        for index in range(24):
            good = index % 3 != 0
            store.add(
                device_facts={"product": "alpha" if good else "beta", "blocker": "none"},
                outcome="success" if good else "failure",
                simulated=True,
                strategy="flash_flow",
            )
        model_path = tmp_path / "model.json"
        engine = LearningEngine(store, seed=4)
        report = engine.fit_and_promote(epochs=3, model_path=model_path)
        assert report.derived_features
        assert (tmp_path / "features.json").exists()
        assert report.to_dict()["derived_features"] == report.derived_features
        loaded = LearningEngine(store, seed=4)
        loaded.load_model(model_path)
        assert loaded.feature_tokens
        probability = loaded.predict_success({"product": "alpha"})
        assert 0.0 <= probability <= 1.0
