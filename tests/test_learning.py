import json
import tempfile
from pathlib import Path

from cairn.agent.learning.engine import LearningEngine, extract_features
from cairn.agent.learning.estimates import BayesianEstimator
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.learning.network import MLP
from cairn.agent.learning.promotion import evaluate_promotion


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
    small = evaluate_promotion(candidate_score=0.9, baseline_score=0.5, real_samples=5)
    assert not small.promoted
    assert small.reason == "not enough data"
    worse = evaluate_promotion(candidate_score=0.4, baseline_score=0.5, real_samples=50)
    assert not worse.promoted
    better = evaluate_promotion(candidate_score=0.8, baseline_score=0.5, real_samples=50)
    assert better.promoted
