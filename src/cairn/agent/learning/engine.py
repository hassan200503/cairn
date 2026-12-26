"""Experience-driven learning engine.

It turns scrubbed experience rows into a fixed hashed feature space, trains a
deterministic MLP with Adam, scores it on held-out real attempts only, and
promotes a candidate only when the existing promotion gate accepts it.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cairn.agent.learning.estimates import BayesianEstimator
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.learning.network import MLP
from cairn.agent.learning.promotion import PromotionDecision, evaluate_promotion

FEATURE_DIM = 64
DEFAULT_HIDDEN = (32, 16)


def _hash_token(token: str) -> tuple[int, float]:
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
    value = int.from_bytes(digest, "big")
    index = value % FEATURE_DIM
    sign = 1.0 if (value >> 63) == 0 else -1.0
    return index, sign


def extract_features(facts: Mapping[str, Any]) -> list[float]:
    """Hashing-trick features for scrubbed device facts.

    The mapping is untrusted input. Only scalar values are used, keys are
    lower-cased, and the vector is L2-normalised so one noisy field cannot
    dominate.
    """
    vector = [0.0] * FEATURE_DIM
    for key, value in facts.items():
        if value is None or isinstance(value, (dict, list, tuple)):
            continue
        token = f"{str(key).strip().lower()}={str(value).strip().lower()}"
        index, sign = _hash_token(token)
        vector[index] += sign
    norm = math.sqrt(sum(value * value for value in vector))
    if norm > 0:
        vector = [value / norm for value in vector]
    return vector


def rows_to_dataset(
    rows: Sequence[Mapping[str, Any]],
) -> tuple[list[list[float]], list[list[float]]]:
    xs: list[list[float]] = []
    ys: list[list[float]] = []
    for row in rows:
        facts = row.get("device_facts")
        if not isinstance(facts, Mapping):
            facts = {}
        enriched = dict(facts)
        if row.get("strategy"):
            enriched["strategy"] = row["strategy"]
        if row.get("device_class"):
            enriched["device_class"] = row["device_class"]
        if not enriched:
            continue
        xs.append(extract_features(enriched))
        ys.append([1.0 if row.get("outcome") == "success" else 0.0])
    return xs, ys


@dataclass(slots=True)
class LearningReport:
    promoted: bool
    reason: str
    baseline_score: float
    candidate_score: float
    real_samples: int
    simulated_samples: int
    training_samples: int
    epochs: int
    model_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "promoted": self.promoted,
            "reason": self.reason,
            "baseline_score": self.baseline_score,
            "candidate_score": self.candidate_score,
            "real_samples": self.real_samples,
            "simulated_samples": self.simulated_samples,
            "training_samples": self.training_samples,
            "epochs": self.epochs,
            "model_path": self.model_path,
        }


def _accuracy(labels: Sequence[float], target: float) -> float:
    if not labels:
        return 0.0
    correct = sum(1 for label in labels if (label >= 0.5) == (target >= 0.5))
    return correct / len(labels)


class LearningEngine:
    """Train, evaluate, and promote a success predictor from experiences."""

    def __init__(
        self,
        store: ExperienceStore,
        *,
        feature_dim: int = FEATURE_DIM,
        hidden: tuple[int, ...] = DEFAULT_HIDDEN,
        seed: int = 7,
        learning_rate: float = 0.01,
        weight_decay: float = 1e-4,
    ) -> None:
        if feature_dim != FEATURE_DIM:
            raise ValueError("feature dimension is pinned to FEATURE_DIM for compatibility")
        self.store = store
        self.feature_dim = feature_dim
        self.hidden = hidden
        self.seed = seed
        self.learning_rate = learning_rate
        self.weight_decay = weight_decay
        self.estimator = BayesianEstimator()
        self.model: MLP | None = None

    def new_model(self) -> MLP:
        return MLP(
            [self.feature_dim, *self.hidden, 1],
            seed=self.seed,
            learning_rate=self.learning_rate,
            activation="relu",
            optimizer="adam",
            weight_decay=self.weight_decay,
        )

    def observe(
        self,
        device_facts: Mapping[str, Any],
        outcome: str,
        *,
        simulated: bool,
        strategy: str | None = None,
        device_class: str | None = None,
        firmware_hash: str | None = None,
        errors: Any = None,
        fix: str | None = None,
    ) -> int:
        """Record one attempt and keep the online Bayesian estimate current."""
        row_id = self.store.add(
            device_facts=device_facts,
            outcome=outcome,
            simulated=simulated,
            strategy=strategy,
            device_class=device_class,
            firmware_hash=firmware_hash,
            errors=errors,
            fix=fix,
        )
        if strategy is not None:
            self.estimator.update(device_class or "unknown", strategy, outcome == "success")
        return row_id

    def fit_and_promote(
        self,
        *,
        epochs: int = 120,
        min_samples: int = 30,
        model_path: Path | None = None,
        real_only_training: bool = False,
    ) -> LearningReport:
        rows = self.store.list_outcomes(limit=5000, real_only=real_only_training)
        real_rows = [row for row in rows if not row.get("simulated")]
        simulated_rows = [row for row in rows if row.get("simulated")]
        real_samples = len(real_rows)
        # Hold out the newest 20% of real attempts for honest scoring.
        holdout_count = max(1, real_samples // 5) if real_samples >= 2 else 0
        holdout = real_rows[:holdout_count]
        train_real = real_rows[holdout_count:]
        train_rows = list(train_real) + ([] if real_only_training else list(simulated_rows))
        xs, ys = rows_to_dataset(train_rows)
        result = LearningReport(
            promoted=False,
            reason="no training data",
            baseline_score=0.0,
            candidate_score=0.0,
            real_samples=real_samples,
            simulated_samples=len(simulated_rows),
            training_samples=len(xs),
            epochs=epochs,
        )
        if not xs:
            return result
        model = self.new_model()
        model.train(xs, ys, epochs=max(1, epochs), shuffle=True, seed=self.seed)
        self.model = model
        val_xs, val_ys = rows_to_dataset(holdout)
        real_labels = [label[0] for label in val_ys]
        positive_rate = (
            sum(1 for label in real_labels if label >= 0.5) / len(real_labels)
            if real_labels
            else 0.0
        )
        baseline_score = max(positive_rate, 1.0 - positive_rate) if real_labels else 0.0
        candidate_score = model.evaluate(val_xs, val_ys) if val_xs else 0.0
        decision: PromotionDecision = evaluate_promotion(
            candidate_score=candidate_score,
            baseline_score=baseline_score,
            real_samples=real_samples,
            min_samples=min_samples,
        )
        saved_path: str | None = None
        if decision.promoted and model_path is not None:
            model_path.parent.mkdir(parents=True, exist_ok=True)
            model.save(model_path)
            saved_path = str(model_path)
        return LearningReport(
            promoted=decision.promoted,
            reason=decision.reason,
            baseline_score=round(baseline_score, 4),
            candidate_score=round(candidate_score, 4),
            real_samples=real_samples,
            simulated_samples=len(simulated_rows),
            training_samples=len(xs),
            epochs=epochs,
            model_path=saved_path,
        )

    def predict_success(self, facts: Mapping[str, Any]) -> float:
        if self.model is None:
            raise RuntimeError("no trained model; call fit_and_promote or load first")
        return float(self.model.predict(extract_features(facts))[0])

    def load_model(self, path: str | Path) -> None:
        self.model = MLP.load(path)
        if self.model.layer_sizes[0] != self.feature_dim:
            raise ValueError("model feature dimension does not match this engine")
