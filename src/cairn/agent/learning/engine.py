"""Experience-driven learning engine.

It turns scrubbed experience rows into a fixed hashed feature space, trains a
deterministic MLP with Adam, scores it on held-out real attempts only, and
promotes a candidate only when the existing promotion gate accepts it.

Weights are real, explicit, and persisted: a saved model is warm-started on the
next training run so optimizer state and learned representations carry forward.
All learned output stays advisory and never influences the deterministic write
path (AGENTS.md rule 8).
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

FEATURE_DIM = 128
DEFAULT_HIDDEN = (64, 32, 16)


def _token_features(token: str) -> tuple[tuple[int, float], tuple[int, float]]:
    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=16).digest()
    first = int.from_bytes(digest[:8], "big")
    second = int.from_bytes(digest[8:], "big")
    return (
        (first % FEATURE_DIM, 1.0 if (first >> 63) == 0 else -1.0),
        (second % FEATURE_DIM, 1.0 if (second >> 63) == 0 else -1.0),
    )


def _numeric_bucket(value: float) -> str:
    magnitude = abs(value)
    if magnitude == 0:
        return "zero"
    if magnitude < 1:
        return "small"
    if magnitude < 10:
        return "unit"
    if magnitude < 1_000:
        return "medium"
    if magnitude < 1_000_000:
        return "large"
    return "huge"


def extract_features(facts: Mapping[str, Any]) -> list[float]:
    """Hashing-trick features for scrubbed device facts.

    The mapping is untrusted input. Only scalar values are used, keys are
    lower-cased and sorted for deterministic output, each token hashes to two
    signed buckets (reducing collision damage), numeric values add a magnitude
    bucket, and the vector is L2-normalised so one noisy field cannot dominate.
    """
    vector = [0.0] * FEATURE_DIM

    def add(digest_token: str, weight: float) -> None:
        (index_a, sign_a), (index_b, sign_b) = _token_features(digest_token)
        vector[index_a] += sign_a * weight
        vector[index_b] += sign_b * weight * 0.5

    for raw_key in sorted(facts, key=lambda item: str(item)):
        value = facts[raw_key]
        if value is None or isinstance(value, (dict, list, tuple)):
            continue
        key = str(raw_key).strip().lower()
        if not key:
            continue
        if isinstance(value, bool):
            text = "true" if value else "false"
            add(f"{key}={text}", 1.0)
            add(f"{key}#bool", 0.35)
        elif isinstance(value, (int, float)):
            number = float(value)
            add(f"{key}={number:g}", 1.0)
            add(f"{key}#bucket={_numeric_bucket(number)}", 0.45)
            add(f"{key}#sign={'pos' if number >= 0 else 'neg'}", 0.25)
        else:
            text = " ".join(str(value).strip().lower().split())
            add(f"{key}={text}", 1.0)
            add(f"{key}#present", 0.2)
            if len(text) > 12:
                # Long free-form values contribute a stable prefix token instead
                # of flooding the feature space with every word.
                add(f"{key}#prefix={text[:12]}", 0.3)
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
        fix = row.get("fix")
        if isinstance(fix, str) and fix.strip():
            enriched["fix"] = " ".join(fix.lower().split())[:120]
        errors = row.get("errors")
        blocker = ""
        if isinstance(errors, dict):
            reason = errors.get("reason") or errors.get("error")
            if isinstance(reason, str):
                blocker = reason
        elif isinstance(errors, str):
            blocker = errors
        if blocker.strip():
            enriched["blocker"] = " ".join(blocker.lower().split())[:120]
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
    parameter_count: int = 0
    weights_sha256: str | None = None
    training_runs: int = 0
    total_samples: int = 0
    loss_start: float | None = None
    loss_end: float | None = None
    candidate_saved: bool = False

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
            "parameter_count": self.parameter_count,
            "weights_sha256": self.weights_sha256,
            "training_runs": self.training_runs,
            "total_samples": self.total_samples,
            "loss_start": self.loss_start,
            "loss_end": self.loss_end,
            "candidate_saved": self.candidate_saved,
        }


class LearningEngine:
    """Train, evaluate, persist, and promote a success predictor from experiences."""

    def __init__(
        self,
        store: ExperienceStore,
        *,
        feature_dim: int = FEATURE_DIM,
        hidden: tuple[int, ...] = DEFAULT_HIDDEN,
        seed: int = 7,
        learning_rate: float = 0.01,
        weight_decay: float = 1e-4,
        early_stopping_patience: int = 12,
        lr_decay: float = 0.995,
    ) -> None:
        if feature_dim != FEATURE_DIM:
            raise ValueError("feature dimension is pinned to FEATURE_DIM for compatibility")
        self.store = store
        self.feature_dim = feature_dim
        self.hidden = hidden
        self.seed = seed
        self.learning_rate = learning_rate
        self.weight_decay = weight_decay
        self.early_stopping_patience = early_stopping_patience
        self.lr_decay = lr_decay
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

    def _expected_layer_sizes(self) -> list[int]:
        return [self.feature_dim, *self.hidden, 1]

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
        warm_start: bool = True,
        max_training_rows: int = 5000,
        save_candidate: bool = True,
    ) -> LearningReport:
        rows = self.store.list_outcomes(limit=max_training_rows, real_only=real_only_training)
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

        if warm_start and model_path is not None and model_path.exists() and self.model is None:
            try:
                loaded = MLP.load(model_path)
            except (OSError, ValueError, KeyError, TypeError):
                loaded = None
            if loaded is not None and loaded.layer_sizes == self._expected_layer_sizes():
                self.model = loaded
        if self.model is None or self.model.layer_sizes != self._expected_layer_sizes():
            self.model = self.new_model()

        prior_metadata = dict(self.model.metadata)
        prior_runs = int(prior_metadata.get("training_runs", 0) or 0)
        prior_total = int(prior_metadata.get("total_samples", 0) or 0)
        losses = self.model.train(
            xs,
            ys,
            epochs=max(1, epochs),
            shuffle=True,
            seed=self.seed,
            lr_decay=self.lr_decay,
            patience=self.early_stopping_patience,
        )
        val_xs, val_ys = rows_to_dataset(holdout)
        real_labels = [label[0] for label in val_ys]
        positive_rate = (
            sum(1 for label in real_labels if label >= 0.5) / len(real_labels)
            if real_labels
            else 0.0
        )
        baseline_score = max(positive_rate, 1.0 - positive_rate) if real_labels else 0.0
        candidate_score = self.model.evaluate(val_xs, val_ys) if val_xs else 0.0
        decision: PromotionDecision = evaluate_promotion(
            candidate_score=candidate_score,
            baseline_score=baseline_score,
            real_samples=real_samples,
            min_samples=min_samples,
        )
        training_runs = prior_runs + 1
        total_samples = prior_total + len(xs)
        metadata: dict[str, Any] = dict(prior_metadata)
        metadata.update(
            {
                "format": 2,
                "feature_dim": self.feature_dim,
                "hidden": list(self.hidden),
                "training_runs": training_runs,
                "total_samples": total_samples,
                "last_training_samples": len(xs),
                "last_real_samples": real_samples,
                "last_simulated_samples": len(simulated_rows),
                "last_baseline_score": round(baseline_score, 4),
                "last_candidate_score": round(candidate_score, 4),
                "last_promoted": decision.promoted,
                "last_reason": decision.reason,
            }
        )
        self.model.metadata = metadata
        saved_path: str | None = None
        candidate_saved = False
        if model_path is not None and (decision.promoted or save_candidate):
            self.model.save(model_path)
            saved_path = str(model_path)
            candidate_saved = True
        return LearningReport(
            promoted=decision.promoted,
            reason=decision.reason,
            baseline_score=round(baseline_score, 4),
            candidate_score=round(candidate_score, 4),
            real_samples=real_samples,
            simulated_samples=len(simulated_rows),
            training_samples=len(xs),
            epochs=len(losses),
            model_path=saved_path,
            parameter_count=self.model.parameter_count(),
            weights_sha256=self.model.weights_sha256(),
            training_runs=training_runs,
            total_samples=total_samples,
            loss_start=round(losses[0], 6) if losses else None,
            loss_end=round(losses[-1], 6) if losses else None,
            candidate_saved=candidate_saved,
        )

    def predict_success(self, facts: Mapping[str, Any]) -> float:
        if self.model is None:
            raise RuntimeError("no trained model; call fit_and_promote or load first")
        return float(self.model.predict(extract_features(facts))[0])

    def assess(self, facts: Mapping[str, Any]) -> dict[str, Any]:
        """Advisory prediction plus model provenance for the agent."""
        if self.model is None:
            return {"model_loaded": False, "note": "no trained model is loaded yet"}
        return {
            "model_loaded": True,
            "success_probability": round(self.predict_success(facts), 4),
            "parameter_count": self.model.parameter_count(),
            "weights_sha256": self.model.weights_sha256(),
            "metadata": dict(self.model.metadata),
            "advisory_only": True,
        }

    def load_model(self, path: str | Path) -> None:
        self.model = MLP.load(path)
        if self.model.layer_sizes[0] != self.feature_dim:
            raise ValueError("model feature dimension does not match this engine")
