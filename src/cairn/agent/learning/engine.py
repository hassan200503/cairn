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

import contextlib
import hashlib
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from cairn.agent.learning.estimates import BayesianEstimator
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.learning.modeling import abstention_decision
from cairn.agent.learning.network import MLP, MODEL_FORMAT_VERSION
from cairn.agent.learning.policy import (
    FEATURE_POLICY_VERSION,
    grouped_time_split,
    predecision_facts,
    rule_predicts_success,
)
from cairn.agent.learning.promotion import PromotionDecision, evaluate_promotion
from cairn.evolve.features import (
    derive_feature_tokens,
    load_feature_spec,
    save_feature_spec,
    token_matches,
)

FEATURE_DIM = 128
# Higher-capacity residual GELU stack (~41.7k parameters at the pinned feature
# width) with priority sample weighting for blocker failures (ADR-066).
DEFAULT_HIDDEN = (64, 64, 32)
SAMPLE_WEIGHT_SUCCESS = 1.0
SAMPLE_WEIGHT_FAILURE = 2.0
SAMPLE_WEIGHT_BLOCKER = 4.0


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


def extract_features(
    facts: Mapping[str, Any], *, extra_tokens: Sequence[str] | None = None
) -> list[float]:
    """Hashing-trick features for scrubbed device facts.

    The mapping is untrusted input. Only scalar values are used, keys are
    lower-cased and sorted for deterministic output, each token hashes to two
    signed buckets (reducing collision damage), numeric values add a magnitude
    bucket, pairwise interactions add a second-order signal, derived self-built
    predicates add selected boolean features, and the vector is L2-normalised so
    one noisy field cannot dominate.
    """
    vector = [0.0] * FEATURE_DIM

    def add(digest_token: str, weight: float) -> None:
        (index_a, sign_a), (index_b, sign_b) = _token_features(digest_token)
        vector[index_a] += sign_a * weight
        vector[index_b] += sign_b * weight * 0.5

    scalar_tokens: list[tuple[str, str]] = []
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
            scalar_tokens.append((key, text))
        elif isinstance(value, (int, float)):
            number = float(value)
            add(f"{key}={number:g}", 1.0)
            add(f"{key}#bucket={_numeric_bucket(number)}", 0.45)
            add(f"{key}#sign={'pos' if number >= 0 else 'neg'}", 0.25)
            scalar_tokens.append((key, f"{number:g}"))
        else:
            text = " ".join(str(value).strip().lower().split())
            add(f"{key}={text}", 1.0)
            add(f"{key}#present", 0.2)
            if len(text) > 12:
                # Long free-form values contribute a stable prefix token instead
                # of flooding the feature space with every word.
                add(f"{key}#prefix={text[:12]}", 0.3)
            scalar_tokens.append((key, text))
    # Second-order interaction tokens give the network a signal for combinations
    # such as product plus bootloader state without exploding the vector size.
    limited = scalar_tokens[:8]
    for first in range(len(limited)):
        for second in range(first + 1, len(limited)):
            key_a, value_a = limited[first]
            key_b, value_b = limited[second]
            add(f"{key_a}={value_a}|{key_b}={value_b}", 0.25)
    for token in extra_tokens or ():
        if token_matches(token, facts):
            add(f"derived:{token}", 1.2)
    norm = math.sqrt(sum(value * value for value in vector))
    if norm > 0:
        vector = [value / norm for value in vector]
    return vector


def _row_source(row: Mapping[str, Any]) -> str:
    source = row.get("source")
    if isinstance(source, str) and source.strip():
        return source.strip()
    return "simulated_flow" if row.get("simulated") else "real_flow"


def _source_counts(rows: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        source = _row_source(row)
        counts[source] = counts.get(source, 0) + 1
    return dict(sorted(counts.items()))


def sample_weights_for_rows(
    rows: Sequence[Mapping[str, Any]],
    *,
    source_multipliers: Mapping[str, float] | None = None,
    class_balance_ratio: float | None = None,
) -> list[float]:
    """Priority weights: blocker failures get the most gradient attention.

    Deep training can pass per-source multipliers so cited real incidents carry
    more gradient than near-duplicate simulated rows, and a class-balance ratio
    so the failure-heavy critical-scenario curriculum cannot collapse the model
    to always predict failure. Within each class the priority ordering
    (blocker > failure, real/incident > simulated) is preserved. The weights are
    advisory tolerances only and never feed a safety decision (AGENTS.md rule 8).
    """
    multipliers = source_multipliers or {}
    if class_balance_ratio is not None and (
        not math.isfinite(class_balance_ratio) or class_balance_ratio <= 0
    ):
        raise ValueError("class_balance_ratio must be finite and positive")
    weights: list[float] = []
    outcomes: list[bool] = []
    for row in rows:
        is_success = row.get("outcome") == "success"
        outcomes.append(is_success)
        if is_success:
            base = SAMPLE_WEIGHT_SUCCESS
        else:
            errors = row.get("errors")
            blocker = ""
            if isinstance(errors, Mapping):
                reason = errors.get("reason") or errors.get("error")
                if isinstance(reason, str):
                    blocker = reason
            elif isinstance(errors, str):
                blocker = errors
            base = SAMPLE_WEIGHT_BLOCKER if blocker.strip() else SAMPLE_WEIGHT_FAILURE
        multiplier = float(multipliers.get(_row_source(row), 1.0))
        if not math.isfinite(multiplier) or multiplier < 0:
            raise ValueError("source weight multipliers must be finite and non-negative")
        weights.append(base * multiplier)
    if class_balance_ratio is not None and weights:
        positive = [index for index, is_success in enumerate(outcomes) if is_success]
        negative = [index for index, is_success in enumerate(outcomes) if not is_success]
        if positive and negative:
            positive_avg = sum(weights[index] for index in positive) / len(positive)
            negative_avg = sum(weights[index] for index in negative) / len(negative)
            if positive_avg > 0:
                for index in positive:
                    weights[index] *= 1.0 / positive_avg
            if negative_avg > 0:
                for index in negative:
                    weights[index] *= class_balance_ratio / negative_avg
    return weights


def rows_to_dataset(
    rows: Sequence[Mapping[str, Any]], *, extra_tokens: Sequence[str] | None = None
) -> tuple[list[list[float]], list[list[float]]]:
    xs: list[list[float]] = []
    ys: list[list[float]] = []
    for row in rows:
        facts = row.get("device_facts")
        if not isinstance(facts, Mapping):
            facts = {}
        # Only pre-decision facts may become features. Post-outcome fields
        # (fix, errors/blocker, failure_class, citations, achieved verification
        # level) would leak the label, so the allow-list drops them.
        enriched = predecision_facts(facts)
        for key in ("strategy", "device_class"):
            value = row.get(key)
            if isinstance(value, str) and value.strip() and key not in enriched:
                enriched[key] = value
        # Keep one vector per row even when no pre-decision fact is present so
        # holdout predictions and baselines always stay aligned with the labels.
        xs.append(extract_features(enriched, extra_tokens=extra_tokens))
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
    derived_features: list[str] | None = None
    weighted_samples: int = 0
    max_sample_weight: float = 1.0
    holdout_samples: int = 0
    holdout_correct: int = 0
    source_counts: dict[str, int] | None = None
    class_balance_ratio: float | None = None
    baseline_correct: int = 0
    wilson_low: float = 0.0
    wilson_high: float = 0.0
    p_value: float = 1.0
    costly_errors: int = 0
    costly_error_upper: float = 1.0
    feature_policy_version: int = FEATURE_POLICY_VERSION
    holdout_sealed: bool = False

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
            "derived_features": list(self.derived_features or []),
            "weighted_samples": self.weighted_samples,
            "max_sample_weight": self.max_sample_weight,
            "holdout_samples": self.holdout_samples,
            "holdout_correct": self.holdout_correct,
            "source_counts": dict(self.source_counts or {}),
            "class_balance_ratio": self.class_balance_ratio,
            "baseline_correct": self.baseline_correct,
            "wilson_low": self.wilson_low,
            "wilson_high": self.wilson_high,
            "p_value": self.p_value,
            "costly_errors": self.costly_errors,
            "costly_error_upper": self.costly_error_upper,
            "feature_policy_version": self.feature_policy_version,
            "holdout_sealed": self.holdout_sealed,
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
        self.feature_tokens: list[str] = []

    def new_model(self) -> MLP:
        return MLP(
            [self.feature_dim, *self.hidden, 1],
            seed=self.seed,
            learning_rate=self.learning_rate,
            activation="gelu",
            optimizer="adam",
            weight_decay=self.weight_decay,
            layer_norm=True,
            residual=True,
            dropout=0.05,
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
        source: str | None = None,
        source_key: str | None = None,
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
            source=source,
            source_key=source_key,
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
        warm_start: bool = False,
        max_training_rows: int = 5000,
        save_candidate: bool = True,
        source_weight_multipliers: Mapping[str, float] | None = None,
        class_balance_ratio: float | None = None,
    ) -> LearningReport:
        rows = self.store.list_outcomes(limit=max_training_rows, real_only=real_only_training)
        real_rows = [row for row in rows if not row.get("simulated")]
        simulated_rows = [row for row in rows if row.get("simulated")]
        real_samples = len(real_rows)
        source_counts = _source_counts(rows)
        # Grouped time-ordered holdout: rows that share an event or a
        # device/operation fingerprint stay in the same split (policy.py).
        train_real_indices, holdout_indices = grouped_time_split(real_rows)
        holdout = [real_rows[index] for index in holdout_indices]
        train_real = [real_rows[index] for index in train_real_indices]
        train_rows = list(train_real) + ([] if real_only_training else list(simulated_rows))
        # Derive advisory boolean features from the training rows only, so the
        # holdout never leaks into feature selection (ADR-063).
        derived_tokens = derive_feature_tokens(train_rows) if train_rows else []
        if model_path is not None and derived_tokens:
            with contextlib.suppress(OSError):
                save_feature_spec(derived_tokens, model_path.with_name("features.json"))
        xs, ys = rows_to_dataset(train_rows, extra_tokens=derived_tokens)
        sample_weights = sample_weights_for_rows(
            train_rows,
            source_multipliers=source_weight_multipliers,
            class_balance_ratio=class_balance_ratio,
        )
        weighted_samples = sum(1 for weight in sample_weights if weight > SAMPLE_WEIGHT_SUCCESS)
        max_sample_weight = max(sample_weights, default=1.0)
        result = LearningReport(
            promoted=False,
            reason="no training data",
            baseline_score=0.0,
            candidate_score=0.0,
            real_samples=real_samples,
            simulated_samples=len(simulated_rows),
            training_samples=len(xs),
            epochs=epochs,
            derived_features=derived_tokens,
            weighted_samples=weighted_samples,
            max_sample_weight=max_sample_weight,
            holdout_samples=len(holdout),
            source_counts=source_counts,
            class_balance_ratio=class_balance_ratio,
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
        if (
            not warm_start
            or self.model is None
            or self.model.layer_sizes != self._expected_layer_sizes()
        ):
            # A gate candidate must be trained fresh unless warm start was
            # explicitly requested; reusing old weights could leak past holds.
            self.model = self.new_model()
        self.feature_tokens = list(self.model.metadata.get("derived_features", []) or [])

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
            lr_schedule="cosine",
            warmup_epochs=2,
            sample_weights=sample_weights,
        )
        val_xs, val_ys = rows_to_dataset(holdout, extra_tokens=derived_tokens)
        # The majority baseline is learned on the training rows only and then
        # applied to the holdout; it never peeks at holdout labels.
        train_y = [score[0] >= 0.5 for score in rows_to_dataset(train_real)[1]]
        majority_success = (
            sum(1 for label in train_y if label) * 2 >= len(train_y) if train_y else False
        )
        truth = [bool(y[0] >= 0.5) for y in val_ys]
        baseline_pred = [majority_success for _ in truth]
        rules_pred = [rule_predicts_success(row) for row in holdout]
        candidate_pred = [float(self.model.predict(list(x))[0]) >= 0.5 for x in val_xs]
        holdout_sealed = bool(holdout) and all(
            (row.get("dataset_split") or "development") == "sealed_holdout" for row in holdout
        )
        decision: PromotionDecision = evaluate_promotion(
            truth=truth,
            candidate=candidate_pred,
            baseline=baseline_pred,
            min_holdout_samples=max(min_samples, 1),
            extra_baselines={"rules": rules_pred},
        )
        if decision.promoted and not holdout_sealed:
            # A development holdout is never a promotion basis (ADR-071/073).
            decision = replace(
                decision,
                promoted=False,
                reason="holdout is not sealed",
            )
        baseline_score = decision.baseline_score
        candidate_score = decision.candidate_score
        holdout_correct = decision.candidate_correct
        training_runs = prior_runs + 1
        total_samples = prior_total + len(xs)
        metadata: dict[str, Any] = dict(prior_metadata)
        metadata.update(
            {
                "format": MODEL_FORMAT_VERSION,
                "feature_dim": self.feature_dim,
                "hidden": list(self.hidden),
                "training_runs": training_runs,
                "total_samples": total_samples,
                "last_training_samples": len(xs),
                "last_real_samples": real_samples,
                "last_simulated_samples": len(simulated_rows),
                "last_holdout_samples": len(holdout),
                "last_holdout_correct": holdout_correct,
                "last_source_counts": source_counts,
                "last_baseline_score": round(baseline_score, 4),
                "last_candidate_score": round(candidate_score, 4),
                "last_baseline_correct": decision.baseline_correct,
                "last_wilson_low": decision.wilson_low,
                "last_wilson_high": decision.wilson_high,
                "last_p_value": decision.p_value,
                "last_costly_errors": decision.costly_errors,
                "last_costly_error_upper": decision.costly_error_upper,
                "feature_policy_version": FEATURE_POLICY_VERSION,
                "last_promoted": decision.promoted,
                "last_reason": decision.reason,
                "last_holdout_sealed": holdout_sealed,
                "derived_features": list(derived_tokens),
                "sample_weight_policy": {
                    "success": SAMPLE_WEIGHT_SUCCESS,
                    "failure": SAMPLE_WEIGHT_FAILURE,
                    "blocker_failure": SAMPLE_WEIGHT_BLOCKER,
                    "source_multipliers": dict(source_weight_multipliers or {}),
                    "class_balance_ratio": class_balance_ratio,
                },
                "last_weighted_samples": weighted_samples,
                "last_max_sample_weight": max_sample_weight,
                "last_warm_started": warm_start,
            }
        )
        self.model.metadata = metadata
        self.feature_tokens = list(derived_tokens)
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
            derived_features=derived_tokens,
            weighted_samples=weighted_samples,
            max_sample_weight=max_sample_weight,
            holdout_samples=len(holdout),
            holdout_correct=holdout_correct,
            source_counts=source_counts,
            class_balance_ratio=class_balance_ratio,
            baseline_correct=decision.baseline_correct,
            wilson_low=decision.wilson_low,
            wilson_high=decision.wilson_high,
            p_value=decision.p_value,
            costly_errors=decision.costly_errors,
            costly_error_upper=decision.costly_error_upper,
            holdout_sealed=holdout_sealed,
        )

    def predict_success(self, facts: Mapping[str, Any]) -> float:
        if self.model is None:
            raise RuntimeError("no trained model; call fit_and_promote or load first")
        tokens = self.feature_tokens
        if not tokens:
            stored = self.model.metadata.get("derived_features")
            if isinstance(stored, list):
                tokens = [str(token) for token in stored]
        raw = float(
            self.model.predict(extract_features(predecision_facts(facts), extra_tokens=tokens))[0]
        )
        return max(0.0, min(1.0, raw))

    def assess(self, facts: Mapping[str, Any], *, abstain_band: float = 0.10) -> dict[str, Any]:
        """Advisory prediction with abstention plus model provenance for the agent."""
        if self.model is None:
            return {"model_loaded": False, "note": "no trained model is loaded yet"}
        probability = self.predict_success(facts)
        decision, abstained = abstention_decision(probability, band=abstain_band)
        return {
            "model_loaded": True,
            "success_probability": round(probability, 4),
            "decision": decision,
            "abstained": abstained,
            "abstain_band": abstain_band,
            "confidence": round(max(probability, 1.0 - probability), 4),
            "calibrated": False,
            "parameter_count": self.model.parameter_count(),
            "weights_sha256": self.model.weights_sha256(),
            "metadata": dict(self.model.metadata),
            "advisory_only": True,
        }

    def load_model(self, path: str | Path) -> None:
        self.model = MLP.load(path)
        if self.model.layer_sizes[0] != self.feature_dim:
            raise ValueError("model feature dimension does not match this engine")
        self.feature_tokens = list(self.model.metadata.get("derived_features", []) or [])
        spec_tokens = load_feature_spec(Path(path).with_name("features.json"))
        if spec_tokens and not self.feature_tokens:
            self.feature_tokens = spec_tokens
