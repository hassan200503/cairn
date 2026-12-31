"""Trustworthy evaluation for the learning system.

One reproducible report compares paired baselines and models on the same
grouped, time-ordered development split of real rows. Every metric carries n,
raw counts, a Wilson interval, and the baseline it is compared with. Simulated
rows are never evaluated. The current 14 real rows are development data: the
report states plainly that the promotion gate must refuse at this size.
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence
from typing import Any

from cairn.agent.learning.data_engine import (
    build_datasheet,
    read_sealed_holdout,
    required_holdout_size,
)
from cairn.agent.learning.engine import DEFAULT_HIDDEN, FEATURE_DIM, rows_to_dataset
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.learning.modeling import (
    abstention_decision,
    expected_calibration_error,
)
from cairn.agent.learning.network import MLP
from cairn.agent.learning.policy import (
    FEATURE_POLICY_VERSION,
    entity_group_keys,
    grouped_time_split,
    rule_predicts_success,
)
from cairn.agent.learning.promotion import (
    ALPHA,
    MAX_COSTLY_ERROR_UPPER,
    MIN_HOLDOUT_SAMPLES,
    PROMOTION_MARGIN,
    evaluate_promotion,
)
from cairn.agent.learning.reproducibility import provenance
from cairn.agent.learning.rollout import Stage, evaluate_stage_entry
from cairn.agent.learning.stats import exact_mcnemar_one_sided, wilson_interval
from cairn.evolve.features import derive_feature_tokens


class LogisticRegression:
    """Deterministic L2-regularised logistic regression in stdlib Python."""

    def __init__(self, *, learning_rate: float = 0.5, l2: float = 0.01, epochs: int = 400) -> None:
        self.learning_rate = learning_rate
        self.l2 = l2
        self.epochs = epochs
        self.weights = [0.0] * FEATURE_DIM
        self.bias = 0.0

    @staticmethod
    def _sigmoid(value: float) -> float:
        if value >= 0:
            return 1.0 / (1.0 + math.exp(-value))
        exponent = math.exp(value)
        return exponent / (1.0 + exponent)

    def fit(self, xs: Sequence[Sequence[float]], ys: Sequence[bool]) -> LogisticRegression:
        count = len(xs)
        if count == 0:
            return self
        for _ in range(max(1, self.epochs)):
            grad_w = [0.0] * FEATURE_DIM
            grad_b = 0.0
            for x, label in zip(xs, ys, strict=True):
                logit = self.bias + sum(
                    weight * feature for weight, feature in zip(self.weights, x, strict=True)
                )
                error = self._sigmoid(logit) - (1.0 if label else 0.0)
                for index, feature in enumerate(x):
                    grad_w[index] += error * feature
                grad_b += error
            scale = 1.0 / count
            for index in range(FEATURE_DIM):
                self.weights[index] -= self.learning_rate * (
                    grad_w[index] * scale + self.l2 * self.weights[index]
                )
            self.bias -= self.learning_rate * grad_b * scale
        return self

    def predict_probability(self, x: Sequence[float]) -> float:
        logit = self.bias + sum(
            weight * feature for weight, feature in zip(self.weights, x, strict=True)
        )
        return self._sigmoid(logit)


def _metric_block(
    truth: Sequence[bool],
    predictions: Mapping[str, Sequence[bool]],
    baseline_predictions: Mapping[str, Sequence[bool]],
    *,
    probabilities: Mapping[str, Sequence[float]] | None = None,
) -> dict[str, dict[str, Any]]:
    metrics: dict[str, dict[str, Any]] = {}
    prob_map = probabilities or {}
    for name, predicted in predictions.items():
        n = len(truth)
        tp = sum(1 for t, p in zip(truth, predicted, strict=True) if t and p)
        tn = sum(1 for t, p in zip(truth, predicted, strict=True) if not t and not p)
        fp = sum(1 for t, p in zip(truth, predicted, strict=True) if not t and p)
        fn = sum(1 for t, p in zip(truth, predicted, strict=True) if t and not p)
        correct = tp + tn
        low, high = wilson_interval(correct, n)
        _, costly_upper = wilson_interval(fp, n)
        paired: dict[str, dict[str, Any]] = {}
        for base_name, base_pred in baseline_predictions.items():
            if base_name == name:
                continue
            candidate_only = sum(
                1 for t, p, b in zip(truth, predicted, base_pred, strict=True) if p == t and b != t
            )
            base_only = sum(
                1 for t, p, b in zip(truth, predicted, base_pred, strict=True) if b == t and p != t
            )
            paired[base_name] = {
                "candidate_only_correct": candidate_only,
                "baseline_only_correct": base_only,
                "p_value": round(exact_mcnemar_one_sided(candidate_only, base_only), 6),
            }
        block: dict[str, Any] = {
            "n": n,
            "correct": correct,
            "tp": tp,
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "accuracy": round(correct / n, 4) if n else 0.0,
            "wilson_low": round(low, 4),
            "wilson_high": round(high, 4),
            "costly_errors": fp,
            "costly_error_upper": round(costly_upper, 4),
            "paired_vs_baselines": paired,
        }
        probs = prob_map.get(name)
        if probs is not None and len(probs) == n:
            calibration = expected_calibration_error(probs, truth)
            decisions = [abstention_decision(p) for p in probs]
            answered = [d for d, abstained in decisions if not abstained]
            answered_correct = sum(
                1
                for t, (decision, abstained) in zip(truth, decisions, strict=True)
                if not abstained and decision == ("success" if t else "failure")
            )
            answered_n = len(answered)
            block["calibration"] = calibration
            block["abstention"] = {
                "n": n,
                "abstained": n - answered_n,
                "answered": answered_n,
                "coverage": round(answered_n / n, 4) if n else 0.0,
                "answered_correct": answered_correct,
                "answered_accuracy": round(answered_correct / answered_n, 4)
                if answered_n
                else None,
            }
        metrics[name] = block
    return metrics


def _fit_and_predict(
    train_rows: Sequence[Mapping[str, Any]],
    holdout_rows: Sequence[Mapping[str, Any]],
    *,
    seed: int,
    mlp_epochs: int,
) -> dict[str, Any]:
    derived_tokens = derive_feature_tokens(train_rows) if train_rows else []
    train_xs, train_ys = rows_to_dataset(train_rows, extra_tokens=derived_tokens)
    holdout_xs, holdout_ys = rows_to_dataset(holdout_rows, extra_tokens=derived_tokens)
    train_labels = [label[0] >= 0.5 for label in train_ys]
    truth = [label[0] >= 0.5 for label in holdout_ys]
    majority_success = (
        sum(1 for label in train_labels if label) * 2 >= len(train_labels)
        if train_labels
        else False
    )
    predictions: dict[str, list[bool]] = {}
    probabilities: dict[str, list[float]] = {}
    predictions["majority"] = [majority_success for _ in truth]
    probabilities["majority"] = [1.0 if majority_success else 0.0 for _ in truth]
    predictions["rules"] = [rule_predicts_success(row) for row in holdout_rows]
    probabilities["rules"] = [1.0 if value else 0.0 for value in predictions["rules"]]
    if train_xs and holdout_xs:
        logistic = LogisticRegression().fit(train_xs, train_labels)
        logistic_probs = [logistic.predict_probability(x) for x in holdout_xs]
        probabilities["logistic_regression"] = logistic_probs
        predictions["logistic_regression"] = [p >= 0.5 for p in logistic_probs]
        mlp = MLP(
            [FEATURE_DIM, *DEFAULT_HIDDEN, 1],
            seed=seed,
            learning_rate=0.01,
            activation="gelu",
            optimizer="adam",
            weight_decay=1e-4,
            layer_norm=True,
            residual=True,
            dropout=0.05,
        )
        mlp.train(
            [list(x) for x in train_xs],
            [list(y) for y in train_ys],
            epochs=max(1, mlp_epochs),
            shuffle=True,
            seed=seed,
        )
        mlp_probs = [max(0.0, min(1.0, float(mlp.predict(list(x))[0]))) for x in holdout_xs]
        probabilities["candidate_mlp"] = mlp_probs
        predictions["candidate_mlp"] = [p >= 0.5 for p in mlp_probs]
    else:
        predictions["logistic_regression"] = [False for _ in truth]
        probabilities["logistic_regression"] = [0.0 for _ in truth]
        predictions["candidate_mlp"] = [False for _ in truth]
        probabilities["candidate_mlp"] = [0.0 for _ in truth]
    return {
        "derived_tokens": derived_tokens,
        "train_labels": train_labels,
        "truth": truth,
        "majority_success": majority_success,
        "predictions": predictions,
        "probabilities": probabilities,
        "train_xs": train_xs,
        "holdout_xs": holdout_xs,
    }


def run_evaluation(
    store: ExperienceStore,
    *,
    seed: int = 7,
    mlp_epochs: int = 20,
    min_holdout_samples: int = MIN_HOLDOUT_SAMPLES,
    margin: float = PROMOTION_MARGIN,
    alpha: float = ALPHA,
    max_costly_error_upper: float = MAX_COSTLY_ERROR_UPPER,
) -> dict[str, Any]:
    """Build the reproducible development evaluation report for the current store."""
    rows = store.list_outcomes(limit=5000)
    real_rows = [row for row in rows if not row.get("simulated")]
    simulated_count = len(rows) - len(real_rows)
    train_indices, holdout_indices = grouped_time_split(real_rows)
    train_rows = [real_rows[index] for index in train_indices]
    holdout_rows = [real_rows[index] for index in holdout_indices]

    train_keys = {key for row in train_rows for key in entity_group_keys(row)}
    holdout_keys = {key for row in holdout_rows for key in entity_group_keys(row)}
    shared_keys = sorted(train_keys & holdout_keys)
    fitted = _fit_and_predict(train_rows, holdout_rows, seed=seed, mlp_epochs=mlp_epochs)
    derived_tokens = fitted["derived_tokens"]
    train_labels = fitted["train_labels"]
    truth = fitted["truth"]
    predictions = fitted["predictions"]
    probabilities = fitted["probabilities"]
    baselines = {
        "majority": predictions["majority"],
        "rules": predictions["rules"],
    }
    metrics = _metric_block(truth, predictions, baselines, probabilities=probabilities)
    gate: dict[str, dict[str, Any]] = {}
    for name in ("logistic_regression", "candidate_mlp"):
        decision = evaluate_promotion(
            truth=truth,
            candidate=predictions[name],
            baseline=predictions["majority"],
            min_holdout_samples=min_holdout_samples,
            margin=margin,
            alpha=alpha,
            max_costly_error_upper=max_costly_error_upper,
            extra_baselines={"rules": predictions["rules"]},
        )
        gate[name] = decision.to_dict()

    train_groups = sorted({key for row in train_rows for key in entity_group_keys(row)})
    holdout_groups = sorted({key for row in holdout_rows for key in entity_group_keys(row)})
    config = {
        "command": "evolve --evaluate",
        "mlp_epochs": max(1, mlp_epochs),
        "feature_policy_version": FEATURE_POLICY_VERSION,
        "derived_features": derived_tokens,
        "split": {
            "policy": "grouped_time_order",
            "holdout_fraction": 0.2,
        },
        "gate": {
            "min_holdout_samples": min_holdout_samples,
            "margin": margin,
            "alpha": alpha,
            "max_costly_error_upper": max_costly_error_upper,
        },
    }
    split_counts = store.split_counts()
    sealed_count = split_counts.get("sealed_holdout", 0)
    candidate_calibration = metrics.get("candidate_mlp", {}).get("calibration", {})
    rollout = evaluate_stage_entry(
        Stage.OFFLINE,
        gate_promoted=False,
        sealed_holdout_rows=sealed_count,
        calibration_ece=candidate_calibration.get("ece"),
        calibration_n=int(candidate_calibration.get("n") or 0),
    )
    datasheet = build_datasheet(rows)
    datasheet["splits"] = {
        "development": split_counts.get("development", 0),
        "sealed_holdout": sealed_count,
    }
    return {
        "advisory_only": True,
        "promotion_possible": False,
        "promotion_eligible": False,
        "promotion_note": "development evaluation is not a promotion basis",
        "data": {
            "total_rows": len(rows),
            "real_rows": len(real_rows),
            "simulated_rows_excluded_from_eval": simulated_count,
            "train_rows": len(train_rows),
            "holdout_rows": len(holdout_rows),
            "train_labels": {
                "success": sum(1 for label in train_labels if label),
                "failure": sum(1 for label in train_labels if not label),
            },
            "holdout_labels": {
                "success": sum(1 for label in truth if label),
                "failure": sum(1 for label in truth if not label),
            },
            "train_groups": train_groups,
            "holdout_groups": holdout_groups,
            "shared_entity_keys_across_split": shared_keys,
            "sealed_holdout_rows": sealed_count,
            "sealed_holdout_meets_minimum": sealed_count >= min_holdout_samples,
            "sealed_holdout_read": False,
            "standalone_simulation": "current real rows are development data only",
        },
        "metrics": metrics,
        "gate": gate,
        "sample_size": {
            "candidate_90": required_holdout_size(candidate_accuracy=0.9),
            "candidate_80": required_holdout_size(candidate_accuracy=0.8),
        },
        "datasheet": datasheet,
        "rollout": rollout.to_dict(),
        "provenance": provenance(rows, config=config, seed=seed),
    }


def run_sealed_evaluation(
    store: ExperienceStore,
    *,
    accessor: str = "evaluate:sealed",
    purpose: str = "sealed holdout evaluation",
    seed: int = 7,
    mlp_epochs: int = 20,
    min_holdout_samples: int = MIN_HOLDOUT_SAMPLES,
    margin: float = PROMOTION_MARGIN,
    alpha: float = ALPHA,
    max_costly_error_upper: float = MAX_COSTLY_ERROR_UPPER,
) -> dict[str, Any]:
    """Score development-trained models on the sealed holdout; logs every read."""
    rows = store.list_outcomes(limit=5000)
    dev_rows = [row for row in rows if not row.get("simulated")]
    sealed_rows = read_sealed_holdout(store, accessor=accessor, purpose=purpose)
    fitted = _fit_and_predict(dev_rows, sealed_rows, seed=seed, mlp_epochs=mlp_epochs)
    truth = fitted["truth"]
    predictions = fitted["predictions"]
    probabilities = fitted["probabilities"]
    baselines = {
        "majority": predictions["majority"],
        "rules": predictions["rules"],
    }
    metrics = _metric_block(truth, predictions, baselines, probabilities=probabilities)
    gate: dict[str, dict[str, Any]] = {}
    for name in ("logistic_regression", "candidate_mlp"):
        decision = evaluate_promotion(
            truth=truth,
            candidate=predictions[name],
            baseline=predictions["majority"],
            min_holdout_samples=min_holdout_samples,
            margin=margin,
            alpha=alpha,
            max_costly_error_upper=max_costly_error_upper,
            extra_baselines={"rules": predictions["rules"]},
        )
        gate[name] = decision.to_dict()
    promotion_possible = len(sealed_rows) >= min_holdout_samples and any(
        decision["promoted"] for decision in gate.values()
    )
    candidate_calibration = metrics.get("candidate_mlp", {}).get("calibration", {})
    rollout = evaluate_stage_entry(
        Stage.OFFLINE,
        gate_promoted=promotion_possible,
        sealed_holdout_rows=len(sealed_rows),
        calibration_ece=candidate_calibration.get("ece"),
        calibration_n=int(candidate_calibration.get("n") or 0),
    )
    config = {
        "command": "evolve --evaluate --sealed-evaluate",
        "mlp_epochs": max(1, mlp_epochs),
        "feature_policy_version": FEATURE_POLICY_VERSION,
        "derived_features": fitted["derived_tokens"],
        "split": "sealed_holdout",
        "gate": {
            "min_holdout_samples": min_holdout_samples,
            "margin": margin,
            "alpha": alpha,
            "max_costly_error_upper": max_costly_error_upper,
        },
    }
    holdout_labels = {
        "success": sum(1 for label in truth if label),
        "failure": sum(1 for label in truth if not label),
    }
    return {
        "advisory_only": True,
        "promotion_possible": promotion_possible,
        "promotion_eligible": True,
        "data": {
            "total_rows": len(rows) + len(sealed_rows),
            "real_rows": len(dev_rows) + len(sealed_rows),
            "simulated_rows_excluded_from_eval": sum(
                1 for row in rows if bool(row.get("simulated"))
            ),
            "train_rows": len(dev_rows),
            "holdout_rows": len(sealed_rows),
            "train_labels": {
                "success": sum(1 for label in fitted["train_labels"] if label),
                "failure": sum(1 for label in fitted["train_labels"] if not label),
            },
            "holdout_labels": holdout_labels,
            "train_groups": [],
            "holdout_groups": [],
            "shared_entity_keys_across_split": [],
            "development_train_rows": len(dev_rows),
            "sealed_holdout_rows": len(sealed_rows),
            "sealed_holdout_meets_minimum": len(sealed_rows) >= min_holdout_samples,
            "sealed_holdout_labels": holdout_labels,
            "access_logged": True,
            "accessor": accessor,
        },
        "metrics": metrics,
        "gate": gate,
        "rollout": rollout.to_dict(),
        "provenance": provenance(rows + sealed_rows, config=config, seed=seed),
    }


def simulate_gate(
    *,
    trials: int = 300,
    n_values: Sequence[int] = (15, 30, 60, 120, 300),
    accuracies: Sequence[float] = (0.5, 0.6, 0.8, 0.95),
    seed: int = 20261231,
) -> dict[str, Any]:
    """Simulate the gate on useless, mediocre, and good models at several n.

    The majority baseline always predicts failure on balanced labels, so its
    accuracy is 0.5. Each candidate case is correct with probability ``p``,
    paired with the baseline on the same case.
    """
    # Deterministic simulation, not cryptography.
    rng = random.Random(seed)  # noqa: S311
    results: dict[str, Any] = {"trials": trials, "seed": seed, "by_n": {}}
    for n in n_values:
        truth = [index % 2 == 0 for index in range(n)]
        baseline = [False for _ in truth]
        by_accuracy: dict[str, Any] = {}
        for accuracy in accuracies:
            promoted_count = 0
            for _ in range(trials):
                candidate = [label if rng.random() < accuracy else not label for label in truth]
                decision = evaluate_promotion(truth=truth, candidate=candidate, baseline=baseline)
                if decision.promoted:
                    promoted_count += 1
            promote_rate = promoted_count / trials
            by_accuracy[f"{accuracy:.2f}"] = {
                "model_accuracy": accuracy,
                "promoted": promoted_count,
                "trials": trials,
                "promotion_rate": round(promote_rate, 4),
                "wrong_promote_rate": round(promote_rate, 4) if accuracy <= 0.6 else None,
                "wrong_reject_rate": round(1.0 - promote_rate, 4) if accuracy >= 0.8 else None,
            }
        results["by_n"][str(n)] = by_accuracy
    return results
