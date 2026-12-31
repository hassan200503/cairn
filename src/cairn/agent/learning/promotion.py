"""Promotion gate for learned models.

The gate is deliberately hard to pass. A candidate can influence decisions only
when it is scored on a grouped, time-ordered holdout of real attempts, at least
``MIN_HOLDOUT_SAMPLES`` rows large, and:
- the lower 95% Wilson bound of its accuracy clears the majority-class baseline
  plus ``PROMOTION_MARGIN``;
- its paired improvement over the baseline is significant (exact one-sided
  McNemar, p < ``ALPHA``);
- the upper 95% Wilson bound of its costly-error rate (predicted success that
  failed) is at or below ``MAX_COSTLY_ERROR_UPPER``.
"Not promoted" is a valid result. The gate never reads simulated rows.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from cairn.agent.learning.stats import exact_mcnemar_one_sided, wilson_interval

MIN_HOLDOUT_SAMPLES = 30
PROMOTION_MARGIN = 0.10
ALPHA = 0.05
MAX_COSTLY_ERROR_UPPER = 0.15


@dataclass(frozen=True, slots=True)
class PromotionDecision:
    promoted: bool
    reason: str
    baseline_score: float
    candidate_score: float
    real_samples: int
    holdout_size: int
    candidate_correct: int
    baseline_correct: int
    wilson_low: float
    wilson_high: float
    p_value: float
    costly_errors: int
    costly_error_upper: float
    margin: float
    alpha: float
    reference_scores: dict[str, float] = field(default_factory=dict)
    reference_p_values: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "promoted": self.promoted,
            "reason": self.reason,
            "baseline_score": self.baseline_score,
            "candidate_score": self.candidate_score,
            "real_samples": self.real_samples,
            "holdout_size": self.holdout_size,
            "candidate_correct": self.candidate_correct,
            "baseline_correct": self.baseline_correct,
            "wilson_low": self.wilson_low,
            "wilson_high": self.wilson_high,
            "p_value": self.p_value,
            "costly_errors": self.costly_errors,
            "costly_error_upper": self.costly_error_upper,
            "margin": self.margin,
            "alpha": self.alpha,
            "reference_scores": dict(self.reference_scores),
            "reference_p_values": dict(self.reference_p_values),
        }


def evaluate_promotion(
    *,
    truth: Sequence[bool],
    candidate: Sequence[bool],
    baseline: Sequence[bool],
    min_holdout_samples: int = MIN_HOLDOUT_SAMPLES,
    margin: float = PROMOTION_MARGIN,
    alpha: float = ALPHA,
    max_costly_error_upper: float = MAX_COSTLY_ERROR_UPPER,
    extra_baselines: Mapping[str, Sequence[bool]] | None = None,
) -> PromotionDecision:
    """Decide promotion from paired predictions on the real holdout only.

    The candidate must clear the primary baseline and every extra reference
    baseline (for example the cited rules baseline) on the same paired cases.
    """
    references: dict[str, Sequence[bool]] = {"majority": baseline}
    for name, predictions in (extra_baselines or {}).items():
        references[name] = predictions
    for name, predictions in references.items():
        if len(predictions) != len(truth):
            raise ValueError(f"{name} baseline and truth must have the same length")
    if len(candidate) != len(truth):
        raise ValueError("truth, candidate, and baseline must have the same length")
    holdout_size = len(truth)
    candidate_correct = sum(1 for t, p in zip(truth, candidate, strict=True) if t == p)
    baseline_correct = sum(1 for t, p in zip(truth, baseline, strict=True) if t == p)
    candidate_score = candidate_correct / holdout_size if holdout_size else 0.0
    baseline_score = baseline_correct / holdout_size if holdout_size else 0.0
    wilson_low, wilson_high = wilson_interval(candidate_correct, holdout_size)
    costly_errors = sum(1 for t, p in zip(truth, candidate, strict=True) if p and not t)
    _, costly_error_upper = wilson_interval(costly_errors, holdout_size)
    reference_scores: dict[str, float] = {}
    reference_p_values: dict[str, float] = {}
    failed_margin = ""
    failed_significance = ""
    for name, predictions in references.items():
        reference_correct = sum(1 for t, p in zip(truth, predictions, strict=True) if t == p)
        reference_score = reference_correct / holdout_size if holdout_size else 0.0
        reference_scores[name] = round(reference_score, 4)
        candidate_only = sum(
            1 for t, p, b in zip(truth, candidate, predictions, strict=True) if p == t and b != t
        )
        reference_only = sum(
            1 for t, p, b in zip(truth, candidate, predictions, strict=True) if b == t and p != t
        )
        reference_p = exact_mcnemar_one_sided(candidate_only, reference_only)
        reference_p_values[name] = round(reference_p, 6)
        if not failed_margin and wilson_low <= reference_score + margin:
            failed_margin = name
        if not failed_significance and reference_p >= alpha:
            failed_significance = name
    p_value = reference_p_values.get("majority", 1.0)

    def decision(promoted: bool, reason: str) -> PromotionDecision:
        return PromotionDecision(
            promoted=promoted,
            reason=reason,
            baseline_score=round(baseline_score, 4),
            candidate_score=round(candidate_score, 4),
            real_samples=holdout_size,
            holdout_size=holdout_size,
            candidate_correct=candidate_correct,
            baseline_correct=baseline_correct,
            wilson_low=round(wilson_low, 4),
            wilson_high=round(wilson_high, 4),
            p_value=p_value,
            costly_errors=costly_errors,
            costly_error_upper=round(costly_error_upper, 4),
            margin=margin,
            alpha=alpha,
            reference_scores=reference_scores,
            reference_p_values=reference_p_values,
        )

    if holdout_size < min_holdout_samples:
        return decision(False, "not enough data")
    if costly_error_upper > max_costly_error_upper:
        return decision(False, "costly error rate is too high")
    if failed_margin:
        return decision(
            False,
            f"candidate does not beat the {failed_margin} baseline with the required margin",
        )
    if failed_significance:
        return decision(
            False,
            f"paired improvement over the {failed_significance} baseline is not significant",
        )
    return decision(True, "candidate clears the holdout gate with uncertainty bounds and margin")
