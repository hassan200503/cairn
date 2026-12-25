"""Promotion gate for learned models."""

from __future__ import annotations

from dataclasses import dataclass

MIN_REAL_SAMPLES = 30


@dataclass(frozen=True, slots=True)
class PromotionDecision:
    promoted: bool
    reason: str
    baseline_score: float
    candidate_score: float
    real_samples: int


def evaluate_promotion(
    *,
    candidate_score: float,
    baseline_score: float,
    real_samples: int,
    min_samples: int = MIN_REAL_SAMPLES,
) -> PromotionDecision:
    if real_samples < min_samples:
        return PromotionDecision(
            promoted=False,
            reason="not enough data",
            baseline_score=baseline_score,
            candidate_score=candidate_score,
            real_samples=real_samples,
        )
    if candidate_score <= baseline_score:
        return PromotionDecision(
            promoted=False,
            reason="candidate does not beat the baseline",
            baseline_score=baseline_score,
            candidate_score=candidate_score,
            real_samples=real_samples,
        )
    return PromotionDecision(
        promoted=True,
        reason="candidate beats the baseline on held-out real attempts",
        baseline_score=baseline_score,
        candidate_score=candidate_score,
        real_samples=real_samples,
    )
