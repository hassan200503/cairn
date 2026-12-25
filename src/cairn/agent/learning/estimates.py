"""Bayesian success-rate estimates with uncertainty."""

from __future__ import annotations

import math
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SuccessEstimate:
    successes: int
    attempts: int
    mean: float
    variance: float
    std: float
    alpha: float
    beta: float


class BayesianEstimator:
    """Beta-binomial success estimate per (device class, strategy)."""

    def __init__(self, prior_alpha: float = 1.0, prior_beta: float = 1.0) -> None:
        if prior_alpha <= 0 or prior_beta <= 0:
            raise ValueError("priors must be positive")
        self.prior_alpha = prior_alpha
        self.prior_beta = prior_beta
        self._data: dict[tuple[str, str], tuple[int, int]] = {}

    def update(self, device_class: str, strategy: str, success: bool) -> None:
        key = (device_class, strategy)
        successes, attempts = self._data.get(key, (0, 0))
        self._data[key] = (successes + (1 if success else 0), attempts + 1)

    def estimate(self, device_class: str, strategy: str) -> SuccessEstimate:
        successes, attempts = self._data.get((device_class, strategy), (0, 0))
        alpha = self.prior_alpha + successes
        beta = self.prior_beta + (attempts - successes)
        mean = alpha / (alpha + beta)
        variance = (alpha * beta) / (((alpha + beta) ** 2) * (alpha + beta + 1))
        return SuccessEstimate(
            successes=successes,
            attempts=attempts,
            mean=mean,
            variance=variance,
            std=math.sqrt(variance),
            alpha=alpha,
            beta=beta,
        )

    def all_estimates(self) -> dict[tuple[str, str], SuccessEstimate]:
        return {key: self.estimate(*key) for key in self._data}
