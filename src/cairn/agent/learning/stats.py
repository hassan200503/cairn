"""Small-sample statistics helpers: Wilson intervals and exact paired tests.

Normal-approximation intervals are wrong at the sample sizes this project has
(tens of rows), so every reported rate uses a Wilson score interval and every
paired comparison uses the exact one-sided McNemar binomial tail. No external
dependency is used.
"""

from __future__ import annotations

import math

WILSON_Z_95 = 1.959963984540054


def wilson_interval(correct: int, total: int, *, z: float = WILSON_Z_95) -> tuple[float, float]:
    """Return the Wilson score interval for ``correct / total``; empty is (0, 1)."""
    if total <= 0:
        return (0.0, 1.0)
    bounded = max(0, min(int(correct), int(total)))
    proportion = bounded / total
    denominator = 1.0 + (z * z) / total
    center = (proportion + (z * z) / (2.0 * total)) / denominator
    margin = (
        z
        * math.sqrt((proportion * (1.0 - proportion) + (z * z) / (4.0 * total)) / total)
        / denominator
    )
    return (max(0.0, center - margin), min(1.0, center + margin))


def exact_mcnemar_one_sided(candidate_only_correct: int, baseline_only_correct: int) -> float:
    """Exact one-sided McNemar p-value that the candidate is better.

    Under the null hypothesis the discordant pairs are exchangeable, so the
    number where only the candidate is correct is Binomial(n, 0.5). The
    alternative is that the candidate is better (more candidate-only wins).
    """
    if candidate_only_correct <= 0:
        return 1.0
    if baseline_only_correct < 0:
        raise ValueError("discordant counts must be non-negative")
    discordant = candidate_only_correct + baseline_only_correct
    tail = sum(
        math.comb(discordant, index) for index in range(candidate_only_correct, discordant + 1)
    )
    probability = tail / float(2**discordant)
    return min(1.0, max(0.0, probability))
