"""Phase 3 modelling helpers: calibration, uncertainty, and abstention."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

DEFAULT_ABSTAIN_BAND: Final = 0.10
MIN_CALIBRATION_ROWS: Final = 10


class CalibratorError(ValueError):
    pass


class PlattCalibrator:
    """Fit p = sigmoid(a * logit + b) on development calibration rows.

    Pure stdlib, deterministic, and bounded so a tiny calibration set cannot
    produce extreme slopes.
    """

    def __init__(self, *, lr: float = 0.5, l2: float = 0.01, epochs: int = 400) -> None:
        self.lr = lr
        self.l2 = l2
        self.epochs = epochs
        self.a = 1.0
        self.b = 0.0
        self.samples = 0

    @staticmethod
    def _sigmoid(value: float) -> float:
        if value >= 0:
            return 1.0 / (1.0 + math.exp(-value))
        exponent = math.exp(value)
        return exponent / (1.0 + exponent)

    @staticmethod
    def _logit(p: float) -> float:
        bounded = max(1e-4, min(1.0 - 1e-4, p))
        return math.log(bounded / (1.0 - bounded))

    def fit(self, probabilities: Sequence[float], labels: Sequence[bool]) -> PlattCalibrator:
        if len(probabilities) != len(labels):
            raise CalibratorError("probabilities and labels must have the same length")
        count = len(probabilities)
        if count == 0:
            raise CalibratorError("cannot fit a calibrator with no rows")
        zs = [self._logit(float(p)) for p in probabilities]
        ys = [1.0 if label else 0.0 for label in labels]
        for _ in range(max(1, self.epochs)):
            grad_a = 0.0
            grad_b = 0.0
            for z, y in zip(zs, ys, strict=True):
                error = self._sigmoid(self.a * z + self.b) - y
                grad_a += error * z
                grad_b += error
            scale = 1.0 / count
            self.a -= self.lr * (grad_a * scale + self.l2 * (self.a - 1.0))
            self.b -= self.lr * (grad_b * scale + self.l2 * self.b)
            self.a = max(0.05, min(20.0, self.a))
            self.b = max(-10.0, min(10.0, self.b))
        self.samples = count
        return self

    def predict(self, probability: float) -> float:
        return self._sigmoid(self.a * self._logit(float(probability)) + self.b)

    def to_dict(self) -> dict[str, Any]:
        return {"a": round(self.a, 6), "b": round(self.b, 6), "samples": self.samples}


def expected_calibration_error(
    probabilities: Sequence[float], labels: Sequence[bool], *, bins: int = 10
) -> dict[str, Any]:
    if len(probabilities) != len(labels):
        raise CalibratorError("probabilities and labels must have the same length")
    n = len(probabilities)
    if n == 0:
        return {"n": 0, "ece": None, "brier": None, "bins": []}
    bucket_totals = [0] * bins
    bucket_successes = [0] * bins
    bucket_probability_sum = [0.0] * bins
    brier = 0.0
    for p, label in zip(probabilities, labels, strict=True):
        bounded = max(0.0, min(1.0, float(p)))
        target = 1.0 if label else 0.0
        brier += (bounded - target) ** 2
        index = min(bins - 1, int(bounded * bins))
        bucket_totals[index] += 1
        bucket_successes[index] += 1 if label else 0
        bucket_probability_sum[index] += bounded
    ece = 0.0
    detail: list[dict[str, Any]] = []
    for index in range(bins):
        total = bucket_totals[index]
        if total == 0:
            continue
        mean_probability = bucket_probability_sum[index] / total
        observed = bucket_successes[index] / total
        ece += (total / n) * abs(observed - mean_probability)
        detail.append(
            {
                "bin": index,
                "n": total,
                "mean_probability": round(mean_probability, 4),
                "observed_success_rate": round(observed, 4),
            }
        )
    return {
        "n": n,
        "ece": round(ece, 4),
        "brier": round(brier / n, 4),
        "bins": detail,
    }


def abstention_decision(
    probability: float, *, band: float = DEFAULT_ABSTAIN_BAND
) -> tuple[str, bool]:
    """Return (decision, abstained). A band around 0.5 means 'not sure'."""
    if not (0.0 <= float(probability) <= 1.0):
        raise CalibratorError("probability must be between 0 and 1")
    if not (0.0 <= band < 0.5):
        raise CalibratorError("band must be between 0 and 0.5")
    p = float(probability)
    if band > 0.0 and abs(p - 0.5) <= band:
        return "abstain", True
    return ("success" if p > 0.5 else "failure"), False


@dataclass(frozen=True, slots=True)
class PredictionAssessment:
    success_probability: float
    decision: str
    abstained: bool
    abstain_band: float
    confidence: float
    calibrated: bool = False
    calibration_samples: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "success_probability": round(self.success_probability, 4),
            "decision": self.decision,
            "abstained": self.abstained,
            "abstain_band": self.abstain_band,
            "confidence": round(self.confidence, 4),
            "calibrated": self.calibrated,
            "calibration_samples": self.calibration_samples,
        }


def assess_probability(
    probability: float,
    *,
    calibrator: PlattCalibrator | None = None,
    band: float = DEFAULT_ABSTAIN_BAND,
) -> PredictionAssessment:
    p = calibrator.predict(probability) if calibrator is not None else float(probability)
    p = max(0.0, min(1.0, p))
    decision, abstained = abstention_decision(p, band=band)
    return PredictionAssessment(
        success_probability=p,
        decision=decision,
        abstained=abstained,
        abstain_band=band,
        confidence=max(p, 1.0 - p),
        calibrated=calibrator is not None,
        calibration_samples=0 if calibrator is None else calibrator.samples,
    )
