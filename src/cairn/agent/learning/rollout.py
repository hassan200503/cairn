"""Phase 4 staged rollout rules.

A model starts offline and must pass each stage gate with explicit operator
approval. Rollback is automatic on a kill switch, costly-error limit breach, or
distribution drift signal.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from cairn.agent.learning.stats import wilson_interval


class Stage(StrEnum):
    OFFLINE = "offline"
    SHADOW = "shadow"
    ADVISORY = "advisory"
    LIMITED = "limited"


STAGE_ORDER = (Stage.OFFLINE, Stage.SHADOW, Stage.ADVISORY, Stage.LIMITED)
MIN_SEALED_ROWS = 30
SHADOW_TO_ADVISORY_PREDICTIONS = 100
ADVISORY_TO_LIMITED_PREDICTIONS = 500


@dataclass(frozen=True, slots=True)
class RolloutDecision:
    current_stage: Stage
    next_stage: Stage
    allowed: bool
    reason: str
    requires_operator_approval: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_stage": self.current_stage.value,
            "next_stage": self.next_stage.value,
            "allowed": self.allowed,
            "reason": self.reason,
            "requires_operator_approval": self.requires_operator_approval,
        }


def evaluate_stage_entry(
    current: Stage,
    *,
    gate_promoted: bool,
    sealed_holdout_rows: int,
    calibration_ece: float | None,
    calibration_n: int,
    operator_approved: bool = False,
    shadow_predictions: int = 0,
    shadow_costly_errors: int = 0,
    advisory_predictions: int = 0,
    advisory_costly_errors: int = 0,
) -> RolloutDecision:
    """Decide whether the model may enter the next rollout stage."""
    index = STAGE_ORDER.index(current)
    if index == len(STAGE_ORDER) - 1:
        return RolloutDecision(current, current, False, "already at the final stage", False)
    target = STAGE_ORDER[index + 1]
    if not gate_promoted:
        return RolloutDecision(current, target, False, "promotion gate has not passed", False)
    if sealed_holdout_rows < MIN_SEALED_ROWS:
        return RolloutDecision(
            current,
            target,
            False,
            f"sealed holdout has {sealed_holdout_rows} rows; need {MIN_SEALED_ROWS}",
            False,
        )
    if calibration_n == 0 or calibration_ece is None:
        return RolloutDecision(
            current, target, False, "calibration is not measured on sealed data", False
        )
    if calibration_ece > 0.10:
        return RolloutDecision(
            current,
            target,
            False,
            f"expected calibration error {calibration_ece:.3f} exceeds 0.10",
            False,
        )
    if current == Stage.OFFLINE:
        return RolloutDecision(
            current,
            Stage.SHADOW,
            True,
            "gate and sealed calibration passed; shadow mode predicts and logs only",
            False,
        )
    if current == Stage.SHADOW:
        if shadow_predictions < SHADOW_TO_ADVISORY_PREDICTIONS:
            return RolloutDecision(
                current,
                Stage.ADVISORY,
                False,
                f"shadow needs {SHADOW_TO_ADVISORY_PREDICTIONS} resolved predictions; "
                f"have {shadow_predictions}",
                True,
            )
        _, upper = wilson_interval(shadow_costly_errors, shadow_predictions)
        if upper > 0.10:
            return RolloutDecision(
                current,
                Stage.ADVISORY,
                False,
                f"shadow costly-error upper bound {upper:.3f} exceeds 0.10",
                True,
            )
        if not operator_approved:
            return RolloutDecision(
                current,
                Stage.ADVISORY,
                False,
                "operator approval is required to enter advisory mode",
                True,
            )
        return RolloutDecision(
            current,
            Stage.ADVISORY,
            True,
            "shadow evidence passed and operator approved advisory mode",
            True,
        )
    if advisory_predictions < ADVISORY_TO_LIMITED_PREDICTIONS:
        return RolloutDecision(
            current,
            Stage.LIMITED,
            False,
            f"limited automation needs {ADVISORY_TO_LIMITED_PREDICTIONS} resolved "
            f"advisory predictions; have {advisory_predictions}",
            True,
        )
    _, upper = wilson_interval(advisory_costly_errors, advisory_predictions)
    if upper > 0.05:
        return RolloutDecision(
            current,
            Stage.LIMITED,
            False,
            f"advisory costly-error upper bound {upper:.3f} exceeds 0.05",
            True,
        )
    if not operator_approved:
        return RolloutDecision(
            current,
            Stage.LIMITED,
            False,
            "operator approval is required to enter limited automation",
            True,
        )
    return RolloutDecision(
        current,
        Stage.LIMITED,
        True,
        "advisory evidence passed and operator approved limited automation",
        True,
    )


def rollback_if_needed(
    current: Stage,
    *,
    kill_switch: bool = False,
    drift_detected: bool = False,
    resolved_predictions: int = 0,
    costly_errors: int = 0,
    limit: float = 0.10,
) -> tuple[Stage, str] | None:
    """Return (new_stage, reason) when the model must roll back."""
    if current == Stage.OFFLINE:
        return None
    if kill_switch:
        return Stage.OFFLINE, "kill switch is active"
    if drift_detected:
        return Stage.SHADOW, "distribution drift detected"
    if resolved_predictions >= 20:
        _, upper = wilson_interval(costly_errors, resolved_predictions)
        if upper > limit:
            return Stage.SHADOW, (f"costly-error upper bound {upper:.3f} exceeds {limit:.2f}")
    return None
