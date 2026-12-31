from cairn.agent.learning.rollout import (
    Stage,
    evaluate_stage_entry,
    rollback_if_needed,
)


def test_offline_cannot_enter_shadow_without_gate_and_sealed_calibration() -> None:
    refused = evaluate_stage_entry(
        Stage.OFFLINE,
        gate_promoted=False,
        sealed_holdout_rows=30,
        calibration_ece=0.05,
        calibration_n=30,
    )
    assert not refused.allowed
    assert "promotion gate" in refused.reason

    small = evaluate_stage_entry(
        Stage.OFFLINE,
        gate_promoted=True,
        sealed_holdout_rows=29,
        calibration_ece=0.05,
        calibration_n=29,
    )
    assert not small.allowed
    assert "sealed holdout" in small.reason

    uncalibrated = evaluate_stage_entry(
        Stage.OFFLINE,
        gate_promoted=True,
        sealed_holdout_rows=30,
        calibration_ece=0.2,
        calibration_n=30,
    )
    assert not uncalibrated.allowed
    assert "calibration" in uncalibrated.reason

    allowed = evaluate_stage_entry(
        Stage.OFFLINE,
        gate_promoted=True,
        sealed_holdout_rows=30,
        calibration_ece=0.05,
        calibration_n=30,
    )
    assert allowed.allowed
    assert allowed.next_stage == Stage.SHADOW
    assert allowed.requires_operator_approval is False


def test_shadow_and_advisory_need_evidence_and_operator_approval() -> None:
    too_few = evaluate_stage_entry(
        Stage.SHADOW,
        gate_promoted=True,
        sealed_holdout_rows=30,
        calibration_ece=0.05,
        calibration_n=30,
        shadow_predictions=99,
        shadow_costly_errors=0,
        operator_approved=True,
    )
    assert not too_few.allowed
    assert "100" in too_few.reason

    no_approval = evaluate_stage_entry(
        Stage.SHADOW,
        gate_promoted=True,
        sealed_holdout_rows=30,
        calibration_ece=0.05,
        calibration_n=30,
        shadow_predictions=100,
        shadow_costly_errors=0,
    )
    assert not no_approval.allowed
    assert "operator approval" in no_approval.reason

    costly = evaluate_stage_entry(
        Stage.SHADOW,
        gate_promoted=True,
        sealed_holdout_rows=30,
        calibration_ece=0.05,
        calibration_n=30,
        shadow_predictions=100,
        shadow_costly_errors=15,
        operator_approved=True,
    )
    assert not costly.allowed
    assert "costly-error" in costly.reason

    allowed = evaluate_stage_entry(
        Stage.SHADOW,
        gate_promoted=True,
        sealed_holdout_rows=30,
        calibration_ece=0.05,
        calibration_n=30,
        shadow_predictions=100,
        shadow_costly_errors=0,
        operator_approved=True,
    )
    assert allowed.allowed
    assert allowed.next_stage == Stage.ADVISORY

    limited = evaluate_stage_entry(
        Stage.ADVISORY,
        gate_promoted=True,
        sealed_holdout_rows=30,
        calibration_ece=0.05,
        calibration_n=30,
        advisory_predictions=500,
        advisory_costly_errors=0,
        operator_approved=True,
    )
    assert limited.allowed
    assert limited.next_stage == Stage.LIMITED


def test_rollback_rules() -> None:
    assert rollback_if_needed(Stage.OFFLINE, kill_switch=True) is None
    stage, reason = rollback_if_needed(Stage.ADVISORY, kill_switch=True)
    assert stage == Stage.OFFLINE
    assert "kill switch" in reason
    stage, reason = rollback_if_needed(Stage.LIMITED, drift_detected=True)
    assert stage == Stage.SHADOW
    assert "drift" in reason
    stage, reason = rollback_if_needed(
        Stage.ADVISORY,
        resolved_predictions=40,
        costly_errors=12,
        limit=0.10,
    )
    assert stage == Stage.SHADOW
    assert "costly-error" in reason
    assert (
        rollback_if_needed(
            Stage.ADVISORY,
            resolved_predictions=40,
            costly_errors=0,
            limit=0.10,
        )
        is None
    )
