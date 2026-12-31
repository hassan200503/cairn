from pathlib import Path
from typing import Any

import pytest

from cairn.agent.learning.data_engine import (
    MIN_SEALED_HOLDOUT,
    DataEngineError,
    build_datasheet,
    rank_uncertain_cases,
    read_sealed_holdout,
    record_labeled_outcome,
    required_holdout_size,
    seal_holdout,
    validate_label,
)
from cairn.agent.learning.evaluation import run_sealed_evaluation
from cairn.agent.learning.experience import ExperienceStore


def test_label_validation_rules_and_confidence() -> None:
    simulated = validate_label(outcome="success", operation="wipe", simulated=True)
    assert simulated.accepted is True
    assert simulated.usable_for_promotion is False
    assert simulated.label_confidence == 0.0

    unverified_write = validate_label(outcome="success", operation="wipe", verification_level="V1")
    assert unverified_write.accepted is False
    assert "V2" in unverified_write.reason
    verify_ok = validate_label(outcome="success", operation="flash", verification_level="V2")
    assert verify_ok.accepted is True
    assert verify_ok.usable_for_promotion is True
    assert verify_ok.label_confidence > 0.9

    write_failure = validate_label(outcome="failure", operation="wipe", verification_level="V0")
    assert write_failure.accepted is True
    assert write_failure.label_status == "recorded_failure"

    no_evidence = validate_label(outcome="success", operation="probe", evidence_present=False)
    assert no_evidence.accepted is False
    probe_ok = validate_label(outcome="success", operation="probe", evidence_present=True)
    assert probe_ok.accepted is True
    with pytest.raises(DataEngineError):
        validate_label(outcome="maybe")


def test_record_labeled_outcome_refuses_unverified_write(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        with pytest.raises(DataEngineError, match="V2"):
            record_labeled_outcome(
                store,
                device_facts={"platform": "samsung", "operation": "wipe"},
                outcome="success",
                operation="wipe",
                verification_level="V1",
            )
        assert store.list_outcomes() == []
        row_id, verdict = record_labeled_outcome(
            store,
            device_facts={"platform": "samsung", "operation": "wipe"},
            outcome="success",
            operation="wipe",
            verification_level="V2",
            source_key="case-1",
        )
        assert row_id > 0
        assert verdict.label_status == "verified_write"
        rows = store.list_outcomes()
        assert rows[0]["label_source"] == "operator"
        assert rows[0]["label_status"] == "verified_write"
        assert rows[0]["dataset_split"] == "development"


def test_sealed_holdout_requires_real_rows_and_logs_access(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        for index in range(4):
            store.add(
                device_facts={"platform": "samsung", "operation": "probe"},
                outcome="failure",
                simulated=False,
                source_key=f"real-{index}",
                created_at=float(index),
            )
        store.add(
            device_facts={"platform": "samsung", "operation": "probe"},
            outcome="success",
            simulated=True,
            source_key="sim-1",
        )
        with pytest.raises(DataEngineError, match="simulated"):
            seal_holdout(store, ["sim-1"])
        with pytest.raises(DataEngineError, match="unknown"):
            seal_holdout(store, ["missing"])

        result = seal_holdout(store, ["real-2", "real-3"], accessor="test")
        assert result["sealed_rows"] == 2
        assert result["moved_rows"] == 2
        assert result["meets_minimum"] is False
        assert result["minimum_required"] == MIN_SEALED_HOLDOUT
        assert result["access_logged"] is True
        assert len(store.holdout_access_log()) == 1

        default_rows = store.list_outcomes()
        assert {row["source_key"] for row in default_rows} == {"real-0", "real-1", "sim-1"}
        all_rows = store.list_outcomes(include_sealed=True)
        assert {row["source_key"] for row in all_rows} == {
            "real-0",
            "real-1",
            "real-2",
            "real-3",
            "sim-1",
        }
        assert store.split_counts()["sealed_holdout"] == 2
        sealed = read_sealed_holdout(store, accessor="tester", purpose="unit test")
        assert {row["source_key"] for row in sealed} == {"real-2", "real-3"}
        log = store.holdout_access_log()
        assert log[0]["accessor"] == "tester"
        assert log[0]["purpose"] == "unit test"
        assert log[0]["row_count"] == 2
        with pytest.raises(ValueError, match="cannot return"):
            store.set_dataset_split({"real-2"}, split="development")


def test_prediction_log_and_resolution(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        prediction_id = store.log_prediction(
            model_sha256="abc",
            stage="shadow",
            decision="success",
            abstained=False,
            success_probability=0.8,
            device_facts={"platform": "samsung", "operation": "wipe", "serial": "SECRET"},
            source_key="case-1",
        )
        rows = store.list_predictions()
        assert rows[0]["decision"] == "success"
        assert "SECRET" not in rows[0]["facts_json"]
        assert store.resolve_prediction(prediction_id, actual_outcome="failure") is True
        assert store.resolve_prediction(prediction_id, actual_outcome="success") is False
        resolved = store.list_predictions()[0]
        assert resolved["actual_outcome"] == "failure"
        assert resolved["resolved_at"] is not None
        with pytest.raises(ValueError, match="probability"):
            store.log_prediction(
                model_sha256=None,
                stage="shadow",
                decision="success",
                abstained=False,
                success_probability=1.2,
                device_facts={},
            )
        with pytest.raises(ValueError, match="actual_outcome"):
            store.resolve_prediction(prediction_id, actual_outcome="maybe")


def test_active_learning_ranking_and_sample_size() -> None:
    rows: list[dict[str, Any]] = [
        {
            "source_key": "a",
            "device_facts": {
                "platform": "samsung",
                "operation": "wipe",
                "device_class": "a065f",
            },
        },
        {
            "source_key": "b",
            "device_facts": {
                "platform": "fastboot",
                "operation": "flash",
                "device_class": "pixel",
            },
        },
    ]
    ranked = rank_uncertain_cases(rows, [0.5, 0.98])
    assert ranked[0]["case_key"] == "a"
    assert ranked[0]["priority_score"] > ranked[1]["priority_score"]
    assert ranked[0]["reason"] == "near decision boundary"
    with pytest.raises(DataEngineError):
        rank_uncertain_cases(rows, [0.5])

    good = required_holdout_size(candidate_accuracy=0.9)
    better = required_holdout_size(candidate_accuracy=0.95)
    assert good["achievable"] is True
    assert good["required_n"] >= MIN_SEALED_HOLDOUT
    assert better["required_n"] <= good["required_n"]
    assert required_holdout_size(candidate_accuracy=0.5)["achievable"] is False
    with pytest.raises(DataEngineError):
        required_holdout_size(candidate_accuracy=1.0)


def test_datasheet_separates_real_and_simulated(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        store.add(
            device_facts={"platform": "samsung", "operation": "wipe", "device_class": "a065f"},
            outcome="failure",
            simulated=False,
            source="hardware_finding",
        )
        store.add(
            device_facts={"platform": "samsung", "operation": "wipe"},
            outcome="success",
            simulated=True,
            source="curriculum",
        )
        sheet = build_datasheet(store.list_outcomes())
        assert sheet["total_rows"] == 2
        assert sheet["real_rows"] == 1
        assert sheet["simulated_rows"] == 1
        assert sheet["splits"]["development"] == 2
        assert "simulated rows never count as real evidence" in sheet["known_limitations"]


def test_sealed_evaluation_logs_access_and_scores_real_rows(tmp_path: Path) -> None:
    with ExperienceStore(tmp_path / "exp.sqlite3") as store:
        for index in range(60):
            good = index % 2 == 0
            store.add(
                device_facts={
                    "product": "alpha" if good else "beta",
                    "bootloader": "unlocked",
                    "platform": "fastboot",
                    "operation": "flash",
                },
                outcome="success" if good else "failure",
                simulated=False,
                source_key=f"case-{index}",
                created_at=float(index),
            )
        # Last 30 rows are future-dated real cases marked sealed.
        seal_result = seal_holdout(
            store, [f"case-{index}" for index in range(30, 60)], accessor="setup"
        )
        assert seal_result["sealed_rows"] == 30
        assert seal_result["meets_minimum"] is True
        report = run_sealed_evaluation(store, mlp_epochs=2)
        assert report["promotion_eligible"] is True
        assert report["data"]["sealed_holdout_rows"] == 30
        assert report["data"]["sealed_holdout_meets_minimum"] is True
        assert report["data"]["access_logged"] is True
        assert report["metrics"]["candidate_mlp"]["n"] == 30
        assert report["gate"]["logistic_regression"]["holdout_size"] == 30
        assert "calibration" in report["metrics"]["candidate_mlp"]
        assert "abstention" in report["metrics"]["candidate_mlp"]
        assert report["rollout"]["current_stage"] == "offline"
        log = store.holdout_access_log()
        assert log[0]["accessor"] == "evaluate:sealed"
        assert log[0]["row_count"] == 30
