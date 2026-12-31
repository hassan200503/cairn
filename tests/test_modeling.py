import pytest

from cairn.agent.learning.modeling import (
    CalibratorError,
    PlattCalibrator,
    abstention_decision,
    assess_probability,
    expected_calibration_error,
)


def test_expected_calibration_error_known_values() -> None:
    result = expected_calibration_error([0.9, 0.1], [True, False])
    assert result["n"] == 2
    assert result["ece"] == pytest.approx(0.1)
    assert result["brier"] == pytest.approx(0.01)
    assert len(result["bins"]) == 2
    empty = expected_calibration_error([], [])
    assert empty == {"n": 0, "ece": None, "brier": None, "bins": []}
    with pytest.raises(CalibratorError):
        expected_calibration_error([0.5], [True, False])


def test_platt_calibrator_fits_monotonic_confidences() -> None:
    probabilities = [0.7, 0.8, 0.9, 0.2, 0.1, 0.3] * 5
    labels = [True, True, True, False, False, False] * 5
    calibrator = PlattCalibrator(epochs=100).fit(probabilities, labels)
    assert calibrator.samples == 30
    assert calibrator.a > 0
    assert calibrator.predict(0.85) > calibrator.predict(0.15)
    data = calibrator.to_dict()
    assert data["samples"] == 30
    with pytest.raises(CalibratorError):
        PlattCalibrator().fit([], [])
    with pytest.raises(CalibratorError):
        PlattCalibrator().fit([0.5], [True, False])


def test_abstention_band_and_assessment() -> None:
    assert abstention_decision(0.5) == ("abstain", True)
    assert abstention_decision(0.45) == ("abstain", True)
    assert abstention_decision(0.7) == ("success", False)
    assert abstention_decision(0.2) == ("failure", False)
    assert abstention_decision(0.5, band=0.0) == ("failure", False)
    with pytest.raises(CalibratorError):
        abstention_decision(1.1)
    with pytest.raises(CalibratorError):
        abstention_decision(0.5, band=0.6)

    calibrator = PlattCalibrator(epochs=20).fit([0.8, 0.2], [True, False])
    assessment = assess_probability(0.5, calibrator=calibrator)
    assert assessment.abstained is True
    assert assessment.calibration_samples == 2
    assert assessment.to_dict()["decision"] == "abstain"
    plain = assess_probability(0.9)
    assert plain.decision == "success"
    assert plain.calibrated is False
