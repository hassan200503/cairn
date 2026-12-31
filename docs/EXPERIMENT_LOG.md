# Learning System Experiment Log

This log records experiments, including failures. Every entry gives the
command, the measured result, and the decision it caused. No result is a claim
about real-device behavior.

## E0 - Phase 0 audit (2026-12-31, no code change)

- Live store: 14 real rows (10 hardware findings, 3 incidents, 1 real journal),
  84 simulated (49 curriculum, 35 simulated_flow). Candidate unpromoted.
- Found target leakage through `fix`, `errors`/`blocker`, `failure_class`,
  `citations`, and achieved verification level. These are assigned after the
  outcome and were fed to features and derived predicates. Live
  `features.json` contained `blocker#present`, `fix~succeeded`, and similar
  tokens.
- Found shared-entity split leakage: the 2-row holdout shared device, firmware,
  and error code with training rows, and split two HF-0007 rows across the
  boundary.
- Found warm-start contamination and holdout reuse. The old gate compared point
  accuracy to a holdout-computed baseline with no interval.
- Decision: retire the 2-row holdout into development data; all 14 real rows
  are development data. Build a grouped, time-ordered evaluation and a stricter
  pre-registered gate.

## E1 - Phase 1 trustworthy evaluation (2026-12-31)

Command:

```console
uv run cairn evolve --evaluate
```

Result on the 14 real development rows (feature policy v2, grouped time split,
rules and majority baselines, seed 7, data hash prefix `b91aa6edfb07`,
commit `95914601dc53`):

```text
real=14 simulated_excluded=84 train=7 holdout=7 shared_entity_keys=0
labels holdout: success=1 failure=6
majority: correct=6/7 accuracy=0.8571 wilson95=[0.4869,0.9743] costly_errors=0 costly_upper=0.3543
rules: correct=7/7 accuracy=1.0 wilson95=[0.6457,1.0] costly_errors=0 costly_upper=0.3543
logistic_regression: correct=6/7 accuracy=0.8571 wilson95=[0.4869,0.9743] costly_errors=0 costly_upper=0.3543
candidate_mlp: correct=6/7 accuracy=0.8571 wilson95=[0.4869,0.9743] costly_errors=1 costly_upper=0.5131
gate logistic_regression: promoted=false reason=not enough data holdout=7 p=1.0
gate candidate_mlp: promoted=false reason=not enough data holdout=7 p=0.75
```

Finding: the rules baseline scores 7/7 and the MLP scores 6/7 with one costly
error (predicted success on a failure). The MLP does not earn promotion even
before the size limit. The holdout is 7 rows (all a065f rows, including the
shared HF-0007 event), so train and holdout contain different device families:
the score says nothing about generalization to new devices.

Gate simulation (seeded, 300 trials per cell; values below from the live
`--evaluate` run):

| n | p=0.50 | p=0.60 | p=0.80 | p=0.95 |
|---|---|---|---|---|
| 15 | 0.000 | 0.000 | 0.000 | 0.000 |
| 30 | 0.000 | 0.000 | 0.027 | 0.523 |
| 60 | 0.000 | 0.000 | 0.143 | 0.917 |
| 120 | 0.000 | 0.000 | 0.330 | 1.000 |
| 300 | 0.000 | 0.000 | 0.677 | 1.000 |

Finding: useless models are not promoted. A strong (p=0.95) model is promoted
only 52% of the time at n=30 and 92% at n=60. The pre-registered margin and
paired test make the gate conservative at small n, as intended.

Tests: `tests/test_evaluation.py` plants post-outcome leaks, shuffled labels,
shared-entity rows, and checks that the gate refuses them. Tests also check the
gate simulation rates and deterministic reproduction.

Next: Phase 2 data engine. Needed evidence: versioned schema and validation,
label guide, case/prediction/outcome logging, a sealed future-only holdout with
access log, active-learning prioritisation, and a sample-size calculation.

## E2 - Phase 2-4 data, modelling, and rollout controls (2026-12-31)

Command:

```console
uv run cairn evolve --evaluate --json
```

Live result on the 14 real development rows:

```text
real=14 sealed=0 promotion=False
rollout: stage=offline next=shadow allowed=false reason="promotion gate has not passed"
sample_size(candidate 0.90 vs baseline 0.50, margin 0.10): required_n=35
```

Also run:

- `uv run cairn evolve --evaluate --sealed-evaluate --json` with no sealed rows:
  it logs an access record with zero rows and leaves promotion false. The sealed
  path was tested with 30 synthetic temporary real rows in
  `tests/test_data_engine.py`; the live store was not modified.
- Focused suites: `tests/test_data_engine.py`, `tests/test_modeling.py`,
  `tests/test_rollout.py`, `tests/test_learning.py`,
  `tests/test_deep_training.py`, and `tests/test_evaluation.py` all pass.

Finding: the candidate is still not promotable from the live store. There are
0 sealed real rows and the 14 development rows cannot be sealed retroactively.
The new pipeline records labels, blocks unverified write successes, excludes
sealed rows from training, logs every sealed read, reports calibration and
abstention, and keeps rollout offline. It needs future real rows; it does not
invent them.
