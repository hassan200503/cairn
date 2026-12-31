# Learning Candidate Model Card

## Model

- Candidate: pure-Python residual GELU MLP, hidden layers 64-64-32, 128-bin hashed feature space, Adam, cosine learning-rate schedule, dropout 0.05, class-balanced sample weights, priority failure weights, and derived predicates from support/information gain.
- Feature policy: version 2 pre-decision allow-list. Post-outcome fields such as fix, blocker, failure_class, citations, and achieved verification level are excluded.
- Output: advisory success probability for one planned operation attempt. The candidate is not connected to verdicts, plans, approvals, or writes.

## Intended use

Advisory pre-flight probability inside development and shadow evaluation. It does not replace the deterministic safety engine, the cited rules baseline, approval binding, or the journal.

## Current evaluation (development only, 2026-12-31)

`uv run cairn evolve --evaluate` on 14 real rows, grouped holdout of 7 a065f rows:

| Model | Correct | Accuracy | Wilson 95% | Costly errors |
|---|---|---|---|---|
| majority | 6/7 | 0.8571 | [0.4869, 0.9743] | 0 |
| cited rules | 7/7 | 1.0 | [0.6457, 1.0] | 0 |
| logistic regression | 6/7 | 0.8571 | [0.4869, 0.9743] | 0 |
| candidate MLP | 6/7 | 0.8571 | [0.4869, 0.9743] | 1 |

Gate result: not promoted (`not enough data`, holdout 7, sealed holdout 0). Rollout stage: `offline`; shadow mode refused because the promotion gate has not passed.

## Known limitations and risks

- The candidate does not beat the cited rules baseline on development data and has one costly error (predicted success on a failure).
- Calibration is reported in evaluation but has not been measured on sealed real rows.
- No sealed holdout exists. A new write outcome without V2 verification is rejected as unverified.
- The model has no proven generalization to a new device family or to real writes.

## Promotion and rollout

Promotion requires the ADR-071/073 sealed-holdout gate: at least 30 sealed real rows, Wilson lower-bound margin over majority and rules baselines, exact paired significance, costly-error upper limit, and calibrated probabilities. Rollout then requires shadow evidence, operator approval, and rollback controls. See `docs/PROMOTION_POLICY.md`.
