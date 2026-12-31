# Model Promotion Policy

This policy is written before looking at any future holdout result. It applies
to any learned model in Cairn. The deterministic safety engine, plan, approval,
and write gates never read learned weights.

## Task definition

- **Decision informed:** an advisory pre-flight probability that a planned,
  safety-approved device operation will complete with the required evidence,
  for one operation type at a time. At current data volume one pooled model is
  used; per-operation models start only when that operation has enough rows.
- **Unit of prediction:** one operation attempt on one device session (one
  row). Sub-partitions are not separate rows.
- **Label:** success requires completion with the required evidence. For writes
  (flash, wipe) this means journal completion at verification level V2 or
  higher. For reads, probes, and driver operations it means the operation
  returned its expected structured evidence. Label source and confidence are
  versioned in Phase 2; existing hand-entered rows are development labels only.
- **When the label becomes known:** after the operation ends and its
  journal/hardware finding is confirmed. No label is inferred from a preflight
  verdict or from a feature available at decision time.

## Cost of errors

- A false "will succeed" (predicted success that fails) is the costly error.
  Default cost ratio is 10:1 against false negatives until the operator sets a
  different value. The gate reports false positives as `costly_errors` with an
  upper Wilson bound; the rules baseline and the majority baseline are reported
  on the same cases.

## Critical subgroups

Platform, operation, write vs read, device class, and firmware build. All
subgroups with at least 10 holdout cases are reported. A promotion is refused if
the candidate is worse than the best baseline on any such subgroup (Phase 4
adds the automated check; Phase 1 reports the counts).

## Current data boundary

All 14 real rows on this host are **development data**. The 2-row holdout used
before 2026-12-31 was retired into development data because its scores had
influenced earlier design choices. No promotion is possible from development
data. A sealed holdout must come from future real cases only, with access
logged; it is built in Phase 2.

Simulated, curriculum, and augmented rows are never evaluated and never counted
as real. They may be used only in clearly marked training experiments.

## Gate criteria (pre-registered)

The gate is `cairn.agent.learning.promotion.evaluate_promotion`. A candidate is
promoted only when all of these hold on the sealed real holdout:

1. **Size:** at least 30 holdout rows (`MIN_HOLDOUT_SAMPLES`). This is stricter
   than the old 30 total-real-row floor because the old gate could score only
   6 holdout rows at n=30.
2. **Uncertainty margin:** the lower 95% Wilson bound of candidate accuracy is
   strictly greater than the primary baseline score plus 0.10
   (`PROMOTION_MARGIN`). The primary baseline is the majority class learned on
   the training rows.
3. **Reference baselines:** the candidate must clear the same lower-bound margin
   and paired test against the cited rules baseline (`policy.rule_predicts_success`)
   and any other reference baseline provided on the same cases.
4. **Pairing:** the one-sided exact McNemar p-value against each baseline is
   below 0.05 (`ALPHA`).
5. **Costly errors:** the upper 95% Wilson bound of the costly-error rate
   (`costly_errors / holdout_size`, predicted success that failed) is at most
   0.15 (`MAX_COSTLY_ERROR_UPPER`).
6. **No leakage:** the split is grouped and time-ordered; no event key or
   device/operation fingerprint appears on both sides; features use only the
   versioned pre-decision allow-list (`policy.FEATURE_POLICY_VERSION = 2`).
7. **No subgroup regression:** Phase 4 adds the automated subgroup check.
8. **Calibration:** Phase 2/4 adds an expected-calibration-error limit on
   sealed data before any advisory or automation stage.

"Not promoted" is a successful gate result. Weakening these criteria to make a
model pass is not allowed.

## Stages (Phase 4)

Offline (development only) -> shadow (predicts, no effect, logged) -> advisory
(human decides) -> limited automation. Each stage needs entry criteria, logged
predictions and outcomes, automatic rollback, and a kill switch. No stage above
offline is approved until the operator grants it explicitly.

## Reproduce

```console
uv run cairn evolve --evaluate
uv run cairn evolve --evaluate --json
```

The report records the data SHA-256, code commit, configuration, seed, and
environment, and runs a gate simulation for useless (p=0.50), mediocre
(p=0.60), good (p=0.80), and strong (p=0.95) models at n = 15, 30, 60, 120, 300.

## Phase 2 data controls

- Schema version 3 stores `label_source`, `label_confidence`, `label_status`, and
  `dataset_split`. Prediction logs and holdout access logs are separate tables.
- A write success without V2/V3 verification is rejected as unverified. A read
  success without structured evidence is rejected. Simulated rows have confidence
  0 and cannot enter the sealed holdout.
- Sealed holdout rows are future-only real cases. Normal listing, training, and
  development evaluation exclude sealed rows. Every sealed read (including
  `run_sealed_evaluation`) writes an access record with accessor, purpose, count,
  and dataset hash.
- Active learning ranks cases by boundary uncertainty and under-represented
  device/operation groups. It does not label cases by itself.
- Sample size for planning uses the paired McNemar normal approximation plus the
  Wilson margin check. Example: 90% candidate vs 50% baseline at margin 0.10
  needs about 35 sealed rows on average; this is a planning estimate.

## Phase 3 and Phase 4 controls

- Evaluation reports Brier score, expected calibration error, and abstention
  coverage/accuracy. A prediction near 0.5 abstains within a 0.10 band.
- Stage entry: offline -> shadow needs a passed gate, at least 30 sealed rows, and
  sealed calibration ECE <= 0.10. Shadow -> advisory needs 100 resolved shadow
  predictions, costly-error upper bound <= 0.10, and operator approval.
  Advisory -> limited needs 500 resolved advisory predictions, costly-error upper
  bound <= 0.05, and operator approval.
- Automatic rollback returns to offline on a kill switch, to shadow on drift,
  and to shadow when the costly-error upper bound exceeds the stage limit.

Reproduce with:

```console
uv run cairn evolve --evaluate
uv run cairn evolve --evaluate --json
uv run cairn evolve --evaluate --sealed-evaluate --json
```

`--sealed-evaluate` scores development-trained models on the sealed holdout and
logs the read. It returns `promotion_possible=false` when the sealed holdout has
fewer than 30 rows or no candidate clears the gate.
