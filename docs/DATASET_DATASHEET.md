# Learning Dataset Datasheet

Generated from the live store on 2026-12-31.

## Current contents

- Schema version: 3.
- Total rows: 98.
- Real rows: 14 (10 hardware findings, 3 incidents, 1 real journal).
- Simulated rows: 84 (49 cited curriculum, 35 simulated flow).
- Splits: development 14, sealed holdout 0.
- Real outcomes: 4 success, 10 failure.
- Real sources of truth: legacy seeded findings/incidents/journal; label source `legacy` with confidence 0.70; no row is a verified new write outcome yet.
- Real device classes: a06, a05, a065f. Train and development holdout separate by grouped entity/time split.

## Label rule

- A write success requires journal completion at V2 or higher. Write success at V0/V1 is rejected as unverified.
- A read or probe success requires structured evidence. Failures/blocks are recorded with lower confidence unless verified.
- Simulated rows have confidence 0 and are never real evidence.
- Sealed holdout rows must be real future rows. Sealing a simulated row is refused. Every sealed read writes to `holdout_access_log`.

## Known limitations

- 14 real rows cannot estimate generalization to new devices. The grouped development holdout is 7 a065f rows and the training set is 7 a06/a05 rows.
- No sealed holdout exists yet. Sealing old development rows is not allowed by policy.
- Simulated rows dominate training volume; they never enter evaluation or promotion.
- Planning sample size with the paired McNemar approximation: a model at 90% accuracy needs about 35 sealed rows for the gate to pass on average at a 0.5 baseline with a 0.10 margin. This is an estimate, not a guarantee.

## Reproduce

```console
uv run cairn evolve --evaluate --json
```
