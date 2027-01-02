# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.22] - 2027-01-02

### Added

- Automatic software search and download (ADR-074, `docs/SOFTWARE.md`): strict
  schema-1 JSON index, exact normalized model/build/CSC matching and ranking,
  public-HTTPS-only downloads with redirect checks, bounded streaming, SHA-256
  and MD5 verification, atomic staging, reuse, cancellation, and progress
  events. Configure `CAIRN_SOFTWARE_INDEX` or place `index.json` in
  `<state-dir>/software/`.
- `POST /api/software` (`search`, `acquire`) and read-only `software_search` and
  `software_acquire` agent tools. Agent tools ignore untrusted path, output, and
  secret fields.
- FlashFlow software phase: after a failed simulation that lacks software, Cairn
  searches and downloads the match, builds a Samsung plan when needed, merges
  only allowed software inputs, and retries once. Operator consent, confirmation,
  token, key, and real-execution flags are never supplied by the hook.
- Flash-screen software download card with percent, bytes, speed, filename, and
  citation. Model thoughts are collapsed by default.

### Changed

- Simplified AI Flash: removed the Cairn mind and neural-network cards,
  duplicate manual path inputs, Learn rail step, and raw telemetry.
- Sidebar reduced to Overview, AI Flash, Devices, Jobs, AI Providers, About.
  Hidden pages stay reachable by hash URL.

### Fixed

- Fastboot starts send operation `flash` instead of the Samsung-only `wipe`.
- Generated Samsung plan paths stay under the state directory even when a
  request supplies `out`.

### Tests

- Full suite: 1056 passed / 7 skipped; ruff/format/mypy clean; frontend
  production build and browser E2E pass. Live NVIDIA `qwen/qwen4-35b-a3b`
  simulation-only flash flow completed 8 steps with no provider errors; a live
  public-HTTPS download matched its SHA-256. The saved active model
  `moonshotai/kimi-k3.1-pro` remained unresponsive.

## [0.3.21] - 2026-12-31

### Added

- Trustworthy learning evaluation (ADR-071): versioned pre-decision feature
  allow-list v2, grouped time-ordered split, fresh-by-default gate candidates,
  Wilson intervals and exact paired McNemar tests, costly-error limit, cited
  rules baseline, one-command `cairn evolve --evaluate` with provenance and
  gate simulation, `docs/PROMOTION_POLICY.md`, and `docs/EXPERIMENT_LOG.md`.
- Read-only screen capture and operator-gated device control (ADR-072):
  `cairn screenshot` and `capture_screenshot` with adb (`device`/`recovery`),
  external-inbox PNG, UVC/HDMI ffmpeg camera, HTTP PNG camera, and explicit
  simulator backends; PNG validation and metadata stripping; no lock/FRP or
  authorization bypass. `cairn control` and `device_control` require the exact
  phrase `I AUTHORIZE CAIRN DEVICE CONTROL` and refuse USB-impossible actions.
- Phase 2-4 learning controls (ADR-073): schema 3 label fields, sealed holdout
  with access log, prediction log, active-learning ranking, sample-size
  planning, calibration/abstention metrics, `docs/DATASET_DATASHEET.md`, and
  `docs/MODEL_CARD.md`. Gate promotion requires sealed real rows; development
  rows remain development data.

### Tests

- Full suite: 1042 passed / 7 skipped; ruff/format/mypy clean; frontend
  production build passes.

## [0.3.20] - 2026-12-31

### Added

- At-rest protection for stored AI provider API keys (`cairn.ai.keyprotect`,
  ADR-070). Windows hosts encrypt each key with current-user DPAPI
  (`dpapi-user-v1`, `CRYPTPROTECT_UI_FORBIDDEN`) through stdlib `ctypes`; other
  hosts, or when `CAIRN_AI_SETTINGS_PASSPHRASE` is set to at least 12
  characters, use a PBKDF2-HMAC-SHA256 (600,000 iterations) envelope with
  domain-separated HMAC-SHA256-CTR encryption and an encrypt-then-MAC
  HMAC-SHA256 tag (`pbkdf2-hmac-sha256-ctr-v1`). No plaintext key is written to
  a new settings file, and the admin API still returns only a masked hint.
- `AiSettingsStore` schema 2 (`api_key_protected`): schema 1 plaintext files
  remain readable and are flagged in admin status; saving a key fails closed
  when no protector is available; `protection_status()` reports the stored
  scheme, the scheme for new saves, and encrypted/legacy counts;
  `migrate_legacy()` encrypts legacy plaintext keys and re-encrypts keys after a
  protector change. `cairn admin protect-keys` and the admin status payload
  expose the migration result and `security.key_protection`; the AI Providers
  admin page shows stored-key protection state and the legacy warning.
- Admin passcode and passkey sign-in now share the same exponential lockout
  policy (`check_login_allowed`, `register_login_failure`,
  `reset_login_failures`), so failed passkey attempts cannot bypass the
  passcode backoff and a successful passkey login clears the counter.

### Fixed

- Schema-version validation rejects booleans (`true` is no longer accepted as
  schema version 1), and settings containing both `api_key` and
  `api_key_protected` fail closed. Docs no longer claim `chmod` protects files
  on Windows: DPAPI encryption is the Windows confidentiality boundary, while
  POSIX modes are tightened best-effort.
- Windows DPAPI error formatting now resolves the Windows-only
  `ctypes.get_last_error`/`ctypes.FormatError` helpers via `getattr`, so the
  Linux CI mypy run passes without weakening the Windows error path.
- Samsung Rescue Engine test documentation now records the 16-test suite and
  the full-suite count accurately.

### Tests

- Added key-protection and admin-auth tests for encrypted round trip and
  redaction, wrong-passphrase and tamper refusal, malformed envelope fields and
  work factors, fail-closed saves without a protector, schema boolean and mixed
  field rejection, legacy migration and re-encryption under a changed
  protector, CLI `admin protect-keys`/`status` redaction and failure, Windows
  DPAPI round trip/tamper, and shared passcode/passkey lockout. Full suite:
  996 passed / 7 skipped; ruff/format/mypy clean; frontend production build passes;
  `python tools/mutation_check.py` reports 66/66 mutants killed.

## [0.3.19] - 2026-12-30

### Added

- Cited Samsung Rescue Engine (`cairn.samsung.rescue`, ADR-069): evaluates a
  finite tri-state route matrix for the HF-0006 firmware dead end
  (`recovery-wipe`, `recovery-reflash`, `sparse-userdata`, `fastboot-unlocked`,
  `odin-style-userdata` UNKNOWN, `official-service`) and builds normal
  simulator-first plans for stock recovery reflash and sparse userdata overwrite.
- Android sparse payload writer/parser (`cairn.samsung.sparse`) using FILL-zero
  chunks (not DONT_CARE), strict fail-closed validation, a 64 GiB safety cap,
  and an independent decoder oracle in tests.
- `cairn samsung rescue` CLI, `POST /api/samsung` action `rescue`, registered
  `samsung_rescue` agent tool, and a Samsung workbench Rescue card. Recovery
  reflash extracts only `recovery` from a verified AP package; sparse userdata
  requires AP plus CSC/HOME_CSC identity, exact wipe consent, and an explicit
  size when the PIT reports userdata dynamic.

### Fixed

- `execute_samsung` now checks the expanded size of a sparse image against a
  known PIT partition capacity before any write, instead of checking only the
  tiny compressed file size. Non-wipe plans record `consent:no-wipe` evidence.

### Tests

- Added `tests/test_samsung_rescue.py` (16 tests): sparse golden layout and
  independent decoder, 16 GiB tiny payload, malformed-image refusals, route
  matrix and fallbacks, recovery-only plan, sparse plan and simulated execute,
  identity/size refusals, expanded-size capacity refusal, CLI plan/simulation,
  and service artifact creation. Full suite: 987 passed / 7 skipped; frontend production
  build passes. Safety-rule and approval-binding logic were not changed, so the
  mutation harness was not rerun (last recorded 66/66 killed).

## [0.3.18] - 2026-12-30

### Added

- Provenance-separated advisory learning: `ExperienceStore` migrates nullable
  `source` and `source_key` columns with a unique index, idempotent
  `add_if_new`, scrubbed facts/errors, and source-aware summaries. Existing rows
  fall back to `real_flow`/`simulated_flow` (ADR-068).
- `cairn.agent.learning.ingest` seeds real rows only from cited hardware
  findings HF-0001..HF-0007 (10 rows), documented host incidents ADR-062/ADR-064
  (3 rows), and whitelisted fields of real local journals (`heimdall-real` or
  `fastboot-real`). Simulated journals are ignored; raw logs, output, hashes,
  tokens, bindings, and serials are never ingested (ADR-068).
- `cairn.agent.learning.curriculum` with 49 cited critical scenarios covering
  SR-001..SR-023 plus HF/ADR lessons. Curriculum rows are marked
  `simulated=True`, `source="curriculum"`, and never count toward the
  held-out real promotion gate (ADR-068).
- `cairn evolve --deep-train [--state-dir DIR] [--epochs N] [--seed N]
  [--warm-start] [--json]` runs ingestion plus deep training with source
  multipliers (real/incident 3x, curriculum 1.5x) and class balancing
  (`DEEP_FAILURE_CLASS_RATIO = 1.5`). It respects `CAIRN_EVOLVE_KILL_SWITCH`,
  saves an advisory candidate, and leaves the promotion gate unchanged
  (ADR-068).
- `FlashFlow` real-phase outcomes are recorded as real rows
  (`source="flash_flow_real"`) without changing flow learning reports or any
  gate (ADR-068).

### Fixed

- Learning model metadata now records `MODEL_FORMAT_VERSION` (3) instead of the
  stale `format: 2`; reports and metadata expose source counts, held-out counts,
  class balance, and warm-start state (ADR-068).
- Deep training defaults to a fresh class-balanced model because an un-balanced
  warm-started run on the failure-heavy curriculum collapsed to always-failure
  (loss 0.034 -> 0.069, advisory probes 0.0). `--warm-start` remains opt-in.

### Live training run

- Ran `cairn evolve --deep-train --epochs 48 --seed 7 --json` against
  `~/.cairn/agent/learning`: ingested 10 hardware-finding rows, 3 incident rows,
  1 real journal row (the HF-0006 `ERASE_USERDATA_UNSUPPORTED` failure on
  `A065FXXS7BYJ1`), and 49 curriculum rows alongside the existing 35 simulated
  rows (98 total: 14 real, 84 simulated).
- 96 training samples (2 newest real failures held out): loss 0.097638 ->
  0.000283 over 48 epochs; stored-row fit 98/98 and held-out real 2/2 at
  majority baseline 1.0; advisory probes 0.9992 for a clean fastboot flash and
  0.0044 for the HF-0006 wipe failure; weights
  `ff7ca2dc05a0654c81b916466747bbca19490e2452759c25195a233f7dde2925`.
- The candidate was saved but **not promoted**: `last_promoted: false`,
  `last_reason: "not enough data"` because only 14 real rows exist and the
  unchanged gate requires at least 30 held-out real samples. Learning remains
  advisory only; no verdict, approval, or write path reads the model.

### Tests

- Added `tests/test_deep_training.py` (schema migration and dedupe, scrubbing,
  journal parser whitelist/failure markers, cited curriculum coverage of
  SR-001..SR-023, idempotent ingestion, source/class weighting, deep-train
  report and metadata, kill switch, CLI wiring/bounds, advisory boundary) and
  extended `tests/test_flash_flow.py` to assert real outcome recording.
- Full suite: 971 passed, 7 skipped. Safety-rule and approval-binding logic was
  not changed, so the mutation harness was not rerun.

## [0.3.17] - 2026-12-30

### Fixed

- Known firmware and host blockers now resolve to cited playbooks. The A06
  firmware `A065FXXS7BYJ1` `ERASE_USERDATA_UNSUPPORTED` NACK (HF-0006) is a
  non-retryable blocker: `flash_auto` preflight reports `capability_blocker` and
  `remedy` and disables the real Approve path while keeping the simulation path,
  and the real `samsung_wipe` service refuses known capability blockers before
  constructing the transport. Real refusals record a per-state observation in
  `<state-dir>/samsung/capabilities.json` (ADR-065).
- The real wipe error no longer includes the raw Heimdall log tail; it reports a
  clean code, summary, and cited next step (HF-0006, HF-0007).
- The Windows host confirmation of the signed WinUSB repair is recorded with
  HF-0007; KU-039 is resolved.

### Added

- `cairn.core.playbooks` with cited remedies for `ERASE_USERDATA_UNSUPPORTED`
  (HF-0006), `TRANSFER_BUDGET_EXCEEDED` (HF-0003), the Samsung Windows driver
  precondition (HF-0005), missing Samsung Download-Mode presence, and
  `PROVIDER_UNAVAILABLE` (ADR-060); unknown failures remain `UNKNOWN`.
- `cairn.samsung.capabilities` with the HF-0006 capability blocker and atomic
  `CapabilityMemory` (ADR-065).
- `cairn.agent.mind.CairnMind`, an advisory self-observation layer with bounded
  working memory, blocker resolution, `mind_state` events, prompt self-state
  injection in `AgentLoop` and `FlashFlow`, and learning-fact merging (ADR-066).
  The workbench adds a Cairn Mind card, hides `mind_state` from the main feed,
  and shows cited preflight and final resolution steps.
- `MLP` sample weighting and a larger residual layer-normalised GELU stack
  `(64, 64, 32)` (about 18.5k parameters) with priority weights 1.0 success /
  2.0 failure / 4.0 blocker; reports and metadata expose weighted sample counts
  and the weight policy (ADR-067).

### Tests

- Added `tests/test_mind.py` (playbooks, mind observation and unknown failures,
  self-model and learning facts, capability memory, agent-loop prompt
  injection, FlashFlow prompt integration, service refusal before transport),
  weighted-loss tests in `tests/test_learning.py`, and updated the A065F
  preflight and driver-blocked flash-flow assertions in `tests/test_flash_auto.py`.
- Full suite: 960 passed, 7 skipped. Frontend production build passes.

## [0.3.16] - 2026-12-29

### Fixed

- The generated Samsung WinUSB INF is now packaged with a catalog and signed
  by an elevated helper before `UpdateDriverForPlugAndPlayDevicesW` runs. Windows
  with Code Integrity enforced rejected the previous unsigned INF with Win32
  error `-536870353` (`0xE000022F`, seen in `setupapi.dev.log`). The helper
  creates a machine code-signing certificate (`CN=Cairn WinUSB Driver`), trusts
  it in the machine Root and TrustedPublisher stores, builds a catalog with
  `New-FileCatalog`, signs it with `Set-AuthenticodeSignature`, and gives a
  specific error hint if the signature is still rejected (ADR-064).

## [0.3.15] - 2026-12-29

### Fixed

- The Samsung Windows driver repair no longer selects Samsung's ADB INF
  (`oem19.inf`) as a WinUSB package for the composite Download Mode node. The
  helper now requires an INF model line for the exact hardware ID
  `USB\VID_04E8&PID_685D` (ADR-062).
- When no installed exact-match WinUSB INF exists, the elevated helper writes a
  minimal WinUSB INF for that single hardware ID using only the inbox
  `winusb.inf` sections and records whether it was installed or generated
  (ADR-062).
- The elevated driver helper now always writes its result (from `finally`) to
  `<state-dir>/flash/driver_repair_result.json`, and the outer UAC launcher
  propagates launch or cancellation failures with a non-zero exit code and a
  stderr message. A missing result still re-checks the actual binding and
  reports the launcher diagnostics instead of a bare "returned no result"
  (ADR-062).

### Added

- The pure-Python MLP (format v3, v2 files still load) adds GELU/SiLU
  activations, trainable layer normalisation, residual skip connections for
  equal-width hidden layers, optional inverted dropout, and a cosine
  learning-rate schedule with warmup (ADR-063).
- `LearningEngine` now uses the residual, layer-normalised GELU network with
  128 hashed features that include second-order pairwise interactions. It also
  derives advisory boolean feature predicates from the training rows by support
  and measured information gain, stores them in `features.json` and model
  metadata, and reuses them at prediction time (ADR-063).
- `cairn.evolve` dry runs now include a read-only feature-gap analysis over the
  scrubbed experience store (ADR-063).

### Tests

- Added driver tests for UAC refusal diagnostics, helper result reading, and
  missing-result binding verification; added network tests for GELU, SiLU,
  layer normalisation, residual blocks, cosine annealing, format v3 round trip,
  self-built feature selection, and evolve feature-gap analysis.
- Live check: a `flash_flow` service run with the configured NVIDIA model
  (`moonshotai/kimi-k3.1-pro`) hit the 60 s request timeout and completed
  through the deterministic simulation fallback, learned a new model with
  derived features, and issued the simulation grant; the real phase stayed
  gated and no real write was run. Full suite: 949 passed, 7 skipped.

## [0.3.14] - 2026-12-29

### Fixed

- The deterministic simulation fallback no longer fails with
  `RecursionError: maximum recursion depth exceeded` when it runs the
  registered `samsung_wipe` simulation tool under a bound job progress state.
  Both the simulation and real-direct progress mappers now report to the
  captured parent state instead of the globally bound nested state, which had
  called the mapper back into itself (ADR-061).

### Tests

- Added a regression test that drives the real `flash_flow` service under a
  bound progress reporter, with a timing-out model provider and the registered
  simulation wipe tool, and asserts a simulated success with a passing
  `tool_finished` event. Full suite: 939 passed, 7 skipped.

## [0.3.13] - 2026-12-29

### Fixed

- A model provider timeout or HTTP failure in the AI Flash simulation phase no
  longer fails the whole job on attempt 1. The agent loop reports the provider
  error as a stopped result with a `provider_error` event, the flow records it
  as an attempt failure and keeps its bounded retry budget, and every real gate
  stays closed when simulation does not succeed (ADR-060).
- `flash_flow` no longer multiplies request timeouts through nested provider
  retries. It gives each model call one request, so a 60 s timeout reaches the
  flow once instead of after 180 s (ADR-060).

### Added

- When the model provider fails during simulation, the flow runs the registered
  simulation write tool (`samsung_wipe`, `samsung_execute`, or `execute`)
  directly in the same simulation-only context with the operator defaults.
  Deterministic tool evidence still decides success, the single-use simulation
  grant is still issued, and all real gates are unchanged. The workbench
  timeline shows `provider_error` and `flash_fallback` events (ADR-060).

### Tests

- Added an agent-loop provider-error test, flow fallback and no-fallback tests,
  an unknown-exception attempt test, and a service test where a 60 s provider
  timeout still produces a simulated success and grant. Full suite: 938 passed,
  7 skipped.

## [0.3.12] - 2026-12-29

### Fixed

- The Windows UAC driver-repair helper now starts with one properly quoted
  `-ArgumentList` string. The previous `@(...)` array made PowerShell parse
  `-NoProfile` as a command name and blocked the approved real phase before the
  wipe (HF-0005).
- The fast SetupAPI driver probe now matches only the composite Download-Mode
  node (`USB\VID_04E8&PID_685D\...`), not `&MI_...` child interfaces such as
  Modem, so it reports the real bound service (`dg_ssudbus` or `WinUSB`).
- The post-repair binding re-check now waits up to about 7 seconds for Windows
  to finish binding WinUSB.

### Changed

- The DEVICE DETECTED circle now shows a true percentage ring, the active stage
  name, and a live row for Detected, Simulation flash, and Real flash with each
  stage's percentage (ADR-059).

### Tests

- Added driver tests for the composite-node filter, the quoted elevation
  command, and the repair command path; updated browser E2E orb progress
  assertions. Full suite: 933 passed, 7 skipped.

## [0.3.11] - 2026-12-29

### Changed

- The approved Samsung real phase now starts immediately: it no longer waits
  for model round-trips or a slow PowerShell PnP scan. A deterministic runner
  prepares the Windows USB driver and then calls the same gated
  `samsung_wipe`/`samsung_execute` service tool with the operator's flow
  defaults (ADR-058). All policy, phrase, consent, grant, token, safety verdict,
  and PIT gates remain enforced.
- The Windows driver check now uses a direct SetupAPI probe (milliseconds)
  before falling back to PowerShell, and retries one transient read timeout.
  An unbound interface is repaired once through the existing UAC helper, then
  the approved wipe continues automatically.
- The AI Flash page shows a live three-stage board next to DEVICE DETECTED:
  Detected, Simulation flash, and Real flash, each with its own percentage and
  status. The UI shows "Starting real flash" immediately after the Approve
  click.
- Read-only tool calls retry once on a transient failure; write tools are never
  retried. Experience recall and training now carry blocker and fix signatures.

### Tests

- Added driver fast-probe/retry tests, deterministic real-phase tests (no model
  call during real, driver failure blocks before transport), an agent read-retry
  test, and browser E2E stage-progress assertions. Full suite: 930 passed,
  7 skipped.

## [0.3.10] - 2026-12-29

### Changed

- The Samsung AI Flash confirmation dialog is now one-click: it shows the
  exact confirmation phrase and wipe consent as read-only statements, refreshes
  the server preflight immediately before submission, and sends the exact values
  only when Approve is clicked (ADR-057). Backend deterministic gates are
  unchanged.
- Approval errors now appear inside the dialog instead of behind the modal.
- The Windows installer shortcut and post-install launch start Cairn with
  `--enable-real-execution`, so the installed workbench reaches the click gate
  without a separate CLI step. Direct `cairn ui` launches remain simulator-only
  by default.

### Tests

- Browser E2E now proves the dialog has no editable approval fields, shows the
  exact statements, enables Approve for a ready preflight, and sends the bound
  real request.

## [0.3.9] - 2026-12-28

### Fixed

- Windows-only driver guards now pass `mypy` on Linux CI, so the v0.3.9
  release source matches a green main branch.

## [0.3.8] - 2026-12-28

### Added

- Model-callable Samsung driver tools (ADR-056): `samsung_driver_check` reads
  the Windows PnP binding of the Download Mode USB interface, and
  `samsung_driver_repair` (real phase only, policy required) binds the
  installed WinUSB INF after the operator confirms a Windows UAC prompt. The
  real-phase prompt calls the check, optional repair, then the required write
  tool.

### Fixed

- The AI Flash confirmation dialog now portals to `document.body` and locks
  page scroll, so a long live event feed no longer opens it off-screen and
  leaves a blank dimmed page.

### Tests

- Added 11 tests in `tests/test_samsung_driver.py`; full suite: 925 passed,
  7 skipped. Ruff, format, mypy, frontend build, and browser E2E pass.

## [0.3.7] - 2026-12-28

### Added

- Samsung Download Mode auto-flash flow (ADR-055): a saved operator profile
  (`POST /api/flash_auto`) holds the pinned Heimdall, plan, PIT, device model,
  binary floor, approval token, and key. `POST /api/devices` with
  `detect_samsung: true` reports a cached read-only Heimdall `detect` probe as
  an opaque `samsung-download` entry. When one Download Mode device and a ready
  profile are present, the AI Flash page detects it and starts a simulation-only
  `flash_flow` job automatically. After deterministic simulated success, Cairn
  issues a single-use, 15-minute simulation grant bound to the inputs and opens
  a confirmation dialog. The operator must type the exact confirmation phrase
  and the exact wipe consent sentence; Approve then submits a grant-bound real
  job. The real phase skips simulation, restricts write tools to the expected
  operation, and uses the same deterministic gates.
- `samsung_wipe` simulation now counts as deterministic simulation evidence,
  and simulation inputs come from operator flow defaults instead of model
  arguments.

### Fixed

- Job workers now receive the server's `ArtifactStore`/state directory, so a
  `flash_flow` job submitted to `cairn ui --state-dir <dir>` finds the profile,
  AI config, and learning files in that directory instead of `~/.cairn`.
- Provider connection test now reports a socket timeout as
  `provider request timed out after 30 s` with the model id and a hint to try
  another chat model, instead of a bare `TimeoutError`. The test also asks for
  64 tokens so reasoning models can return visible text after reasoning.

### Tests

- Added 13 tests in `tests/test_flash_auto.py` for the profile store and
  preflight, grant binding/expiry/single use, Heimdall detection, the auto
  simulation and real phases, forged model arguments, policy/consent refusals,
  blocked real results, server job-handler artifacts, and required-tool
  evidence. Full suite: 914 passed, 7 skipped. Ruff, format, mypy, frontend
  build, and browser E2E pass.

## [0.3.6] - 2026-12-27

### Added

- AI provider connection test (ADR-053): `POST /api/admin/providers/test` sends
  one tiny chat completion through the configured provider and model, returns
  the reply and `verification_level: V0`, and never returns the stored key.
  The AI Providers page gets a **Test connection** button and reports the exact
  provider error (for example HTTP 401) instead of failing later during AI Flash.
- API-key shape validation rejects URLs pasted into the key field; a legacy
  stored URL-shaped key is flagged on the AI Providers card so the operator can
  replace it and move the endpoint URL into Base URL.
- Read-only grounded Advisor mode (ADR-054): `POST /api/advisor` accepts
  `{"action": "grounded", "question": ...}`. The advisor may call only a fixed
  allowlist of registered read-only evidence tools (state, doctor, devices,
  probe, Samsung reads, AVB, rollback, VAB, knowledge, recall, learning_predict)
  with at most four tool calls; write, plan, wizard, and web-research tools are
  never offered. Replies keep the strict JSON schema, citation validation, and
  deterministic fallback. The Advisor page adds a **Use read-only evidence
  tools** checkbox and shows which tools ran. Plain explain mode stays
  tool-free. SR-020 and ADR-041/ADR-054 were updated; `docs/DECISIONS.md` adds
  ADR-054.

### Changed

- AI Flash real phase now runs through the model's tool-call loop (ADR-053).
  After simulation succeeds and the operator requests the gated real phase, the
  model calls `execute` or `samsung_execute` once with empty arguments; the flow
  rebuilds the write body only from operator-provided values and ignores model
  arguments, so the model cannot set `real`, confirm, or swap approval, session,
  token, key, package, or binary paths. Local policy, the exact confirmation
  phrase, a READY/CLEARED session, a TRUE verdict, and an approval token still
  gate every real write. Real success is read from the write-tool result, never
  from model text, and simulated results never count as real success.
- Write tools default to the transcript simulator unless the context carries
  `real_authorized` from the operator-gated real phase; `flash_now` can no
  longer pass model-supplied real arguments through.
- Provider HTTP failures now include the status code and reason phrase in
  `ProviderError` (the untrusted response body is not echoed).
- README and `docs/STATE.md` updates carry the new test count and ADR-053/054.

### Tests

- Added coverage for URL-shaped key rejection and legacy warnings, the admin
  connection test success/failure paths (stored key never returned), real-phase
  tool calls ignoring model gate arguments, simulated results not counting as
  real success, and grounded Advisor read-only tool use (including a rejected
  `execute` attempt and unconfigured deterministic fallback). Local result:
  899 passed, 7 skipped. The mutation harness result is recorded in
  `docs/STATE.md`.

## [0.3.5] - 2026-12-27

### Added

- NVIDIA NIM as an AI provider (ADR-052): `nvidia` provider name using the
  OpenAI-compatible endpoint `https://integrate.api.nvidia.com/v1`; reads
  `NVIDIA_API_KEY` as the agent key fallback. The provider catalog defines
  NVIDIA NIM, OpenAI, Anthropic Claude, DeepSeek, and a custom
  OpenAI-compatible endpoint with source-cited free-tier policy.
- Locked AI provider admin endpoint (ADR-052): `GET /api/admin/status` and
  `POST /api/admin/*` behind the workbench token plus an admin session created
  by a one-time passcode (stored as a PBKDF2-HMAC-SHA256 hash, 600,000
  iterations, with lockout backoff) or a PC passkey (WebAuthn, ES256 and RS256,
  no/packed self-attestation, challenge single-use, origin and RP ID checks,
  signature-counter rollback detection). Registration and assertion use the
  browser platform authenticator; only public keys are stored. Passkeys require
  the `http://localhost:<port>/` origin.
- AI Providers page in the Workbench: provider cards for API keys and base URLs,
  full model lists fetched from each provider, search, All/Free/Chat/Free-chat
  filters, per-model free and capability badges, active-model selection, and
  passkey management. Stored API keys are never returned; only a masked hint.
  The active model feeds AI Flash, the agent loop, and the OpenAI-compatible
  advisor; `CAIRN_AGENT_*` and `CAIRN_LLM_*` environment variables still win.
- `cairn admin passcode [--reset]` creates or rotates the one-time passcode and
  `cairn admin status` prints access and active-AI summary without secrets.

### Changed

- README, `docs/STATE.md`, `docs/ROADMAP.md`, and `docs/KNOWN_UNKNOWNS.md`
  updated for v0.3.5 (892 passed, 7 skipped); KU-038 records unencrypted
  at-rest provider keys and the missing external admin auth review.

### Security

- Admin sessions live in memory (30 minutes idle, 8 hours total), all admin
  routes require the loopback Host/Origin check, the per-process workbench token,
  and an admin session except status and sign-in, and failed passcode attempts
  lock with exponential backoff. API keys remain local with owner-only file
  permissions; at-rest encryption of those keys is tracked as KU-038.

## [0.3.4] - 2026-12-26

### Added

- AI agent layer (`cairn.agent`, ADR-045..047): Claude, OpenAI, and DeepSeek
  providers configured with `CAIRN_AGENT_PROVIDER`, `CAIRN_AGENT_MODEL`,
  `CAIRN_AGENT_API_KEY`, and `CAIRN_AGENT_BASE_URL`; a registered tool list that
  calls `cairn.service.app.dispatch` (no shell tool, no duplicated safety
  logic); a bounded agent loop with step, time, repeat-failure, and cancellation
  limits; `cairn flash-now` and the `flash_now` job kind; a scrubbed SQLite
  experience store with provenance and separate simulated/real records; public
  HTTPS-only web research with private-address blocking and citation; and the
  bounded `cairn.evolve` policy and dry-run runner (ADR-047). The model stays
  advisory: it cannot set verdicts, overrides, consent, or real execution.
- AI Flash workbench and live agent timeline (ADR-048): job progress carries a
  structured event reporter, so the append-only job event log and SSE stream
  carry `agent_configured`, `agent_started`, `thinking`, `assistant`,
  `tool_started`, `tool_finished`, and `agent_finished`; provider reasoning
  (`reasoning_content` / `reasoning` for OpenAI-compatible APIs, `thinking`
  blocks for Claude) streams into the timeline; the new Flash page polls the
  read-only devices endpoint, shows a glowing action only when exactly one
  device is detected, and labels transcript demos SIMULATED.
- Simulation-first, self-healing flash flow (ADR-050): `cairn.agent.flash_flow`
  and the `flash_flow` service/job endpoint always run the simulation phase
  first. Simulation success is deterministic tool evidence only (a completed
  simulated `execute` with a TRUE verdict, or a successful simulated
  `samsung_execute`); model text is never proof. Failed attempts are recorded
  and fed back with recalled similar cases, bounded by `max_attempts`.
  Simulation-only tool context forces `real=false`, strips confirmation
  phrases, and fills flow defaults. The real phase runs only when requested and
  still applies local policy, exact confirmation, a READY/CLEARED session, a
  TRUE verdict, and an approval token. The screen shows **Running simulation
  flash**, then **Running real flash**; FRP and lock screens are never bypassed.
- Learning upgrades (ADR-046, ADR-049, ADR-051): Adam-trained pure-Python MLP
  with He initialisation, ReLU/leaky-ReLU/tanh/sigmoid, weight decay, gradient
  clipping, deterministic shuffling, learning-rate decay, and early stopping;
  128-dimensional hashed features; model format v2 with metadata, parameter
  count, weights SHA-256 checksum, and atomic saves; warm-started candidate
  weights even before promotion; held-out real-sample promotion gate above the
  majority baseline; read-only `learning_predict` advisory tool.
- Workbench: About page updated with the AI Flash flow and desktop-only
  boundary; all desktop screenshots regenerated; obsolete `ui-mobile.png`
  removed; browser E2E covers the Flash mode banners, retry/learning telemetry,
  and the Advisor page.

### Changed

- README, docs (STATE §11g–§11i, DECISIONS ADR-045..051, ROADMAP) updated for
  the AI slices and the v0.3.4 baseline (877 passed, 7 skipped).
- `POST /api/devices` returns 200 with `ok=false` when fastboot is missing so
  device polling does not spam failed requests.

## [0.3.3] - 2026-12-25

### Added

- Samsung Download-Mode factory reset through the Odin session command
  `0x64/0x07` (`cairn.samsung.execute.wipe_samsung`, `HeimdallTool.erase_userdata`,
  `cairn samsung wipe --plan PLAN --simulate|--real`; ADR-044, KU-037). Reuses
  the full Samsung gate stack (typed wipe consent sentence, approval token for
  real runs, live-PIT digest, SR-001/SR-021/SR-022/SR-023, hash-chained journal)
  and journals V0 erase-confirmation evidence. Requires the extended Heimdall
  v2.1.0 build; never bypasses FRP. The extended build also adds flash-count
  reset, env packet/sequence tuning, protocol-version print, pipe-halt clear,
  and timing trace for diagnosing the HF-0003 sequence wall (KU-037).
- Source-cited check knowledge base (`cairn.knowledge`, ADR-043): plain-language
  entries for every safety rule (SR-001…SR-023), hardware finding
  (HF-0001…HF-0005), and verification level (V0…V3) with sources, blocking
  behavior, override text, and next safe action. New `cairn explain [ID]`
  command, `POST /api/explain` service action, and a Check explainer card on the
  Workbench About page; offline and read-only, with no verdict authority.
- Samsung Download-Mode transfer-budget planner and Heimdall failure classifier
  (ADR-042): `cairn.samsung.transfer` classifies every plan entry against the
  HF-0003 Loke session budget and routes `userdata` to the recovery factory
  reset and oversized images such as `super` to the vendor emergency-recovery
  tool. The executor refuses an over-budget write set before any USB traffic,
  journals the analysis, and records a source-cited diagnosis in every
  `step_failed` record. New commands: `cairn samsung budget --plan PLAN` and
  `cairn samsung diagnose --log FILE`. The service exposes `POST /api/samsung`
  action `budget`; plan payloads include the analysis and next session; the
  Workbench Samsung page adds a Transfer budget (HF-0003) card; refreshed
  `ui-samsung.png` screenshot.
- Advisory AI explainer (`cairn.advisor`, ADR-041, SR-020 implementation):
  `POST /api/advisor` and a Workbench Advisor page explain jobs and answer
  questions. The advisor has no tool access and never influences the write path.
  It sends only bounded, scrubbed facts to an optional OpenAI-compatible endpoint
  configured with `CAIRN_LLM_BASE_URL`, `CAIRN_LLM_MODEL`, `CAIRN_LLM_API_KEY`,
  and `CAIRN_LLM_TIMEOUT_S`, validates the exact draft schema, accepts citations
  only from supplied facts, rejects unlevelled "verified" wording, and falls back
  to deterministic safety guidance on any failure or when no model is configured.
- Workbench Advisor page and refreshed `ui-advisor.png` screenshot; browser E2E
  now checks the Advisor page.

## [0.3.2] - 2026-12-23

### Added

- Hardware finding HF-0004: read-only ADB-mode observation of a Samsung Galaxy
  A05 (SM-A055F), with locked bootloader, green verified boot, dynamic
  partitions, no A/B slot, and no fastboot interface.
- Hardware finding HF-0005: read-only PIT capture from a Samsung Galaxy A06 in
  Download Mode after the documented Zadig WinUSB driver swap; the 57-entry PIT
  digest matches the committed fixture.
- Job progress reporting and cooperative cancellation (ADR-037): queued jobs
  cancel immediately; running jobs stop at safe checkpoints with the journal
  left resumable.
- Content-addressed artifact workspace (ADR-038): bounded streaming uploads,
  SQLite metadata, opaque artifact IDs, download/delete routes, and `*_artifact`
  service references. The wizard can store a server-managed session artifact.
- Service approval, session, device, and policy endpoints (`POST /api/approval`,
  `/api/sessions`, `/api/devices`, `/api/policy`), with devices returning only
  opaque IDs and serial hashes.
- Samsung Download-Mode approval binding (ADR-039, KU-036 closed):
  `cairn samsung approval keygen|inspect|issue|verify`, dedicated strict HMAC
  token bound to plan, PIT, images, model, binary floor, Heimdall version, and
  wipe consent; executor verifies it for every real run.
- Samsung service endpoint (`POST /api/samsung`) for detect, PIT, inspect, plan,
  approval, and simulator or gated real execute with a resumable journal.
- Default-off local real-execution policy (ADR-040):
  `CAIRN_ENABLE_REAL_EXECUTION=1` or `cairn ui --enable-real-execution`, exact
  confirmation phrase, checked at job submit and in the worker.
- Workbench 2.0: Artifacts uploads page, Approvals page (fastboot and Samsung),
  Devices page, Samsung Flash workflow page, policy-aware Execute page, About
  page, live policy badge, and extended browser E2E coverage.
- Tag-triggered release workflow (`.github/workflows/release.yml`) that checks
  the tag against the project version, builds Python distributions with
  checksums, builds the Windows installer, signs it only when signing secrets
  exist, and never labels an unsigned build as signed.

### Changed

- Update docs: ADR-037..040, KU-035/KU-036, STATE §11a/§11b, roadmap, and README
  for v0.3.2. The mutation harness now covers 66 mutants (42 safety-rule, 15
  approval-binding, 8 Samsung approval, and 1 policy mutant); all 66 are killed.
- Windows installer remains unsigned in this release (KU-034); the release
  workflow marks it as unsigned when no certificate is configured.

### Documentation

- Updated `docs/STATE.md`, `docs/ROADMAP.md`, and `README.md` for HF-0004 and
  HF-0005, including the Windows WinUSB driver requirement for Heimdall.
- Added `docs/STATE.md` §11a: the remaining path to real UI flashing, split into
  safety gates, UI/application-layer work, and release/distribution work.

## [0.3.1] - 2026-12-22

### Added

- Gated real fastboot transport (`cairn execute --real`, ADR-032): writes to a
  connected device only behind the full safety gate stack, requiring a `TRUE`
  verdict, a fresh `READY`/`CLEARED` session that observed the device, an approval
  token bound to that device, and successful pre-write reconciliation. Completed
  real runs report V0 (transport acknowledged; no generic read-back).
- Samsung Download Mode path (ADR-033/034): `cairn samsung detect|pit|inspect|plan|execute`
  with PIT parsing, `.tar.md5` inspection and MD5 verification, package-to-PIT
  planning, SR-021/SR-022/SR-023 safety rules, simulator support, and a gated real
  Heimdall transport. Hardware findings HF-0001–HF-0003 from a Galaxy A06.
- Operation runbook for real-device flashes (`docs/FLASH_RUNBOOK.md`).
- Application service layer (ADR-035) with typed operation dispatch and a durable
  SQLite job queue, in-process worker pool, per-device locks, and SSE event stream.
- React 19 + Vite 8 + TypeScript 7 workbench shell (ADR-036) replacing the
  single-file dashboard with guided pages, tri-state evidence views, a live jobs
  timeline, committed static assets, and path-contained asset serving.
- One-click synthetic demo preflight (`POST /api/demo`) and committed Playwright-core
  browser E2E smoke (`.github/workflows/ci.yml` job `Browser e2e (workbench)`).

### Changed

- Workbench CSP tightened to `script-src 'self'`; API token injected through a meta
  element; security headers added.
- README and screenshots refreshed for v0.3.1, including the responsive workbench
  gallery and deployment-readiness status.
- Windows installer bundles a PyInstaller onedir build instead of onefile, fixing
  frozen simulator dispatch and avoiding per-invocation archive extraction; the
  build script now smoke-checks simulated probing from the packaged binary.
- CI adds the frontend build/committed-asset gate and browser E2E job (nine jobs).
- Catalog key-rotation behavior tests added for KU-018.

### Fixed

- Real-run completion reason no longer overstates V2; transports declare
  `simulated`, and contradictory request/transport pairs are refused.
- UI probe no longer returns the raw device serial; the execute error panel renders
  correctly; loopback Host/Origin checks reject cross-origin requests.
- adb version parsing prefers the platform-tools `Version` line instead of the
  frozen wire-protocol line.
- Workbench wizard output surfaces blocking rule IDs and reasons for `UNKNOWN`
  verdicts.

## [0.3.0] - 2026-11-27

### Added

- Local workbench UI (ADR-031): `cairn ui` serves a loopback-only dashboard
  (`127.0.0.1:8722`) over the audited core — doctor, probe, wizard, plan,
  execute, avb, rollback, vab, catalog, and recovery backup/drill — with
  tri-state TRUE/FALSE/UNKNOWN colour rendering. No safety logic lives in the
  UI; every write path is the same simulator-gated transport as the CLI
  (ADR-027). 23 new tests in `tests/test_ui.py`.
- Windows installer: `tools/installer/build.ps1` builds a PyInstaller onefile
  console bundle and wraps it with Inno Setup into `CairnSetup-<version>.exe`
  (per-user install, user PATH entry, Start Menu shortcut that opens the
  dashboard). The bundle is unsigned — see KU-034.
- Real dashboard screenshots (headless-browser captures) in
  `docs/screenshots/ui-*.png`, embedded in the README.

### Changed

- The UI's Execute form exposes `staging_dir` (required so the transcript's
  staged paths match) and renders per-step tri-state rows.

### Added (from 0.2.x, unreleased)

- Catalog file signing (ADR-030): `cairn catalog sign` writes a detached
  HMAC-SHA256 signature of the exact file bytes; `cairn catalog verify`
  re-checks schema and signature; `avb key-check --catalog`, `rollback check
  --catalog`, and `wizard --catalog` accept `--catalog-key`/
  `--catalog-signature` and refuse a mismatched or half-supplied pair.
- Catalog rollback bounds (catalog schema v2): a device entry may carry cited
  per-location `rollback_bounds`; the rollback oracle consults a bound only when
  the stored value is unavailable (a maximum proves safety, a minimum proves a
  downgrade, an inconclusive bound stays UNKNOWN, and a stored read outranks a
  bound). Wired into `cairn rollback check --catalog` and `cairn wizard --catalog`
  with the entry's source printed as the citation. Old v1 catalogs are refused.
- Local workbench UI (ADR-031): `cairn ui` serves a loopback-only dashboard
  (`127.0.0.1:8722`) over the audited core — doctor, probe, wizard, plan,
  execute, avb, rollback, vab, catalog, and recovery backup/drill — with
  tri-state TRUE/FALSE/UNKNOWN colour rendering. No safety logic lives in the
  UI; every write path is the same simulator-gated transport as the CLI
  (ADR-027). 23 new tests in `tests/test_ui.py`.

## [0.2.0] - 2026-11-27

### Added

- Release packaging: `install.ps1` and `install.sh` installer scripts that install
  the CLI as an isolated `uv tool`, and a full README overhaul with real-output
  screenshots (`docs/screenshots/`).
- Cairn v2 specification with corrections to the v1 sparse constants, AVB
  chain-of-trust rule, licensing, Samsung strategy, fastboot read-back, post-wipe
  verification, A/B rollback language, planner order, resplitter scope, approval
  binding, and battery threshold.
- Execution plan, milestone roadmap, safety rules, ADRs, known unknowns, and
  hardware findings template.
- Python scaffold: `cairn` package, CLI (`version`, `levels`, `doctor` placeholder),
  tri-state logic, evidence with provenance and freshness, verification levels, error
  hierarchy, and sparse format header parsing.
- Tests for tri-state logic, evidence freshness, sparse constants and headers, and
  CLI behavior.
- CI on Ubuntu and Windows with ruff, mypy strict, and pytest.
- Bounded subprocess runner: no shell, scrubbed environment, timeout, cancellation,
  byte-capped output, and explicit failure classification.
- Tool manifest with minimum versions, license audit flags, GPL separation markers,
  and SHA-256 verification; platform-tools 37.0.3 `fastboot.exe` artifact pinned.
- Read-only AVB VBMeta parser and `cairn avb info|digest|verify`: strict header and
  descriptor bounds, standalone/padded/footer-embedded images, hash/hashtree/chain/
  property/kernel-cmdline descriptors, AOSP digest with supplied chained images, and
  PKCS#1 v1.5 RSA signature verification against the embedded key or an expected raw
  AVB public key. AOSP avbtool-generated unsigned, signed, and footer fixtures;
  embedded-key validity is not a trust anchor.
- AVB chain-of-trust verification and `cairn avb verify --chain NAME=PATH`: each
  chain descriptor's key is matched against the chained image's embedded key, the
  chained signature is verified, the descriptor rollback location must be non-zero
  while the chained header location must be zero, and nested chains are followed
  with cycle detection and a depth limit. Results are tri-state and fail-closed,
  with FALSE outranking UNKNOWN outranking TRUE. Backed by an AOSP avbtool-generated
  two-level chain fixture whose digest matches `avbtool calculate_vbmeta_digest`.
- Lock-state-contextual AVB expected-key checks via `cairn avb key-check`: an
  invalid signature or locked-key mismatch is FALSE; unsigned images, a missing
  key, or unknown lock state are UNKNOWN; an unlocked mismatch is explicitly
  UNKNOWN with a warning. The lock state and trusted key are caller-supplied, so
  this is not device-root evidence and does not satisfy SR-013 by itself.
- Full sparse-image walk and validation (chunk sizes, block totals, extended headers,
  trailing bytes), plus a `img2simg`/`simg2img` differential oracle harness and a
  dedicated CI job that installs AOSP libsparse on Ubuntu.
- Transcript schema, recorder, and fault-injecting fastboot simulator (timeout,
  truncated, disconnect, fail, garbage); synthetic scrubbed `getvar all` fixture.
- Read-only fastboot adapter and `cairn probe` command with JSON output; simulated
  probes are labeled and their evidence source is `INFERRED`.
- Fail-closed AOSP v1 `fastboot-info.txt` parser.
- Read-only factory/OTA zip inspection and unified `PackageManifest`: unsafe names,
  duplicate entries, encryption, symlinks, unsupported compression, and size/count
  limits fail closed; unknown entries are reported; OTA metadata and payload
  properties are parsed without trusting them. `cairn inspect` prints the manifest
  with optional per-entry and archive hashes. Nested factory image zips are reported
  but not opened.
- Offline vendor hash index and `cairn provenance`: strict JSON schema, duplicate and
  unsafe-name rejection, archive/entry SHA-256 comparison, tri-state result, and an
  explicit warning that a local index match is not a signature check.
- Read-only planner v0 and `cairn plan`: preserves vendor order, filters if-wipe
  commands with deviations, annotates critical writes, hashes the canonical plan,
  and refuses to mark a plan executable without TRUE provenance and modeled options.
  The fallback is stop-and-reprobe, not a speculative flash sequence.
- Safety-gated `cairn plan`: every dry run now carries SR-001/002/003/004/012/013,
  a deterministic evidence-snapshot hash, and distinct structural versus safety
  decisions. The command combines both gates before it calls a plan executable;
  unavailable evidence is `UNKNOWN` and blocks instead of being assumed.
- Safety rule engine v0 with SR-001 identity, SR-002 provenance, SR-003 AVB chain,
  SR-004 rollback, SR-012 tool identity, and SR-013 lock/key aggregation. FALSE is
  never overridable; UNKNOWN blocks unless the rule is explicitly overridable;
  overrides log operator, reason, timestamp, evidence-snapshot hash, and exact report
  text without converting UNKNOWN to TRUE. Checks that assert a result without
  evidence references are downgraded to UNKNOWN.
- Approval binding and `cairn approval keygen|issue|verify|inspect`: a canonical
  binding over the plan hash, evidence-snapshot hash, archive hash, every package
  entry hash, a device binding (host-generated nonce plus a probed or caller
  fingerprint), and tool identities, serialized to `binding_sha256` and signed with
  HMAC-SHA256 under a per-session consistency key. Strict parsing rejects duplicate
  keys, unknown fields, wrong types, a wrong key id, and any binding mismatch; any
  byte change in any bound input invalidates the approval. The engine adds rule
  SR-018 ("approval binding valid") to a post-approval rule set
  (`PRE_APPROVAL_RULES` omits it); SR-018 is never overridable. Approval is a
  consistency boundary, not an authorization boundary (ADR-014, ADR-025), and it
  writes only token files, never a device.
- Rollback Oracle v0 and `cairn rollback check`: applies the AOSP rollback
  inequality to the counters a VBMeta package declares, including chained
  partitions at the location named by the chain descriptor and nested chains up
  to a depth limit, and returns a tri-state verdict with per-counter reasons.
  Missing or malformed chained counters are unresolved, and an unreadable
  image or chain is UNKNOWN rather than FALSE. The device's stored value is
  authoritative when readable; a catalog bound can otherwise prove safety or
  prove a downgrade. An unknown stored index is UNKNOWN and a hard stop, never
  overridable. Chain images are parsed but not signature-checked; SR-003 is
  separate. No OEM counter policy ships yet.
- Vendor-specific device stored-index reader and `cairn rollback read` /
  `cairn rollback check --device`: one read-only `fastboot getvar all`, parsing
  the observed `stored_rollback_index:<location> = <value>` and
  `avb_stored_rollback_indexes:<location>:<value>` forms. Duplicate identical
  values are accepted once; conflicts, malformed or empty values, absent
  variables, truncated output, and failed commands are unresolved and UNKNOWN.
  OEM signals such as `ap-ar-s` are warnings and are never mapped to AVB
  locations. AOSP fastboot has no standard variable for this value.
- Evidence IDs and an evidence graph: boot-epoch stamping, post-reboot invalidation,
  inferred/stale refusal, verified JSON serialization, and property tests.
- Host Doctor MVP: WSL/VM detection, USB controller check, Windows driver heuristic,
  USB selective-suspend check, antivirus warning, tool manifest checks, and a bounded
  `getvar` link soak with failure and latency thresholds. Read-only by construction.
- Read-only `cairn wizard`: an atomic, bounded, strict-JSON, canonical session record
  that chains doctor, inspect, provenance, probe, AVB, rollback, plan, and optional
  approval verification. Resume reuses only fresh successful matching observations;
  simulations are labeled `SIMULATED` and never become device evidence. The wizard
  writes no device and cannot elevate UNKNOWN safety facts.
- Session-bound approval issue/verify: `approval issue --session` requires a fresh
  `READY` session; both paths reload the package and index, re-hash entries, rebuild
  the plan, and reject archive, index, entry, or plan drift. The session hash is
  tamper-evident rather than a security boundary.

### Known limitations

- No device write path.
- Host Doctor covers host, tool, and `getvar` link checks; staged-download soak,
  driver enumeration, and USB topology depth are pending.
- The sparse oracle skips locally when libsparse is absent; CI enforces it.
- The fastboot adapter has not yet run against real hardware.
- Device stored-index reading is vendor-specific and fixture-backed only; no real
  scrubbed transcript exists, some SKUs need an EDL fallback, and Pixel `ap-ar-s`
  is not mapped to AVB locations.
- Sparse oracle, fastboot-info, and the AOSP fastboot source findings are verified
  against pinned primary sources, but device-dependent behavior remains hypothesis.
- No hardware findings yet.

## [0.1.0] - 2026-11-24

### Added

- Initial public scaffold under Apache-2.0.
