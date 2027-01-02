# Current State

**This is the canonical snapshot of where Cairn stands.** It exists so that whoever
picks this repository up next — a human, or an AI model with no memory of the
session that built it — can tell what is real, what is proven, what is still a
hypothesis, and what the next slice should be, without guessing and without
inventing anything.

Everything here is verifiable against the repository. If a claim in this file
cannot be checked from the code, the tests, the fixtures, or a cited source, it
does not belong here; it belongs in [`KNOWN_UNKNOWNS.md`](KNOWN_UNKNOWNS.md).

**Latest slice (2027-01-02, release v0.3.22, ADR-074):** automatic software search and streaming
HTTPS download with progress on the AI Flash screen, `POST /api/software` and
read-only `software_search`/`software_acquire` agent tools, a FlashFlow software
phase that acquires a missing Samsung package or fastboot package after a
failed simulation and retries once (Samsung builds a normal plan from the
downloaded package and PIT; configured index sources are required), and a
simplified AI Flash surface (Cairn mind/neural-network cards, duplicate manual
path inputs, Learn rail step, and raw telemetry removed; model thoughts collapsed
by default; sidebar reduced to Overview, AI Flash, Devices, Jobs, AI Providers,
About; hidden pages stay reachable by hash). Full suite: 1056 passed / 7 skipped;
frontend production build and browser E2E pass. Live NVIDIA `qwen/qwen4-35b-a3b`
simulation-only Samsung flow completed 8 steps with no provider errors (`SIMULATED`);
a real public-HTTPS software download matched its SHA-256. The saved active model
`moonshotai/kimi-k3.1-pro` remained unresponsive. Docs: `docs/SOFTWARE.md`.

**Last updated:** 2026-12-31, after release v0.3.21 (ADR-071/072/073): trustworthy learning evaluation, read-only screen capture with multiple backends, operator-gated device control, and Phase 2-4 learning controls (schema 3 labels, sealed holdout with access log, prediction log, active learning, sample size, calibration/abstention, rollout/rollback). Live learning status: 14 real development rows, 0 sealed holdout rows, candidate unpromoted and stage offline; datasheet and model card added. Previous: after the screen-capture and device-control slice (ADR-072): read-only `cairn screenshot` and the `capture_screenshot` agent tool with adb (`device`/`recovery`), external-inbox, UVC/HDMI ffmpeg camera, HTTP PNG camera, and explicit simulator backends; PNG validation and metadata stripping; serial-free filenames; no lock/FRP/authorization bypass; operator-gated `cairn control` and `device_control` agent tool behind the exact phrase `I AUTHORIZE CAIRN DEVICE CONTROL` with honest refusal of USB-impossible actions. Real host check: raw adb captured the booted SM-A055F at 720x1600; after it entered Download mode, `cairn screenshot --inbox` fell back to external-inbox with that real frame, and no-inbox returned actionable blockers. Docs: `docs/SCREEN_CAPTURE.md`, `docs/DEVICE_CONTROL.md`. Phase 2 data engine is still pending; all 14 real learning rows remain development data. Previous: after the Phase 1 trustworthy-evaluation slice for the learning system (ADR-071: pre-decision feature allow-list v2 that drops post-outcome leak fields, grouped time-ordered split, fresh-by-default candidate training, Wilson intervals plus exact paired McNemar tests against majority and cited rules baselines, a stricter promotion gate needing 30 real holdout rows, a 0.10 lower-bound margin and a 0.15 costly-error upper limit, one-command `cairn evolve --evaluate` with data hash/commit/config/seed/environment provenance and gate simulation, and the pre-registered policy in `docs/PROMOTION_POLICY.md`; all 14 real rows are development data and the old 2-row holdout is retired; live grouped evaluation gives rules baseline 7/7 and MLP 6/7 with one costly error on a 7-row holdout, unpromoted with reason `not enough data`; next slice is Phase 2 data engine with versioned schema and a sealed future-only holdout); previous 2026-12-31, after the v0.3.20 slice (at-rest encryption for stored AI provider keys via Windows DPAPI or passphrase envelope, schema-2 migration with legacy-plaintext flagging, shared admin passcode/passkey lockout, and live model-provider probes, ADR-070); previous v0.3.19 (cited Samsung Rescue Engine that evaluates legal HF-0006 rescue routes and builds stock-recovery reflash or FILL-zero sparse userdata plans, ADR-069); previous v0.3.18 (provenance-separated cited real/incident/journal ingestion, a 49-scenario cited critical curriculum, class-balanced deep training via `cairn evolve --deep-train`, and a live advisory training run that saved an unpromoted candidate because only 14 real rows exist, ADR-068); previous v0.3.17 (cited blocker playbooks with persistent Samsung capability memory, HF-0006 real-device confirmation as HF-0007, the advisory self-observing Cairn Mind layer, and a larger priority-weighted neural network, ADR-065..ADR-067); previous v0.3.16 (the Samsung Windows driver helper now creates and self-signs a catalog for the generated WinUSB INF package because Windows with Code Integrity enforced rejects an unsigned INF with `0xE000022F`, ADR-064); v0.3.15 (the Samsung Windows driver helper now matches only an exact composite hardID WinUSB INF, generates a minimal inbox WinUSB INF when none is installed, always writes its result, and reports UAC/launcher diagnostics; the MLP is now a residual layer-normalised GELU network with cosine annealing and self-built advisory feature predicates, ADR-062/ADR-063; plus v0.3.14 fixed the deterministic Samsung wipe fallback's recursive nested progress reporter, ADR-061; plus v0.3.13 provider timeouts and other model provider failures no longer kill the AI Flash simulation flow; the flow records the failed attempt, gives each model call one request, and falls back to the deterministic simulation rehearsal through the same registered simulation-only tool and gates, with `provider_error` and `flash_fallback` events in the live timeline, ADR-060; plus v0.3.12 fixed UAC driver-repair argument quoting, composite-node SetupAPI probe that no longer selects the Modem child, live percentage ring and three-stage rows inside the DEVICE DETECTED circle, ADR-059; plus v0.3.11 instant deterministic Samsung real start after approval, fast SetupAPI driver probe with one retry and UAC repair, live three-stage progress board, blocker/fix learning memory, ADR-058; plus v0.3.10 one-click Samsung real-write approval dialog and real-enabled installer shortcut, ADR-057; plus v0.3.9 Linux `mypy` guard fix; plus v0.3.8 model-called Windows driver repair behind UAC and portaled real-write confirmation dialog, ADR-056; plus v0.3.7 Samsung Download Mode auto-flash profile, cached read-only detection, single-use simulation grants, typed confirmation dialog, ADR-055; provider connection-test timeout fix); previous release v0.3.6 covered gated real-phase model tool calls and provider connection checks, ADR-053, and read-only grounded Advisor mode, ADR-054; previous update released the NVIDIA NIM provider and locked AI provider admin slice as v0.3.5 (ADR-052, KU-038); earlier update 2026-12-26 after the simulation-first, self-healing flash flow and the warm-started 128-feature neural network slice (ADR-050, ADR-051), released as v0.3.4; earlier update 2026-12-25 after HF-0006 recorded and failure classifier hardened for the erase-userdata NACK: SM-A065F rejects `0x64/0x07` (NAND_ERASE); cairn cannot auto-remove a lock screen on this firmware via Download Mode
(ADR-041), the Samsung transfer-budget / failure-classifier slice (ADR-042),
the source-cited knowledge-base slice (ADR-043), and the Samsung factory-reset
(erase-userdata) slice (ADR-044, KU-037).
The latest release is now v0.3.20 (ADR-070: at-rest protection for stored AI
provider keys using Windows current-user DPAPI or a PBKDF2-HMAC-SHA256 +
HMAC-SHA256-CTR passphrase envelope, schema-2 migration with legacy-plaintext
flagging and fail-closed saves, `cairn admin protect-keys`, key-protection
status in admin CLI/API/UI, and shared passcode/passkey exponential sign-in
lockout; KU-038 external review still open), plus v0.3.19 (the cited Samsung
Rescue Engine with a tri-state route planner, stock-recovery reflash plan,
FILL-zero sparse userdata plan, CLI/service/UI integration, and sparse
expanded-size capacity check in the executor, ADR-069; KU-040 and KU-041 track
the hardware hypotheses);
plus v0.3.18 (provenance-separated cited real-finding, incident, real-journal,
and 49-scenario curriculum ingestion plus `cairn evolve --deep-train` with
source weighting and class balance; the live run trained 96 samples for 48
epochs, saved an advisory candidate, and kept it unpromoted because only 14
real rows exist against the unchanged 30-row gate, ADR-068);
plus v0.3.17 (cited blocker playbooks and persistent Samsung capability
memory, the advisory self-observing Cairn Mind layer, and a larger
priority-weighted neural network, ADR-065..ADR-067; HF-0007 confirms the
Windows WinUSB repair and the HF-0006 firmware NACK, and KU-039 is resolved);
plus v0.3.16 (the elevated Windows driver helper packages
the generated WinUSB INF with a version 2.0 catalog, creates or reuses a
machine code-signing certificate `CN=Cairn WinUSB Driver`, trusts it in
`LocalMachine\Root` and `LocalMachine\TrustedPublisher`, signs the catalog, and
passes that signed package to `UpdateDriverForPlugAndPlayDevicesW`; this follows
the host `setupapi.dev.log` finding that the generated unsigned INF failed with
`0xE000022F` under enforced Code Integrity, ADR-064);
plus v0.3.15 (the elevated Windows driver helper keeps
its result in `<state-dir>/flash/driver_repair_result.json` and writes it from
`finally`, propagates UAC/launch errors as a non-zero exit with stderr, matches
only an exact composite `USB\VID_04E8&PID_685D` WinUSB model line, and
generates a minimal inbox WinUSB INF when no exact INF is installed, ADR-062;
the learning MLP is now a residual, layer-normalised GELU network with dropout
and cosine annealing, and the learning engine derives advisory boolean feature
predicates by support and information gain, ADR-063; plus v0.3.14 fixed the
deterministic Samsung wipe fallback's recursive nested progress reporter,
ADR-061; plus v0.3.13 provider failures in the AI Flash
simulation phase are reported as events and a failed attempt instead of failing
the whole job; the flow gives each model call one request and falls back to the
deterministic simulation rehearsal through the same registered simulation-only
tool and operator defaults, so a 60 s model timeout no longer blocks the approval
dialog, ADR-060; plus v0.3.12 UAC driver repair receives one quoted
`-ArgumentList` string, the fast SetupAPI probe matches only the composite
Download-Mode node and reports `dg_ssudbus`/`WinUSB` correctly, and the DEVICE
DETECTED circle shows a live percentage ring plus Detected / Simulation flash /
Real flash rows, ADR-059; plus v0.3.11 deterministic Samsung real runner that
starts the gated wipe directly after the Approve click, fast SetupAPI driver
probe with one transient retry and one UAC-gated repair, live Detected /
Simulation flash / Real flash percentage board, read-only tool retry, and
blocker/fix experience memory, ADR-058; plus v0.3.10 one-click Samsung
real-write approval dialog with server-refreshed preflight and the Windows
installer shortcut starting with `--enable-real-execution`; plus v0.3.9 Linux
`mypy` guard fix;
plus v0.3.8 model-called Windows driver repair behind a UAC prompt, portaled
real-write confirmation dialog, plus v0.3.7 Samsung
Download Mode auto-flash profile, cached read-only detection, single-use
simulation grants, typed confirmation dialog with wipe consent, provider
connection-test timeout fix, plus all v0.3.6
and earlier capabilities: gated real-phase model tool calls, read-only grounded
Advisor mode, NVIDIA NIM provider, locked AI provider admin page, AI Flash
simulation-first flow, warm-started neural learning, Workbench 2.0, approvals,
default-off real policy, tag-triggered release workflow). The ADR-053 slice adds real-phase model tool
calls with operator-only gate material, `POST /api/admin/providers/test`, URL-key
rejection and legacy warnings. The ADR-054 slice adds the grounded Advisor with
a fixed read-only evidence allowlist. The ADR-052 slice adds `cairn.ai` (provider
catalog, model-list fetch, local settings store, runtime resolution),
`cairn.admin` (passcode + WebAuthn PC passkey auth and admin service), the
`nvidia` provider, `cairn admin passcode|status`, `/api/admin/*`, and the
Workbench System -> AI Providers page. The ADR-042 slice adds
`cairn.samsung.transfer`, `cairn.samsung.failures`, the
`cairn samsung budget` and `cairn samsung diagnose` commands, and an executor
refusal for partitions above the HF-0003 Loke session budget. The advisor
slice adds `cairn.advisor`, `POST /api/advisor`, the Workbench Advisor page,
prompt-injection/validation tests, and refreshed docs and screenshots. It is
advisory only: plain mode has no tools, grounded mode has only read-only
evidence tools, and it has no write-path influence or authority over plans,
verdicts, approvals, or execution. The prior v0.3.1/v0.3.2 history (Phase 0–4,
real fastboot transport ADR-032, Samsung Heimdall path ADR-033/034, HF-0001–HF-0005,
service/job layer ADR-035, React workbench ADR-036, artifacts ADR-038, Samsung
approval ADR-039, local real-execution policy ADR-040) remains as recorded below.
The KU-032 external crypto/safety reviews remain open; real-device use before them
is the operator's explicit risk decision, not a supported configuration. KU-038
also remains open for external review of the admin auth/WebAuthn module and the
new key-protection envelope; schema-2 at-rest encryption and shared lockout are
implemented in ADR-070. All checks are green after the v0.3.20 slice:
1056 passed / 7 skipped after ADR-074 (full suite rerun 2027-01-02), ruff/mypy/format
clean, the frontend production build passes, and the mutation harness reports
66/66 mutants killed. v0.3.20 adds
`cairn.ai.keyprotect` (Windows current-user DPAPI or a PBKDF2-HMAC-SHA256
600,000-iteration envelope with domain-separated HMAC-SHA256-CTR encryption and
encrypt-then-MAC tag), schema-2 settings with legacy-plaintext flagging and
re-encryption, `cairn admin protect-keys`, key-protection status in admin
CLI/API/UI, and shared passcode/passkey lockout (ADR-070); live provider probes
and the configured-model status are recorded in section 11z. v0.3.19 adds the
cited Samsung Rescue Engine (ADR-069): a finite tri-state route matrix,
one-partition stock-recovery reflash plans, FILL-zero sparse userdata plans
inside the HF-0003 budget, CLI/service/UI integration, and an expanded-size
capacity check in the executor. v0.3.18 adds provenance-separated experience ingestion
from cited hardware findings, documented host incidents, real local journals,
and a 49-scenario cited curriculum (SR-001..SR-023, HF, ADR), plus class-balanced
deep training through `cairn evolve --deep-train` and real-phase `FlashFlow`
recording (ADR-068). The live run ingested 63 rows into the existing 35 simulated
rows (98 total, 14 real) and trained 48 epochs, but the saved candidate remains
unpromoted (`not enough data`, 14 real rows below the 30-row floor). v0.3.17
added cited blocker playbooks and persistent Samsung capability memory for
HF-0006 (ADR-065), the advisory self-observing Cairn Mind layer wired into the
agent loop, flash flow, service events, and workbench (ADR-066), and a larger
priority-weighted residual GELU network (ADR-067). The gated real run on the
Windows host confirmed the WinUSB repair and the HF-0006 firmware NACK
(HF-0007); KU-039 is resolved. KU-038 now tracks the pending external security
review of the admin auth/WebAuthn module and the key-protection envelope;
at-rest encryption and shared lockout are implemented in ADR-070.

**How to maintain it:** update this file in the *same commit* as the code change
it describes. If a slice changes what is implemented, this file changes with it.
If it gets stale, the next model will trust it and be wrong.

---

## 1. Read order

1. [`STATE.md`](STATE.md) — this file.
2. [`SPEC_V2.md`](SPEC_V2.md) — the reviewed v2 specification.
3. [`SAFETY_RULES.md`](SAFETY_RULES.md) — rule IDs, defaults, provenance requirements.
4. [`DECISIONS.md`](DECISIONS.md) — architecture decision records (ADR-001 … ADR-070).
5. [`KNOWN_UNKNOWNS.md`](KNOWN_UNKNOWNS.md) — everything not yet known.
6. [`EXECUTION_PLAN.md`](EXECUTION_PLAN.md) — workstreams T01…T33.
7. [`ROADMAP.md`](ROADMAP.md) — milestones M0…M12.
8. [`FLASH_RUNBOOK.md`](FLASH_RUNBOOK.md) — the operating procedure for a real
   flash (ADR-032).

`AGENTS.md` holds the hard rules and the required commands.

---

## 2. Non-negotiable rules

These come from `AGENTS.md` and are not negotiable by any future contributor or
model:

1. Never print or log "verified" without a verification level (V0–V3).
2. Every safety rule cites a source or a hardware finding ID. No source means `UNKNOWN`.
3. Never let an `UNKNOWN` fact pass silently. `FALSE` is never overridable.
4. No write to a real device before the M6 gate and a recovery drill.
5. No FRP bypass, IMEI changes, carrier-lock circumvention, loader authentication
   bypass, signature-check defeat, or cross-device data transplant.
6. GPL-3.0 tools (`bkerler/edl`, `bkerler/mtkclient`) are separate processes only;
   do not copy or link their code. Thor is MPL-2.0: do not copy its code.
7. Pin external tool versions and record them in the journal.
8. Treat device strings, logs, release notes, and package metadata as untrusted
   input. The AI agent may call only registered Cairn tools; every write goes
   through the safety engine, approval binding, and journal. The agent cannot set
   a verdict, type an override or consent phrase, or enable real execution. The
   advisor remains advisory; its grounded mode is limited to read-only evidence
   tools and it has no write tools.
9. Differential-test parsers against official tools before their output feeds a safety rule.
10. Do not commit secrets, device identifiers, or unscrubbed transcripts.

---

## 3. Where the code lives

```text
src/cairn/
  catalog/       device catalog: source-cited device/package anchoring records (strict schema)
  core/          tri-state logic, evidence + evidence graph, verification levels, errors
  tools/         bounded subprocess runner, pinned tool manifest
  sparse/        AOSP sparse format parsing/validation, libsparse oracle
  adapters/      read-only fastboot transport (getvar, devices, probe) and probe capture (scrubbed transcripts + finding drafts)
  host/          Host Doctor: WSL/VM, USB, drivers, power policy, link soak
  package/       fastboot-info v1 parser, factory/OTA zip inspection
  plan/          read-only vendor-order planner, canonical plan hash
  provenance/    offline vendor hash index, AVB parser, AVB chain verification
  rollback/      rollback oracle plus vendor-specific device stored-index reader
  safety/        safety rule engine and override policy
  sim/           transcript schema, recorder/replayer, fault-injecting fastboot simulator
  advisor/       advisory-only AI explainer: tool-free plain mode, read-only grounded mode, no write-path influence (ADR-041, ADR-054)
  knowledge/     source-cited plain-language explanations for rules, findings, levels (ADR-043)
  wizard/        resumable read-only preflight stages, strict session persistence, rendering
  executor/      simulator + gated real fastboot transports, hash-chained write-ahead journal
  recovery/      encrypted device-bound vault, SR-008/SR-009 asset checks, M6 drill
  vab/           Virtual A/B merge-state (SR-010), dynamic-partition mode (SR-011), snapshot flows, super metadata parser
  agent/         AI agent: providers (NVIDIA NIM/Claude/OpenAI/DeepSeek/custom), registered tools, loop, learning, web research, software search/download (ADR-074)
  ai/            provider catalog with source-cited free-tier policy, model-list fetch, local AI settings store, runtime resolution (ADR-052)
  admin/         admin passcode + PC passkey (WebAuthn) auth store and admin API service (ADR-052)
  evolve/        bounded self-improvement policy and runner
  service/       application service layer (ADR-035): typed operation dispatch over the audited core, job submission
  jobs/          durable SQLite job store, in-process worker pool, per-device locks, event log (ADR-035)
  ui/            loopback-only local dashboard (ADR-031): thin HTTP adapter, token-protected API, SSE job stream, static React build
frontend/        React 19 + Vite 8 + TypeScript 7 source, built into src/cairn/ui/static (ADR-036)
```

Design notes, in the order the reader should meet them:

- **Write transports are explicit.** The default transport is the transcript
  simulator (`cairn execute`, `cairn recovery restore|drill`); every simulated
  write is labelled `SIMULATED`, never device evidence (ADR-027). The real
  fastboot transport (`cairn.executor.real_transport`, `cairn execute --real`)
  is the only real-fastboot-to-write-verb path and a real run additionally
  requires a TRUE safety verdict, a READY/CLEARED session that observed the real
  device, and aborts on UNKNOWN pre-write reconciliation (ADR-032). The KU-032
  external reviews remain open; real use before them is the operator's explicit
  risk decision, not a supported configuration.
- **Plans have two gates.** Structural planning proves only the vendor-order dry
  run is modeled; a separate SafetyReport must also allow proceeding. Missing
  evidence is shown as `UNKNOWN` and blocks rather than becoming a pass.
- **Tri-state everywhere.** `TRUE` / `FALSE` / `UNKNOWN` with the helpers in
  `core/tristate.py`. `UNKNOWN` blocks. `FALSE` blocks and is never overridable.
- **Evidence carries its provenance.** `core/evidence.py` gives every fact a
  source, observation time, freshness bound, boot ID, and a deterministic ID.
  `core/evidence_graph.py` refuses inferred or stale facts and invalidates
  pre-reboot facts after a reboot.
- **Errors are typed.** Every error derives from `cairn.core.errors.CairnError`
  and carries a stable `code` (for example `AVB_ERROR`, `SAFETY_ENGINE_ERROR`).
- **The service layer owns operations, not transports.** `cairn.service.app`
  composes the same core building blocks for the CLI, the dashboard, and the job
  worker; `cairn.ui` parses HTTP and `cairn.jobs` owns durable scheduling. Job
  request bodies stay in memory because they may carry secrets, and a restart
  fails queued or running jobs closed instead of resuming them (ADR-035).
- **The workbench is a built static bundle.** `frontend/` is React + Vite +
  TypeScript; `npm run build` writes hashed assets into `src/cairn/ui/static/`
  and those assets are committed so running Cairn never needs Node (ADR-036).
  The server serves only `/assets/*` and `/favicon.svg` from the static root,
  with path containment and immutable caching for hashed assets. The API token
  is injected into `<meta name="cairn-token">`, so scripts are restricted to
  `'self'`; the UI still adds no safety logic and remains simulator-only.
  The Overview's one-click demo calls `POST /api/demo`, which synthesizes a
  clearly labelled demo package, hash index, and transcript under the server's
  state directory, then submits them through the same read-only wizard path.
  The browser smoke (`frontend/e2e/smoke.mjs`, `npm run e2e`) drives the built
  workbench in local Chrome and checks the demo verdict, probe facts, SSE job
  stream, and every page.

---

## 4. Command surface

| Command | Purpose | Exit codes |
| --- | --- | --- |
| `cairn version` | print the version | 0 |
| `cairn admin passcode [--reset] [--state-dir DIR] [--json]` | create or rotate the workbench admin passcode; it is printed once and stored only as a salted PBKDF2 hash (ADR-052) | 0 |
| `cairn admin status [--state-dir DIR] [--json]` | print admin passcode/passkey status and the active AI model without secrets | 0 |
| `cairn levels` | print the V0–V3 verification levels | 0 |
| `cairn doctor` | read-only host checks plus a bounded `getvar` link soak | 0/1/3 |
| `cairn probe` | read-only `getvar all` device probe; with `--capture DIR` it also records the §5 checklist getvars into a scrubbed transcript plus a finding draft (real device only, never with `--simulate`) | 0/1/2 |
| `cairn inspect PACKAGE` | read-only factory/OTA zip inspection, no extraction | 0/1 |
| `cairn provenance PACKAGE --index INDEX` | match a package against a local hash index | 0 TRUE / 1 FALSE / 3 UNKNOWN |
| `cairn plan PACKAGE --index INDEX` | read-only vendor-order dry run plus SR-001/002/003/004/012/013 safety report | 0 both structural and safety gates pass / 1 error / 3 blocked |
| `cairn wizard PACKAGE --index INDEX --state SESSION [--resume \| --force] [--catalog CATALOG] [--mode fastbootd\|bootloader] [--recovery-asset IMG --recovery-sha256 H --last-resort TEXT] [--vault VAULT --vault-passphrase-file F]` | resumable, read-only preflight: doctor, inspect, provenance, probe, AVB, rollback, VAB (SR-010/SR-011 reads), recovery (SR-008/SR-009 evidence), plan, and optional approval verification; with `--catalog` the AVB stage anchors the expected key from the entry matching the device fingerprint and binds the catalog sha256 and citation into the stage evidence | 0 only when every supplied stage and post-approval gate passes / 1 failed / 3 blocked or simulated |
| `cairn approval keygen --out KEY` | create a 32-byte approval consistency key (never a device write) | 0/1 |
| `cairn approval issue PACKAGE --index INDEX --key KEY --operator OP --reason TEXT --nonce NONCE (--fastboot PATH [--serial S] \| --device-fingerprint HEX)` | issue an HMAC-signed approval token after the pre-approval gate passes | 0/1/2/3 |
| `cairn approval verify TOKEN PACKAGE --index INDEX --key KEY --nonce NONCE (--fastboot PATH \| --device-fingerprint HEX)` | compare a token against the current plan, evidence snapshot, package, device, and tools | 0 TRUE / 1 FALSE / 2 usage / 3 UNKNOWN |
| `cairn approval issue --session SESSION ...` / `cairn approval verify TOKEN --session SESSION --key KEY` | issue only from a fresh `READY` session, or verify against a fresh `READY`/`CLEARED` session after package, index, entry-hash, and plan-hash reload | 0/1/2/3 |
| `cairn approval inspect TOKEN --key KEY` | verify and print a signed approval token | 0/1 |
| `cairn avb info IMAGE` | parse VBMeta headers and descriptors | 0/1 |
| `cairn avb digest IMAGE [--chain NAME=PATH]` | compute the AOSP VBMeta digest | 0/1/2 |
| `cairn avb verify IMAGE [--key KEY] [--chain NAME=PATH]` | verify signature and, with `--chain`, the chain of trust | 0 valid / 1 invalid / 3 unknown |
| `cairn avb key-check IMAGE [--key KEY \| --catalog CATALOG (--device-fingerprint HEX \| --product NAME)] --lock-state STATE` | contextual expected-key check; the trusted key is caller-supplied or catalog-anchored (the catalog entry's source is printed), the lock state is caller-supplied, not device evidence | 0 TRUE / 1 FALSE / 3 UNKNOWN |
| `cairn catalog check CATALOG` | validate a device catalog (strict schema, source citations required, key/sha256 cross-check) and print its entries | 0 / 1 |
| `cairn catalog sign CATALOG --key KEYFILE [--signature SIG]` | write a detached HMAC-SHA256 signature of the exact catalog file bytes (ADR-030) | 0 / 1 / 2 |
| `cairn catalog verify CATALOG --key KEYFILE [--signature SIG]` | verify a catalog's schema and detached signature | 0 / 1 / 2 |
| `cairn rollback read [--fastboot PATH] [--serial SERIAL] [--simulate TRANSCRIPT]` | read vendor-reported stored rollback indexes with one read-only `getvar all` | 0 complete / 2 usage / 3 UNKNOWN |
| `cairn rollback check IMAGE [--chain NAME=PATH] [--stored LOCATION=VALUE] [--device] [--catalog CATALOG (--device-fingerprint HEX \| --product NAME)]` | compare package rollback counters with caller-supplied, device-read, or catalog-bounded stored values; the catalog entry's source is printed as the citation | 0 TRUE / 1 FALSE / 2 usage / 3 UNKNOWN |
| `cairn execute --state SESSION (--simulate TRANSCRIPT \| --real [--fastboot PATH]) --token TOKEN --key KEY (--nonce N --device-fingerprint HEX \| nothing for a probed session) [--journal PATH] [--staging-dir DIR]` | execute an approved, safety-gated plan with a write-ahead journal: default target is the transcript simulator (ADR-027); `--real` writes to the connected device and additionally requires a READY/CLEARED session that observed it and a TRUE safety verdict (ADR-032) | 0 complete / 1 failed / 2 usage / 3 blocked |
| `cairn recovery backup --partition P --asset IMG --out VAULT --product PR --serial-sha256 H --device-fingerprint H [--passphrase-file F]` | encrypt a critical partition image into a device-bound vault; raw serials are never accepted, only their sha256 (ADR-028) | 0 / 1 refused / 2 usage |
| `cairn recovery verify VAULT [--passphrase-file F]` | verify a vault's MAC and recorded plaintext hashes | 0 verified / 1 tampered or wrong passphrase |
| `cairn recovery restore VAULT --partition P --simulate TRANSCRIPT [--journal PATH] [--staging-dir DIR] --product PR --serial-sha256 H --device-fingerprint H [--passphrase-file F]` | restore a vault entry to its bound device identity in the simulator only; any other identity is REFUSED, never overridable (ADR-027, ADR-028) | 0 / 1 refused or failed / 2 usage / 3 simulator refused |
| `cairn recovery drill --partition P --asset IMG --expected-sha256 H --vault VAULT --last-resort TEXT --simulate TRANSCRIPT --other-serial-sha256 H --other-fingerprint H --product PR --serial-sha256 H --device-fingerprint H [--passphrase-file F] [--json]` | run the M6 drill: verify, back up, restore same-device, refuse cross-device; the report is labelled SIMULATED and is not device evidence | 0 drill TRUE / 1 drill FAILED / 2 usage |
| `cairn ui [--port P] [--no-browser] [--state-dir DIR]` | serve the local workbench dashboard on the loopback interface only (ADR-031): tri-state evidence view over doctor, probe, wizard, plan, execute, avb, rollback, vab, catalog, and recovery, plus the durable job API and SSE stream (ADR-035); this dashboard executes only the transcript simulator (ADR-027), while the CLI exposes the gated real fastboot path separately (ADR-032) | n/a (server) |
| `cairn vab status [--fastboot PATH] [--serial S] [--simulate TRANSCRIPT]` | read-only `getvar snapshot-update-status` and SR-010 merge-state verdict: `none` passes, a mid-merge state is a never-overridable FALSE, anything unrecognized is UNKNOWN | 0 TRUE / 1 FALSE / 2 usage / 3 UNKNOWN |
| `cairn vab dynpart --mode fastbootd\|bootloader [--fastboot PATH] [--serial S] [--simulate TRANSCRIPT]` | read-only SR-011 mode check: three getvars (`is-userspace`, `dynamic-partition`, `super-partition-name`) are compared with the job's required mode; a fastbootd job from the bootloader is FALSE, unreadable facts are UNKNOWN | 0 TRUE / 1 FALSE / 2 usage / 3 UNKNOWN |
| `cairn vab cancel --simulate TRANSCRIPT --acknowledgment TEXT --recovery-asset IMG --recovery-sha256 H --last-resort TEXT [--json]` | cancel an in-progress snapshot: exact typed acknowledgment, verified recovery assets, stated last-resort path, and a matching merge state are all required; simulator only (ADR-027) | 0 / 1 refused or failed / 2 usage / 3 simulator error |
| `cairn vab merge --simulate TRANSCRIPT --acknowledgment TEXT --recovery-asset IMG --recovery-sha256 H --last-resort TEXT [--json]` | merge an in-progress snapshot: same gates as cancel, but the merge state must be `merging`; simulator only (ADR-027) | 0 / 1 refused or failed / 2 usage / 3 simulator error |
| `cairn samsung budget --plan PLAN [--already-flashed P,P] [--json]` | classify every plan entry against the HF-0003 Loke transfer budget and print the routes plus the next Download-Mode session (ADR-042); no device access | 0 / 1 failed / 2 usage |
| `cairn samsung diagnose --log FILE [--partition P] [--exit-code N] [--json]` | classify a saved Heimdall output into a stable code, next safe action, and HF citation (ADR-042); no device access | 0 clean / 1 known failure / 3 unknown failure |
| `cairn samsung wipe --plan PLAN --heimdall BINARY (--simulate \| --real) --journal PATH [--consent TEXT] [--device-model M] [--device-binary-floor N] [--token T --key K] [--json]` | request the Odin factory reset (session command 0x64/0x07, erase userdata) through the extended Heimdall build; same gates as `samsung execute` plus the exact wipe sentence and approval token for `--real`; not an FRP bypass (ADR-044, KU-037) | 0 confirmed / 1 failed / 2 usage / 3 refused |
| `cairn explain [ID] [--search TEXT] [--kind rule\|finding\|level] [--json]` | print the source-cited plain-language explanation for a safety rule, hardware finding, or verification level; offline and read-only (ADR-043) | 0 / 3 unknown ID or query |

Exit code constants: `EXIT_OK=0`, `EXIT_FAILED=1`, `EXIT_USAGE=2`, `EXIT_UNKNOWN=3`.
Every command supports `--json` where structured output makes sense.

---

## 5. The AVB trust ladder

This is the single most important section for anyone touching AVB code. The
ladder is ordered by strength, and each rung proves strictly less than the one
below it. **Do not let a higher rung's wording leak into a lower rung's output.**

| Rung | Command | What it actually proves | What it does **not** prove |
| --- | --- | --- | --- |
| 1. Parsed | `avb info` | the bytes are a structurally valid VBMeta | anything about authenticity |
| 2. Digest | `avb digest` | byte-identity of VBMeta blobs, matching AOSP | anything about authenticity |
| 3. Embedded-key signature | `avb verify IMAGE` | the image is internally self-consistent | that the image came from the vendor |
| 4. Chain of trust | `avb verify IMAGE --chain boot=boot.img` | the chain is internally coherent end to end | that the top-level key belongs to the device |
| 5. Expected / device-bound key | `avb verify IMAGE --key known.avbpubkey` | the image is signed by a key we already trust | — |
| 6. Device-bound lock/key anchor | *not implemented* | the key is bound to this device | — |

Rungs 1–4 are implemented. Rung 5 is implemented only when the caller supplies an
expected key file, and it is still only as strong as that file. `avb key-check`
adds a caller-supplied lock-state context: invalid signatures and locked mismatches
are FALSE; unsigned images, missing keys, unknown state, and unlocked mismatches
are UNKNOWN. It is useful offline diagnosis, not a new trust rung, because neither
the lock state nor the key is read from the device.

The wizard's `avb` stage now builds an SR-013 key check from the probe stage's
lock-state evidence and an expected key (caller `--key` or a catalog entry
selected by the probed fingerprint). An invalid signature with a matching key is
FALSE; a locked mismatch is FALSE; a locked match is TRUE; an unlocked mismatch
and absent, stale, inferred, or unknown lock evidence are UNKNOWN. The catalog
and key are still caller-supplied inputs (ADR-013), so this is rung 5 plus a
fresh lock observation, not rung 6. Rung 6 remains the missing piece and is
tracked as KU-029.

Additional AVB facts that the implementation encodes:

- The VBMeta signature covers the 256-byte header plus the auxiliary block. The
  digest is stored in the authentication block; the signature is a raw RSA
  PKCS#1 v1.5 signature over the DigestInfo and digest.
- The AVB public key blob is `num_bits`, `n0inv`, modulus, `rr`. The exponent is
  fixed at 65537.
- A chain descriptor names a partition, a rollback index location, and the public
  key that signed the chained partition. The descriptor's location must be
  non-zero; the chained VBMeta header's own location must be zero.
- An unsigned VBMeta (`algorithm NONE`) is `UNKNOWN`, never valid, and can never
  satisfy an expected-key check.

### Chain verification semantics

`verify_vbmeta_chain` is tri-state and fail-closed:

- Top-level signature invalid → `FALSE`.
- Top-level unsigned → `UNKNOWN`.
- Chained image not supplied → `UNKNOWN`.
- Chain descriptor key ≠ chained image's embedded key → `FALSE`.
- Chained signature invalid → `FALSE`.
- Descriptor rollback location is zero → `FALSE`.
- Chained header rollback location is non-zero → `FALSE`.
- Chain cycle → `FALSE`.
- Chain depth above the limit (default 8) → `FALSE`.
- Nested chains combine recursively.

Overall precedence is `FALSE` > `UNKNOWN` > `TRUE`. A `TRUE` chain result means
"internally consistent", never "trusted", unless the top-level key was compared
against an expected key.

### Rollback Oracle semantics

`evaluate_avb_rollback` and `cairn rollback check` answer a narrower question:
can this package lower a rollback counter? The inequality is AOSP's
`rollback_index[n] >= stored_rollback_index[n]` for every location `n`.

- The top-level VBMeta contributes `avb:main` at its own location.
- Each chain descriptor contributes `avb:<partition>` at the descriptor's
  location, carrying the chained image's rollback index. Nested chains are
  followed with a depth limit.
- Stored indexes come from the caller (`--stored`) or from a read-only
  `fastboot getvar all` with `--device`. A missing stored index is `UNKNOWN`,
  never `TRUE`.
- `cairn rollback read` parses the observed vendor forms
  `stored_rollback_index:<location> = <value>` and
  `avb_stored_rollback_indexes:<location>:<value>`. Values are decimal, `0x` hex,
  or bare hex containing `A-F`; all-digit values are decimal.
- Duplicate identical locations are accepted once. Conflicting, empty, malformed,
  out-of-range, absent, truncated, or failed reads are unresolved and therefore
  `UNKNOWN`. `--device` and `--stored` are mutually exclusive.
- OEM anti-rollback signals such as `ap-ar-s` are reported as warnings and are
  never mapped to AVB locations. A `TRUE` verdict covers only the AVB counters
  that were evaluated; OEM policy remains unknown.
- Package below stored -> `FALSE`; package at or above stored -> `TRUE`.
- An unreadable image or chain is `UNKNOWN`, never `FALSE`; a parse error is not
  evidence of a downgrade.
- Without a stored value, a catalog upper bound can prove safety, a catalog lower
  bound can prove a downgrade, and an inconclusive bound leaves `UNKNOWN`.
- `FALSE` and `UNKNOWN` are hard stops for SR-004; neither is overridable.
- Chain images are parsed for counters, not signature-checked. SR-003 must pass
  separately before the counters are trusted.

### Executor semantics

`cairn.executor` executes approved plans with write verbs through an explicit
transport seam. The default transport is `SimulatedFastbootTransport`, built
exclusively from a transcript replay; a real fastboot binary raises
`EXECUTOR_REFUSED` (ADR-027). The real transport lives in
`cairn.executor.real_transport` (ADR-032): `cairn execute --real` runs approved
plans on the real device with `ExecutionRequest.simulated = False`, which
additionally requires a TRUE safety verdict (UNKNOWN never authorizes a real
write), a READY or CLEARED wizard session that observed the real device, and
aborts before the first write when pre-write `snapshot-update-status` or
`current-slot` reconciliation is UNKNOWN. Real-run results are labelled REAL and
a completed real run is reported as V0: fastboot exited OKAY; partition contents
were not read back.

- **Gates.** Plan hash must verify and the plan must be executable; the safety
  verdict must not be FALSE (FALSE is never overridable); the approval token must
  verify TRUE against the reloaded plan, package, entry hashes, and device binding.
  UNKNOWN safety verdicts execute only in the simulator; a real run
  (`simulated=False`) requires TRUE (ADR-032).
- **TOCTOU guard.** Every flashed image is extracted from the package and re-hashed
  against the approval bundle immediately before staging; a byte mismatch refuses
  the run and deletes the staged file.
- **Journal.** Append-only JSONL, one fsync per record, SHA-256 hash chain from a
  genesis record. Loading tolerates a torn final line (reported, then truncated on
  resume) and refuses mid-chain corruption. The journal is tamper-evident, not
  tamper-proof.
- **Idempotency and resume.** FLASH, ERASE, and UPDATE-SUPER are idempotent and are
  re-run when found STARTED without DONE. REBOOT is non-idempotent: an interrupted
  reboot aborts the resume with the plan's stop-and-reprobe fallback and requires a
  fresh preflight, because a reboot invalidates pre-reboot evidence. A step recorded
  as FAILED is never retried automatically.
- **Crash harness.** `tests/test_executor.py` kills execution after every journal
  record and proves each resume reaches exactly the uninterrupted final device
  state; the interrupted-reboot point must abort, not complete.

---

## 6. What is deliberately not claimed

These statements are enforced in code and in output text. Do not weaken them.

- Parsing a VBMeta successfully is **not** verification (ADR-018).
- A valid embedded-key signature is **not** trust (ADR-019).
- A coherent chain is **not** a trust anchor without an expected key (ADR-020).
- `avb key-check` takes caller-supplied lock state and trusted-key inputs; it is
  not device evidence and cannot satisfy SR-013 (ADR-023, KU-029).
- An approval token is a consistency boundary, not an authorization boundary. It
  binds a plan, an evidence snapshot, a package, a device, and tool identities, but
  it does not defend against a compromised host and the HMAC key is a per-session
  consistency key, not a security secret (ADR-014, ADR-025).
- A rollback comparison without `--device` uses caller-supplied stored indexes.
  With `--device`, the stored indexes are a vendor-specific device claim, not AVB
  verification; absence, conflict, or a failed read is `UNKNOWN` (ADR-021,
  ADR-022, KU-030).
- A rollback comparison does **not** verify chain signatures; SR-003 is separate.
- An OEM anti-rollback signal is **not** an AVB stored index, and this repository
  does not map one to the other.
- A local hash index match is **not** a signature or authenticity check (ADR-016).
- A simulated transcript is **not** device evidence; it is recorded with
  `EvidenceSource.INFERRED`.
- Fastboot generally tops out at **V1**. There is no generic partition read-back
  in the fastboot protocol; AOSP `fetch` is restricted to `vendor_boot` on
  debuggable, unlocked devices. The tool says so instead of pretending otherwise.
- `UNKNOWN` is a block, not a soft warning. Overrides never convert `UNKNOWN`
  into `TRUE`.
- A simulator executor run is `SIMULATED` by construction and never device
  evidence (ADR-027). A real fastboot run is labelled REAL and reported at V0:
  every step exited OKAY, but partition contents were not read back (ADR-032).

---

## 7. Fixtures and oracles

Every AVB fixture is generated by AOSP `avbtool` 1.3.0 from the pinned research
tree (`external/avb`, commit `c66af46cc55138dd6ee70b51cbeb4501b83d23ec`), so the
tool is checked against upstream behaviour rather than against our own
expectations. Generation commands and hashes are in
[`tests/fixtures/avb/README.md`](../tests/fixtures/avb/README.md).

| Fixture | Bytes | SHA-256 | Proves |
| --- | --- | --- | --- |
| `tests/fixtures/avb/unsigned_vbmeta.img` | 384 | `df3d0b84fce2abbf0ebdcebbec571cbc2d4b089dca88cf3ab8214c610059b405` | header and descriptor parsing, algorithm `NONE` |
| `tests/fixtures/avb/signed_vbmeta.img` | 1216 | `f92fdbd4ce4cd1ee3178d1ff70d16e098c30776cb987bc9d4785f42d1428c160` | signature verification, `SHA256_RSA2048` |
| `tests/fixtures/avb/signed_vbmeta.avbpubkey` | 520 | `30ea9460353fd77b178f1a939dfd0e59aa0f0aa983c622b6ae74c445349f2e28` | expected-key comparison |
| `tests/fixtures/avb/signed_boot.img` | 131072 | `33c3d2c531988a99ffcf9fd1bd12aadf1dad75f3ee62ec98684428f6bdbecb31` | AVB footer parsing; digest matches AOSP `5ce1e977…` |
| `tests/fixtures/avb/chain/vbmeta.img` | 1728 | `6429beddcf514e17235ba72fa3bc47558495d0d313aa7231c6070560f8dbf4c1` | top-level VBMeta with a `boot` chain descriptor at location 3 |
| `tests/fixtures/avb/chain/boot.img` | 131072 | `33c3d2c531988a99ffcf9fd1bd12aadf1dad75f3ee62ec98684428f6bdbecb31` | chained partition signed by the chain key |
| `tests/fixtures/avb/chain/top.avbpubkey` | 520 | `984eaad7d57d566dc2ad0f3e233e160d41f322fac9adb12406c98688cc2e3679` | expected top-level key |
| `tests/fixtures/avb/chain/boot.avbpubkey` | 520 | `30ea9460353fd77b178f1a939dfd0e59aa0f0aa983c622b6ae74c445349f2e28` | chain key named by the descriptor |

Chain fixture digest oracle: AOSP `avbtool calculate_vbmeta_digest --image
chain/vbmeta.img` reports
`4718daa501cd42cf97865a46b45cf52b205cd6f0a45a09f46c2a95363df9fb83`, and
`cairn avb digest --chain boot=boot.img` must produce the same value.

The private keys behind these fixtures are throwaway and deliberately not
committed.

Other fixtures: `tests/fixtures/fastboot/pixel8_getvar_all.json` (synthetic
`getvar all` transcript), `tests/fixtures/fastboot/legion_y700_stored_indexes.json`
and `tests/fixtures/fastboot/pixel2_stored_indexes.json` (synthetic vendor
stored-index transcripts with fabricated values), and
`tests/fixtures/fastboot/fastboot-info.txt` (AOSP v1 grammar sample).

---

## 8. Environment facts for this host

Verified on this machine (Windows, PowerShell 5.1):

- Python 3.12+ is driven through `uv`. The project venv has no `Crypto` and no
  `cryptography`; all cryptography in `cairn` is pure Python stdlib.
- `openssl` 3.5.5 exists at `C:\Program Files\Git\mingw64\bin\openssl.exe` but is
  **not on `PATH`**. Call it by full path.
- AOSP `avbtool verify_image` cannot complete here: its `NamedTemporaryFile` /
  `openssl` handshake fails on Windows. Use `openssl pkeyutl -verifyrecover
  -pkeyopt rsa_padding_mode:none` for an independent raw-RSA check instead.
- `avbtool add_hash_footer` needs an explicit `--salt`, because `/dev/urandom`
  does not exist here.
- `avbtool --chain_partition` splits on `:`, so Windows absolute paths in that
  field break it. Run `avbtool` from inside the fixture directory and use a
  relative key path.
- The shell here does not apply a working directory to commands. Start every
  command with `Set-Location 'C:\Users\kkc36\cairn'`.
- Android platform-tools **37.0.3-16887417** are installed at
  `C:\Users\kkc36\platform-tools` (fastboot and adb, downloaded from Google on
  2026-11-28). `cairn doctor` with `CAIRN_FASTBOOT`/`CAIRN_ADB` pointing there
  reports both tools `TRUE - verified manifest entry`.
- Heimdall binaries for the Samsung path are in `C:\Users\kkc36\cairn-tools`:
  `heimdall\heimdall-windows.exe` (v1.4.2) and `heimdall-v2\heimdall.exe`
  (v2.1.0, with its libusb DLL). `zadig.exe` (2.9.788) is the WinUSB driver tool.
  On 2026-12-22 an A06 in Download Mode bound to Samsung's `dg_ssudbus`; Heimdall
  `detect` succeeded but `print-pit` failed with libusb error -12 until Zadig
  replaced the driver with WinUSB (HF-0005). Odin/Smart Switch will not see the
  phone in Download Mode until the Samsung driver is reinstalled.
- On 2026-11-28 the first real-device observation landed as **HF-0001**
  (`docs/HARDWARE_FINDINGS.md`): a Samsung Galaxy A06 in Download Mode exposes
  only the CDC/Modem Odin-protocol interface (VID_04E8 PID_685D) — no fastboot,
  no adb — so `cairn probe` reads nothing (25/25 UNKNOWN) and the ADR-032 real
  transport can never reach it. It also surfaced an adb version-parse bug:
  adb's first output line is the frozen wire-protocol version (1.0.41);
  `parse_tool_version` now prefers the line-start platform-tools "Version"
  line, with a regression test in `tests/test_tools_manifest.py`.
- AOSP source research copy: `C:\Users\kkc36\.zcode\workspace\default\research-aosp-fastboot`
  (`avbtool.py`, `avb-readme.md`, `src/`, `listing.json`).

---

## 9. Test and CI state

Local baseline at the time of writing:

```console
uv run ruff format --check .   # clean
uv run ruff check .            # clean
uv run mypy src                # clean
uv run pytest -q               # 1056 passed, 7 skipped
```

The 892-passed baseline was confirmed locally on 2026-12-27 before the v0.3.5
release after the ADR-052 NVIDIA NIM provider and locked AI provider admin slice
(15 new tests in
`tests/test_admin_ai.py` covering the NIM adapter, free-model classification,
settings store, runtime precedence, passcode lockout, WebAuthn registration and
assertion, packed self-attestation, HTTP admin auth, and the CLI passcode). The
877-passed baseline was the ADR-050/051
simulation-first flash flow and warm-started neural network slice (9 new
`tests/test_flash_flow.py` cases and 7 learning/tool tests). The 861-passed
baseline was the ADR-048/049
AI Flash live timeline and Adam learning-engine slice (8 new tests: provider
reasoning, loop events, flash_now stream, learning engine, and web-research tool).
The 836-passed baseline included the ADR-045..047 agent/learning/research/evolve
slices. The 827-passed baseline was confirmed locally on 2026-12-24 after the ADR-043
knowledge-base slice (5 new tests in `tests/test_knowledge.py`). The prior
822-passed baseline was the ADR-042 Samsung transfer-budget slice (12 new
tests in `tests/test_samsung_transfer.py`).
The prior 810-passed baseline was the advisory AI explainer slice (9 new tests
in `tests/test_advisor.py`). The prior 764-test
baseline was v0.3.1; the prior 759 baseline included the one-click demo
preflight, and the prior 758 baseline was Phase 1b (React workbench shell, asset
serving, tightened CSP). The prior v0.3.2 baseline was 801 passed / 7 skipped.
CI also runs the browser E2E job, which is green on `main` alongside the other
eight jobs.

The seven local skips are environmental, not gaps in coverage:

- `tests/test_package_archive.py` — `zipfile` normalizes backslashes to slashes
  on Windows, so the Windows-specific archive-name case is skipped there.
- `tests/test_cli_capture.py` — the exec-bit check is POSIX-only.
- `tests/test_samsung.py` — the pinned `heimdall` binary is not installed locally.
- `tests/test_sparse_oracle.py` — AOSP `libsparse` (`img2simg`/`simg2img`) is
  not installed locally. CI installs `android-sdk-libsparse-utils` and runs this
  oracle on Ubuntu, so the oracle is enforced there.
- `tests/test_super_meta.py` — the `lpmake` differential layer needs the
  oracle built from pinned AOSP source (`tools/oracle/build_lpmake.sh`); CI
  builds it in a dedicated Ubuntu job. The golden-fixture and negative tests
  run everywhere.

CI (`.github/workflows/ci.yml`) runs nine jobs on every push to `main`:

1. `Lint, format, and types` (ubuntu) — ruff check, ruff format check, mypy.
2. `Frontend build and types` (ubuntu) — `npm ci`, `npm run build`, and a clean
   diff check for `src/cairn/ui/static`.
3. `Browser e2e (workbench)` (ubuntu) — `npm ci`, then `npm run e2e` against
   the loopback server, covering the demo preflight, probe, SSE jobs, and pages.
4. `Sparse oracle (AOSP libsparse)` (ubuntu) — installs libsparse, runs the oracle.
5. `Super oracle (AOSP lpmake from pinned source)` (ubuntu) — builds `lpmake`
   per `tools/oracle/PINNED.md`, runs the super-metadata differential tests.
6. `Test (ubuntu-latest, Python 3.12)`
7. `Test (ubuntu-latest, Python 3.14)`
8. `Test (windows-latest, Python 3.12)`
9. `Test (windows-latest, Python 3.14)`

The cloud Windows runners have no USB controllers, so the Host Doctor verdict
there is legitimately `FALSE`. Integration tests assert on checks, never on a
host-dependent verdict.

Verify the latest run with:

```console
gh run list --branch main --limit 1 --json databaseId,headSha,status,conclusion
```

---

## 10. Known blockers

These are the reasons the remaining work cannot simply be "finished":

- **Hardware findings are narrow.** `docs/HARDWARE_FINDINGS.md` holds HF-0001,
  HF-0002, and HF-0003, all from one Samsung Galaxy A06 (Download Mode speaks
  only the Odin CDC protocol; the A06 `.tar.md5` layout and the Loke transfer
  budget are observed), HF-0005, which reproduces the A06 read-only PIT capture
  after the documented Zadig WinUSB driver swap, plus HF-0004, a read-only
  ADB-mode observation of a Galaxy A05 (SM-A055F, Android 15, locked bootloader,
  dynamic partitions, no A/B slot, no fastboot interface). Every other
  device-dependent claim is still a hypothesis,
  and G0 ("simulator replays a real transcript") is still not met: a
  fastboot-class device has not been probed yet.
- **No real vendor packages.** T08 golden packages, T10 golden plans, and a T09
  real AVB/hash corpus are all missing. Every package-related fixture here is
  synthetic.
- **Nested factory image zips are reported but not opened** (KU-026). A real
  Pixel package may keep `fastboot-info.txt` inside the nested image zip.
- **Slot, retrofit, and commutation semantics are unmodeled** (KU-028), so
  `cairn plan --slot other` and `--retrofit-force` stay non-executable by design.
- **No generic device stored-index reader.** A vendor-specific reader now parses
  the observed `stored_rollback_index` and `avb_stored_rollback_indexes` forms, but
  AOSP fastboot has no standard variable, some SKUs need an EDL fallback, and the
  Pixel `ap-ar-s` OEM signal has no known AVB mapping. Devices without an observed
  variable stay `UNKNOWN` and SR-004 blocks (KU-030). No OEM counter policy ships
  yet.
- **No device-bound lock/key anchor.** The standalone `avb key-check` consumes
  caller-supplied inputs only, and the wizard's SR-013 check, while fed by a
  probed lock state and a catalog-anchored key, still trusts a caller-supplied
  catalog (ADR-013). Rung 6 remains unimplemented (KU-029).
- **No catalog-bound safety preflight.** `cairn plan` evaluates its available
  provenance evidence, and the catalog now anchors AVB keys and rollback
  bounds, but absent identity, tool, and lock/key facts remain UNKNOWN and
  `cairn plan` is therefore non-executable (KU-031).
- **No external review of the recovery vault.** The vault crypto (format v2,
  ADR-029) and the M6 drill have only this project's own review and tests;
  external sign-off is an explicit T15 acceptance condition (KU-032). The real
  transport landed at the repository owner's explicit risk (ADR-032), but
  supported real-device use still waits on this review. The review package
  is `docs/REVIEW_BUNDLE.md`.
- **No real-device super image fixtures.** The official AOSP `lpmake` is now
  built from pinned source in CI (`tools/oracle/`), and the super-metadata
  parser is differentially tested against it (T21/T24, closing the KU-033
  tool gap). Real factory `super.img`/`super_empty.img` fixtures from actual
  devices are still missing, so vendor metadata variants remain unverified
  (KU-016).
- **No Pixel verifier oracle.** `pixel_factory_image_verify.py` has not been
  run against our output.
- **EDL, MediaTek, and Samsung backends** are research-only; no hardware, no
  vendor DA files, no legal review. The Samsung Download Mode path has simulator
  coverage and a gated real Heimdall execute path, but only one Galaxy A06 model
  has been observed in Download Mode (HF-0001–HF-0003, HF-0005). HF-0004 adds a
  second Samsung model (Galaxy A05) in ADB mode only, with no fastboot
  interface, so M9 still requires Download Mode evidence from a second model.
- **Distribution is not signing-hardened.** The Windows installer is unsigned
  (KU-034), and release packaging is manual: there is no tag-triggered release
  workflow. Signed catalog *distribution* and key-rotation/revocation delivery
  remain unstarted (KU-018, ADR-030).

---

## 11. Next steps, in order

Each is a self-contained slice: implement, test, update the docs above, commit,
push, confirm CI green.

1. **T12 — Device stored-index reader.** The vendor-specific reader, `cairn
   rollback read`, and `cairn rollback check --device` have landed for the observed
   getvar forms. Remaining work: collect real scrubbed transcripts and hardware
   findings, decide whether an EDL fallback is in scope, and keep OEM counter
   policy out until it has a source. KU-030 stays open for the generic/OEM paths.
2. **T09 — Device-bound lock/key anchor.** The contextual `avb key-check` is
   implemented, and the wizard now feeds SR-013 from a probed lock state plus a
   caller or catalog-anchored key (KU-029 code half). Rung 6 still needs a
   hardware finding or catalog source that makes the key device-bound rather
   than caller-supplied.
3. **T11 — Wire the safety engine into the CLI.** `cairn plan` should evaluate
   all six current rules and refuses an executable result for any `FALSE` or
   un-overridden `UNKNOWN`. Remaining work is catalog-bound collection and binding
   of fresh identity, AVB, rollback, tool, and lock/key evidence (KU-031).
4. **T13 — Approval binding (landed).** `cairn approval keygen|issue|verify|inspect`
   bind the plan hash, evidence-snapshot hash, archive hash, every package entry
   hash, a device binding (nonce plus a probed or caller fingerprint), and tool
   identities, and enforce the result as rule SR-018. The binding is canonical JSON
   hashed to `binding_sha256` and HMAC-SHA256 signed under a per-session consistency
   key; any byte change in any bound input invalidates it. It is a consistency
   boundary, not an authorization boundary (ADR-014, ADR-025). The executor now
   enforces the token as a hard gate and re-verifies every staged image against the
   bound entry hashes at execution time (ADR-027). Remaining work is mutation
   testing of the binding and the safety rules.
5. **T14 — Journal and executor (landed, simulator-gated).** The hash-chained
   write-ahead journal, idempotency classes, reconcile-on-resume, and the
   crash-at-every-journal-point harness are in `cairn.executor`, wired to the CLI as
   `cairn execute` (ADR-027). At that slice, every write verb reached the
   transcript simulator only; the real fastboot path landed later behind the full
   gate stack (ADR-032, T31-T33). The T26 slice added the journal
   growth policy (a journal nearing its 32 MiB limit is rotated at resume time
   to a verified continuation chain — `.r1`, `.r2`, … files whose session
   records chain to the predecessor's head hash; predecessors are kept as
   evidence) and pre-write slot/VAB reconciliation: before the first write the
   executor reads `snapshot-update-status` and `current-slot` through the
   transport's read-only seam, journals a `reconciled` record, and aborts on a
   mid-merge state (SR-010 FALSE; UNKNOWN is journaled as a warning in the
   simulator and aborts a real run, ADR-032). The Samsung Download-Mode slice
   (ADR-042) added transfer-budget classification against the HF-0003 Loke
   session budget and a source-cited Heimdall failure classifier; remaining
   work is fastboot-path adaptive transfer.
5a. **T29/T30 — Device catalog and lock/key anchoring (landed, schema half).**
   `cairn.catalog` defines the strict, source-cited catalog schema KU-031
   asked for: device entries bind `product` + `fingerprint_sha256` (+ optional
   `serial_sha256`; raw serials have no field) to a trusted AVB public key
   (embedded and cross-checked against its sha256) and an expected lock state;
   package entries bind an archive sha256 to a label. Every entry must cite a
   source or the loader refuses it. `cairn catalog check` validates and prints
   a catalog; `cairn avb key-check --catalog …` anchors the trusted key from a
   matched catalog entry and prints its citation; `cairn wizard --catalog`
   anchors the AVB stage the same way and binds the catalog sha256 and
   citation into the stage payload (which the approval bundle's evidence
   snapshot covers). The wizard's `avb` stage also feeds the anchored key and the
   probed lock state into SR-013 as a lock/key check; an invalid signature with
   a matching key is FALSE; a locked mismatch is FALSE; a locked match is TRUE;
   an unlocked mismatch and stale, inferred, unknown, or absent lock evidence
   are UNKNOWN. The catalog is caller-supplied anchoring input, never
   device evidence (ADR-013); the lock state still comes from the caller or a
   device probe. The catalog rollback-bounds slice bound SR-004's stored-value
   question to catalog evidence: a cited per-location bound proves safety or a
   downgrade when the device read is unavailable. The catalog signing slice
   (ADR-030) added detached HMAC-SHA256 signatures over exact catalog bytes,
   verified on every anchoring path when the key/signature pair is supplied.
   Remaining work: real packages and scrubbed device probes filling a real
   catalog, and binding SR-001/003/012 to catalog evidence.
6. **T15 — Recovery Kit and the M6 gate (landed, simulator-only).** The threat
   model (`docs/RECOVERY_THREAT_MODEL.md`), the SR-008 asset-verification and
   readiness checks, the encrypted device-bound vault with
   restore-only-same-device enforcement, and the `cairn recovery
   backup|verify|restore|drill` CLI are in `cairn.recovery` (ADR-028). The
   T25 slice moved the vault to format v2 (ADR-029: PBKDF2-HMAC-SHA256 at
   600,000 iterations, pinned inside the MACed document, v1 files refused)
   and prepared `docs/REVIEW_BUNDLE.md` for the KU-032 reviewers. The drill
   proves the same-device round trip and the cross-device refusal in the
   simulator. Remaining work before the M6 gate opens *supported* real-device
   use: external crypto review of the vault and external safety review of the
   drill (KU-032) and real scrubbed transcripts and hardware findings; the VAB
   and dynamic-partition state machines landed (T16-T18) and the wizard's
   `recovery` stage now feeds SR-008/SR-009 from real evidence.
7. **T16 — Virtual A/B merge-state gate (landed).** `cairn.vab` reads
   `snapshot-update-status` with one read-only getvar and classifies it
   tri-state: `none` passes, `snapshotted`/`merging`/`merge_pending` are a
   never-overridable FALSE, and unrecognized vendor values or a FAIL are
   UNKNOWN that blocks (KU-004 stays open for vendor variants). The gate is
   wired into the safety engine as rule SR-010 and exposed as the read-only
   `cairn vab status` command (real device or transcript replay). Remaining
   work: the super/dynamic-partition metadata state machine (SR-011), and
   explicit operator-approved merge/cancel flows modeled as plans — cairn
   never auto-cancels.
8. **T17 — Dynamic-partition mode gate (landed).** `cairn.vab.dynpart`
   reads `is-userspace`, `dynamic-partition`, and `super-partition-name`
   with three read-only getvars and evaluates the job's required mode
   (`--mode fastbootd|bootloader`): a fastbootd job from the bootloader is a
   never-overridable FALSE, a bootloader job on a dynamic device is UNKNOWN
   with warnings (retrofit force and logical targeting are unmodeled), and
   unreadable facts are UNKNOWN that blocks. The gate is safety-engine rule
   SR-011 (blocking; UNKNOWN is typed-overridable, FALSE is not overridable)
   and the read-only `cairn vab dynpart` command. Remaining work: real super
   metadata parsing (lpunpack/lpmake oracles) and modeled merge/cancel
   flows.
9. **T18 — Modeled snapshot cancel/merge flows (landed, simulator-only).**
   `cairn.vab.flows` gates `cairn vab cancel|merge` behind: a merge state
   that matches the flow's precondition (cancel needs `snapshotted` or
   `merging`; merge needs `merging`; `none` refuses with "nothing to act
   on"), an exact typed acknowledgment sentence, verified recovery assets
   and a stated last-resort path (SR-008), and a transcript-replay
   transport (ADR-027). The executor gained the `snapshot-update`
   PlanAction for the modeled argv. Cairn never auto-cancels; no real
   device can be targeted. Remaining M6 work: super metadata parsing
   oracles, and the external reviews (KU-032).
10. **T19 — Safety-rule mutation harness (landed).** `tools/mutation_check.py`
    wraps each registered rule's evaluator with three mutants (`always-true`,
    `unknown-true`, `false-true`) at its `DEFAULT_RULES` registration site and
    runs the safety-relevant test files in a subprocess per mutant. The
    recorded run killed **33/33 mutants** across all 11 registered rules,
    satisfying the AGENTS.md "three suite-killed mutants per safety rule"
    requirement for the current rule set. Run it after any change to rule
    logic (`python tools/mutation_check.py`, ~3 minutes, on demand — not in
    the default CI loop).
11. **T20 — Approval-binding mutation tests (landed).** The mutation harness
    gained an `approval` family over `approval/token.py`, `binding.py`, and
    `device.py`: skipped bound-field comparisons (plan, evidence snapshot,
    archive, device, package hashes, tools), a verdict-flip on parse failure,
    neutered signature/binding-hash/key-id checks, a dropped `binding_payload`
    field, disabled hex64 validation, a dropped required fingerprint fact, and
    stale required facts accepted. The first run exposed a real gap — no test
    pinned the `archive_sha256` comparison — now killed by
    `test_verify_is_false_when_the_archive_hash_changed`. Recorded run at T20:
    **48/48 mutants killed** (33 rule + 15 approval; later families bring the
    current harness to 66/66).
12. **T21 — Super metadata parser (landed, with the T24 oracle).** The
    official AOSP `lpmake` host tool is built from pinned source
    (`tools/oracle/build_lpmake.sh`, pins in `tools/oracle/PINNED.md`) in a
    dedicated CI job, closing the KU-033 tool gap. `cairn.vab.super_meta`
    parses both on-disk layouts — full super images (geometry at 4096,
    primary/backup metadata copies) and empty supers (`lpmake
    --device-size auto`, metadata at 4096) — with strict validation: geometry
    and header and table checksums, version bounds, table bounds and entry
    sizes, name charset and uniqueness, attribute mask, extent target
    validation. Any anomaly raises `SuperMetadataError`, which callers must
    treat as UNKNOWN. Tests: a golden fixture generated by the oracle with a
    pinned SHA-256, differential tests against fresh oracle output (full
    image, super-empty, slot-suffixing; run in CI, skipped locally), and
    negative checksum/truncation tests. Remaining work: wire the parsed
    layout into a rule or the planner (it must never feed a write decision
    until its differential coverage is CI-enforced, which it now is), and
    real-device `super.img` fixtures (KU-016). The executor's TOCTOU re-hash
    guard was re-checked and is covered by
    `test_execute_refuses_image_that_changed_after_approval` and the
    not-covered-by-binding test.
13. **T22/T23 — Real-transport review folded into probe capture (landed).**
    The T22 review concluded that `cairn.adapters.fastboot` already covers the
    verb surface through `ToolRunner`, so the missing M6 input is evidence, not
    transport code. `cairn probe --capture DIR` now runs `getvar all` plus the
    `HARDWARE_FINDINGS.md` §5 checklist against a real device, records every
    invocation in a transcript, scrubs serials (scrubbing raises rather than
    letting one through), and writes a finding-template draft next to the
    transcript with its SHA-256. It refuses `--simulate` combinations; no write
    verb is ever recorded. Remaining work: run it on real devices and promote
    the results through the finding process (KU-033's hardware half), the
    external reviews (KU-032), and the executor's journal growth policy and
    slot/VAB reconciliation.
14. **T31-T33 — Wizard VAB/recovery stages and the real transport (landed,
    ADR-032).** The wizard's stage order is now doctor → inspect → provenance →
    probe → AVB → rollback → vab → recovery → plan → approval. The `vab` stage
    runs the SR-010 merge-state read and the SR-011 dynamic-partition mode check
    (mode derived from the package's `update-super` command or `--mode`); the
    `recovery` stage verifies `--recovery-asset`/`--recovery-sha256` with
    `--last-resort` (SR-008) and opens `--vault` with a passphrase file, binding
    it against the probe stage's device identity (SR-009; a foreign vault is
    FALSE). `cairn execute --real` runs an approved plan on the real device
    through `cairn.executor.real_transport.RealFastbootTransport` behind every
    existing gate plus a TRUE-verdict requirement and an abort on UNKNOWN
    pre-write reconciliation. The repository owner authorized real-device use on
    a sacrificial phone before KU-032; supported use still waits for the
    external reviews. Remaining work: vault-coverage enforcement against the
    plan's erase targets, and the real flash runbook execution on hardware.

The **guided session orchestrator** (`cairn wizard`) landed as the M11 spine in
front of T14. It persists an atomically written, byte-bounded, strict JSON session
with a canonical state hash and no raw serial or transcript. Its read-only stages
are doctor → inspect → provenance → probe → AVB → rollback → vab → recovery →
plan → approval. It
reuses only fresh successful doctor, probe, and rollback observations with matching
input fingerprints; it reloads package and index bytes before a session-based
approval is issued or verified. A simulated transcript is explicitly `SIMULATED`,
not device evidence. The wizard adds no trust rung, performs no device write, and
cannot turn missing catalog/device facts into a pass. `READY` therefore remains
unreachable until the existing device-bound/canonical-preflight unknowns are
resolved; this is intentional fail-closed behavior, not a wizard defect.

## 11a. Path to real UI flashing (updated 2026-12-23)

The gated service and UI work for this path landed in v0.3.2 (see §11b):
workbench uploads, approvals, devices, Samsung flow, job progress/cancel, and a
default-off real-execution policy with typed confirmation. The workbench stays
simulator-only unless the local operator explicitly enables policy
(`CAIRN_ENABLE_REAL_EXECUTION=1` or `cairn ui --enable-real-execution`). The
safety gates below still block a *supported* real configuration.

### Safety gates (before any supported real write)

- **G0 real fastboot transcript.** Probe a fastboot-class device with
  `cairn probe --capture`; the connected Samsung devices expose no fastboot.
- **KU-032 external reviews.** Independent sign-off on the recovery vault crypto
  and on SR-008/SR-009 and the M6 drill. This cannot be a review by the
  repository author.
- **Real M6 recovery drill on hardware.** Vault backup and restore pass only in
  the simulator today.
- **KU-029 device-bound lock/key anchor (trust rung 6).** Replace the
  caller-supplied key and lock state with a device-bound source.
- **KU-031 real catalog data.** Real vendor packages, an AVB/hash corpus, and a
  filled, signed catalog, so `cairn plan` can become executable.
- **KU-016 real `super.img`/`super_empty.img` fixtures**, **KU-026 nested
  factory zip**, and **KU-028 slot/retrofit modeling**.
- **M9 Samsung.** Two real Samsung models with Download Mode detect/PIT evidence;
  only one A06 model has that today (the A05 was observed in ADB mode only).
- **M7.** Three verified devices end to end, a three-shop pilot, and published
  reliability numbers.

### UI and application-layer work (landed in v0.3.2; see §11b)

- Gated real execute operation in `cairn.service.app` using the same CLI gates
  (landed, ADR-032/ADR-040).
- Simulated vs real choice with typed operator confirmation (landed).
- File upload and artifact workspace for package, hash index, catalog, and
  Samsung files (landed, ADR-038).
- Live progress, cooperative cancel, and recovery actions (landed, ADR-037).
- A plain-language explainer for every check (landed, ADR-043): the static
  source-cited knowledge base covers every SR/HF/V level, `cairn explain` and
  `POST /api/explain` expose it, and the About page has a Check explainer card.
- Browser tests for the main UI actions (landed in `frontend/e2e/smoke.mjs`).

### Release and distribution (partial)

- Code-sign the Windows installer (KU-034) — not done; the release workflow
  signs only when signing secrets exist and marks unsigned builds as unsigned.
- Signed catalog distribution with key rotation and revocation — not done.
- Tag-triggered release workflow — landed in `.github/workflows/release.yml`.

### Order

fastboot hardware and G0 → KU-032 reviews → real M6 drill → real catalog and
package data → M7 hardware proof → signing and release. (The gate-wired real UI
execute path exists now, disabled by default.)

## 11b. v0.3.2 workbench, approvals, and policy (2026-12-23)

- **Phase 0c — service plumbing.** `POST /api/approval` (keygen/inspect/issue/
  verify), `/api/sessions`, `/api/devices` (opaque IDs and serial hashes only),
  `/api/policy`, and `/api/execute` policy gate. Job submit validates real-policy
  at queue time; the worker re-checks. Wizard sessions can be server-managed and
  stored as a `session` artifact. The artifact workspace (ADR-038) resolves
  `*_artifact` IDs and refuses host-path/artifact ambiguity.
- **Phase 1 — Samsung approval and service.** Strict HMAC token (ADR-039, KU-036
  closed) and `POST /api/samsung` (detect, pit, inspect, plan, approval, execute).
  Samsung plans and approval artifacts live in the managed workspace; execute
  reports `SIMULATED` or `V0` and supports resume and stop-after. Cooperative
  cancellation is checked before the single Heimdall write batch.
- **Phase 2 — gated real service/UI path.** `RealExecutionPolicy` (ADR-040) is
  off by default. `cairn ui --enable-real-execution` or
  `CAIRN_ENABLE_REAL_EXECUTION=1` enables it for the process; the exact phrase
  `I ACCEPT A REAL DEVICE WRITE` is still required, plus READY/CLEARED session,
  TRUE verdict, and a verified token. The UI never enables policy and shows a
  live badge.
- **Phase 3/4 — hardening, release, docs.** Tag-triggered release workflow with
  version check, checksums, conditional signing, and unsigned notice. Mutation
  harness now covers **66 mutants** (42 safety-rule across 14 rules + 15 fastboot
  approval + 8 Samsung approval + 1 policy), all killed in one full run. Version
  bumped to `0.3.2`.
- **UI — Workbench 2.0.** Artifacts (upload/list/download/delete), Approvals
  (fastboot + Samsung), Devices (fastboot list + Samsung detect), Samsung Flash
  workflow, policy-aware Execute, About, dynamic policy badge, and extended
  browser E2E. Tests: Python suite plus frontend typecheck/build/E2E pass locally.

Still open: the safety gates in §11a (G0, KU-032, real M6 drill, KU-029, KU-031,
KU-016, KU-026, KU-028, KU-034, M9 second model, M7). The UI is not a supported
real-flashing configuration while those remain open.

## 11c. Advisory AI explainer (2026-12-24, ADR-041)

- **Module.** `cairn.advisor` is a separate advisory layer. Plain mode has no
  tools; grounded mode (ADR-054) has only the fixed read-only evidence allowlist.
  It has no imports from write transports and no authority over plans, verdicts,
  approvals, or execution. `AdvisorService.status()`, `explain()`, and
  `explain_job()` return dict payloads with `advisory_only=true`, `tool_access=false`,
  `influences_write_path=false`, and the SR-020/ADR-041/ADR-054 boundary statement.
- **Configuration.** Optional OpenAI-compatible endpoint via
  `CAIRN_LLM_BASE_URL`, `CAIRN_LLM_MODEL`, `CAIRN_LLM_API_KEY`, and
  `CAIRN_LLM_TIMEOUT_S`. Non-loopback URLs require HTTPS; URL credentials, queries,
  and fragments are refused. With no endpoint configured, the default remains
  offline and deterministic.
- **Input hygiene.** Facts and job records are bounded by depth, item count, and
  byte size. Credential-like keys and any key ending in `_key` are dropped; host
  paths and long tokens are redacted from strings before they can reach a model.
  Device/log text is explicitly labelled untrusted data in the system prompt, and
  no prompt-injection test can add a tool or alter the write path.
- **Output validation.** The model must return the exact draft schema. Lists are
  bounded, citations must appear in the supplied facts (or be the static SR-020 /
  ADR-041 references), and any unlevelled "verified" wording rejects the reply.
  Transport, JSON, schema, size, or citation failure falls back to deterministic
  safety guidance with the reason recorded; the unsafe/model text is discarded.
- **Surfaces.** `POST /api/advisor` supports `status`, `explain`, and (owned by the
  local server so it can read the job queue) `explain_job`. The Workbench Advisor
  page shows the model status, boundary card, question box, job selector, and the
  validated answer. Browser E2E checks the page renders. No CLI command was added
  in this slice; the endpoint and page are the operator surface.
- **Tests.** `tests/test_advisor.py` covers disabled/configured status, URL rules,
  credential/path scrubbing, injection text staying data, exact schema and citation
  validation, unlevelled wording rejection, deterministic fallbacks, job-context
  scrubbing, and the HTTP job endpoint.

---

## 11d. Samsung transfer budget and Heimdall failure classifier (2026-12-24, ADR-042)

- **Transfer budget.** `cairn.samsung.transfer` encodes the measured Loke limit
  from HF-0003 (1 MiB parts, 30 parts per 30 MiB sequence, 3 sequences and one
  cleanly confirmed file per Download-Mode session). Every plan entry is routed
  `heimdall` (fits), `recovery-wipe` (`userdata`: HF-0003 completed it with the
  recovery factory reset), or `vendor-tool` (any other oversized image, e.g.
  `super`). `next_session()` computes the one-partition-per-entry cadence and
  the next `--already-flashed` value.
- **Executor.** Before any USB traffic, `execute_samsung` classifies the pending
  write set. An over-budget pending partition journals a `transfer-budget`
  analysis and an `aborted` record, then raises `SamsungRefused` with the HF-0003
  route instead of spending a session on a write the device cannot accept.
- **Failure classifier.** `cairn.samsung.failures.classify_heimdall_output` maps
  recorded Heimdall output shapes to stable codes
  (`TRANSFER_BUDGET_EXCEEDED`, `TRANSFER_PART_TIMEOUT`, `END_CONFIRM_MISSING`,
  `HEIMDALL_DRIVER_UNBOUND`, `SESSION_REJECTED`, `SIZE_CHECK_OVERFLOW`,
  `DEVICE_NOT_DETECTED`, `USB_TRANSFER_TIMEOUT`, `UNKNOWN_FAILURE`), each with
  a next safe action and its HF citation. The executor stores the diagnosis in
  `step_failed` and in the error message; a clean upload is `OK`.
- **Commands.** `cairn samsung budget --plan PLAN [--already-flashed ...]` and
  `cairn samsung diagnose --log FILE` are read-only and offline. Verified on the
  real `plan_a065f_v7.json`: `vbmeta`/`vbmeta_system`/`vendor_boot` are
  flashable; `super` routes to `vendor-tool` (307 sequences at 30 MiB each) and
  `userdata` to `recovery-wipe`. `run62_err.txt` classifies as
  `TRANSFER_BUDGET_EXCEEDED` (HF-0003).
- **Surfaces.** `POST /api/samsung` action `budget` takes a plan (path or
  artifact) plus optional `already_flashed` and returns the analysis and next
  session; the Samsung plan payload also carries `transfer_analysis` and
  `next_session`. The Workbench Samsung page has a “3b · Transfer budget
  (HF-0003)” card (already-flashed input, analyze action, route/cadence
  results); the plan list shows each entry's route. Browser E2E waits for the
  card and `ui-samsung.png` was refreshed to show it.
- **Tests.** `tests/test_samsung_transfer.py` covers sequence math, routing,
  session cadence, executor refusal before transport use, failure diagnosis in
  the journal, classifier patterns, both CLI commands, and the service `budget`
  action.

## 11e. Source-cited knowledge base (2026-12-24, ADR-043)

- **Module.** `cairn.knowledge` holds static entries for all 23 safety rules,
  all five hardware findings, and the four verification levels. Each entry has a
  plain meaning, blocking behavior, override text, next safe action, and its
  document sources. No entry uses the word `verified` without a level; a test
  guards that wording rule.
- **Surfaces.** `cairn explain [ID]` (plus `--search`, `--kind`, `--json`),
  `POST /api/explain` (`get`/`list`/`search`), and a Check explainer card on the
  Workbench About page. Unknown IDs fail closed (`KNOWLEDGE_ERROR`). The
  module evaluates nothing, changes no verdict, and has no device access.
- **Tests.** `tests/test_knowledge.py` covers full ID coverage, source
  presence, the unlevelled-wording guard, case-insensitive lookup, bounded
  search, CLI output/exit codes, and service actions; the browser E2E exercises
  the About explainer and `ui-about.png` was refreshed to show it.

## 11f. Samsung factory reset via Odin session command 0x64/0x07 (2026-12-24, ADR-044, KU-037)

- **Protocol gap.** Heimdall v2.1.0 never implemented the Odin session commands
  `0x64/0x01` (flash count reset), `0x64/0x07` (erase userdata = factory reset),
  `0x6a` (dynamic-partition pre-flight), or `0x69` (protocol v4 secure-download
  auth). Published protocol references (samsung-loki docs, odin4 THOR_PROTOCOL,
  rodin, Thor, samloader-rs) document all four. Odin flashes `super` as 300+
  sequences, so the HF-0003 "~90 MiB / 3-sequence" wall has no protocol basis
  and is tracked as KU-037 until real A06 runs with the extended build say why.
- **Extended tool.** The local Heimdall v2.1.0 source
  (`C:/Users/kkc36/cairn-tools/heimdall2-src`) is built with the HF-0006 patch
  (`cairn-tools/patch_heimdall_hf0006.py`): a new `erase-userdata` action,
  flash-count reset per sequence (`HEIMDALL_HF_RESET_FC`), env overrides
  `HEIMDALL_HF_PACKET_SIZE` / `HEIMDALL_HF_SEQ_LEN`, protocol-version print,
  timing trace (`HEIMDALL_HF_TRACE`), and a `libusb_clear_halt` on bulk pipe
  stalls (-9). A second env-gated mode (`HEIMDALL_HF_ODIN_STYLE`) follows the
  odin4 reference loop exactly (no ZLP before each part, ZLP before the
  end-sequence command only), and `HEIMDALL_HF_RESET_FC_FILE` sends the
  post-file flash-count reset Odin sends. The reference diff is kept at
  `C:/Users/kkc36/cairn-tools/heimdall_hf0006.patch`. It builds and its
  `version`/`help` output is checked; no hardware result is claimed yet.
- **Cairn capability.** `HeimdallTool.erase_userdata()` requires exit 0 and the
  confirmation line (an older build prints help and exits 0). `wipe_samsung()`
  reuses the Samsung gate stack (pinned version, exact wipe consent sentence,
  Samsung approval token for real runs, SR-001/SR-021/SR-022/SR-023, live-PIT
  digest, hash-chained journal) and journals V0 evidence (erase confirmation, no
  read-back); `cairn samsung wipe --plan ... --simulate|--real` is the CLI.
  FRP is never bypassed: if the device asks for the old Google account after
  the erase, Cairn stops.
- **Tests.** `tests/test_samsung_wipe.py` covers simulated flow and journal V0,
  refusal on missing/paraphrased consent, PIT mismatch, real-without-token,
  simulated-transport-with-real, the confirmation-line requirement, and the
  pinned-version mismatch. Full local result: 835 passed / 7 skipped.

## 11g. AI agent, learning, research, and evolve slices (2026-12-25, ADR-045..047)

- **Providers.** `cairn.agent.providers` supports Claude, OpenAI, and DeepSeek
  with an injectable transport, configurable base URL, timeouts, retries, token
  caps, and cost cap. Configuration: `CAIRN_AGENT_PROVIDER`,
  `CAIRN_AGENT_MODEL`, `CAIRN_AGENT_API_KEY`, `CAIRN_AGENT_BASE_URL`.
- **Tools and loop.** `cairn.agent.tools` registers read, simulate, and write
  tools that call `cairn.service.app.dispatch`. There is no shell tool and no
  duplicate safety logic. `cairn.agent.loop` enforces step, time, repeat-failure,
  and cancellation limits and keeps a trace.
- **Flash now.** `cairn flash-now` and the `flash_now` job kind run the agent
  session. The model stops for operator confirmation before any real write.
- **Learning.** `cairn.agent.learning` stores scrubbed experiences in SQLite,
  estimates success rates with Bayesian uncertainty, recalls similar cases with
  provenance, and keeps simulated and real attempts separate.
- **Web research.** `cairn.agent.research.fetch_url` fetches only public HTTPS
  URLs, blocks private addresses, limits size, strips HTML, and returns a
  citation. The `web_research` tool returns the page as untrusted data.
- **Evolve.** `cairn.agent`/`cairn.evolve` implement protected paths, daily
  limits, a kill switch, and a dry-run runner. No automatic merge or release is
  implemented yet.

## 11h. AI Flash workbench and live agent timeline (2026-12-26, ADR-048)

- **Live stream.** `ProgressState` carries an optional structured event reporter.
  The job manager writes agent activity into the append-only job event log, so
  SSE clients receive `agent_configured`, `agent_started`, `thinking`,
  `assistant`, `tool_started`, `tool_finished`, and `agent_finished`.
- **Reasoning.** OpenAI-compatible providers parse `reasoning_content`/
  `reasoning`; Claude parses `thinking` blocks. The loop emits reasoning as
  events and stores it in the trace. All model output stays advisory; the
  session result carries `verification_level: V0`.
- **AI Flash page.** The React workbench polls the read-only `devices` endpoint.
  It shows a scanning orb, then a green glowing action only when exactly one
  device is detected, with a clear SIMULATED label for transcript demos. Starting
  the action queues a `flash_now` job and renders the model timeline, tool calls,
  progress, model telemetry, and final conclusion.
- **Neural engine.** `MLP` now supports He initialisation, ReLU/leaky-ReLU/tanh/
  sigmoid, bias-corrected Adam, weight decay, gradient clipping, deterministic
  shuffling, and accuracy evaluation (ADR-049). `LearningEngine` builds hashed
  features from scrubbed experiences, trains a candidate, holds out the newest
  20% of real attempts, and promotes only when the existing gate accepts.
- **Verification.** Screenshot `docs/screenshots/ui-flash.png` shows the
  detection state on a synthetic transcript. Live provider calls were not made
  in this environment; provider behavior is covered with injected transports.

## 11i. Simulation-first flash flow and warm-started neural network (2026-12-26, ADR-050, ADR-051)

- **Flow.** `cairn.agent.flash_flow.FlashFlow` and the `flash_flow` service/job
  endpoint always run the simulation phase first. Simulation success is
  deterministic tool evidence only: a completed simulated `execute` with a TRUE
  verdict, or a successful simulated `samsung_execute`. The model's final text
  is never proof. A failed attempt is recorded as a simulated experience and
  the next prompt carries the failure evidence plus recalled similar cases.
  Attempts are bounded by `max_attempts`; cancellation stops between attempts.
- **Simulation-only tool context.** During simulation, `execute`,
  `samsung_execute`, and `samsung_wipe` force `real=false`, strip any
  confirmation phrase, and fill missing simulation inputs from the flow
  defaults. The model cannot request a real write in that phase.
- **Real phase.** After simulation succeeds, the flow switches to **Running real
  flash** only when the request sets `real=true`. The real runner calls the
  existing gated executor (`_execute`) or Samsung path (`_samsung`); local
  policy, the exact confirmation phrase, a READY/CLEARED session, a TRUE safety
  verdict, and an approval token are still enforced. A refused gate reports a
  waiting or blocked state and performs no write. Screen-lock removal is never a
  bypass; the Samsung factory reset stays a separate explicit operator action
  and FRP is never bypassed.
- **Streamed labels.** `flash_flow_started`, `flash_phase`, `flash_retry`,
  `flash_learning`, and `flash_real_result` flow through the existing job event
  log. The Flash workbench renders a premium mode banner: **Running simulation
  flash** (blue scan), **Simulation flash succeeded** (green), **Running real
  flash** (amber), then real completion or a blocked state. The page also shows
  attempt count, phase rail, retry reasons, and learning telemetry.
- **Neural network.** `MLP` format v2 persists metadata, parameter count, and a
  weights SHA-256 checksum; loads reject tampered weights and saves are atomic.
  Training adds learning-rate decay and early stopping. The feature space is
  128 dimensions with two signed hashes per token, deterministic key sorting,
  numeric magnitude buckets, boolean indicators, and prefix tokens.
  `LearningEngine` warm-starts from an existing model, keeps Adam state, records
  training runs and total samples, and saves candidate weights even before
  promotion. Promotion still requires held-out real samples above the majority
  baseline. `learning_predict` gives the agent an advisory success estimate
  with no authority over verdicts, approvals, or writes.
- **UI and E2E.** `frontend/e2e/smoke.mjs` verifies both flow labels and the
  learning card with a synthetic event stream; `docs/screenshots/ui-flash-simulation.png`
  and `ui-flash-real.png` show the two banner states. `POST /api/devices` now
  returns 200 with `ok=false` when fastboot is missing so device polling does
  not spam failed requests.
- **Checks.** `uv run ruff format --check .`, `uv run ruff check .`, `uv run mypy src`,
  and `uv run pytest -q` (892 passed, 7 skipped) are clean; frontend build and
  browser E2E pass. The mutation harness was not rerun because no safety-rule or
  approval-binding logic changed. Real hardware, KU-032, live provider smoke
  tests, and self-improvement PR automation remain open as listed in §10.

## 11j. NVIDIA NIM and locked AI provider administration (ADR-052, v0.3.5)

- **Release.** Shipped as v0.3.5 on 2026-12-27; README, CHANGELOG, ROADMAP,
  KNOWN_UNKNOWNS (KU-038), and this file were updated in the same release
  commit, with all checks green (892 passed, 7 skipped).
- **NVIDIA NIM provider.** `nvidia` is a registered provider name that reuses
  the OpenAI-compatible adapter against `https://integrate.api.nvidia.com/v1`
  (`cairn.agent.providers.nvidia`). `ProviderConfig.from_env` falls back to
  `NVIDIA_API_KEY` when no `CAIRN_AGENT_API_KEY` is set for provider `nvidia`.
  The provider catalog lists NVIDIA NIM, OpenAI, Anthropic Claude, DeepSeek, and
  a custom OpenAI-compatible endpoint with source-cited free-tier policy. Model
  lists come from each provider's `GET /models`; every record is bounded and
  typed, with `free` and `chat_capable` flags. NVIDIA catalog models are marked
  free per the build.nvidia.com FAQ (read 2026-12-26); OpenAI/Claude/DeepSeek
  report no free tier.
- **Settings store and runtime.** `<state-dir>/ai/providers.json` holds API keys,
  optional base URLs, cached model lists, and the active provider/model with
  owner-only permissions and atomic writes. The API returns only a set flag and
  a last-four hint. `cairn.ai.runtime` resolves the active model for the agent,
  AI Flash, and the OpenAI-compatible advisor; `CAIRN_AGENT_*`/`CAIRN_LLM_*`
  environment variables win, and a corrupt file fails closed.
- **Admin auth.** `/api/admin/*` requires the workbench token, loopback
  Host/Origin check, and an admin session (except status and sign-in). Sign-in is
  a one-time passcode (PBKDF2-HMAC-SHA256, 600,000 iterations, lockout backoff)
  or a PC passkey verified in `cairn.admin.webauthn`: bounded CBOR, COSE P-256
  (pure-Python ECDSA) and RSA, origin/challenge/RP ID hash, UP+UV flags,
  single-use five-minute challenges, sign-counter rollback rejection, none or
  packed self-attestation (certified chains rejected). Passkeys are bound to
  `http://localhost:<port>/`; sessions/challenges are memory-only (30 min idle,
  8 h absolute).
- **Workbench page.** System -> AI Providers unlocks with passcode or passkey,
  registers/removes PC passkeys, edits provider keys/base URLs, fetches each
  provider's full model list with search and All/Free/Chat/Free-chat filters,
  shows free/capability badges, and sets the active model. Verified locally in
  headless Chrome with a CDP virtual authenticator: passcode unlock, passkey
  registration, NVIDIA model fetch (33 models, 33 free, 18 free chat-capable),
  and passkey sign-in all succeeded with no console errors.
- **Open limits (updated 2026-12-31).** At-rest API-key encryption and shared
  passcode/passkey lockout landed in ADR-070 (v0.3.20); KU-038 now tracks the
  pending external security review of the admin auth/WebAuthn module and the
  key-protection envelope. The earlier "no NVIDIA key configured" note was
  superseded by section 11m and the live provider probes in section 11z.

## 11k. Gated real-phase tools and provider connection checks (2026-12-27, ADR-053)

- **Real-phase tool calls.** After simulation succeeds and the request sets
  `real=true`, `flash_flow` runs a second agent loop for the real phase. The
  model calls `execute`, `samsung_execute`, or `samsung_wipe` with empty
  arguments; the flow rebuilds the write body only from operator-provided
  defaults (`flow_defaults`) and ignores every model-supplied write argument.
  `real_authorized` is set only in that operator-gated context. Without it,
  including in `flash_now`, write tools force the transcript simulator and strip
  confirmation. Deterministic gates are unchanged: local policy, exact
  confirmation phrase, READY/CLEARED session, TRUE verdict, approval token, and
  journal. Real success comes from the last real-write tool result
  (`real_tool_evidence`); a simulated result is explicitly rejected by
  `real_outcome`.
- **Provider credential checks.** `validate_api_key` rejects `http://` and
  `https://` values. The provider view exposes `api_key_looks_like_url` for a
  legacy bad key, and the AI Providers card warns the operator to replace it.
  `POST /api/admin/providers/test` sends a tiny chat completion with the stored
  key and selected/active model, returns the truncated reply with
  `verification_level: V0`, and maps provider failures (for example HTTP 401) to
  a 502 without returning the key. `_http_post_json` now includes the HTTP
  status code and reason phrase in `ProviderError`.
- **Live check result.** The configured provider/model (`nvidia` /
  `moonshotai/kimi-k3.1-pro`) returned HTTP 401 because the stored API key starts
  with `https:` and equals the provider base URL. No live chat or tool-call
  completion succeeded on this machine; the admin connection test and validation
  now make that failure explicit. Unit and browser-level flow tests use injected
  transports/providers.
- **UI and tests.** The AI Providers page adds **Test connection** and the
  URL-key warning. New tests cover key-shape rejection, legacy flag, connection
  test success/401 mapping with key redaction, default-to-simulator tool gating,
  real-phase operator defaults with model argument injection attempts, and
  simulated results not counting as real success.

## 11l. v0.3.6 release: grounded read-only Advisor and real-phase tools (ADR-053, ADR-054)

- **Release.** v0.3.6 was assembled from the ADR-053 real-phase/provider-check
  slice and the ADR-054 grounded Advisor slice on 2026-12-27. The tag release
  workflow builds Python distributions, the Windows installer, and the GitHub
  release assets.
- **Grounded Advisor.** `POST /api/advisor` accepts `{"action": "grounded",
  "question": ...}`. `AdvisorService.explain_grounded` builds a `ToolRegistry`
  filtered by `kind == "read"` and `GROUNDED_TOOL_NAMES`, so only state, doctor,
  devices, probe, Samsung detect/PIT/inspect, AVB info/verify, rollback
  read/check, VAB status/dynpart, sessions/budget, knowledge search/get/list,
  recall_experience, and learning_predict can be offered. Write, plan, wizard,
  recovery backup, and web_research tools are never offered. The loop allows at
  most four tool calls (four steps, 1,200 chars per result); tool output is
  untrusted data. The final reply uses the existing strict JSON schema,
  citation allowlist from facts plus tool results, unlevelled-verified
  rejection, and deterministic fallback. An attempted `execute` call returns a
  404 tool result and performs no write. Plain `explain` stays tool-free.
- **UI.** The Advisor page adds a **Use read-only evidence tools (grounded mode)**
  checkbox, shows the read-only tool access scope, lists tools used with status,
  and says write tools are not available. The status payload adds
  `read_only_tools` and `read_only_tool_names`; answers add `tool_access_scope`
  and `tools_used`. `ADVISOR_BOUNDARY`, SR-020, ADR-041/054, README, ROADMAP, and
  the API docs were updated.
- **Tests and checks.** Added grounded Advisor tests (read-only allowlist, denied
  `execute`, tool results in the model context, deterministic unconfigured
  fallback). Local result: 899 passed, 7 skipped; ruff/format/mypy clean; frontend
  build and `npm run e2e` pass; `python tools/mutation_check.py` reports 66/66
  mutants killed. No live NVIDIA chat or real-device flash was run because the
  stored NVIDIA key is still the URL-shaped value; the Admin Test connection
  path now reports that explicitly.

## 11m. Provider connection-test follow-up: timeout reporting and reasoning-model reply budget

- **Live check result after the operator replaced the NVIDIA key.** The stored
  `nvidia` key is now a real `nvapi-...` value (70 characters).
  `GET /models` returned 33 models as before. A minimal chat completion for the
  active model `moonshotai/kimi-k3.1-pro` did not answer within 120 s on
  `https://integrate.api.nvidia.com/v1/chat/completions` and ended in a socket
  timeout; a 60 s retry with a 64-token budget also timed out. Other chat models
  answered quickly with the same key: `qwen/qwen4-35b-a3b` (~1.5 s),
  `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` (~1.2 s),
  `nvidia/nemotron-3.5-lightning-30b-a3b` (~1.3 s), and
  `thinkingmachines/inkling-2-mini` (~1.2 s). Some catalog entries fail fast:
  `meta/llama-3.1-8b-instruct` returned HTTP 410 Gone and
  `google/gemma-3-4b-it` returned HTTP 404 Not Found. So the Test connection
  button failed because the active model hangs on NVIDIA, not because the key
  was rejected.
- **Code fix.** `_http_post_json` reports a socket timeout as
  `provider request timed out after <n> s` instead of a bare `TimeoutError`
  (urllib raises either `TimeoutError` or `URLError(reason=TimeoutError)`).
  The admin connection test keeps its 30 s cap, raises the completion budget
  from 16 to 64 tokens so reasoning models can emit visible content after
  `reasoning_content`, and appends the model id plus a "try another chat model"
  hint when the request times out. Tests: `test_http_timeout_reports_the_duration`
  (both timeout shapes) and the timeout-message and 64-token assertions in
  `test_admin_provider_connection_test_uses_stored_key_and_hides_it`.
- **Operator action.** On the AI Providers page, activate a responding chat
  model (for example `qwen/qwen4-35b-a3b`), restart the local server to load the
  fix, then run **Test connection** again. No live tool-call loop was run here.
- **Test isolation.** `test_service_and_job_endpoint_are_advisory` and
  `test_unconfigured_grounded_mode_falls_back_deterministically` now point
  `CAIRN_STATE_DIR` at a temp directory and clear the AI env vars. Previously
  they read the operator's `~/.cairn`; once the real NVIDIA key was stored,
  `dispatch()` made a live advisor call and the test failed. Local full suite:
  901 passed, 7 skipped.

## 11n. Samsung Download Mode auto-flash profile, detection, and simulation grant (2026-12-28, ADR-055)

- **New package (`cairn.flash`).** `profile.py` holds the owner-only atomic
  profile store at `<state-dir>/flash/profile.json`, strict mapping validation,
  and read-only `evaluate_profile` (pinned Heimdall version, plan load, PIT
  parse/digest match, model match, SR-022 binary floor, Samsung approval token
  binding, consent sentence, blockers). `grant.py` holds single-use 15-minute
  simulation grants under `<state-dir>/flash/simulations/` bound to a sha256
  fingerprint of the real-relevant inputs. `device.py` resolves Heimdall from
  request, `CAIRN_HEIMDALL`, profile, or `PATH`, and runs a cached read-only
  `heimdall version` + `detect` probe. No file stores consent or the
  confirmation phrase.
- **Service.** `POST /api/flash_auto` (`get|save|clear`) returns profile,
  policy, and preflight; policy disabled adds a blocker and forces
  `real_ready: false`. `POST /api/devices` accepts `detect_samsung` and appends
  opaque `samsung:download-mode` (`serial_sha256: null`) when detected. A
  `flash_flow` with `use_profile: true` merges profile defaults; a simulation
  success for Samsung issues a grant and returns `simulation_id` plus
  `simulation_expires_at`; a real request with `real: true` and
  `simulation_id` validates local policy, exact confirmation phrase, exact
  wipe consent (when wipe or plan.wipe), and consumes the grant exactly once
  before running the real phase with `prior_simulation=True`. A failed real
  phase returns `mode: blocked` and an explicit final blocker. `submit_job`
  pre-validates auto real requests. Job workers now receive the server's
  `ArtifactStore` (fixes profile/AI-config lookup for non-default
  `--state-dir`).
- **Agent flow/tools.** `samsung_wipe` is valid simulation evidence;
  `simulation_outcome` and `real_tool_evidence` accept a `required_tool` so a
  wipe flow cannot be satisfied by `samsung_execute` or `execute` and vice
  versa. `_gate_write` refuses any write tool other than `required_write_tool`.
  Simulation phase now overrides model arguments with operator flow defaults,
  as the real phase already did. `FlashFlow.run(prior_simulation=True)` skips
  simulation and runs only the gated real phase.
- **UI.** `Flash.tsx` loads/saves/clears the profile, polls devices every 1.5 s
  with Samsung detection, auto-starts a simulation-only profile flow when one
  Download Mode device and a ready profile are present (ref resets on unplug),
  fetches the finished job result, opens a one-click confirmation dialog with
  plan/model/operation/checks/blockers and read-only exact phrase + consent
  statements, refreshes preflight on Approve, and submits the grant-bound real
  job with the fresh server values. Approve is disabled until preflight is ready
  and local policy is enabled; approval errors render inside the dialog (ADR-057).
  Modal states the V0 level and that FRP is never bypassed. Static frontend
  assets were rebuilt; committed e2e covers auto simulation start, dialog gating,
  no editable approval fields, and the bound real request.
- **Tests and checks.** Added `tests/test_flash_auto.py` (13 tests: profile
  validation/store/preflight, grant single-use/binding/expiry, Heimdall
  discovery/probe, service auto simulation + grant + real phase, forged model
  arguments rejected, wrong phrase/consent, disabled policy, blocked real
  result, server job-handler artifacts, required-tool evidence). Full suite:
  914 passed, 7 skipped; ruff check/format and mypy clean; frontend build and
  `npm run e2e` pass (e2e now also covers automatic simulation start, the
  confirmation dialog, and the bound real request).
- **Live check (2026-12-28).** With a copied state dir and the verified A06
  inputs (extended Heimdall v2.1.0, `plan_csc_wipe.json`, raw PIT
  `pit_raw.txt`, model A065F, binary floor 7, `approval_token_wipe.json` +
  `approval.key`), `/api/flash_auto save` returned `simulation_ready: true`,
  `approval_state: TRUE`, and the expected consent sentence. A live
  `qwen/qwen4-35b-a3b` simulation job with `use_profile: true` ran the model
  tool loop, called `samsung_wipe`, succeeded with deterministic simulation
  evidence, and issued a grant. With the test copy server started
  `--enable-real-execution`, the grant-bound real job consumed the grant and
  ran the real agent loop; `samsung_wipe` failed at the hardware transport
  because no Samsung device was present at that time (`heimdall detect` exit 1,
  no `VID_04E8` PnP device; the earlier connected A06 was gone). The job
  reported `mode: blocked`, `real_succeeded: false`, and the exact Heimdall
  error. So the software path is proven to the hardware boundary, but live
  plug-in detection, real erase-userdata, and screen-lock removal were NOT
  observed in this run. The phone must be reconnected and remain in Download
  Mode; then HF-0005 (`dg_ssudbus` vs WinUSB) and HF-0006 (erase-userdata NACK
  on this firmware) are the next exact blockers to re-check.

## 11o. Model-called driver repair and fixed confirmation dialog (2026-12-28, ADR-056)

- **Blank dialog fix.** The real-write confirmation dialog is now rendered with
  `createPortal(..., document.body)`. Previously the fixed-position backdrop
  was a descendant of `.page`, whose `fadeUp` animation retained a transform;
  that made `position: fixed` relative to the tall page instead of the
  viewport. On a long live event feed the dialog opened far off-screen and the
  operator saw a blank dimmed page. The modal now portals to body, locks page
  scroll while open, and stays centered in the viewport. `frontend/e2e/smoke.mjs`
  asserts that the backdrop parent is `BODY` and that the dialog is inside the
  viewport after scrolling to the page bottom.
- **Driver tools (`cairn.samsung.driver`).** `samsung_driver_check` is a
  read-only Windows PnP check of the Samsung Download Mode USB interface
  (`USB\VID_04E8&PID_685D\*`, excluding the modem interface). It reports the
  bound service (`dg_ssudbus`, `WinUSB`, or none) and whether WinUSB is active.
  `samsung_driver_repair` is callable only in the operator-approved real phase;
  it writes a fixed PowerShell helper under the state directory and launches it
  with `Start-Process -Verb RunAs -Wait`. The operator's only manual action is
  confirming the Windows UAC prompt. The helper binds the already-installed
  libwdi WinUSB INF for hardware ID `USB\VID_04E8&PID_685D` using
  `UpdateDriverForPlugAndPlayDevicesW` (no third-party package is introduced),
  then Cairn independently re-checks that the bound service is WinUSB before
  reporting success. Simulation calls are refused with 403; policy-disabled
  calls are refused with 403. The real-phase prompt tells the model to call
  `samsung_driver_check`, then `samsung_driver_repair` when needed, then the
  required write tool.
- **Recovery reset limit.** The A06 firmware still rejects the Download Mode
  erase command (HF-0006), and a recovery factory reset needs physical
  Volume+Power key presses. Cairn exposes the driver repair through UAC, but it
  does not claim that the screen lock can be removed end-to-end on this
  firmware; that still needs the recovery-menu reset or a different supported
  route.
- **Tests.**   Added `tests/test_samsung_driver.py` (11 tests) for PnP JSON
  parsing, unsupported hosts, already-WinUSB/no-device paths, service policy and
  real-phase gating, and the model tool call. Full local suite, ruff, format,
  mypy, frontend build, and E2E pass. Live UAC driver repair was NOT executed in
  this slice (it needs an operator to confirm the Windows prompt); the live
  check of `samsung_driver_check` on the connected A06 reported `dg_ssudbus`.

## 11p. One-click approval and real-enabled installer shortcut (2026-12-29, ADR-057)

- **Root causes.** Normal installed launches used `cairn ui` without
  `--enable-real-execution`, leaving local policy off and showing the blocker in
  the dialog. The dialog also required two exact strings to be typed, and
  approval errors were shown behind the portaled modal, so failures looked like
  a dead button.
- **UI.** The dialog now shows the exact confirmation phrase and wipe consent as
  read-only statements. Approve is enabled when policy is enabled and the
  preflight is ready. On click it re-reads `/api/flash_auto`, refuses on fresh
  blockers, and posts the fresh exact phrase/consent with the grant-bound real
  `flash_flow`. Errors appear inside the dialog. Backend validation, exact
  strings, grant single-use/fingerprint/expiry, token binding, TRUE verdict, and
  all executor gates are unchanged.
- **Installer.** The Start Menu shortcut and post-install launch use
  `ui --enable-real-execution`; direct `cairn ui` remains simulator-only by
  default. The operator's only approval action after plugging in the phone and
  seeing the passed simulation is clicking Approve; the real phase still may
  prompt for UAC during driver repair.
- **Verification.** Browser E2E proves no editable approval inputs, exact
  statements shown, Approve enabled for a ready preflight, and the bound real
  request sent on click. The real hardware boundary is unchanged: HF-0006 still
  blocks erase-userdata on A06 firmware, and FRP is never bypassed.

## 11q. Instant real start, fast driver probe, and stage progress (2026-12-29, ADR-058)

- **Delay causes fixed.** The approved Samsung real phase previously waited for
  model round-trips and a PowerShell PnP scan that timed out at 25 s; the model
  then stopped without calling the wipe. The real phase now uses a deterministic
  runner that prepares the Windows USB driver and calls the registered gated
  `samsung_wipe`/`samsung_execute` tool with operator flow defaults. It makes no
  model call and supplies no gate material; policy, exact phrase, exact consent,
  grant, token binding, TRUE verdict, PIT digest, and executor gates still run.
- **Driver self-healing.** `check_download_driver` tries a direct SetupAPI probe
  of present USB nodes first (milliseconds; prefers a present WinUSB node), then
  falls back to PowerShell with one retry on a transient timeout. An unbound
  interface is repaired once through the existing UAC helper and the wipe then
  continues. A failed check or repair blocks before the device transport with a
  typed error and retry guidance.
- **Agent and learning.** Read-only agent tools retry once on a transient
  failure; write tools are never retried. The prompt includes bounded recovery
  guidance and read-only `web_research` for cited docs. Experience recall and
  training now include blocker and fix signatures. Cairn still uses a fixed
  registered tool set; it does not create arbitrary tools or let web text or
  model output change safety rules or gates.
- **UI.** The AI Flash page shows a three-stage board next to DEVICE DETECTED
  (Detected, Simulation flash, Real flash) with per-stage percentage and status;
  `flash_progress` events stream real-phase percentages and the Approve click
  shows "Starting real flash" immediately.
- **Verification.** Added tests for the SetupAPI probe/fallback/retry, the direct
  real runner (no model call during real, progress events, driver failure blocks
  before transport), the read-only retry, and browser E2E stage-progress
  assertions. Full local suite: 930 passed / 7 skipped; ruff, format, mypy on
  Windows and Linux, frontend build/E2E, and mutation harness (66/66) pass.
  Live hardware was not flashed in this slice. HF-0006 still NACKs
  erase-userdata on A06 firmware, and HF-0005 UAC repair still needs the
  operator's confirmation when the interface is not already WinUSB; screen-lock
  removal is not claimed on that firmware. FRP is never bypassed.

## 11r. UAC repair quoting, composite-node probe, and orb progress (2026-12-29, ADR-059)

- **Root causes.** The approved real phase still stopped before the wipe with
  `-NoProfile : The term '-NoProfile' is not recognized...` because the UAC
  helper used `Start-Process -ArgumentList @(-NoProfile ...)`; PowerShell parsed
  `-NoProfile` as a command name. The fast SetupAPI probe also matched
  `&MI_...` child interfaces (the Modem node), so it reported `Modem` instead of
  the composite node's real `dg_ssudbus` service.
- **Driver fix.** `_elevate_driver_command` builds one properly quoted child
  argument string with double-quoted paths and passes it to
  `Start-Process -ArgumentList`; `_matches_download_interface` requires the
  trailing backslash after `PID_685D`, excluding `&MI_` children. The post-repair
  independent WinUSB re-check waits up to 10 x 0.75 s. Live UAC elevation was not
  executed in this slice; the operator confirms it at runtime. The host has
  `C:/Windows/INF/oem19.inf` with `VID_04E8&PID_685D` + WinUSB, and the connected
  A06 now reports `dg_ssudbus` through the fast probe.
- **UI.** The DEVICE DETECTED circle now has a conic-gradient percentage ring,
  the active stage name and percentage, and three live rows (Detected, Simulation
  flash, Real flash) with each stage's percentage. The stage board below stays.
- **Verification.** Driver tests cover the composite-node filter, the quoted
  elevation command, and the repair command path; browser E2E asserts the orb
  before and after the real phase. Full local suite: 933 passed / 7 skipped; ruff,
  format, mypy, frontend build/E2E, and mutation harness (66/66) pass. Live
  hardware flash was not run. HF-0006 still NACKs Download-Mode erase-userdata on
  A06 firmware, so screen-lock removal is not claimed on that firmware. FRP is
  never bypassed.

## 11s. Provider failure fallback for the AI Flash simulation (2026-12-29, ADR-060)

- **Root causes.** On the installed v0.3.12 workbench the automatic simulation
  failed on attempt 1 with `ProviderError: provider request timed out after 60 s`
  for `z-ai/glm-5.3-flash`. The error escaped `AgentLoop` and `FlashFlow`, so the
  job failed with no retry, no learning update, no simulation grant, and no
  approval dialog. The provider adapter also retried the timeout twice
  internally, so 180 s elapsed before the first error reached the flow.
- **Code fix.** `AgentLoop` catches `ProviderError`, emits a `provider_error`
  event, adds a `provider_error` trace entry, and returns a stopped result
  instead of raising. `simulation_outcome` reports the provider failure as the
  attempt reason. `FlashFlow` catches remaining agent exceptions as failed
  attempts and, when a simulation attempt ends with `provider_error`, emits
  `flash_fallback` and calls the registered simulation write tool directly in
  the same simulation-only context with operator defaults. The flow constructs
  its provider with `retries=0` because it owns the attempt budget.
- **Safety boundary.** The fallback tool forces `real=false`, strips
  confirmation, and keeps every deterministic gate. Simulation success still
  comes only from tool evidence; the single-use grant, exact confirmation
  phrase, wipe consent, local policy, approval token, TRUE verdict, PIT digest,
  and executor gates are unchanged. The workbench timeline renders
  `provider_error` and `flash_fallback`.
- **Verification.** Added an agent-loop provider-error test, flow fallback and
  no-fallback tests, an unknown-exception attempt test, and a service test
  where a 60 s provider timeout produces a simulated success and grant. Full
  suite: 938 passed / 7 skipped after the change; ruff, format, mypy on Windows
  and Linux, frontend build/E2E, and mutation harness pass. Live model and
  hardware flash were not run in this slice. KU-032, M6, and HF-0006 remain
  open; screen-lock removal via Download Mode is not claimed on A06 firmware,
  and FRP is never bypassed.

## 11t. Nested progress recursion fix (2026-12-29, ADR-061)

- **Root cause.** On the installed v0.3.13 workbench the deterministic fallback
  reached `samsung_wipe` and got status 500 with
  `RecursionError: maximum recursion depth exceeded`. The nested runner binds a
  child `ProgressState` whose reporter called the global `report_progress`; that
  helper resolves the currently bound state, which was the child itself, so
  every progress update re-entered the same reporter forever. The real-direct
  runner mapped progress the same way through `real_stage_event`.
- **Code fix.** The nested reporters now call the captured parent state's
  `report` directly, and `real_stage_event` accepts an explicit target state.
  Simulation progress remains in the 20-70% band and real progress remains in
  the 10-98% band. No safety gate, progress amount, or write path changed.
- **Verification.** Added a regression test that drives the real `flash_flow`
  service under a bound progress reporter with a timing-out provider and the
  registered simulation wipe tool; it asserts simulated success, a passing
  `tool_finished` event, and bounded progress values. Full suite: 939 passed /
  7 skipped; ruff, format, and mypy on Windows and Linux pass. Live model and
  hardware flash were not run in this slice. KU-032, M6, and HF-0006 remain
  open; screen-lock removal via Download Mode is not claimed on A06 firmware,
  and FRP is never bypassed.

## 11u. Samsung driver helper fix and advanced neural learning (2026-12-29, ADR-062, ADR-063)

- **Driver blocker.** The approved Samsung real phase stopped before the wipe
  with `elevated driver helper returned no result`. The helper had selected
  `C:\Windows\INF\oem19.inf` because it mentions `VID_04E8&PID_685D` and
  WinUSB, but that Samsung ADB INF only maps `USB\VID_04E8&PID_685D&ADB`; the
  composite node had no matching model and `UpdateDriverForPlugAndPlayDevicesW`
  returned Win32 error 259. The outer `Start-Process -Verb RunAs` command also
  did not turn a UAC cancel into a non-zero exit, and the helper wrote its result
  only on success.
- **Driver fix.** The helper now accepts only an INF with a model line for the
  exact composite hardware ID, writes a minimal WinUSB INF using inbox
  `winusb.inf` sections when no exact INF is installed, writes its result from
  `finally` under `<state-dir>/flash`, and reports the `inf_source` plus Win32
  error. The outer command uses `-PassThru`/`exit $p.ExitCode` with a `catch`
  that writes stderr and exits 1. Missing results re-check the real binding and
  include launcher diagnostics. The non-elevated script test on this host now
  reports `source generated` and Win32 error 5 (elevation required) instead of
  selecting `oem19.inf`; the elevated UAC install was not confirmed
  interactively (KU-039).
- **Network upgrade.** `MLP` format v3 (v2 loads) adds GELU/SiLU, trainable
  layer normalisation, residual equal-width hidden blocks, optional dropout,
  and cosine annealing with warmup. `LearningEngine` uses a residual 48-48-24
  GELU/layer-norm stack (9,985 parameters), clamps the advisory probability to
  `[0, 1]`, adds second-order feature interactions, and derives up to eight
  advisory boolean feature predicates from training rows by support and
  information gain (`cairn.evolve.features`, `features.json`, model metadata).
  `cairn.evolve` dry runs report the feature-gap analysis. Promotion still needs
  held-out real samples; simulated attempts still never promote.
- **Live check.** A `flash_flow` service run with the configured NVIDIA model
  (`moonshotai/kimi-k3.1-pro`) hit the 60 s provider timeout, recorded
  `provider_error`, completed through the deterministic simulation fallback,
  emitted a passing `samsung_wipe` `tool_finished`, learned a new model with
  derived features, issued a single-use simulation grant, and left the real
  phase gated. No real device write was run. Full suite: 949 passed / 7 skipped;
  ruff, format, and mypy pass on Windows.

## 11v. Signed generated WinUSB INF package (2026-12-29, ADR-064)

- **New failure.** The v0.3.15 helper selected the generated INF correctly, but
  the approved real flash stopped with `WinUSB rebind failed (Win32 error
  -536870353; INF ...cairn_winusb_04e8_685d.inf; source generated)`. The host
  log `C:\Windows\INF\setupapi.dev.log` shows `0xE000022F` and the cause: the
  package has no catalog file and Code Integrity is enforced; the third-party
  INF has no digital signature.
- **Signing fix.** The elevated helper now writes the generated INF into
  `<state-dir>/flash/winusb_pkg` with `CatalogFile`,
  creates or reuses a machine code-signing certificate
  (`CN=Cairn WinUSB Driver`), trusts it in `LocalMachine\Root` and
  `LocalMachine\TrustedPublisher`, builds a version 2.0 catalog with
  `New-FileCatalog`, signs it with `Set-AuthenticodeSignature` SHA-256, checks
  the signature, and reports a specific hint if Windows still rejects the
  signature. The package still uses only inbox `winusb.inf` sections.
- **Verification.** PowerShell parsed the helper without syntax errors. A
  non-elevated test on this host created the same version 2.0 catalog and
  SHA-256 signature with a test certificate, confirmed the signature is valid,
  and confirmed `SetupVerifyInfFileW` parses the INF and reaches trust
  validation (`0xE0000242`, because the machine-store trust step needs
  elevation). The elevated install and the real Samsung wipe were not run
  headlessly; KU-039 stays open. Tests: `tests/test_samsung_driver.py` 20 passed.

## 11w. Cited blocker playbooks, Cairn Mind, and priority-weighted learning (2026-12-30, ADR-065..067)

- **Real-device confirmation.** The operator confirmed on the Windows host that
  the v0.3.16 signed WinUSB package bound the composite Download-Mode node
  (`<state-dir>/flash/driver_repair_result.json` `ok: true`), and the gated real
  run then reached `samsung_wipe` with exit 1 and `ERASE_USERDATA_UNSUPPORTED`
  on `A065FXXS7BYJ1`. This confirms HF-0006 on real hardware and is recorded as
  HF-0007; KU-039 is resolved. No write occurred.
- **Cited playbooks.** `cairn.core.playbooks` defines cited `Remedy` records and
  `resolve_blocker` for `ERASE_USERDATA_UNSUPPORTED` (HF-0006, non-retryable),
  `TRANSFER_BUDGET_EXCEEDED` (HF-0003), the Samsung driver precondition
  (HF-0005), missing Samsung Download-Mode presence, and `PROVIDER_UNAVAILABLE`
  (ADR-060); unknown failures return `None` and stay `UNKNOWN`.
- **Capability memory.** `cairn.samsung.capabilities` holds the exact
  model/firmware/operation HF-0006 blocker and an atomic per-state
  `CapabilityMemory` (`<state-dir>/samsung/capabilities.json`) that records real
  `ERASE_USERDATA_UNSUPPORTED` observations. `evaluate_profile` adds
  `capability_blocker`, `remedy`, and a blocking item and sets `real_ready` to
  false while leaving `simulation_ready` true. The real `_samsung_wipe` service
  path refuses known capability blockers before transport; the raw Heimdall tail
  is no longer included in the error.
- **Cairn Mind.** `cairn.agent.mind.CairnMind` maintains bounded working memory
  (goal, phase/mode/attempt/step/progress, verdict, confidence, observations,
  actions, blockers, hypotheses, reflections, exhausted tools, self-model, and
  next safe action). It publishes `mind_state` events, feeds self-observation
  into `AgentLoop` and `FlashFlow` prompts, and merges mind facts into learning
  rows. It is advisory only and cannot set a verdict, type an override or
  consent phrase, or enable real execution. The workbench shows a Cairn Mind
  card, hides `mind_state` from the main feed, and renders preflight and final
  cited resolution steps.
- **Neural network.** `MLP` supports per-sample weights and weighted epoch loss;
  `LearningEngine` uses a residual layer-normalised GELU stack with
  `DEFAULT_HIDDEN = (64, 64, 32)` (about 18.5k parameters vs about 10.0k) and
  priority weights 1.0 success / 2.0 failure / 4.0 blocker. Reports and model
  metadata expose `weighted_samples`, `max_sample_weight`, and the policy.
- **Verification.** `uv run ruff check .`, `uv run ruff format --check .`,
  `uv run mypy src`, and `uv run pytest -q` pass: 960 passed / 7 skipped. The
  frontend production build passes. No real device write ran in this slice; the
  pasted operator run was on v0.3.16. HF-0006 still blocks Download-Mode factory
  reset on this firmware; the device recovery factory reset is an operator
  action and FRP is never bypassed.

## 11x. Deep training with cited real incidents and critical scenarios (2026-12-30, ADR-068)

- **Provenance store.** `ExperienceStore` migrates nullable `source` and
  `source_key` columns (unique index on `source_key`), adds idempotent
  `add_if_new`, and keeps scrubbing facts/errors. Existing rows fall back to
  `real_flow`/`simulated_flow`; `summary` and `list_outcomes` report source
  counts. The database stays the local scrubbed store under
  `<state-dir>/agent/learning/experiences.sqlite3`.
- **Cited ingestion.** `cairn.agent.learning.ingest` creates real rows only from
  documented real hardware findings HF-0001..HF-0007 (10 rows), documented host
  incidents ADR-062/ADR-064 (3 rows), and whitelisted session/diagnosis fields
  of local real journals (`transport` `heimdall-real` or `fastboot-real`).
  Simulated journals are ignored; raw tool output, plan/token/binding hashes,
  and serials are never copied, and provenance keys hash journal filenames.
  `cairn.agent.learning.curriculum` defines 49 cited scenarios covering
  SR-001..SR-023 plus HF/ADR lessons; every scenario has explicit citations and
  is stored `simulated=True`, `source="curriculum"`, so it cannot satisfy the
  held-out real-sample promotion gate.
- **Deep training.** `cairn.agent.learning.training.run_deep_training` ingests
  and trains with source multipliers (real/incident/journal 3x, curriculum
  1.5x, simulated 1x) and class balancing (`DEEP_FAILURE_CLASS_RATIO = 1.5`),
  exposing source counts, held-out counts, class balance, and the warm-start
  flag in reports and metadata. `MLP` metadata now records
  `MODEL_FORMAT_VERSION` (3) instead of the stale `2`. Training defaults to a
  fresh class-balanced model because an un-balanced warm-started run on the
  failure-heavy curriculum collapsed to always-failure (loss 0.034 -> 0.069,
  probes 0.0); `--warm-start` remains opt-in. Promotion still uses
  `evaluate_promotion` unchanged: at least 30 real samples, held-out real
  scoring, and better than the majority baseline.
- **CLI and boundary.** `cairn evolve --deep-train [--state-dir DIR] [--epochs N]
  [--seed N] [--warm-start] [--json]` bounds epochs to 1..400 (default 48),
  honors `CAIRN_EVOLVE_KILL_SWITCH`, writes the candidate for advisory warm
  start, and never changes a verdict, approval, or write path. `FlashFlow` now
  records real-phase outcomes as `simulated=False`, `source="flash_flow_real"`
  without changing flow learning reports or gates.
- **Live run (2026-12-30).** Ran `cairn evolve --deep-train --epochs 48 --seed 7
  --json` against `~/.cairn/agent/learning` and the local journals: 63 new rows
  were ingested (10 hardware findings, 3 incidents, 1 real journal row from the
  HF-0006 `A065FXXS7BYJ1` `ERASE_USERDATA_UNSUPPORTED` failure, 49 curriculum
  rows) alongside 35 existing simulated rows, for 98 total rows (14 real, 84
  simulated). Training used 96 samples (newest 2 real failures held out); loss
  went 0.097638 -> 0.000283 over 48 epochs; stored-row accuracy 98/98
  (in-sample) and held-out real 2/2 at majority baseline 1.0; advisory probes
  gave 0.9992 for a clean fastboot flash and 0.0044 for the HF-0006 wipe
  failure; model weights sha256
  `ff7ca2dc05a0654c81b916466747bbca19490e2452759c25195a233f7dde2925`. The
  candidate was saved but not promoted (`last_promoted: false`,
  `last_reason: "not enough data"`) because 14 real rows are below the 30-row
  floor; in-sample accuracy is not a generalization claim. This was a local
  training run against existing journals, not a hardware test; no device write
  occurred.
- **Verification.** `uv run ruff check .`, `uv run ruff format --check .`,
  `uv run mypy src`, and `uv run pytest -q` pass: 971 passed / 7 skipped. The
  frontend production build passes. Safety-rule and approval-binding logic was
  not changed, so the mutation harness was not rerun (last 66/66 killed).

## 11y. Samsung Rescue Engine for the HF-0006 firmware limit (2026-12-30, ADR-069)

- **Plan matrix.** `cairn.samsung.rescue` evaluates a finite cited route catalogue
  with tri-state evidence: `recovery-wipe` (operator-confirmed stock recovery,
  HF-0006), `recovery-reflash` (extract only `recovery.img` from a verified AP
  package and flash it through the pinned one-partition-per-entry HF-0003
  cadence), `sparse-userdata` (tiny Android FILL-zero sparse image that avoids
  `0x64/0x07` and fits the transfer budget), `fastboot-unlocked` (existing
  fastboot path only when the bootloader is already legitimately unlocked),
  `odin-style-userdata` (UNKNOWN until KU-037 has a real lab finding), and
  `official-service` (always-legal stop path). Unknown facts stay UNKNOWN; FRP,
  loader-authentication, and signature bypass paths are absent.
- **Sparse payload.** `cairn.samsung.sparse` writes and strictly parses the
  documented Android sparse format. It uses FILL chunks with fill value zero
  (not DONT_CARE, which an implementation may skip) and 4 KiB blocks; a 16 GiB
  userdata overwrite is 16,412 bytes. The parser rejects bad magic/version,
  truncation, zero blocks, chunk overrun, wrong RAW/FILL/CRC payload sizes,
  trailing bytes, and sizes above the 64 GiB safety cap. The test suite checks a
  golden layout and an independent decoder oracle.
- **Plans and gates.** Recovery reflash builds a one-entry non-wipe plan for
  `recovery` only and records every excluded member through
  `build_flash_entries(..., only_partitions=("recovery",))`. Sparse userdata
  builds a one-entry `userdata` plan with `wipe=True`, exact consent sentence,
  verified AP plus CSC/HOME_CSC identity, explicit `--userdata-size` when the PIT
  reports userdata dynamic, and an HF-0003 budget check. `execute_samsung` now
  checks sparse expanded size against known PIT capacity instead of only the
  tiny file size. Both plans use the existing approval token, local policy,
  live PIT, safety engine, consent, journal, simulator-first transport, and
  V0/SIMULATED labels; no gate was weakened. `cairn samsung rescue` plans and
  can `--simulate` a built plan; real execution stays `cairn samsung execute
  --real` with token/key/consent.
- **Service and UI.** `POST /api/samsung` action `rescue` evaluates routes and
  stores a rescue plan artifact; the registered `samsung_rescue` tool wraps it.
  The Samsung workbench page adds a Rescue card to choose a strategy, state the
  recovery-menu fact and userdata size, evaluate routes, and load the plan into
  the existing approval/execute flow.
- **Boundaries.** No real device write or hardware test ran in this slice. Stock
  recovery reflash and sparse userdata hardware acceptance are hypotheses tracked
  as KU-040/KU-041; the Odin-style path stays UNKNOWN under KU-037. HF-0006
  remains confirmed; if the phone has no factory-reset option, Cairn builds cited
  legal plans and still requires the operator to pass every gate. FRP, loader
  authentication, and signature-check bypass remain forbidden.
- **Verification (at v0.3.19).** `uv run ruff check .`, `uv run ruff format --check .`,
  `uv run mypy src`, and `uv run pytest -q` passed: 987 passed / 7 skipped (16
  tests in `tests/test_samsung_rescue.py`). Frontend production build passed.
  Safety-rule and approval-binding logic were not changed, so the mutation
  harness was not rerun (last recorded 66/66 killed). The v0.3.20 suite count is
  recorded in section 11z.

## 11z. At-rest AI key protection, shared admin lockout, and live provider probes (2026-12-31, ADR-070)

- **At-rest key protection.** `cairn.ai.keyprotect` implements two stdlib-only
  protectors: Windows current-user DPAPI (`dpapi-user-v1`, `ctypes`,
  `CRYPTPROTECT_UI_FORBIDDEN`, fixed application entropy) and a passphrase
  envelope (`pbkdf2-hmac-sha256-ctr-v1`, PBKDF2-HMAC-SHA256 600,000 iterations,
  domain-separated HMAC-SHA256-CTR keystream, encrypt-then-MAC HMAC-SHA256 tag
  over scheme/work factor/salt/nonce/ciphertext). `CAIRN_AI_SETTINGS_PASSPHRASE`
  (12..1024 characters) selects the passphrase envelope on any host. Envelope
  parsing is strict and bounded; tamper, wrong passphrase, bad field sizes, and
  unsupported scheme/version fail closed.
- **Settings schema 2 and migration.** `AiSettingsStore` writes only
  `api_key_protected` under schema 2. Schema 1 plaintext remains readable and
  is flagged in `protection_status()`; saving a key refuses when no protector is
  available. `protection_status()` reports the stored scheme (`none`, a scheme,
  or `mixed`), `new_key_scheme`, and encrypted/legacy counts;
  `migrate_legacy()` encrypts legacy plaintext keys and re-encrypts keys stored
  under a different active protector. `cairn admin protect-keys` performs the
  migration and `cairn admin status --json` exposes the non-secret
  `provider_keys` summary; the AI Providers admin page displays stored-key
  protection state and a legacy-key warning. The real host state was migrated
  on 2026-12-31: `cairn admin protect-keys --json` reported `migrated: 1`,
  `keys_encrypted: 1`, `legacy_plaintext_keys: 0`, `scheme: dpapi-user-v1`, and
  `cairn admin status --json` confirmed 1/1 encrypted; no secret was printed,
  and the active model (`nvidia` / `moonshotai/kimi-k3.1-pro`) was unchanged.
- **Admin lockout.** Passcode and passkey sign-in share one exponential lockout
  (60 s base, 900 s cap): passkey begin/finish check `check_login_allowed()`,
  failed passkey attempts call `register_login_failure()`, and a successful
  passkey login calls `reset_login_failures()`; successful passcode login resets
  the same counter. Sessions and WebAuthn challenges remain in memory and end on
  restart.
- **Security boundary.** On Windows a same-user process can still ask DPAPI to
  decrypt; the passphrase envelope is hand-rolled ciphertext pending external
  review. KU-038 remains open for external security review of `keyprotect`,
  `store`, `admin.auth`, `admin.service`, and `admin.webauthn`; the review bundle
  now includes this scope. No claim of external review is made.
- **Live provider probes (2026-12-30/31).** Against the configured NVIDIA NIM
  endpoint with the stored key (resolved in memory, never printed), the saved
  active model `moonshotai/kimi-k3.1-pro` timed out on chat completions at
  60/120/240 s and on a 90 s streaming probe. The catalog model
  `qwen/qwen4-35b-a3b` answered a simple live probe in 31.5 s with
  `CAIRN_LIVE_OK`. A simulation-only `cairn flash-now --simulate
  tests/fixtures/fastboot/pixel8_getvar_all.json --json` run with a model-id
  override to `qwen/qwen4-35b-a3b` timed out after 180 s
  (`stopped_reason=provider_error`, `steps=0`); a later qwen retry with a 300 s
  per-request timeout was killed by the 360 s wrapper timeout without output,
  and a qwen tool-calling probe timed out at 90 s. With a temporary model-id
  override to `nvidia/nemotron-3.5-lightning-30b-a3b`, a simulation-only
  `cairn flash-now --simulate tests/fixtures/fastboot/pixel8_getvar_all.json
  --json` run finished in 3 steps (`stopped_reason=completed`, 7,404 input /
  1,064 output tokens) but asked the operator to connect a device instead of
  driving the simulated flow. A direct `AgentLoop` trace with the same provider,
  model, fixture context, and 6-step / 120 s limits called `devices`, `state`,
  `probe`, `wizard`, `knowledge_search`, and `plan` in 26.2 s before stopping at
  `step_budget_exhausted` (15,720 input / 2,040 output tokens); a tool-calling
  probe with that model returned `state` in 1.3 s. The stored credential was
  decrypted in memory via DPAPI and never printed. The saved active model
  `moonshotai/kimi-k3.1-pro` remains unresponsive and was not changed; no live
  run of the saved active model and no real write succeeded.
- **Live flash-flow smoke (2027-01-02, v0.3.22).** With the stored NVIDIA key
  resolved in memory and a model-id override to `qwen/qwen4-35b-a3b`, a
  simulation-only `flash_flow` with a synthetic Samsung profile called
  `samsung_wipe` through the real service, finished in 8 steps
  (`stopped_reason=completed`), returned `simulated_succeeded=true` with a
  single-use `simulation_id`, and had no provider errors. A real public-HTTPS
  software download (`README.md`, 40,263 bytes) matched its published SHA-256.
  The saved active model `moonshotai/kimi-k3.1-pro` still gave no chat
  completion response within 120 s. No real device write ran.
- **Verification.** `uv run ruff check .`, `uv run ruff format --check .`,
  `uv run mypy src`, `uv run mypy --platform linux src`, and `uv run pytest -q`
  pass: 996 passed / 7 skipped; frontend production build passes;
  `python tools/mutation_check.py` reports 66/66 mutants killed. No real device
  write or hardware test ran in this slice; KU-032, KU-038, KU-040, KU-041, and
  the 14-real-row promotion block remain open.

## 12. Working agreements

- One slice, one commit, one green CI run. Documentation travels with the code.
- Before writing code for a behavior, check `KNOWN_UNKNOWNS.md` for that exact
  behavior. If it is an unknown, the code must return `UNKNOWN`, not a guess.
- When a fixture is needed, generate it with the upstream tool, record the exact
  command and the SHA-256 in the fixture README, and add an oracle assertion
  against upstream output.
- Never widen a verification claim in output text without the corresponding
  evidence. The wording in `docs/SAFETY_RULES.md` is deliberately conservative.
- Keep the required commands green before pushing:
  `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src`,
  `uv run pytest -q`.
- Update this file in the same commit as the change it describes.
