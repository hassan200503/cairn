# Cairn Roadmap

**Status as of 2026-12-31.** Milestones are cumulative. A milestone is complete only
when its acceptance test is reproducible from a clean checkout.

| Milestone | Scope | Acceptance | Status |
| --- | --- | --- | --- |
| M0 | Repo, CI, core models, errors, subprocess wrapper, tool pinning, fastboot simulator with transcript replay, sparse oracle tests against libsparse | CI green with strict types; simulator answers `getvar all` from a recorded transcript; sparse parser matches libsparse on fixtures | **Partial** - runner, manifest, simulator, oracle harness, evidence graph, and journal primitives landed; libsparse oracle green in CI (run 45500165412). G0 still requires a real fastboot-class transcript, so M0 is not marked complete |
| M1 | Host Doctor, fastboot adapter, `fastboot-info.txt` and factory-zip parser, provenance skeleton | Soak test and driver checks work on Windows and Linux; Pixel-class package parses and dry-runs against the simulator; no real writes | **Partial** - read-only fastboot probe, Host Doctor MVP, `fastboot-info.txt` parser, factory/OTA zip inspection, and the provenance hash-index skeleton landed; real vendor fixtures and AVB verification pending |
| M2 | AVB chain-following verification and VBMeta digest, provenance checker, lock-state handling | Matches `avbtool` and `pixel_factory_image_verify.py` on a corpus of real images; chained VBMeta and per-location indexes covered | **Partial** - VBMeta parser, footer images, descriptors, AOSP digest, embedded-key RSA signature check, tri-state chain-of-trust verification with `cairn avb`, per-location rollback comparison with `cairn rollback`, an offline lock-state-contextual expected-key check, and a wizard SR-013 lock/key check fed by a probed lock state plus a caller/catalog-anchored key; a hardware-bound lock/key anchor and a real corpus remain pending |
| M3 | Planner with vendor-order baseline, commutation data, retrofit force case, fallback, dry run | Brute-force equivalence on commutable groups; golden plans for five devices; every deviation annotated | **Partial** - read-only planner v0 preserves vendor order, hashes plans, and gates executable on provenance; slot/retrofit modeling and five real golden plans pending |
| M4 | Safety engine, Rollback Oracle, approval binding with package hashes and device nonce | Mutation tests kill all rule mutants; TOCTOU test passes; FALSE never overridable | **Partial** - safety engine v0 evaluates SR-001/002/003/004/012/013, and `cairn plan` now binds its structural dry run to that report, refusing an executable result for FALSE or un-overridden UNKNOWN; Rollback Oracle v0 and `cairn rollback check` apply the AOSP rollback inequality with tri-state results and per-counter reasons; a vendor-specific device reader (`cairn rollback read`, `rollback check --device`) parses observed getvar forms and fails closed. Approval binding landed as `cairn approval keygen|issue|verify|inspect` over the plan hash, evidence-snapshot hash, archive hash, package entry hashes, a device binding, and tool identities, enforced as rule SR-018 (a consistency gate, not authorization). Catalog-bound preflight inputs, generic/OEM stored-index policy, and a TOCTOU test run remain pending. The mutation harness (`tools/mutation_check.py`) ran clean: 66/66 mutants killed — 42 across all 14 registered safety rules, 15 over the approval binding, token, and device fingerprint, 8 over the Samsung approval token, and 1 over the local real-execution policy; the first approval run exposed and closed a missing archive-hash pinning test |
| M5 | Journal, executor, reconcile, failure classifier, adaptive transfer | Crash at every journal point; stateful model checks of the executor invariants; resume reaches same final state | **Partial** - the hash-chained write-ahead journal, idempotency classes, reconcile-on-resume, and the crash-at-every-point harness landed simulator-gated (ADR-027, `cairn execute`); the real fastboot transport landed behind the full gate stack with a TRUE-verdict requirement (ADR-032, `cairn execute --real`); the Samsung Download-Mode path now has a measured transfer-budget planner and a cited Heimdall failure classifier (ADR-042, `cairn samsung budget|diagnose`), while fastboot-path adaptive transfer remains |
| M6 | Recovery Kit, Critical Partition Vault, Virtual A/B and dynamic partition state machines | Simulator and hardware runs through merge, cancel, and wipe flows; Vault restores only to the same device; recovery drill passes | **Partial** - the recovery threat model, SR-008 asset verification, the encrypted device-bound vault with restore-only-same-device enforcement (never overridable), and the `cairn recovery backup\|verify\|restore\|drill` CLI landed simulator-gated (ADR-028); the M6 drill passes in the simulator and refuses cross-device restore; the Virtual A/B merge-state gate (`cairn vab status`, rule SR-010) classifies `snapshot-update-status` tri-state and blocks mid-merge flashes; the dynamic-partition mode gate (`cairn vab dynpart`, rule SR-011) refuses a fastbootd job from the bootloader and blocks on unreadable mode facts; modeled operator-approved snapshot cancel/merge flows (`cairn vab cancel|merge`) run only in the simulator behind an exact typed acknowledgment, recovery readiness, and a matching merge-state precondition. External crypto/safety review (KU-032) and real hardware/fixture runs remain; the super metadata parser and its `lpmake` oracle landed (T21/T24); the wizard gained `vab` (SR-010/SR-011) and `recovery` (SR-008/SR-009) preflight stages, and the real transport exists behind the full gate stack at the owner's explicit risk (ADR-032) |
| M7 | CLI beta with three Verified devices and Shop Mode | Three real devices end to end; pilot with three repair shops; unrecoverable-state rate recorded | Not started |
| M8 | `adb sideload` and `update_engine` path with OTA metadata checks | Signed full OTA verified and applied through the native path; downgrade checks enforced | Not started |
| M9 | Samsung adapter with pluggable backend, Knox irreversibles, Maintenance Mode handling | Simulator suite plus two real models; detect/validate/dry-run only for new models until proven; SR-021 enforced | **Partial** - `cairn samsung detect\|pit\|inspect\|plan\|execute` landed with PIT parsing, `.tar.md5` MD5 verification, package-to-PIT planning, SR-021/SR-022/SR-023, a simulator, and a gated real Heimdall transport (ADR-033/034). Download Mode observations are limited to one Galaxy A06 (HF-0001–HF-0003); HF-0004 adds a second Samsung model (Galaxy A05) in ADB mode only (no fastboot interface); HF-0005 reproduces the A06 read-only PIT capture after the documented WinUSB driver swap. Two real Download Mode models, Knox/Maintenance Mode unknowns (KU-006–KU-008), and broader hardware coverage remain; the transfer-budget planner and Heimdall failure classifier (ADR-042) encode HF-0003 so oversized images (`super`, `userdata`) fail fast with their cited route instead of burning a Download-Mode entry; a gated Odin factory reset (`cairn samsung wipe`, ADR-044) covers the userdata route, with the HF-0003 wall cause still open (KU-037) |
| M10 | EDL and MediaTek adapters, Assisted tier | Programmer/DA mismatch always vetoed; no auth bypass; read-back used where permitted | Not started |
| M11 | Wizard, installer, signed catalog updates, explainer, link model | Link model beats the rule baseline offline; signed catalog rotation tested; installer consent-first | **Partial** - the read-only resumable wizard and session-bound approval handoff landed; the local workbench dashboard (`cairn ui`, ADR-031) and the Windows installer (`tools/installer/build.ps1`, PyInstaller onedir + Inno Setup, consent-first per-user install) landed; catalog signing (ADR-030) and key-rotation semantics are tested. Phase 1a extracted the application service layer and added a durable SQLite job queue with SSE events (ADR-035). Phase 1b replaced the single-file dashboard with a React 19 + Vite 8 + TypeScript 7 workbench shell, committed static assets, path-contained asset serving, and a tightened `script-src 'self'` CSP (ADR-036); the follow-up added a one-click synthetic demo preflight (`POST /api/demo`) and committed Playwright-core browser E2E in CI. v0.3.1 refreshes the README/screenshots and rebuilds the installer. v0.3.2 lands Workbench 2.0 (artifact uploads, approvals, devices, Samsung flow, policy-aware execute, About, live policy badge), job progress/cancel, the artifact workspace (ADR-038), the Samsung approval token (ADR-039, KU-036 closed), and the default-off real-execution policy (ADR-040). The advisory AI explainer slice adds `cairn.advisor`, `POST /api/advisor`, and the Workbench Advisor page with strict validation and deterministic fallback (ADR-041, SR-020). The knowledge-base slice adds offline source-cited explanations for every rule/finding/level (`cairn explain`, `POST /api/explain`, About card; ADR-043). The NVIDIA NIM provider and the locked AI Providers admin page (passcode + PC passkey, source-cited free-tier model lists, active model selection; ADR-052, KU-038) landed in v0.3.5 (2026-12-27). v0.3.6 (2026-12-27) adds gated real-phase model tool calls, provider connection checks and URL-key validation (ADR-053), and read-only grounded Advisor mode with a fixed evidence allowlist (ADR-054). The link model, installer code signing (KU-034), and signed catalog *distribution* infrastructure remain unstarted |
| M12 | Unisoc analysis-only support | Read-only analysis; no flashing claims | Not started |

---

## Milestone detail

### M0 - Foundations

Build the things that make every later mistake visible: the sparse oracle, the
evidence graph, the journal primitives, and a simulator that replays real
transcripts. No device writes.

Exit gate: G0.

### M1 - Know the host and the package

Host Doctor and the package parsers. The deliverable is a trustworthy dry run, not
a flash. A bad cable should already be catchable here.

### M2 - Know the package is what it claims

AVB chain following, VBMeta digest, provenance, lock state. This is the gate that
prevents "valid-looking but wrong" packages from reaching the planner.

Exit gate: G1.

### M3 - Prove the plan

Vendor baseline, commutation, fallback, and a dry run a technician can read. The
planner does not invent order to save a reboot.

### M4 - Refuse before write

Safety engine, Rollback Oracle, approval binding. This is the milestone where a
wrong package must be stopped with a named rule and evidence.

Exit gate: G2.

### M5 - Survive interruption

Journal, executor, reconcile, crash harness, stateful invariants. If this milestone
is weak, nothing else matters.

### M6 - Recovery and state machines

Vault, Recovery Kit, Virtual A/B, dynamic partitions, recovery drill. This is the
last gate before real-device writes.

Exit gate: G3.

### M7 - Prove it on hardware

Three Verified devices, Shop Mode, three-shop pilot, measured reliability. The first
release that may touch a real device, and only after G3.

Exit gate: G4.

### M8 - Native OTA path

`adb sideload` and `update_engine`, OTA metadata and signature checks. Cheap, safe,
and broad; it should have been earlier if the team has bandwidth.

### M9 - Samsung, carefully

Pluggable backend, Knox warnings, Maintenance Mode, SR-021. Start with detect,
validate, and dry-run. Two real models before any write claim.

### M10 - Assisted low-level modes

EDL and MediaTek with user-supplied programmer/DA. Verification-first, mismatch
always vetoed, no authentication bypass.

Exit gate: G5.

### M11 - Usability and catalog

The read-only `cairn wizard` now persists strict, canonical, bounded sessions and
chains doctor, package inspection/provenance, probe, AVB, rollback, planning, and
optional approval verification. Resume only reuses fresh successful observations
whose input fingerprints still match; session-based approval reloads the package,
hash index, entries, and plan before binding or checking a token. Simulations remain
non-device evidence, no stage writes a device, and unavailable safety evidence still
blocks. The local workbench was rebuilt as a responsive React shell with dedicated
check pages and a live job timeline (ADR-036). The one-click synthetic demo
preflight and committed browser E2E landed as a follow-up. The v0.3.1 release
refreshes the README and real screenshots and rebuilds the Windows installer
(`CairnSetup-0.3.1.exe`, smoke-checked with the new static assets on 2026-12-22).
v0.3.3 (2026-12-25) adds the Samsung factory reset, transfer budget, and
source-cited check knowledge base. v0.3.4 (2026-12-26) adds the AI agent
layer, the AI Flash simulation-first workbench flow with live timeline, and
warm-started neural learning (ADR-045..051). v0.3.5 (2026-12-27) adds the
NVIDIA NIM provider and the locked AI Providers admin page with passcode + PC
passkey auth, model-list fetch, free-tier flags, and active model selection
(ADR-052, KU-038). v0.3.6 (2026-12-27) adds gated real-phase model tool calls,
provider connection checks and URL-key validation (ADR-053), and read-only
grounded Advisor mode (ADR-054). v0.3.7 (2026-12-28) adds the Samsung Download
Mode auto-flash profile, cached read-only detection, single-use simulation
grants, and the typed confirmation dialog with wipe consent (ADR-055). v0.3.8
(2026-12-28) adds model-called Windows driver repair behind a UAC prompt and
fixes the confirmation dialog to stay in the viewport (ADR-056). v0.3.9
(2026-12-28) fixes the Linux `mypy` guard in the driver module so the release
source passes CI. v0.3.10 (2026-12-29) makes the Samsung real-write approval
dialog one-click and starts the installed workbench shortcut with real execution
enabled (ADR-057). v0.3.11 (2026-12-29) starts the approved Samsung real phase
deterministically after the click with a fast SetupAPI driver probe, bounded
retry/UAC repair, live stage percentages, and blocker/fix learning memory
(ADR-058). v0.3.12 (2026-12-29) fixes the UAC repair argument quoting, matches only the composite Download-Mode node in the fast probe, and adds live percentage progress inside the DEVICE DETECTED circle (ADR-059). v0.3.13 (2026-12-29) turns model provider timeouts into attempt failures, gives each model call one request, and adds a deterministic simulation fallback through the same registered simulation-only tool and gates (ADR-060). v0.3.14 (2026-12-29) fixes a recursive nested progress reporter that made the deterministic Samsung wipe fallback fail with `RecursionError`, in both simulation and real-direct progress mapping (ADR-061). v0.3.15 (2026-12-29) fixes the Samsung Windows driver helper's exact composite WinUSB INF matching and UAC result delivery (ADR-062) and upgrades the pure-Python neural network to a residual layer-normalised GELU model with cosine annealing and self-built advisory feature predicates (ADR-063). v0.3.16 (2026-12-29) signs the generated WinUSB INF package with a version 2.0 catalog and a trusted machine code-signing certificate, because enforced Code Integrity rejects the unsigned INF with `0xE000022F` (ADR-064). v0.3.17 (2026-12-30) adds cited blocker playbooks and persistent Samsung capability memory (HF-0006/HF-0007, ADR-065), the advisory self-observing Cairn Mind layer (ADR-066), and a larger priority-weighted neural network (ADR-067). v0.3.18 (2026-12-30) adds provenance-separated cited real/incident/journal ingestion, a 49-scenario cited critical curriculum, and class-balanced deep training through `cairn evolve --deep-train`, with a live candidate saved but not promoted because only 14 real rows exist against the unchanged 30-row gate (ADR-068). v0.3.19 (2026-12-30) adds the cited Samsung Rescue Engine that searches legal HF-0006 routes with tri-state evidence, builds a stock-recovery reflash plan or a FILL-zero sparse userdata plan through the existing gates, and exposes it through CLI, service, agent tool, and workbench (ADR-069). v0.3.20 (2026-12-31) adds at-rest protection for stored AI provider keys (Windows current-user DPAPI or a passphrase-derived PBKDF2-HMAC-SHA256/HMAC-SHA256-CTR envelope), schema-2 settings migration with legacy-plaintext flagging and fail-closed saves, key-protection status in admin CLI/API/UI, and shared passcode/passkey exponential sign-in lockout (ADR-070; external review remains open in KU-038). Release v0.3.21 (2026-12-31, ADR-071/072/073) combines trustworthy learning evaluation, screen capture/device control, and Phase 2-4 learning controls (sealed holdout, access log, label rules, prediction log, calibration/abstention, rollout). The learning candidate remains unpromoted with 0 sealed rows; docs include `PROMOTION_POLICY.md`, `EXPERIMENT_LOG.md`, `DATASET_DATASHEET.md`, `MODEL_CARD.md`, `SCREEN_CAPTURE.md`, and `DEVICE_CONTROL.md`. Release v0.3.22 (2027-01-02, ADR-074) adds automatic software search/download with Flash-screen progress and a simplified sidebar/Flash surface. Screen-capture and device-control slice (2026-12-31, ADR-072) adds read-only `cairn screenshot` with adb, external-inbox, UVC/HDMI camera, and HTTP camera backends plus the `capture_screenshot` agent tool; adds operator-gated `cairn control` and `device_control` for reboot/recovery/bootloader/Download mode/power-off with exact confirmation and honest USB-limit blockers; docs `SCREEN_CAPTURE.md` and `DEVICE_CONTROL.md`. Phase 1 learning slice (2026-12-31, ADR-071) adds pre-decision feature policy v2, grouped time-ordered split, fresh-by-default gate candidates, Wilson/exact paired gate criteria, `cairn evolve --evaluate` with reproducibility provenance and gate simulation, and `docs/PROMOTION_POLICY.md`/`docs/EXPERIMENT_LOG.md`; all 14 real rows are development data and Phase 2 data engine is next. v0.3.2 (2026-12-23) adds
Workbench 2.0 with browser uploads and artifact
references, fastboot and Samsung approval pages, device discovery, the Samsung
Download-Mode flow, job progress/cancel, an About page, a default-off real
execution policy with typed confirmation, and a tag-triggered release workflow
that signs only when signing secrets exist. Code signing, signed catalog updates,
the full per-check explainer, and the link model remain pending. The link model
must beat the rule baseline offline or it does not ship.

### M12 - Unisoc analysis

Read-only analysis. No flash claims. Experimental tier.

---

## Release naming

- `0.1.x` - M0-M2, internal.
- `0.2.x` - M3-M5, dry-run and simulator.
- `0.3.x` - M6, recovery drill candidate.
- `0.4.x` - M7, first hardware-supported beta.
- `0.5.x` - M8-M9.
- `0.6.x` - M10.
- `1.0` - M11, only when the published reliability numbers hold.
