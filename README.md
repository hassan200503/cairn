# Cairn

**Fail-safe Android flashing: plan, prove, journal, recover.**

[![CI](https://github.com/hassan200503/cairn/actions/workflows/ci.yml/badge.svg)](https://github.com/hassan200503/cairn/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hassan200503/cairn?sort=semver)](https://github.com/hassan200503/cairn/releases/latest)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13%20%7C%203.14-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Status](https://img.shields.io/badge/status-alpha-orange)

Cairn is a local-first Android flashing workbench for repair technicians, ROM
developers, and device labs. It refuses unsafe jobs before the first write, labels
the verification level of every write (V0–V3), journals every step for resumable
recovery, and checks the path back to a known state before taking risk.

Cairn is not a wrapper around a single flashing script. It is an auditable workflow
built around **named evidence**, **fail-closed safety rules**, a **crash-safe
executor**, and a **device-bound recovery vault** — available through a CLI, a
loopback-only React workbench, and a per-user Windows installer.

> Cairn (n.): a stack of stones that marks a proven path across uncertain ground.
> Every flash leaves a cairn behind: evidence of where you have been and how to get
> back.

<p align="center">
  <img src="docs/screenshots/ui-overview.png" alt="Cairn Workbench overview with one-click demo preflight" width="900">
</p>
<p align="center"><em>The Cairn Workbench v0.3.22 with the one-click synthetic demo preflight (simulator-only by default).</em></p>

**Current release: v0.3.22 (alpha), with automatic software search/download and a simplified AI Flash surface (ADR-074; live NVIDIA simulation smoke passed), plus v0.3.21's trustworthy learning evaluation, screen capture/device control, and Phase 2-4 learning controls (ADR-071..073), plus v0.3.20's at-rest encryption for stored AI provider keys (Windows DPAPI or a passphrase-derived PBKDF2-HMAC-SHA256 envelope), schema-2 migration with legacy-plaintext flagging, shared admin passcode/passkey sign-in lockout, and key-protection status in the admin page (ADR-070; external review still open in KU-038), plus v0.3.19's cited Samsung Rescue Engine (finite tri-state route planner, stock-recovery reflash plan, FILL-zero sparse userdata plan, CLI/service/UI integration, ADR-069), plus v0.3.18's provenance-separated cited real/incident/journal ingestion, a 49-scenario cited critical curriculum, and class-balanced deep training (`cairn evolve --deep-train`) that saves an advisory candidate while keeping the unchanged held-out real promotion gate (the live run is unpromoted because only 14 real rows exist), plus v0.3.17's cited blocker playbooks and persistent Samsung capability memory for the HF-0006 firmware limit, the advisory self-observing Cairn Mind layer, a larger priority-weighted neural network, and the fixed Samsung Windows driver helper (exact composite WinUSB INF matching, signed catalog for the generated inbox WinUSB INF package, reliable UAC result delivery) and the upgraded residual layer-normalised GELU neural network with self-built advisory features, deterministic simulation fallback on model provider failure, the fixed UAC driver repair and composite-node probe, percentage ring and live rows inside the DEVICE DETECTED circle, the instant deterministic gated real
start after approval, fast SetupAPI driver probe with one retry and UAC repair,
live stage progress (Detected → Simulation flash → Real flash), the one-click
Samsung real-write approval dialog, model-called Windows driver repair behind a
UAC prompt, the
fixed portaled real-write confirmation dialog,
Samsung Download Mode auto-flash profile detection, single-use simulation grants,
the NVIDIA NIM provider and locked AI
Providers admin page, AI Flash simulation-first flow with real-phase tool calls,
read-only grounded Advisor mode, live agent timeline,
persistent neural learning, provider reasoning, browser e2e, and the
Samsung/KU-037 slices.** The preflight → plan → safety gate → approve → journaled
execute pipeline is implemented and tested, as are the recovery kit, the
resumable wizard, the service/job layer, the desktop React workbench with
uploads, approvals, devices, live jobs, the optional advisory AI explainer
(ADR-041), the locked passcode/passkey admin page for provider keys and active
models (ADR-052), a gated real fastboot transport, and a gated Samsung Download
Mode path with its own bound approval token (ADR-039). The AI Flash flow always
runs the simulation end to end first, learns from every attempt, and switches to
the real phase only after success and all deterministic gates (ADR-050,
ADR-051). Stored provider keys are encrypted at rest with Windows DPAPI or a
passphrase-derived PBKDF2-HMAC-SHA256 envelope (legacy plaintext files are
flagged and migratable via `cairn admin protect-keys`), and admin passcode and
passkey sign-in share one exponential lockout (ADR-070); the admin WebAuthn and
key-protection code still await external security review (KU-038).
**Cairn is not yet supported for general real-device flashing.** See
[Deployment readiness](#deployment-readiness) for the exact remaining gates.

---

## Contents

- [Why Cairn](#why-cairn)
- [Deployment readiness](#deployment-readiness)
- [Screenshots](#screenshots)
- [Install](#install)
- [Quickstart](#quickstart)
- [Verification levels](#verification-levels)
- [The safety model](#the-safety-model)
- [What is implemented](#what-is-implemented)
- [Architecture](#architecture)
- [Development](#development)
- [Scope and non-goals](#scope-and-non-goals)
- [Documentation](#documentation)
- [License](#license)

## Why Cairn

Phones are physical devices on cables. A failed flash has three failure domains —
the package, the host link, and the device's own state — and most flashing tools
reason about only the first. Cairn measures and reports all three and refuses to
guess:

- **Refuse before write.** Unsafe jobs stop with named safety rules, citations, and
  an evidence snapshot — before any write verb runs.
- **Say how strong the proof is.** Every write is reported as V0, V1, V2, or V3.
  The word "verified" never appears without a level.
- **Survive interruption.** A hash-chained, fsync-per-record write-ahead journal
  makes resume deterministic and never re-runs an interrupted reboot blindly.
- **Check recovery first.** Critical partitions are backed up into an encrypted,
  device-bound vault, and recovery readiness is a gate before wipe or relock.
- **Explain without authority.** An optional AI advisor explains results and job
  failures in plain language. Grounded mode can call only read-only evidence
  tools and never has write tools or write-path influence. It validates model
  replies against the supplied facts and tool results, and falls back to
  deterministic safety guidance when no model is configured (ADR-041, ADR-054,
  SR-020).

Cairn does not promise that nothing can go wrong. It promises to **fail safe, not
fail never**, and to never hide which of the two happened.

## Deployment readiness

Cairn has a complete, tested simulator workflow and explicit, gated paths for real
hardware. Full deployment as a supported real-device flashing product is
intentionally gated on the items below.

| Area | State in v0.3.20 | What remains before full deployment |
| --- | --- | --- |
| Local desktop workbench and demo | Ready for evaluation on PC/laptop; simulator-only by default, with uploads, approvals, devices, Samsung flow, job progress/cancel, AI Flash simulation-first flow with live model timeline and persistent neural learning, advisory AI explainer, locked AI Providers admin page (passcode + PC passkey) with encrypted stored keys and key-protection status, and an opt-in real path gated by local policy (ADR-037..070) | Supported real flashing still waits on the safety gates; no mobile app is planned |
| AI Flash, providers, and learning | Simulation-first, self-healing flow with a mode banner, retry evidence, provenance-separated cited real/incident/journal/curriculum ingestion, deep training (`cairn evolve --deep-train`) with source weighting and class balancing, residual layer-normalised GELU network, cosine annealing, self-built advisory features, priority sample weights for blocker failures, the advisory self-observing Cairn Mind, checksums, and the unchanged held-out real promotion gate (ADR-048..051, ADR-063, ADR-066..068; live candidate saved but unpromoted with 14 real rows); provider keys are encrypted at rest (DPAPI or passphrase envelope, ADR-070) and the active model is configured in the locked AI Providers admin page (ADR-052) | External admin auth and key-protection review (KU-038), 16+ more real rows before promotion, a successful live run with the saved active model (the saved kimi-k3.1-pro timed out; a live NVIDIA qwen model passed the simulation smoke), real hardware run, and self-improvement PR/release automation remain open |
| CLI diagnostics, planning, AVB, rollback, VAB, recovery | Implemented and tested; read-only on real devices | Real vendor package corpus and golden plans; nested factory-zip support (KU-026); slot/retrofit modeling (KU-028) |
| Safety catalog | Strict schema, bounds, HMAC signing, and rotation tests implemented | Populate with real packages and scrubbed device probes; bind remaining safety inputs (KU-031) |
| Real fastboot writes | Implemented behind the full gate stack (`cairn execute --real`, ADR-032) | KU-032 external crypto and safety reviews; real M6 recovery drill; hardware-bound key anchor (KU-029); generic/OEM rollback policy (KU-030) |
| Samsung Download Mode | Detect, PIT, package inspection, plan, simulator, gated real execute, and the cited Rescue Engine for HF-0006 (recovery reflash, sparse FILL-zero userdata; `cairn samsung`, ADR-033/034/069) | Two real models plus simulator acceptance; resolve Knox and Maintenance Mode unknowns (KU-006–KU-008); real hardware proof for recovery reflash and sparse userdata (KU-040/KU-041); G0 fastboot-class hardware evidence |
| Hardware proof | One Samsung Galaxy A06 Download Mode observation (HF-0001–HF-0003, HF-0005, HF-0006) and one Galaxy A05 ADB-mode observation (HF-0004) | G0 real fastboot transcript; M7 three Verified devices and pilot reliability numbers |
| Windows installer | Built, per-user, Start Menu + PATH integration | Authenticode code signing, Windows version resource, reproducible builds (KU-034) |
| Catalog distribution | Detached HMAC signatures and key-rotation behavior tested (ADR-030) | Signed catalog update/rotation distribution and asymmetric-signing decision (KU-018) |

In short, the critical path to supported real-device deployment is: **external
review of the recovery vault and M6 drill (KU-032) → real hardware M6 evidence →
a populated, signed device catalog → M7 hardware pilot** — followed by installer
signing and catalog distribution hardening for public release packaging.

The boundary between simulation and hardware is explicit in every interface:

- **Workbench (`cairn ui`)**: executes only the transcript simulator by default.
  Simulated writes are labelled `SIMULATED` and are never device evidence
  (ADR-027). Real execution opens only when the local operator starts the server
  with `--enable-real-execution` or sets `CAIRN_ENABLE_REAL_EXECUTION=1`, and then
  only after the exact confirmation phrase, a READY/CLEARED session or Samsung
  token, a TRUE safety verdict, and the executor gates (ADR-040).
- **CLI**: read-only commands are safe on real devices. The real write paths are
  `cairn execute --real` (ADR-032) and `cairn samsung execute --real`
  (ADR-033/034), each behind its complete safety-gate stack. They are not a
  supported production configuration until KU-032 and the M6/M7 gates are complete;
  read [docs/FLASH_RUNBOOK.md](docs/FLASH_RUNBOOK.md) before invoking them.

## Screenshots

All workbench screenshots below are real headless-browser captures of the current
desktop build serving the loopback dashboard at a 1440×1000 viewport. Cairn is
operated from a PC/laptop; there is no mobile layout or mobile app. The demo
preflight, probe replay, recovery drill, AI Flash flow, and execution shown here
use the transcript simulator or a synthetic event stream (ADR-027, ADR-050); the
UI never touches a real device.

| Jobs — durable SQLite queue and live SSE timeline | Preflight Wizard — resumable read-only stages |
| --- | --- |
| <img src="docs/screenshots/ui-jobs.png" alt="Cairn Workbench jobs page with durable queue and SSE stream" width="420"> | <img src="docs/screenshots/ui-wizard.png" alt="Cairn Workbench preflight wizard with safety verdict" width="420"> |
| Queue simulated work and watch per-job events stream over SSE. | Missing evidence stays an explicit `UNKNOWN` block with named rules and reasons. |

| Device Probe — read-only getvar evidence | Recovery Kit — vault backup and M6 drill |
| --- | --- |
| <img src="docs/screenshots/ui-probe.png" alt="Cairn Workbench device probe facts with tri-state evidence pills" width="420"> | <img src="docs/screenshots/ui-recovery.png" alt="Cairn Workbench M6 recovery drill result" width="420"> |
| Probe facts are rendered as tri-state evidence from a live device or a scrubbed transcript. | The drill proves same-device restore and unconditional cross-device refusal in the simulator. |

| Execute (Sim) — gated approved-plan inputs | Artifacts — bounded uploads with SHA-256 IDs |
| --- | --- |
| <img src="docs/screenshots/ui-execute.png" alt="Cairn Workbench simulator execute inputs with policy boundary" width="420"> | <img src="docs/screenshots/ui-artifacts.png" alt="Cairn Workbench artifacts workspace with upload form and stored artifacts" width="420"> |
| The Execute page binds a wizard session, approval token, key, and simulator transcript; the real gate stays behind local policy and the exact confirmation phrase. | Upload packages, indexes, transcripts, keys, and Samsung files into the content-addressed workspace. |

| Samsung Flash — PIT, package, plan, approval, execute | Devices — opaque IDs, no raw serials |
| --- | --- |
| <img src="docs/screenshots/ui-samsung.png" alt="Cairn Workbench Samsung Flash workflow with policy badge" width="420"> | <img src="docs/screenshots/ui-devices.png" alt="Cairn Workbench devices page with simulated Samsung detection" width="420"> |
| The Samsung flow binds a plan, issues a KU-036 approval token, and runs in the simulator unless local policy is enabled. | Fastboot listing and Samsung detection are read-only; only opaque IDs and serial hashes leave the service. |

| About — build, policy, AI flow, verification levels | Advisor — optional AI explanation with read-only grounded mode |
| --- | --- |
| <img src="docs/screenshots/ui-about.png" alt="Cairn Workbench About page with AI flash flow, policy, and verification levels" width="420"> | <img src="docs/screenshots/ui-advisor.png" alt="Cairn Workbench Advisor page with job selector, question box, and boundary card" width="420"> |
| The About page states the AI flash flow, verification levels, check explainer, and safety boundary; the Build card above states the desktop-only boundary. | The advisor has no write tools and never influences the write path; grounded mode can call only read-only evidence tools. Without a configured model it returns deterministic safety guidance; `CAIRN_LLM_BASE_URL` and `CAIRN_LLM_MODEL` enable the optional model. |

| AI Flash — detected device with glowing action | AI Flash — running simulation flash |
| --- | --- |
| <img src="docs/screenshots/ui-flash.png" alt="Cairn Workbench AI Flash page with a glowing green detected-device action" width="420"> | <img src="docs/screenshots/ui-flash-simulation.png" alt="Cairn Workbench AI Flash page showing the Running simulation flash banner" width="420"> |
| The AI Flash page polls the read-only device list and glows green only when exactly one device is detected. | The simulation phase always runs first; the banner shows **Running simulation flash** with attempt count and retry/learning telemetry. |

| AI Flash — running real flash after success |
| --- |
| <img src="docs/screenshots/ui-flash-real.png" alt="Cairn Workbench AI Flash page showing the Running real flash banner" width="420"> |
| After simulation succeeds and the gates are requested and met, the banner switches to **Running real flash**. The neural network card shows weights checksum, parameters, loss, and held-out score. |

The CLI renders the same safety model and evidence. `cairn wizard` runs the
read-only preflight stages; `cairn plan` prints a vendor-order dry run plus a separate
safety report in which every unevaluated rule is an explicit block:

<p align="center">
  <img src="docs/screenshots/wizard-preflight.svg" alt="cairn wizard preflight output" width="760">
</p>
<p align="center">
  <img src="docs/screenshots/plan-safety.svg" alt="cairn plan safety report" width="760">
</p>

## Install

**Windows installer (recommended for the workbench):** download
`CairnSetup-<version>.exe` from the
[latest release](https://github.com/hassan200503/cairn/releases/latest) and verify
it against `SHA256SUMS.txt`. The installer is per-user (no admin required), adds
Cairn to the user PATH, and creates a **Cairn Workbench** Start Menu shortcut that
opens the local dashboard at `http://127.0.0.1:8722`.

> The installer is unsigned (KU-034), so SmartScreen will show an "unknown
> publisher" warning on first run. Rebuild it yourself with
> `tools/installer/build.ps1` if you need to verify the artifact from source
> (requires PyInstaller and Inno Setup 6).

**Wheel from the release** (Python 3.12–3.14):

```console
# Install the downloaded wheel as an isolated tool:
uv tool install ./cairn_flash-<version>-py3-none-any.whl

# or install into the active environment:
python -m pip install cairn_flash-<version>-py3-none-any.whl
```

**From source** — requires Python 3.12+ and [uv](https://docs.astral.sh/uv/):

**Windows (PowerShell):**

```powershell
git clone https://github.com/hassan200503/cairn.git
cd cairn
./install.ps1
```

**Linux/macOS:**

```console
git clone https://github.com/hassan200503/cairn.git
cd cairn
./install.sh
```

Both scripts install the CLI as an isolated `uv tool` and run `cairn version` to
confirm. Upgrade with `git pull` and re-run the script (`--force` is included).

**Development checkout:**

```console
uv sync                    # development environment with test tooling
uv run cairn version
```

Release artifacts (Windows installer, wheel, source distribution, and checksums) are
published under [Releases](https://github.com/hassan200503/cairn/releases).

## Quickstart

Start the local workbench:

```console
cairn ui
# open http://127.0.0.1:8722
```

The server binds to loopback only. Click **Run demo preflight** on the overview to
generate a clearly labelled synthetic package, hash index, and probe transcript and
run the read-only wizard through the same service layer as the CLI. The workbench
has no real-device write path unless the local operator explicitly enables it
(ADR-040).

### Optional AI advisor

The **Advisor** page explains a job or answers a question. It is advisory only:
plain mode has no tools; grounded mode can call only a fixed allowlist of
read-only evidence tools and has no write tools, approval authority, or
write-path influence (ADR-041, ADR-054). It works without a model by returning
deterministic safety guidance. To enable a model, set an OpenAI-compatible
endpoint and model:

```console
export CAIRN_LLM_BASE_URL=https://api.example.com/v1   # https, or http for loopback
export CAIRN_LLM_MODEL=your-model-name
export CAIRN_LLM_API_KEY=...                            # only if the endpoint needs it
cairn ui
```

The service scrubs host paths and credential-like keys, bounds the facts, sends
only the bounded question/facts JSON, and validates the reply against an exact
JSON schema. Replies with unknown citations or unlevelled "verified" wording are
discarded for deterministic guidance. The default install has no cloud dependency.

### AI agent and live flash

The **AI Flash** page and `cairn flash-now` use a tool-using agent that can only
call registered Cairn service operations (ADR-045). The model never sets a
verdict and never types consent. Configure one provider:

```console
export CAIRN_AGENT_PROVIDER=nvidia          # nvidia, openai, deepseek, or claude
export CAIRN_AGENT_MODEL=your-model-name
export CAIRN_AGENT_API_KEY=...             # keep out of commits
export CAIRN_AGENT_BASE_URL=https://api.example.com/v1   # optional; https, or http for loopback
# NVIDIA NIM free tier: set NVIDIA_API_KEY (or use the locked admin page below)
cairn admin passcode --reset                # one-time admin passcode (shown once)
# In cairn ui: System -> AI Providers -> unlock -> paste key, Fetch models, choose active model
cairn ui
```

Plug in one Fastboot device. When Cairn detects it, the green **Device detected
— start AI flash** action glows. Starting it queues `flash_flow`, which always
runs the simulation end to end first (ADR-050). The mode banner clearly shows
**Running simulation flash**. A failed simulation is fed back to the model as
evidence; it reasons, fixes, and retries within the bounded attempt budget. Each
attempt updates the neural network weights (ADR-051), and the page shows the
held-out score, training runs, parameters, and weights checksum. After a
successful simulation the banner switches to **Running real flash** only when
the real-write gate is requested and satisfied. In that phase the model calls
the gated write tool with empty arguments; the flow ignores model-supplied write
arguments and uses only the operator's values (ADR-053). Real writes still stop
for local policy, the exact operator confirmation, a TRUE verdict, a
READY/CLEARED session, and an approval token. Use **Test connection** on the AI
Providers card to check the key and model before a run; URL-shaped keys are
rejected and legacy ones are flagged. For a demo without hardware, enter a
scrubbed transcript path in the demo field; the page labels it `SIMULATED`.

A read-only CLI tour:

```console
# Host readiness: WSL/VM detection, USB controllers, tool versions, link soak.
cairn doctor [--serial <serial>] [--soak 5]

# Read-only fastboot probe; never writes.
cairn probe [--serial <serial>] [--fastboot <path>]

# Record the full read-only probe checklist into a scrubbed transcript and a
# hardware-finding draft (raw serials are scrubbed or the command fails).
cairn probe --capture ./capture-out

# Package facts without extracting: entries, hashes, archive/OTA metadata.
cairn inspect factory.zip --hash
cairn provenance factory.zip --index index.json

# Vendor-order structural dry run plus a separate fail-closed safety report.
cairn plan factory.zip --index index.json

# AVB trust: headers, digests, signatures, chains, and catalog-anchored keys.
cairn avb info vbmeta.img
cairn avb verify vbmeta.img --key key.avbpubkey --chain boot=boot.img
cairn avb key-check vbmeta.img --catalog catalog.json --product shiba --lock-state locked

# Rollback safety, Virtual A/B merge state, and dynamic-partition mode.
cairn rollback read --serial <serial>
cairn vab status --serial <serial>
cairn vab dynpart --mode fastbootd --serial <serial>

# Resumable read-only preflight persisted to a strict session file.
cairn wizard factory.zip --index index.json --state session.json --serial <serial> \
    --vbmeta vbmeta.img --catalog catalog.json

# Execute an approved plan in the transcript simulator (every write labelled SIMULATED).
cairn approval issue --session session.json --key approval.key ...
cairn execute --state session.json --simulate writes.json --token token.json --key approval.key ...

# Recovery kit: encrypted device-bound backup, verification, and the M6 drill.
cairn recovery backup --partition persist --asset persist.img --out vault.json \
    --product shiba --serial-sha256 <hex> --device-fingerprint <hex> --passphrase-file pf.txt
cairn recovery verify vault.json --passphrase-file pf.txt
cairn recovery drill --partition persist --asset persist.img --expected-sha256 <hex> \
    --vault vault.json --last-resort "EDL 9008 + signed factory image" \
    --simulate writes.json --product shiba \
    --serial-sha256 <hex> --device-fingerprint <hex> \
    --other-serial-sha256 <hex> --other-fingerprint <hex> --passphrase-file pf.txt

# Samsung Download Mode path (detect/PIT/package are read-only; execute is gated).
cairn samsung detect
cairn samsung pit > a06_pit.txt
cairn samsung inspect --bl BL_A065F.tar.md5 --ap AP_A065F.tar.md5
cairn samsung plan --bl BL_A065F.tar.md5 --ap AP_A065F.tar.md5 \
    --pit a06_pit.txt --images-dir images --out plan.json
cairn samsung budget --plan plan.json --already-flashed vbmeta,vbmeta_system
cairn samsung execute --plan plan.json --simulate --journal journal.jsonl
cairn samsung wipe --plan plan.json --simulate --journal journal.jsonl \
    --consent "I ACCEPT THE FULL WIPE OF DEVICE A065F WITH CSC A065FOJM7BYJ1"
cairn samsung rescue --ap AP_A065F.tar.md5 --csc CSC_A065F.tar.md5 \
    --pit a06_pit.txt --images-dir rescue-images --strategy recovery-reflash \
    --out rescue-plan.json
cairn samsung diagnose --log heimdall_flash.log --partition super

# Offline, source-cited plain-language explanations for rules, findings, levels.
cairn explain SR-004
cairn explain --search WinUSB
```

Use `cairn <command> --help` for exact flags and `--json` output. Exit codes are
`0` ok, `1` failed, `2` usage, and `3` blocked or `UNKNOWN`.

## Verification levels

The word "verified" is never printed without a level.

| Level | Meaning |
| --- | --- |
| **V0** | Transport acknowledged the write. |
| **V1** | Host-side source hash matched the manifest, and the device acknowledged. |
| **V2** | Device read-back hash matched the source (where the device supports it). |
| **V3** | Post-boot identity was confirmed (bootloader slot signals, adb fingerprint, or a user-confirmed first boot). |

Fastboot generally tops out at **V1** for arbitrary partitions: there is no generic
partition read-back in the fastboot protocol, and AOSP `fetch` is restricted to
`vendor_boot` on debuggable, unlocked devices. A completed real fastboot run through
Cairn is therefore reported as **V0**, not V2 — every step exited `OKAY`, and the
partition contents were not read back. The report says so instead of pretending
otherwise.

<p align="center">
  <img src="docs/screenshots/levels.svg" alt="cairn levels output" width="480">
</p>

## The safety model

Cairn's engine reasons over **tri-state facts** (`TRUE`, `FALSE`, `UNKNOWN`) with
provenance, observation time, and freshness bounds. `FALSE` is never overridable;
`UNKNOWN` blocks unless a rule explicitly permits a typed override. Full rule
definitions and sources are in [SAFETY_RULES.md](docs/SAFETY_RULES.md).

| Rule | Gate | Block behavior |
| --- | --- | --- |
| SR-001 | Device identity matches the package | UNKNOWN blocks, typed override only |
| SR-002 | Package provenance matches the hash index | UNKNOWN blocks with typed override |
| SR-003 | AVB chain of trust and VBMeta digest | No override |
| SR-004 | Rollback Oracle cannot lower a counter | No override |
| SR-008 | Recovery assets verified before wipe or relock | No override for bootchain risk |
| SR-009 | Critical partitions backed up in the device-bound vault | No backup, no wipe or relock |
| SR-010 | Virtual A/B merge state is `none` | Mid-merge is never overridable |
| SR-011 | Dynamic-partition mode matches the job | Mode/evidence mismatch blocks |
| SR-012 | Tools are pinned and supported | No override |
| SR-013 | Lock state is known and the AVB key matches | Locked mismatch is FALSE; unknown blocks |
| SR-018 | Approval token binds plan, package, device, and tools | Any byte change invalidates |
| SR-021 | Samsung recovery path is reachable and accepted | Typed service-risk acceptance only |
| SR-022 | Package is not below the Knox binary floor | Unknown floor blocks |
| SR-023 | No protected Samsung partition is a write target | No override |

Safety properties that are tested, not just claimed:

- **Approval binding (SR-018).** The token HMAC-signs the plan hash, evidence
  snapshot, archive hash, every package entry hash, device binding, and tool
  identities. The executor re-verifies every staged image against the binding
  immediately before writing (TOCTOU guard).
- **Write-ahead journal.** Append-only, hash-chained, fsync-per-record. A harness
  crashes execution at every journal point and proves each resume reaches the exact
  uninterrupted final state. Interrupted reboots are never re-run blindly; long
  plans rotate to verified continuation journals.
- **Pre-write reconciliation.** Before the first write, the executor reads
  `snapshot-update-status` and `current-slot` and aborts on a mid-merge device or
  unresolved state. A real run (`--real`) also requires a `TRUE` safety verdict, a
  fresh session that observed the device, and an approval token bound to that device.
- **Recovery vault (format v2, ADR-029).** PBKDF2-HMAC-SHA256 (600,000 iterations),
  encrypt-then-MAC, device-bound, and restore-only-same-device. Cross-device restore
  is refused unconditionally and is never overridable.
- **Mutation checks.** Registered safety-rule evaluators and approval-binding checks
  are exercised by `tools/mutation_check.py`, which fails if a weakened rule survives.
- **Differential oracles in CI.** The sparse parser is tested against AOSP
  `libsparse`, and the super-metadata parser against AOSP `lpmake` built from pinned
  source. The OTA/fastboot/package parsers and AVB fixtures are generated from pinned
  upstream references.

## What is implemented

| Capability | Status |
| --- | --- |
| Host Doctor: WSL/VM, USB, drivers, power policy, link soak | Implemented |
| Read-only fastboot transport, probe, and scrubbed capture | Implemented |
| `fastboot-info.txt` parser and factory/OTA zip inspection without extraction | Implemented; nested factory zips reported, not opened (KU-026) |
| Offline hash-index provenance | Implemented |
| AVB parser, signatures, chain verification, expected-key and catalog-anchored checks | Implemented; device-bound key anchor pending (KU-029) |
| Vendor-order planner with canonical plan hash | Implemented; slot/retrofit semantics pending (KU-028) |
| Rollback Oracle and vendor stored-index reader | Implemented where the device exposes an observed variable (KU-030) |
| Safety engine and approval binding | Implemented; typed overrides logged with evidence |
| Journaled executor with crash-safe resume | Simulator and gated real fastboot transport (ADR-032) |
| Recovery vault and M6 drill | Implemented; simulator-only drill, external review pending (KU-032) |
| Virtual A/B merge gate, dynamic-partition gate, snapshot cancel/merge | Implemented; cancel/merge are simulator-only |
| Super-metadata parser | Implemented; differentially tested against pinned-source AOSP `lpmake` |
| Resumable preflight wizard | Implemented; read-only stages with strict sessions |
| Application service layer and durable job queue | Implemented; SQLite store, worker pool, per-device locks, SSE events (ADR-035) |
| React workbench (`cairn ui`) | Implemented; loopback-only, simulator-only by default, uploads/artifacts workspace, approvals, devices, Samsung flow, job progress/cancel, advisory AI explainer page, locked AI Providers admin page (passcode + PC passkey), opt-in real policy, one-click demo preflight, committed browser E2E (ADR-036..052) |
| Advisory AI explainer | Implemented; optional OpenAI-compatible endpoint, scrubbed bounded facts, strict schema/citation validation, deterministic fallback, tool-free plain mode, and read-only grounded mode limited to a fixed evidence allowlist with no write tools or write-path influence (ADR-041, ADR-054, SR-020) |
| AI Flash flow and live timeline | Implemented; simulation-first bounded flow, self-healing retries with failure evidence, simulation-only tool context, real-phase model tool calls with operator-only gate material, streamed reasoning/tool events, premium mode banners, learning telemetry (ADR-048, ADR-050, ADR-053) |
| Neural learning | Implemented; warm-started MLP with real weights, SHA-256 weights checksum, atomic saves, 128-dimension hashed features, Adam, early stopping, held-out real promotion gate, advisory `learning_predict` tool (ADR-049, ADR-051) |
| AI providers and research | Implemented; NVIDIA NIM, Claude, OpenAI, DeepSeek, and custom adapters with injected transports and reasoning parsing; locked passcode/passkey admin page for keys, models, free-model lists, active model, URL-key rejection, and a live connection test (ADR-052, ADR-053, KU-038); bounded public-HTTPS `web_research` tool (ADR-045..047) |
| Samsung Download Mode path | Detect, PIT, package inspection, plan, bound approval token (KU-036 closed), simulator, and gated real execute (ADR-033/034/039); HF-0001–HF-0003, HF-0005, HF-0006, plus HF-0004 (A05, ADB mode only) |
| Windows installer | Implemented; per-user, unsigned (KU-034) |
| Supported real-device flashing | **Gated** on KU-032, M6 hardware evidence, catalog corpus, and M7 pilot |

## Architecture

```text
src/cairn/
  core/          tri-state logic, evidence graph, verification levels, typed errors
  tools/         bounded subprocess runner, pinned tool manifest, tool resolution
  sparse/        AOSP sparse format primitives, validation, libsparse oracle
  adapters/      read-only device transports and scrubbed probe capture
  catalog/       source-cited device/package catalog and detached HMAC signatures
  host/          Host Doctor: drivers, USB, power, virtualization, link soak
  package/       fastboot-info and factory/OTA package inspection
  plan/          read-only vendor-order planner and canonical plan hash
  provenance/    hash index, AVB parsing, chain verification, lock/key checks
  rollback/      rollback oracle and vendor stored-index readers
  safety/        tri-state safety rule engine and override policy
  approval/      HMAC approval tokens and input binding
  workspace/     bounded content-addressed artifact store for browser uploads (ADR-038)
  wizard/        resumable read-only preflight stages and strict sessions
  executor/      simulator + gated real fastboot transports, hash-chained journal
  recovery/      encrypted device-bound vault, asset checks, M6 drill
  vab/           merge-state gate, dynamic-partition gate, snapshot flows, super metadata
  samsung/       Samsung Download Mode detect, PIT, package, plan, transfer budget, failure classifier, gated Heimdall path
  knowledge/     source-cited plain-language explanations for every check (ADR-043)
  service/       typed application service layer over the audited core (ADR-035)
  jobs/          durable SQLite job store, worker pool, per-device locks, SSE events
  ui/            loopback-only HTTP adapter, token-protected API, SSE, static React build
  sim/           transcript schema, recorder/replayer, fault-injecting fastboot simulator
  advisor/       advisory-only AI explainer: tool-free plain mode and read-only grounded mode, no write-path influence (ADR-041, ADR-054)
  agent/         AI providers (incl. NVIDIA NIM), registered tools, agent loop, self-healing flash flow, research, learning engine (ADR-045..052)
  ai/            provider catalog, model-list fetch with free flags, local AI settings store, runtime resolution (ADR-052)
  admin/         passcode + PC passkey (WebAuthn) auth store and admin API (ADR-052)
  evolve/        bounded self-improvement policy and dry-run runner (ADR-047)
frontend/        React 19 + Vite 8 + TypeScript 7 desktop workbench source (ADR-036)
docs/            specification, safety rules, ADRs, unknowns, hardware findings, runbooks
tools/           mutation harness, installer build, AOSP oracle builders
tests/           899 tests (899 passed, 7 environment skips locally) with scrubbed fixtures, golden oracles, and crash coverage
```

The main design rule is separation of authority:

- The **audited core** (`core`, `safety`, `approval`, `executor`, `recovery`,
  `vab`, and parsers) owns every decision. The CLI, service layer, job worker, and
  web API call the same functions.
- The **service layer** (`service/`) exposes typed operations and job submission; it
  does not add safety logic or bypass the core.
- The **UI** (`ui/` and `frontend/`) parses HTTP, renders tri-state evidence, and
  streams job events. It adds no safety logic and never enables local policy; its
  write surface is simulator-only unless the operator explicitly enables the gated
  real path on the server.
- The **job worker** keeps request bodies in memory because they may contain
  secrets, and a restart fails queued or running jobs closed rather than resuming
  them implicitly (ADR-035).

Release and design decisions are recorded in [DECISIONS.md](docs/DECISIONS.md)
(ADR-001 through ADR-051).

## Development

A change is not done until all quality gates pass and the canonical docs are updated
in the same commit.

```console
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv run pytest -q                 # 899 passed, 7 skipped locally
python tools/mutation_check.py   # safety-rule and approval-binding mutation harness
```

Rebuild the workbench UI only when `frontend/` changes; commit the regenerated
files under `src/cairn/ui/static/` with the source:

```console
cd frontend
npm ci
npm run build                    # typechecks and writes src/cairn/ui/static/
npm run e2e                      # browser smoke; needs local Chrome, starts its own server
```

Node 24 and npm are required only to rebuild the UI, not to run Cairn. CI
(`.github/workflows/ci.yml`) runs nine jobs on every push: lint/format/types, the
frontend build and committed-asset check, the browser E2E smoke, the AOSP `libsparse`
oracle, the AOSP `lpmake` differential oracle, and the test matrix on Ubuntu and
Windows with Python 3.12 and 3.14.

## Scope and non-goals

Planned scope order:

1. Qualcomm/fastboot class (AOSP-documented; proves the core).
2. `adb sideload` and `update_engine` (cheap, safe, broad).
3. Samsung with a pluggable backend and explicit Knox warnings.
4. EDL and MediaTek as Assisted tier.
5. Unisoc analysis only.

Samsung's 2026 Maintenance Mode gate, and the fact that Download Mode may be
unreachable when Android cannot boot, make Samsung a recovery-risk market rather
than a first target. That is recorded, not hand-waved.

Cairn will never implement FRP bypass, IMEI changes, carrier-lock circumvention,
loader authentication bypass, signature-check defeat, or cross-device data
transplant. Restoring a device's own backed-up data to that same device is allowed
and is exactly what the recovery vault and drill exist for.

## Documentation

| Document | Contents |
| --- | --- |
| [docs/STATE.md](docs/STATE.md) | canonical current state, blockers, and next steps — start here |
| [docs/SPEC_V2.md](docs/SPEC_V2.md) | the reviewed v2 specification |
| [docs/SAFETY_RULES.md](docs/SAFETY_RULES.md) | every rule, its tri-state defaults, and sources |
| [docs/DECISIONS.md](docs/DECISIONS.md) | architecture decision records (ADR-001–ADR-051) |
| [docs/KNOWN_UNKNOWNS.md](docs/KNOWN_UNKNOWNS.md) | unresolved facts and what would resolve them |
| [docs/FLASH_RUNBOOK.md](docs/FLASH_RUNBOOK.md) | operating procedure for a gated real flash |
| [docs/EXECUTION_PLAN.md](docs/EXECUTION_PLAN.md) | workstreams, gates, definition of done |
| [docs/ROADMAP.md](docs/ROADMAP.md) | milestones M0–M12 and acceptance criteria |
| [docs/RECOVERY_THREAT_MODEL.md](docs/RECOVERY_THREAT_MODEL.md) | recovery threat model |
| [docs/REVIEW_BUNDLE.md](docs/REVIEW_BUNDLE.md) | external review package for KU-032 |
| [docs/HARDWARE_FINDINGS.md](docs/HARDWARE_FINDINGS.md) | observations from real device runs |
| [CONTRIBUTING.md](CONTRIBUTING.md) | contribution and safety-sensitive change rules |
| [SECURITY.md](SECURITY.md) | vulnerability reporting and design boundaries |

## License

Apache-2.0 for the core. The signed device catalog is intended to be a separate
commercial asset. Tools invoked as separate processes keep their own licenses:
Heimdall is MIT, Thor is MPL-2.0, and bkerler/edl and mtkclient are GPL-3.0 —
Cairn never links or vendors their code.
