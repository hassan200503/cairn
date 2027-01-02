# Architecture Decision Records

Decisions are append-only. To change one, add a new ADR that supersedes it.

| ID | Decision | Status | Date |
| --- | --- | --- | --- |
| ADR-001 | Name the tool Cairn and the project repo `cairn` | Accepted | 2026-11-24 |
| ADR-002 | Implement in Python 3.12+ with uv, ruff, mypy strict, pytest, Hypothesis | Accepted | 2026-11-24 |
| ADR-003 | License the core Apache-2.0; keep the signed catalog separate | Accepted | 2026-11-24 |
| ADR-004 | Vendor flash order is the baseline; deviate only with commutation proof | Accepted | 2026-11-24 |
| ADR-005 | Replace "verified" with V0-V3 levels everywhere | Accepted | 2026-11-24 |
| ADR-006 | Prefer the native-path ladder over low-level modes | Accepted | 2026-11-24 |
| ADR-007 | GPL-3.0 tools run as separate processes, never linked or vendored | Accepted | 2026-11-24 |
| ADR-008 | Build in public under `hassan200503/cairn`; open-source the core | Accepted | 2026-11-24 |
| ADR-009 | No real-device write before the M6 gate and a recovery drill | Accepted | 2026-11-24 |
| ADR-010 | Differential test parsers against official oracles in CI | Accepted | 2026-11-24 |
| ADR-011 | Samsung is third in scope, behind fastboot and OTA | Accepted | 2026-11-24 |
| ADR-012 | Distribution name `cairn-flash`, import package `cairn`, CLI `cairn` | Accepted | 2026-11-24 |
| ADR-013 | Every evidence item carries source, observation time, and freshness | Accepted | 2026-11-24 |
| ADR-014 | Approval is a consistency boundary, not a security boundary against a compromised host | Accepted | 2026-11-24 |
| ADR-015 | Package archives are untrusted and are never extracted | Accepted | 2026-11-25 |
| ADR-016 | A local hash-index match is a signal, not a signature | Accepted | 2026-11-25 |
| ADR-017 | Planner v0 never reorders or guesses | Accepted | 2026-11-25 |
| ADR-018 | AVB parsing is not AVB verification | Accepted | 2026-11-25 |
| ADR-019 | Embedded-key signature validity is not trust | Accepted | 2026-11-25 |
| ADR-020 | Chain verification is a consistency gate, not a trust gate | Accepted | 2026-11-26 |
| ADR-021 | Rollback verdicts use the documented inequality; unknown is a hard stop | Accepted | 2026-11-26 |
| ADR-022 | Device stored-index reads are vendor-specific claims, not AVB verification | Accepted | 2026-11-26 |
| ADR-023 | A caller-provided lock state is contextual input, not device-trust evidence | Accepted | 2026-11-26 |
| ADR-024 | Plan structure and safety authorization are separate gates | Accepted | 2026-11-26 |
| ADR-025 | Approval binding is a consistency gate, enforced as SR-018 before any write | Accepted | 2026-11-27 |
| ADR-026 | Wizard sessions are strict, reloadable consistency records | Accepted | 2026-11-27 |
| ADR-027 | The executor is simulator-gated and journal-first; real fastboot binaries are refused | Accepted | 2026-11-27 |
| ADR-028 | The recovery vault is encrypted, device-bound, and restore-only-same-device | Accepted | 2026-11-27 |
| ADR-029 | Vault format v2: PBKDF2-HMAC-SHA256 KDF stretch, 600,000 iterations, pinned by the format | Accepted | 2026-11-27 |
| ADR-030 | Catalog signing is a detached HMAC-SHA256 over exact file bytes | Accepted | 2026-11-28 |
| ADR-031 | The UI is a loopback dashboard over the audited core, with no safety logic of its own | Accepted | 2026-11-28 |
| ADR-032 | The real fastboot transport exists behind the full gate stack, and a real run requires a TRUE verdict | Accepted | 2026-11-28 |
| ADR-033 | Samsung devices flash through a pinned Heimdall process, with a Samsung-only rule subset | Accepted | 2026-11-30 |
| ADR-034 | Samsung real flashes run partition-per-entry, and oversized partitions are completed off-device | Accepted | 2026-11-30 |
| ADR-035 | Phase 1 uses a stdlib service layer, SQLite job store, and SSE event stream | Accepted | 2026-12-21 |
| ADR-036 | The premium workbench UI is a React + Vite + TypeScript build with committed static assets | Accepted | 2026-12-21 |
| ADR-045 | The AI agent may run Cairn operations through a registered tool list; it cannot set verdicts, overrides, consent, or real execution | Accepted | 2026-12-25 |
| ADR-046 | Learning stores scrubbed attempts, recalls similar cases, and uses a small pure-Python neural network only after a promotion gate | Accepted | 2026-12-25 |
| ADR-047 | Self-improvement runs in an isolated worktree and sandbox, with protected paths and bounded release automation | Accepted | 2026-12-25 |

---

## ADR-001 - Name: Cairn

**Context.** "Flashwright" described the v1 craft, but the v2 product is about
known state, evidence, and a path back, not only writing flash.

**Decision.** The tool is **Cairn**. A cairn is a stack of stones that marks a
proven path; each journal entry is a stone. The repo is `cairn`; the PyPI
distribution is `cairn-flash`; the import package and CLI are `cairn`.

**Consequences.** Clear metaphor for journaling and recovery. "Flashwright" remains
the name of the v1 spec lineage and can be used for the historical document.

---

## ADR-002 - Python 3.12+ and the toolchain

**Context.** The core is orchestration, parsing, state machines, and safety logic,
not a high-throughput binary codec. Fast paths call native tools. Python is strong
for evidence models and Hypothesis stateful testing.

**Decision.** Python 3.12+, uv for env/lock, ruff for lint/format, mypy strict for
`src`, pytest + Hypothesis for tests, GitHub Actions on Ubuntu and Windows.

**Consequences.** PEP 695 generics are available. Performance-critical transfer is
delegated to fastboot/EDL or a future native USB helper. Distribution is a Python
package; a standalone installer may wrap it later.

---

## ADR-003 - Apache-2.0 core, separate catalog

**Context.** The review recommends open-sourcing the core and keeping the signed
catalog as the commercial moat.

**Decision.** Core under Apache-2.0 (patent grant plus permissive use). The signed
catalog, curated per-device findings, and commercial support are separate assets.

**Consequences.** Contributions are easy. The catalog must be signed and versioned.
No GPL-3.0 code may enter the core; GPL tools stay as separate processes.

---

## ADR-004 - Vendor order is the baseline

**Context.** Exact planning is cheap, but the vendor-tested order encodes hardware
knowledge and is a safety asset. AOSP documents the bootloader/fastbootd split and
the bootloader's duty to refuse dynamic partitions.

**Decision.** Use vendor order by default. Deviate only where the catalog marks
groups commutative and a golden test proves equivalence. Optimize risk and time, not
reboot count alone.

**Consequences.** Fewer invented orders, easier review, and a clear explanation for
every deviation. Some theoretical speedups are intentionally left on the table.

---

## ADR-005 - Verification levels

**Context.** "Verified" hides whether the host, the transport, the device, or the
booted system confirmed the write.

**Decision.** Every operation reports V0-V3. A job reports the minimum level and a
per-operation table. The word "verified" never appears without a level.

**Consequences.** Fastboot jobs honestly report V1. Marketing copy cannot claim
device read-back on hardware that does not support it.

---

## ADR-006 - Native-path ladder

**Context.** The least invasive path is usually the safest: a signed full OTA lets
the device verify and switch slots itself.

**Decision.** Strategy order: signed OTA via sideload/update_engine, vendor
`fastboot-info.txt` flow, per-partition fastboot, then low-level modes. Every step
down the ladder is a recorded decision.

**Consequences.** More of the safety burden moves to the device where possible.
Low-level modes become Assisted tier, not the default.

---

## ADR-007 - GPL process boundary

**Context.** `bkerler/edl` and `bkerler/mtkclient` are GPL-3.0; Heimdall is MIT;
Thor is MPL-2.0.

**Decision.** GPL-3.0 tools run as separate processes with no code copying and no
linking. MPL-2.0 code is not copied into Cairn. The license audit pins each tool
version.

**Consequences.** Users can replace tools. Distribution must respect each license.
The core stays Apache-2.0.

---

## ADR-008 - Build in public

**Context.** The review recommends open-sourcing the core. A public repo also makes
safety claims auditable.

**Decision.** Develop in public at `github.com/hassan200503/cairn` under
Apache-2.0. The catalog remains separate.

**Consequences.** Issues and transcripts must be scrubbed before publication.
Security reports need a private channel (`SECURITY.md`).

---

## ADR-009 - No real writes before M6

**Context.** A flash tool that experiments on real phones before its recovery path
works is backwards.

**Decision.** No real-device write until M6 plus an external review and a recovery
drill. Read-only probes and simulator work may happen earlier.

**Consequences.** Slower demo flash; much lower chance of an avoidable brick.

---

## ADR-010 - Oracle-first parsers

**Context.** v1's sparse constants were scrambled. A parser that agrees only with
itself is dangerous.

**Decision.** Every parser (sparse, zip, `fastboot-info.txt`, AVB, OTA metadata) is
differentially tested against an official tool or a recorded real transcript before
its output can feed a safety rule.

**Consequences.** CI needs oracle tooling. Some tests skip locally when the oracle is
absent but must run in the dedicated CI job.

---

## ADR-011 - Samsung third

**Context.** Samsung's 2026 Maintenance Mode gate creates a recovery dead-end when
Android cannot boot. Heimdall is not a sufficient sole backend.

**Decision.** Sequence fastboot first, OTA second, Samsung third. Samsung starts with
detect/validate/dry-run, a pluggable backend, and SR-021.

**Consequences.** The largest consumer brand is not the first demo. The design is
more honest about recovery risk.

---

## ADR-012 - Naming of distribution, package, and CLI

**Context.** `cairn` is likely taken on PyPI; the repo name is free.

**Decision.** Distribution `cairn-flash`, import package `cairn`, CLI `cairn`.
Version starts at `0.1.0`.

**Consequences.** `pip install cairn-flash` yields the `cairn` command. The PyPI
name was free as of 2026-11-24.

---

## ADR-013 - Evidence provenance

**Context.** Tri-state facts are not enough if a stale or inferred fact can pass a
rule.

**Decision.** Evidence carries source, observation time, freshness bound, and value.
Inferred evidence is never usable; stale evidence becomes `UNKNOWN`; a reboot
invalidates pre-reboot probes.

**Consequences.** More plumbing, fewer silent wrong decisions. Safety rules can
explain themselves.

---

## ADR-014 - Approval is a consistency boundary

**Context.** A per-session key in the same process cannot defend against a malicious
local user.

**Decision.** Approval binds plan, package, snapshot, device nonce, and tool
versions. It protects against TOCTOU drift and bugs, not against a compromised host.
The spec says this plainly.

**Consequences.** No false security claims. Stronger host hardening is a separate
workstream if ever needed.

---

## ADR-015 - Package archives are untrusted and never extracted

**Context.** Factory and OTA packages are large, vendor-controlled zips. Extracting
them creates a second mutable copy and exposes path traversal, duplicate names,
symlinks, encryption, and zip bombs.

**Decision.** Inspect archives in place. Reject unsafe names, duplicate entries,
encrypted entries, symlinks, unsupported compression, and configured count/size
overflows. Report unknown files; never silently ignore them. Nested archives are
reported but not opened until a bounded streaming reader exists. OTA metadata is
read-only and not signature-verified until T09/M8.

**Consequences.** Real Pixel factory zips that keep `fastboot-info.txt` inside a
nested image zip produce an incomplete manifest. No package is treated as verified
from metadata alone.

---

## ADR-016 - Local hash index is a signal, not a signature

**Context.** Repair shops need offline provenance, but a locally editable JSON file
cannot establish authenticity.

**Decision.** Treat an index match as a positive tri-state signal only. Require the
archive SHA-256 and all indexed entry hashes to match. Unknown packages are UNKNOWN
and remain Assisted until AVB/signature verification lands. A mismatch is FALSE and
never overridable. The CLI says plainly that a match is not a signature check.

**Consequences.** Shops can pin known packages without a network, but the index must
later be signed and rotated (M11) before it can contribute to Verified status.

---

## ADR-017 - Planner v0 never reorders or guesses

**Context.** Vendor `fastboot-info.txt` order is the baseline, but slot resolution,
retrofit force mode, and fallback behavior are not yet verified per device.

**Decision.** Preserve vendor order exactly. Emit every skipped if-wipe command as a
deviation. A plan is executable only when provenance is TRUE, the package structure is
understood, every image is present, and requested options are modeled. Unmodeled slot
or retrofit requests produce an explicit non-executable dry run. The fallback is
stop-and-reprobe, not a speculative flash sequence. The plan hash covers the canonical
plan payload.

**Consequences.** The planner is useful for dry runs before slot/retrofit facts exist,
but it cannot authorize a write. Executable plans still require the safety engine and
approval binding.

---

## ADR-018 - AVB parsing is not AVB verification

**Context.** A VBMeta image can be parsed successfully while its RSA signature is
invalid, its chain does not match the device key, or its rollback index would be
rejected by the bootloader.

**Decision.** Keep parsing, digest calculation, signature verification, chain-of-trust
matching, and rollback evaluation as separate gates. `cairn avb` reports descriptors
and the AOSP digest only and always states that signatures and chain-of-trust are not
verified. Parse success never yields TRUE for SR-003 or SR-004.

**Consequences.** The parser is useful for inspection and oracle comparisons before
signature support lands, but it cannot authorize a write or contribute to Verified
status on its own.

---

## ADR-019 - Embedded-key signature validity is not trust

**Context.** A VBMeta signature can verify against the public key embedded in the
same image. An attacker can re-sign a modified image with a new key, so this only
proves internal consistency.

**Decision.** Report embedded-key signature validity as a self-consistency result,
never as authenticity. `cairn avb verify` exits 0 only for a valid signature, but
its output always says the embedded key is not a trust anchor. Authenticity requires
an expected key, a verified chain, or a device-bound key check, and those remain
separate gates. An unsigned image is UNKNOWN, not valid.

**Consequences.** The verifier is useful for corruption and oracle tests now, but
SR-003 stays UNKNOWN until chain-of-trust or lock-state key checks land.

---

## ADR-020 - Chain verification is a consistency gate, not a trust gate

**Context.** AVB chains let a top-level VBMeta authorize a chained partition by
naming the key that signed it. Following that chain proves the chain is
internally coherent. It does not prove the top-level key belongs to the device,
because the top-level key is still the one inside the image being checked.

**Decision.** Verify chains with `verify_vbmeta_chain` as a separate, tri-state,
fail-closed gate. Each chain descriptor's key must equal the chained image's
embedded key, the chained signature must validate, the descriptor's rollback index
location must be non-zero, and the chained VBMeta header's rollback index location
must be zero. Nested chains are followed recursively with cycle detection and a
maximum depth of 8. A missing chained image is UNKNOWN; a key mismatch, an invalid
chained signature, a bad rollback location, a cycle, or an excessive depth is
FALSE. Results combine as FALSE over UNKNOWN over TRUE. A TRUE chain result means
the chain is internally consistent; it is a trust anchor only when the top-level
key was compared against an expected key.

**Consequences.** `cairn avb verify --chain NAME=PATH` can now prove that a
package's VBMeta chain is coherent and can detect a substituted chained image.
It still cannot establish that the package came from the vendor, so SR-003 remains
UNKNOWN until a lock-state-aware or device-bound key check lands.

---

## ADR-021 - Rollback verdicts come from the documented inequality, and unknown is a hard stop

**Context.** AOSP defines rollback protection as the device rejecting an image
unless `rollback_index[n]` >= `stored_rollback_index[n]` for every location `n`,
with the stored value held in tamper-evident storage and differing between A/B
slots. The stored value lives on the device, and the catalog that might describe
it does not exist yet.

**Decision.** Implement the comparison once, in the Rollback Oracle, and derive
every verdict from that inequality. The device's stored value is authoritative
when it can be read, because the bootloader compares against the device. When it
cannot be read, a catalog bound is the only acceptable substitute: an upper bound
can prove the package is safe, a lower bound can prove the package lowers the
counter, and neither means the package may lower it. An unknown stored value is
UNKNOWN, which blocks, and it is never overridable. A verdict that evaluated no
counter at all is UNKNOWN, never TRUE. The oracle carries provenance for every
number it compares, and it ships no OEM counter policy, because the meaning and
direction of OEM counters are device-specific and still unknown (KU-005, KU-009).

**Consequences.** The oracle can be trusted to say "this package definitely
lowers a counter" or "this package cannot lower the counters that were
evaluated", and it refuses to guess in between. It follows nested chain
descriptors with a depth limit and treats missing or malformed chained counters
as unresolved. It parses chain images but does not verify their signatures; SR-003
must pass separately. It cannot yet produce a TRUE verdict on a real device,
because nothing reads the stored indexes; that gap is tracked as KU-030 and
blocks SR-004 until it is closed.

---

## ADR-022 - Device stored-index reads are vendor-specific claims, not AVB verification

**Context.** The Rollback Oracle needs the device's `stored_rollback_index[n]`,
but AOSP fastboot does not define a standard getvar for it. Devices that expose
the value do so through vendor-specific variables with different names and
formats. Observed examples include `stored_rollback_index:5 = 0` and
`avb_stored_rollback_indexes:0:1577836800`. Some devices expose only an OEM
anti-rollback signal such as `ap-ar-s`, whose mapping to AVB locations is unknown.
Some SKUs expose nothing and need a separate EDL path.

**Decision.** Add a narrow, read-only device reader in `rollback/device.py` and
expose it as `cairn rollback read` and `cairn rollback check --device`. It runs
one `fastboot getvar all`, parses only the observed AVB stored-index forms, accepts
decimal values or hex values prefixed with `0x` or containing `A-F`, and rejects
everything else as unresolved. Duplicate identical locations are accepted once;
conflicting, empty, malformed, out-of-range, absent, or truncated values are
unresolved. A failed command produces no trusted indexes. OEM anti-rollback
signals are recorded as warnings and are never mapped to AVB locations. The read
is a device claim; it is not AVB signature verification, and SR-003 remains a
separate gate. `--device` and `--stored` are mutually exclusive so provenance is
unambiguous. The reader never writes to the device.

**Consequences.** SR-004 can now be evaluated with device-reported AVB indexes on
devices that expose one of the observed variables, and it stays UNKNOWN
everywhere else. A successful read does not make a package safe; the oracle still
applies the AOSP inequality. OEM counter policy, the Pixel `ap-ar-s` mapping, and
the EDL fallback remain unresolved (KU-005, KU-009, KU-030). A TRUE verdict from
`rollback check --device` covers only the AVB counters that were evaluated.

---

## ADR-023 - A caller-provided lock state is contextual input, not device-trust evidence

**Context.** The AVB parser can validate an image signature and compare its embedded
key with a known raw AVB public key. The lock state changes how a key mismatch
should be read: a locked bootloader enforces the key, while an unlocked bootloader
does not. However, the current read-only adapter has no hardware finding that
binds a particular bootloader's lock-state signal or root key to the package.

**Decision.** `cairn avb key-check` accepts an explicit lock-state value and a
caller-provided expected key only as contextual inputs. It returns FALSE for an
invalid signature and for a locked mismatch; it returns UNKNOWN for unsigned
images, missing keys, unknown lock state, and unlocked mismatches. A matching key
in a supplied context can be TRUE for offline diagnosis, but it is never emitted
as device evidence and cannot satisfy SR-013. The output explicitly says it did
not read a device root of trust.

**Consequences.** Technicians can inspect the decisive AVB branches without the
tool inventing a hardware claim. A genuine device-bound key gate still requires a
fresh usable lock-state observation, a catalog or hardware finding that anchors
the key, and CLI-to-safety-engine wiring (KU-029, T11).

---

## ADR-024 - Plan structure and safety authorization are separate gates

**Context.** The planner can prove that a package has a well-formed vendor-order
dry run, present images, and modeled options. That does not establish device
identity, AVB authenticity, rollback safety, tool identity, or lock/key state.
Treating a structurally executable plan as authorization would silently convert
missing facts into a pass.

**Decision.** `cairn plan` constructs the candidate first, then evaluates the
SafetyEngine over the evidence the command actually obtained. `PlanAssessment`
exposes `structurally_executable`, the full `SafetyReport`, and a final
`executable` value that is true only when both gates pass. The structural plan hash
and the safety evidence-snapshot hash remain separate inputs for T13 approval
binding. The CLI supplies no placeholder evidence: absent identity, AVB, rollback,
tool, or lock/key inputs remain UNKNOWN and block.

**Consequences.** A dry run remains useful and inspectable, while no caller can
mistake it for permission to execute. A later catalog-bound preflight must collect
and bind the missing evidence before a plan can be executable (KU-031). No write
path is introduced.

---

## ADR-025 - Approval binding is a consistency gate, enforced as SR-018

**Context.** The planner hash and the safety evidence snapshot must both be fixed
before execution, and any silent drift between approval and execution is exactly the
TOCTOU failure the safety model must catch. Cairn has no authorization secret and
cannot defend against a fully compromised host (ADR-014). It still needs a
tamper-evident, reproducible statement that a specific plan over a specific package
on a specific device with specific tools was approved.

**Decision.** An approval is a canonical binding, not an authorization boundary. It
covers the plan hash, the evidence-snapshot hash, the archive hash, every package
entry hash, a device binding (host-generated session nonce plus a fingerprint of the
required and present optional identity facts from one read-only probe), and the
identity (name, version, and/or sha256) of every tool used to produce the plan.

The binding is serialized as canonical JSON, hashed to a single `binding_sha256`, and
signed with HMAC-SHA256 under a 32-byte per-session consistency key. Strict parsing
rejects duplicate keys, unknown fields, wrong types, a wrong key id, and any binding
mismatch. Any byte change in any bound input invalidates the approval: `verify`
returns `FALSE` with named mismatches, or `UNKNOWN` when a required current input
cannot be established. A caller-supplied device fingerprint is recorded as `CALLER`
and never treated as device evidence.

The safety engine carries this as rule **SR-018** ("approval binding valid") in the
post-approval rule set. `PRE_APPROVAL_RULES` omits SR-018 so that `cairn plan` and
`approval issue` can evaluate the pre-approval gate without the approval that does
not exist yet; SR-018 is only evaluated when a token is present. SR-018 is in the
never-overridable set, alongside SR-003, SR-004, SR-012, and SR-013.

**Consequences.** `cairn approval keygen|issue|verify|inspect` exist and write only
token files, never a device. The key is a consistency key, not a security key, and
this must be stated wherever the approval is described. Approval binds inputs; it
does not authorize actions, and no write path is introduced by it (ADR-009, ADR-014).

---

## ADR-026 - Wizard sessions are strict, reloadable consistency records

**Context.** A technician-facing preflight needs resumability without letting an old
or manually edited observation silently satisfy a current gate. The wizard cannot
invent a device trust anchor, convert a simulation into evidence, or make an
approval token authorize a write (ADR-014, ADR-025).

**Decision.** `cairn wizard` is read-only and persists an exact-schema, canonical
JSON session with duplicate-key rejection, a bounded size, atomic replacement, and
a state SHA-256. It stores redacted device facts and hashes, never a raw serial or a
transcript. The state hash is tamper-evident only. Resume may reuse only a fresh,
successful doctor, probe, or rollback stage whose input fingerprint matches.

Session-bound approval reloads and re-hashes the package and index, compares every
package entry, rebuilds the recorded plan, and requires the resulting plan hash to
equal the recorded bundle. Issue requires a fresh `READY` session with a probed
device binding; verify accepts `READY` or `CLEARED` under the same reload checks.
Conflicting ad-hoc package, device, tool, nonce, or plan options are rejected rather
than overriding the session. Simulated sessions and any stale or incomplete session
remain blocked.

**Consequences.** The wizard improves the read-only technician workflow but adds no
trust rung, no catalog authority, and no device write path. Until the existing
catalog-bound preflight and device-bound lock/key anchor exist, a real session may
properly end `BLOCKED`; this is deliberate.

---

## ADR-027 - The executor is simulator-gated and journal-first

**Context.** T14 asks for a write-ahead journal, idempotency classes, reconcile, and
a crash harness. This is the first slice with write verbs (flash, erase, reboot,
update-super), and the M6 gate plus recovery drill (T15) do not exist yet. The
product promise requires that an executor which cannot yet prove recovery must not
be able to touch hardware at all.

**Decision.** The executor lives in `cairn.executor` behind three fail-closed gates:
a plan-hash and executability check, a safety gate (a FALSE verdict refuses always;
UNKNOWN is executable only because the only transport is the simulator, and the run
is labelled `SIMULATED` throughout), and a verified approval token over the exact
plan, package, entry hashes, and device binding (SR-018). The only transport that
can issue a write verb is `SimulatedFastbootTransport`, constructed exclusively from
a transcript replay; a real fastboot binary raises `EXECUTOR_REFUSED`. Every flashed
image is re-extracted and re-hashed against the approval bundle before staging
(TOCTOU guard). Execution is journaled in an append-only, hash-chained JSONL
write-ahead log with fsync per record; a torn tail after a crash is truncated on
resume, mid-chain corruption refuses the journal.

Idempotency classes: FLASH, ERASE, and UPDATE-SUPER are idempotent and may be
re-run on resume; REBOOT is non-idempotent because it invalidates pre-reboot
evidence (the evidence graph invalidates earlier boot epochs), so resume after an
interrupted reboot aborts with the plan's stop-and-reprobe fallback and requires a
fresh preflight. A previously failed step is never retried automatically. The crash
harness in `tests/test_executor.py` kills execution after every journal record and
proves each resume reaches exactly the uninterrupted final device state.

**Consequences.** `cairn execute` runs approved plans end to end today, but only in
the simulator, and every output says so. The real-device transport is a future slice
that must require a TRUE (or overridable-UNKNOWN-allowed) `can_proceed` safety gate,
the T15 recovery kit, and the M6 drill before it can be constructed. The journal is
tamper-evident, not tamper-proof, matching ADR-014.

## ADR-028 - The recovery vault is encrypted, device-bound, and restore-only-same-device

**Date:** 2026-11-27

**Context.** T15 (the Recovery Kit) needs a backup of critical partitions
(`persist`, modem NVRAM, and similar) that survives a host change and a long
repair, and that can never restore one device's identity or calibration data onto
another device. SR-009 makes a verified vault backup a precondition for wipe or
relock, and the M6 gate (G3) requires a drill that proves both the round trip and
the cross-device refusal. ADR-027 leaves every write path simulator-gated until
this kit exists.

**Decision.** The vault lives in `cairn.recovery.vault` as a canonical-JSON
document with three properties, each fail-closed:

1. *Encryption and integrity.* Two domain-separated 256-bit keys are derived from
   the passphrase plus a random per-vault salt using HMAC-SHA256 in an HKDF-style
   extract/expand; images are encrypted with an HMAC-SHA256-CTR keystream under a
   per-entry random nonce, and the whole canonical document is covered by an
   encrypt-then-MAC HMAC. A MAC-valid entry whose plaintext does not match its
   recorded sha256 is refused at decrypt time. The construction is deliberately
   standard-library-only, matching the repo's dependency policy, and is explicitly
   NOT externally reviewed yet — that review is KU-032 and a release gate.
2. *Device binding.* The vault records `product`, `serial_sha256`, and
   `fingerprint_sha256`. `restore_check` refuses on any mismatch and this refusal
   is never overridable: cross-device restore can brick two devices, not one.
   Raw serials are never accepted anywhere in the CLI — only their sha256 — so no
   serial enters logs, sessions, or transcripts (repo rule 10).
3. *Restore path.* Restore and the M6 drill construct only a
   `SimulatedFastbootTransport` from a transcript replay; there is no argument
   that points them at a real fastboot binary (ADR-027). Drill reports are
   labelled `SIMULATED` and are never device evidence.

The safety engine gains SR-008 (recovery readiness) and SR-009 (vault backup) as
blocking, non-overridable-for-bootchain rules that evaluate to UNKNOWN and block
when no recovery input is supplied.

**Consequences.** `cairn recovery backup|verify|restore|drill` and the drill
report exist today, and the suite proves the cross-device refusal and the
tamper/MAC/wrong-passphrase paths. What this does NOT buy: no KDF stretching yet
(a format-version change when added), no external crypto review (KU-032), no
hardware drill, and no real-device write path — the M6 gate still requires the
external reviews, real transcripts, and the Virtual A/B state machines before a
real transport can be constructed.

## ADR-029 - Vault format v2: a stretching KDF, pinned by the format

**Context.** ADR-028's vault derived its keys with a single-pass HKDF-style
extract — one HMAC over the passphrase. That makes offline guessing of a weak
passphrase cheap, and KU-032 named it as a required format-version change before
any external review sign-off.

**Decision.** `VAULT_SCHEMA_VERSION` moves to 2. Key derivation is now
PBKDF2-HMAC-SHA256 with 600,000 iterations (OWASP 2023 guidance for this
primitive), followed by the same two HMAC domain-separation steps as before.
The KDF name and iteration count are stored in a `kdf` block inside the MACed
document and are pinned: the loader verifies the MAC using the document's
declared (bounded, 10,000–10,000,000) iteration count, so any edit to the block
breaks the MAC, and after the MAC verifies only the pinned values are accepted.
A v1 file is refused with a pointer to this ADR — there is no silent migration,
because no vault written by pre-review code deserves a data path into the new
format.

**Consequences.** One derivation costs ~0.15 s (`hashlib.pbkdf2_hmac` is
C-accelerated), negligible next to a partition write, and offline guessing
becomes 600,000× more expensive per guess. The construction still uses only
stdlib primitives and is still pending external review (KU-032); the
review bundle is `docs/REVIEW_BUNDLE.md`.

## ADR-030 - Catalog signing is a detached HMAC-SHA256 over exact file bytes

**Context.** KU-031 named catalog file signing as required work. The catalog is
caller-supplied anchoring input (ADR-013): it decides which AVB key is expected
and bounds rollback counters (SR-004), so an undetected edit to a catalog file
would silently move a safety input. The standard library has no asymmetric
signature primitive, and adding a dependency requires a decision record.

**Decision.** `cairn catalog sign` writes a detached HMAC-SHA256 signature of the
exact catalog file bytes next to it (`<catalog>.sig`, or `--signature`), using a
key file of 32–4096 bytes. `cairn catalog verify` re-checks the schema and the
signature. The anchoring paths (`avb key-check --catalog`, `rollback check
--catalog`, `wizard --catalog`) accept `--catalog-key`/`--catalog-signature` and
verify the signature against the exact bytes before any catalog content is used;
a key without a signature, or the reverse, is a usage error rather than a silent
unverified load. HMAC is used instead of a public-key scheme because a catalog is
a locally managed operator file, not a distributed trust anchor — this matches
the approval-token design (ADR-014, ADR-025), which made the same trade-off.

**Consequences.** Any byte change — including whitespace or re-serialized JSON —
invalidates the signature, so the signed artifact is the file as distributed.
HMAC does not protect against a malicious operator who holds the key; it protects
the anchoring inputs against tampering in storage and transit. If catalogs are
ever distributed as a signed public asset, the format gains an asymmetric
signature alongside this one and KU-031 is updated; the v2 schema version is not
reused.

## ADR-031 - The UI is a loopback dashboard over the audited core, with no safety logic of its own

**Context.** The workbench is CLI-first, and the CLI remains the complete
interface (`cairn doctor|probe|wizard|plan|execute|avb|rollback|vab|catalog|
recovery|ui`). A graphical surface helps operators see tri-state evidence at a
glance, but a second implementation of the safety engine would be a second
place for safety logic to drift — the failure mode every earlier ADR avoids by
funnelling decisions through one audited module.

**Decision.** `cairn ui` serves a local dashboard from the standard library only:
a `ThreadingHTTPServer` bound to `127.0.0.1` (loopback, never a network
interface) that serves one static HTML page and a JSON API. Every API handler in
`cairn.ui.app` is a thin translation layer that calls the same audited functions
the CLI calls (the wizard, the safety engine, the executor, the vault, the
catalog verifier) and renders their existing typed results. The UI introduces no
rules, no verdicts, and no overrides; its only policy is input hygiene (a 1 MiB
body cap, JSON-object-only bodies) and the refusal to serve anything but the
loopback interface. Writes remain simulator-gated by construction: the execute
and drill endpoints construct the same `SimulatedFastbootTransport` the CLI
constructs, so the ADR-027 refusal of real hardware applies unchanged.

**Consequences.** The browser surface cannot be more permissive than the CLI,
because there is no code path from a UI request to a safety decision that does
not run the audited module first. The page is a plain single file with no build
step and no external assets, so the dashboard is auditable the same way the
source is. If the UI ever needs multi-user or remote access, that is a new
decision with an authentication design — the loopback-only server must not be
re-exposed by configuration.

## ADR-032 - The real fastboot transport exists behind the full gate stack, and a real run requires a TRUE verdict

**Context.** ADR-027 made the executor simulator-only: the only transport it
defined refused any real fastboot binary, so no code path could write to
hardware. That refusal had a cost: the entire safety stack (approval binding,
tri-state rules, journal, hash re-verification, reconciliation) could never be
exercised against a real device, and the wizard could prepare a plan but never
carry it out. The repository owner has explicitly accepted the risk of a real
write on a sacrificial device before the KU-032 external reviews sign off; the
M6 gate remains the documented requirement for *supported* use, and this ADR
must not be read as a claim that the reviews have happened.

**Decision.** A `RealFastbootTransport` lands in
`src/cairn/executor/real_transport.py`, the only module that wires a real
fastboot binary to write verbs. It accepts only a resolved *real* prepared
fastboot (a simulated one is refused; the simulator keeps its own transport),
and builds per-step argv with the same executor helper the simulator transcripts
were recorded against, so a real run's journal is replayable. `ExecutionRequest`
gains an explicit `simulated` flag (default `True`). When it is `False` the
executor additionally refuses to run unless the pre-approval safety verdict is
TRUE — UNKNOWN evidence, which the simulator tolerates because its whole output
is labelled SIMULATED, never authorizes a real write — and a real run aborts
when pre-write reconciliation cannot read `snapshot-update-status` or
`current-slot`. The CLI exposes this as `cairn execute --real`, which requires a
READY or CLEARED wizard session that observed the real device (a SIMULATED
session never authorizes a real write), a verified approval token, and prints
REAL-labelled results with an honest V0 completion statement (fastboot exited
OKAY; partition contents were not read back).

**Consequences.** Every existing gate stays in the path: plan hash, structural
executability, TRUE-or-refused safety verdict, approval token bound to the
probed device, per-image hash re-verification at staging time, the write-ahead
journal with resume/reconcile semantics, and SR-010 pre-write reconciliation.
The wizard gained the missing evidence producers so a real session can actually
reach TRUE: a `vab` stage (SR-010/SR-011 reads), a `recovery` stage (SR-008
asset verification plus SR-009 device-bound vault check against the probed
device), and an SR-013 lock/key check fed by the probe. The KU-032 external
reviews remain open; a real run without them is an operator risk decision, not a
supported configuration, and every result still says so.


## ADR-033 - Samsung devices flash through a pinned Heimdall process, with a Samsung-only rule subset

**Context.** Samsung devices expose no fastboot on the stock bootloader; the
only servicing write path is the Odin protocol spoken by Loke in Download
Mode. Samsung's own client (Odin) is proprietary Windows software, and the
firmware packages (BL/AP/CP/CSC ``.tar.md5``) are only meaningful through that
protocol. The MIT-licensed Heimdall client implements the Odin3 protocol, so
using it as a separate, version-pinned process satisfies repo rule 6 the same
way the GPL tools are used: as untrusted infrastructure, never linked code.

**Decision.** ``cairn.samsung`` talks to Loke exclusively through a pinned
Heimdall binary (``EXPECTED_VERSION`` in ``cairn/samsung/heimdall.py``; the
binary's own ``version`` output must match or every command refuses). The
package inspector parses the ``.tar.md5`` layout directly and verifies every
member's appended MD5; the PIT parser consumes Heimdall's own ``print-pit``
text as the oracle; the plan builder maps members to PIT partitions and
refuses to guess. The Samsung executor evaluates a dedicated rule subset,
``SAMSUNG_RULES`` (SR-001, SR-021, SR-022, SR-023), instead of the full
fastboot rule set: the fastboot rules evaluate UNKNOWN on a Samsung context
and would turn every Samsung run into an unactionable UNKNOWN wall, so the
report states what was actually checked. The write is one Loke session; the
executor re-verifies image hashes, compares the live PIT digest against the
plan's, requires a TRUE verdict, records every step in the same hash-chained
journal, and requires the typed wipe sentence for a wiping CSC plan. The
approval-token binding (ADR-025) is not yet wired to the Samsung path; until
it is, real Samsung writes additionally require the typed consent, and the
gap is tracked as KU-036.

**Consequences.** Samsung flashing works only where Heimdall works; the A06
(HF-0002) proved the protocol path end to end at the PIT level, but per-model
support stays ``detect/validate/dry-run until proven`` per the M9 gate. The
Windows path needs the Zadig WinUSB driver swap (HF-0002); Odin will not see
the device until the Samsung driver is reinstalled. The ``.tar.md5`` layout
and the binary-version letter mapping are KU-035 until differential-tested
against a real package.

## ADR-034 - Samsung real flashes run partition-per-entry, and oversized partitions are completed off-device

Date: 2026-11-30 (HF-0003)

The Galaxy A06's Loke accepts at most one cleanly confirmed file transfer per
Download-Mode entry and ~3 transfer sequences (~90 MiB) per flash session; a
fourth sequence is USB-NAKed after its begin is confirmed (HF-0003). Heimdall
cannot move an image that needs more sequences, so `cairn samsung execute`
keeps `--stop-after` as a first-class operator control and the Samsung runbook
prescribes one partition per power-cycle. Partitions whose images exceed the
sequence budget (super, userdata on this device) are never retried through the
transport: userdata is completed by the standard recovery factory reset (a
reformat with no host write, which also resolves a forgotten screen lock) and
any boot-blocking mismatch of super is completed with Samsung Smart Switch
emergency recovery — the vendor's own tool — rather than improvised protocol
work. The flash invocation is now tee'd to `<journal>_flash_live.log`
(ToolRunner `tee_path`) so long transfers are observable while they run.

## ADR-035 - Phase 1 uses a stdlib service layer, SQLite job store, and SSE event stream

Date: 2026-12-21

**Context.** The local dashboard's endpoint logic lived in `cairn.ui.app` and ran
synchronously inside the HTTP handler. Productization needs a reusable
application layer, durable job state, and a live progress channel without
changing the audited core or adding a Python runtime dependency. The front end
will be replaced in a later slice; the service contract must outlive it.

**Decision.** The endpoint operations move to `cairn.service.app`; `cairn.ui.app`
becomes a thin HTTP adapter and the CLI imports tool resolution from
`cairn.tools.resolve` instead of the UI. `cairn.jobs` adds a stdlib `sqlite3`
job store in WAL mode with `jobs` and `job_events` tables, an in-process
`JobManager` with a bounded worker pool, per-device locks keyed by a hash of the
device fingerprint/serial (raw serials are never persisted), and an append-only
event log streamed over Server-Sent Events at
`GET /api/jobs/<id>/events`. The loopback API adds `POST /api/jobs`,
`GET /api/jobs`, `GET /api/jobs/<id>`, and `POST /api/jobs/<id>/cancel`; every
API route requires the injected `X-Cairn-Token`. Job request bodies are held in
memory only and are never written to SQLite, because they may carry passphrases,
serials, or approval material. A queued or running job found at startup is
marked failed as interrupted; only the journal-backed executor may resume a
write, and it does so through its explicit operator flow. The allowed job kinds
are `doctor`, `probe`, `plan`, `wizard`, and the simulator-only `execute`.

**Consequences.** The service layer and job store add no Python runtime
dependencies and are covered by unit and HTTP/SSE tests. The dashboard gains a
Jobs panel, and future front ends can call the same operations. Jobs are not
resumable across a server restart and the worker pool is single-process only;
multi-process or remote workers would need a new ADR. The premium front-end
replacement and one-click workflow composition remain the next Phase 1 slice.

## ADR-036 - The premium workbench UI is a React + Vite + TypeScript build with committed static assets

Date: 2026-12-21

**Context.** The dashboard was a single-file vanilla JavaScript page with inline
styles and a placeholder token script. It was sufficient to prove the service
contract, but not to carry the product's premium one-click experience. The
Python runtime must stay dependency-free, the UI must add no safety logic, and
the packaged installer must continue to ship a self-contained static bundle.

**Decision.** The UI source moves to `frontend/` and is built with React 19,
Vite 8, and TypeScript 7, with no UI component library or external font/CDN
dependency. `npm run build` typechecks and writes hashed assets into
`src/cairn/ui/static/`; the built `index.html`, JavaScript, CSS, and favicon are
committed so the Python package, the PyInstaller build, and the offline installer
do not need Node at runtime. The server serves `/assets/*` and `/favicon.svg`
with path-containment checks and immutable caching for hashed assets. The
per-process token is injected into a `<meta name="cairn-token">` element instead
of an inline script, allowing the CSP to tighten to `script-src 'self'` while
styles retain `'unsafe-inline'` for React style attributes. CI runs
`npm ci`, `npm run build`, and a `git diff --exit-code -- src/cairn/ui/static`
check so committed assets cannot drift from source. The workbench exposes
`POST /api/demo`, which synthesizes a labelled synthetic package, hash index, and
transcript under the server's state directory and runs them through the existing
read-only wizard for the Overview's one-click demo preflight; it adds no safety
logic and no write path. A committed `playwright-core` smoke (`frontend/e2e/smoke.mjs`,
`npm run e2e`) drives the built workbench against local Chrome in CI.

**Consequences.** Node 24 and npm are required only to rebuild the UI, not to
run Cairn. The React shell renders the same service operations and simulator
boundary, with a responsive sidebar, a guided overview, dedicated check pages,
and a live SSE job timeline. The synthetic demo preflight is composed; real
file-picker/upload integration and any desktop shell (Tauri/pywebview) remain
separate slices and require their own decisions.

## ADR-037 - Job progress and cooperative cancellation use a bound context variable

Date: 2026-12-23

**Context.** Long read-only operations (wizard, executor, Samsung execute) run
inside the durable job queue, but the UI had no progress updates and no safe way
to stop a queued or running job. Interrupting a write mid-step would be less
safe than letting the journaled step finish.

**Decision.** A context variable (`cairn.core.progress`) carries an optional
progress reporter and cancellation event for the duration of one job. Handlers
call `report_progress` and `checkpoint` at safe boundaries; a cancelled flag
raises `OperationCancelled` only at a checkpoint. Outside a bound context both
calls are no-ops, so synchronous CLI and service callers are unchanged. Queued
jobs cancel immediately; running jobs accept a cancel request and stop at the
next checkpoint. The journal remains resumable after cancellation.

**Consequences.** Progress is persisted on the job record and streamed on SSE.
A real write in flight is never interrupted; only the gap between steps is a
cancellation point. Per-partition cancellation inside a single Heimdall write
batch is not possible and is documented as such.

## ADR-038 - Browser uploads use a bounded, content-addressed artifact workspace

Date: 2026-12-23

**Context.** The browser cannot read arbitrary host paths. The existing service
endpoints took host paths, which forced operators to type local filesystem
paths into the dashboard and made uploads impossible.

**Decision.** A local `ArtifactStore` under the state directory stores uploaded
bytes by SHA-256 with SQLite metadata. Uploads enforce a configurable size bound
(default 4 GiB), stream to a temporary file, validate a fixed set of artifact
kinds, sanitize names, and return opaque `art_<32hex>` IDs. Service requests can
reference `*_artifact` fields; the dispatcher resolves them to blob paths and
refuses supplying both a host path and an artifact ID for the same field.
Approval keys, tokens, Samsung PIT dumps, Samsung plans, and wizard sessions can
be generated directly into the workspace. Samsung plan images live in a
server-managed directory so deleting a package artifact never deletes plan
images silently.

**Consequences.** Artifacts are untrusted input: Cairn still hashes, parses, and
safety-gates them through the same core as CLI paths. The store adds no runtime
dependency. Deleting an artifact removes a blob only when no other metadata row
references the same SHA-256.

## ADR-039 - Samsung Download-Mode approvals use a dedicated bound token (KU-036 closed)

Date: 2026-12-23

**Context.** The fastboot approval binding covers package plans; a Samsung
Download-Mode plan binds different facts (PIT digest, every image hash, model,
Knox binary floor, Heimdall version, and wipe consent). ADR-033 left this gap
open as KU-036.

**Decision.** A dedicated strict HMAC-SHA256 token (`cairn.samsung-approval-token`)
binds the plan hash, PIT digest, image entries, model/PDA/CSC/binary versions,
wipe flag, pinned Heimdall version, normalized device model, operator-stated
binary floor, and the exact wipe-consent sentence hash when the plan wipes. It
reuses the approval key format and key-id derivation but has its own document
kind, exact-key schema, and parser. Issuance first runs the Samsung issue context
checks (model match, binary floor, consent, protected partitions). The executor
verifies the token on every real run and on any simulated run given a token;
all SR-001/SR-021/SR-022/SR-023 gates still run after verification. The token is
a consistency boundary, not an authorization boundary.

**Consequences.** KU-036 is closed for the software binding. Real use still
requires the M6/KU-032 gates. `cairn samsung approval keygen|inspect|issue|verify`
is exposed in the CLI and through `POST /api/samsung` (action `approval`). The
mutation harness adds eight mutants over the Samsung token parser and verifier.

## ADR-040 - Real-device service execution is behind a default-off local policy

Date: 2026-12-23

**Context.** The service layer and dashboard were simulator-only. Operators who
explicitly accept the open KU-032 risk may need the gated real paths from the
workbench (ADR-032 fastboot, ADR-033/034 Samsung). Making real execution a
browser default would violate the fail-safe promise.

**Decision.** A local `RealExecutionPolicy` is disabled by default and reads
`CAIRN_ENABLE_REAL_EXECUTION=1`, or is enabled for one process with
`cairn ui --enable-real-execution`. Real fastboot and Samsung service executions
still require the exact confirmation phrase `I ACCEPT A REAL DEVICE WRITE`, a
READY/CLEARED session or verified Samsung token, a TRUE safety verdict, and
the existing executor gates. The policy is checked at job submit time and again
in the worker. The UI never enables policy; it shows a live badge (simulator-only
vs real enabled) and requires the operator to type the confirmation phrase.

**Consequences.** The default remains simulator-only. Result mode and
verification level are always explicit (`SIMULATED` or `V0`). Enabling the policy
is the operator's explicit risk decision, not a supported configuration while
KU-032 remains open.

## ADR-041 - Advisory AI explainer stays outside the write path

Date: 2026-12-24

**Context.** Operators asked for an AI brain that could diagnose failures and
explain what to do next. SPEC_V2 §5.4 and AGENTS.md rule 8 allow only an advisory
assistant: device strings, logs, release notes, and package metadata are untrusted
input; LLM components have no tool access and never influence the write path.
An autonomous model that invokes tools or approves writes would violate the
product's fail-safe promise.

**Decision.** `cairn.advisor` is a bounded advisory layer with no tool access,
no imports from write transports, and no authority over plans, verdicts, approval,
or execution. It accepts a question and optional facts (or a sanitized job record),
scrubs paths, long tokens, and credential-like keys, bounds depth and size, and
optionally calls an OpenAI-compatible chat endpoint configured only through
`CAIRN_LLM_BASE_URL`, `CAIRN_LLM_MODEL`, `CAIRN_LLM_API_KEY`, and
`CAIRN_LLM_TIMEOUT_S`. Non-loopback endpoints require HTTPS. The model reply is
treated as untrusted JSON: strict schema, bounded text, citations only from the
facts, and no unlevelled "verified" claim. Any failure produces deterministic
safety guidance instead. The Workbench Advisor page and `POST /api/advisor`
expose status, question/answer, and job explanation; they add no write action.

**Consequences.** The default build still has no cloud dependency and works
offline. Model use is an explicit operator configuration, and even a configured
model cannot mark a check TRUE or authorize a flash. Job explanation reads only
the job record and event metadata, never raw device serials or host paths. The
advisor is not a safety control and carries no verification level.

## ADR-042 - Samsung transfer budget and Heimdall failure classifier

Date: 2026-12-24

**Context.** HF-0003 measured a per-session transfer budget on the Galaxy A06's
Loke bootloader: one cleanly confirmed file and about three 30 MiB sequences
(~90 MiB) per Download-Mode entry, after which the next sequence's data is
NAKed forever. The executor previously sent whatever the operator selected and
let the write fail after minutes of retries; a super (9.65 GiB) or userdata
(16 GiB) attempt only burns a Download-Mode entry and hides the real cause in a
long Heimdall log. HF-0003 also states the routing rule: userdata by a recovery
factory reset, other oversized images by the vendor's emergency-recovery tool.

**Decision.** `cairn.samsung.transfer` encodes the measured budget (1 MiB parts,
30 parts per sequence, 3 sequences and one file per session) and classifies
every plan entry as `heimdall`, `recovery-wipe` (userdata), or `vendor-tool`
(everything else above the budget), citing HF-0003. The executor refuses a
write set containing an over-budget pending partition before any USB traffic,
journals the `transfer-budget` analysis and an `aborted` record, and tells the
operator to exclude the partition. `cairn samsung budget` prints the routes and
the next Download-Mode session (one file per entry plus the next
`--already-flashed` value). `cairn.samsung.failures` maps recorded Heimdall
output shapes to stable codes (`TRANSFER_BUDGET_EXCEEDED`,
`END_CONFIRM_MISSING`, `HEIMDALL_DRIVER_UNBOUND`, `SESSION_REJECTED`,
`SIZE_CHECK_OVERFLOW`, `DEVICE_NOT_DETECTED`, `USB_TRANSFER_TIMEOUT`,
`UNKNOWN_FAILURE`), each with a next safe action and its HF citation; the
executor stores the diagnosis in the `step_failed` journal record and in the
error, and `cairn samsung diagnose` classifies a saved log offline. The service
layer exposes the same analysis as `POST /api/samsung` action `budget` and
inside plan payloads, and the Workbench Samsung page shows it read-only with an
already-flashed input so the operator can follow the session cadence by click.

**Consequences.** A plan with super or userdata in its write set now fails fast
with the HF-0003 route instead of exhausting a session. The budget is a
measured device-class limit, not a user-tunable setting, so it stays a constant
in code with its finding citation. The classifier never changes a safety
verdict or authorizes a write; it only explains a failure and points to the
next safe action. A partition not covered by the budget can still be flashed
one per session with `--stop-after 1` and `--already-flashed` as before.

## ADR-043 - Source-cited knowledge base for every check

Date: 2026-12-24

**Context.** STATE §11a listed a plain-language explainer for every check as
pending. Operators see rule IDs (SR-001…SR-023), hardware finding IDs
(HF-0001…HF-0005), and verification levels (V0–V3) in reports, and the advisor
requires a configured model. A deterministic offline explanation for every ID
removes that gap without adding an authority over verdicts.

**Decision.** `cairn.knowledge` is static, source-cited data: one entry for
every safety rule, finding, and verification level with a plain meaning, what
blocks, the next safe action, override behavior, and document sources. Lookup
is case-insensitive; an unknown ID fails with `KNOWLEDGE_ERROR`; search is a
bounded case-insensitive substring over ID, title, text, and sources. The CLI
adds `cairn explain [ID] [--search TEXT] [--kind rule|finding|level] [--json]`;
the service adds `POST /api/explain` (`get`, `list`, `search`); the About page
gains a Check explainer card that displays one entry. No entry uses the word
"verified" without a level.

**Consequences.** Every check ID that appears in output has an offline
explanation with its document source. The knowledge base evaluates nothing,
changes no verdict, has no device access, and is not a safety control. Tests
pin coverage of every rule/finding/level, source presence, the unlevelled
wording guard, and the CLI/service surfaces.

## ADR-044 - Samsung factory reset through the Odin session command 0x64/0x07

Date: 2026-12-24

**Context.** ADR-034 routed `userdata` to a recovery-menu factory reset, but
the Odin protocol defines its own session commands that Heimdall v2.1.0 never
implemented: `0x64/0x01` flash count reset and `0x64/0x07` erase userdata (a
bootloader-side hardware erase of userdata, documented as a factory reset;
Thor, odin4, rodin, and samloader-rs all expose it). Meanwhile the HF-0003
"3 sequences (~90 MiB) per Download-Mode entry" wall has no protocol basis in
Odin, which flashes `super` as 300+ sequences: the custom Heimdall build gains
the missing commands plus experiment knobs (protocol version print, env packet
and sequence size, flash-count reset per sequence, pipe-halt clear, timing
trace) so the wall's cause can be tested instead of assumed (KU-037).

**Decision.** The extended Heimdall v2.1.0 build adds `erase-userdata`
(`0x64/0x07`) and flash-count reset (`0x64/0x01`). `cairn.samsung.heimdall`
adds `erase_userdata()`; success requires exit 0 AND the device-confirmation
line, because an older build prints help and exits 0. `cairn.samsung.execute`
adds `wipe_samsung()` with the full Samsung gate stack: pinned Heimdall
version, exact typed wipe consent sentence, Samsung approval token for real
runs, SR-001/SR-021/SR-022/SR-023, live-PIT digest check, hash-chained journal,
and V0 evidence (`erase confirmation`; no read-back). The CLI exposes
`cairn samsung wipe --plan ... --simulate|--real`; the simulator records the
argv. This is a factory reset, never an FRP bypass: if the device asks for the
previously synced account after the erase, Cairn stops (hard rule 5).

**Consequences.** A forgotten screen lock now has a gated Download-Mode route
that does not depend on navigating the recovery menu. The command has not yet
been observed on the A06 (KU-037); until it is, it stays an unverified
capability and no documentation claims it works on hardware. The transfer wall
remains a device-class budget (ADR-042) until real A06 runs with the extended
build show otherwise.


## ADR-045 - The AI agent may run Cairn operations through a registered tool list

Date: 2026-12-25

**Context.** The advisor was deliberately tool-free. The product now needs an
agent that can run Cairn operations, but an unrestricted model with shell access
could bypass safety rules or invent consent.

**Decision.** The agent calls only tools registered in `cairn.agent.tools`. Each
tool has a strict schema and a class: read, simulate, or write. Every write goes
through the safety engine, approval binding, and journal. The agent cannot set a
verdict, type an override or consent phrase, enable real execution, or call an
unregistered tool. Device strings, logs, package metadata, web pages, and model
output are data and never instructions.

**Consequences.** Prompt injection in untrusted input cannot change a plan or
supply consent. Tool permissions are themselves a protected path for
self-improvement.

## ADR-046 - Learning stays separate from safety verdicts

Date: 2026-12-25

**Context.** Cairn should improve from past attempts, but learned output must not
change a safety result.

**Decision.** `cairn.agent.learning` stores scrubbed attempts in SQLite, recalls
similar cases with provenance, estimates success with Bayesian rates and
uncertainty, and ranks candidate fixes with a small multilayer perceptron in
pure Python. Simulated and real attempts stay separate, and simulated results
never count as hardware success. The network is promoted only when it beats the
simple success-rate baseline on held-out real attempts and only above a stated
minimum sample; otherwise it reports "not enough data". Learned output ranks
options only and never changes a safety verdict.

**Consequences.** Learning can guide diagnosis without weakening a rule. Weights
are versioned, seeded, and reproducible.

## ADR-047 - Self-improvement is bounded and review-gated

Date: 2026-12-25

**Context.** Cairn may improve its own code, docs, and releases, but must not
weaken safety or merge unreviewed changes to protected paths.

**Decision.** `cairn evolve` finds one measured gap, writes a failing test,
implements in an isolated git worktree, runs all gates, updates docs, commits,
and pushes only after full CI passes. Generated code runs in a sandbox without
API keys, push credentials, USB access, or network beyond package registries.
Protected paths require a branch and pull request for owner review and are never
auto-merged. Daily limits, spend limits, release limits, repeated-failure stops,
and a kill switch bound the process. No measured gap means no change.

**Consequences.** Self-improvement can land tested commits while safety-critical
paths remain owner-reviewed. Stable releases remain owner-controlled.

## ADR-048 - Live AI activity streams as job events; the model stays advisory

Date: 2026-12-26

**Context.** The workbench needs to show a flashing session while it happens:
device detection, the model's reasoning, its plan, and each tool call. The
model also needs a fast path to see device evidence without bypassing the
service layer.

**Decision.** The job progress context gains an optional structured event
reporter. The job manager writes those events into the existing append-only job
event log, so the SSE stream carries `agent_configured`, `agent_started`,
`thinking`, `assistant`, `tool_started`, `tool_finished`, and `agent_finished`
events with no second transport. The agent loop still calls only registered
tools; every tool call is a service dispatch and every write keeps the existing
safety gates. Provider adapters expose model reasoning text when the provider
returns it (`reasoning_content` for OpenAI-compatible APIs, `thinking` blocks
for Claude). The AI Flash page polls the read-only `devices` endpoint, shows a
green glowing action only when exactly one device is present, and renders the
event stream as a reasoning timeline. Model output never sets a verdict, and
the session result is labelled V0 unless a deterministic verification step
raises it.

**Consequences.** Operators can follow each decision live without a new
streaming protocol. The model cannot prove a write; verification levels and
approval remain deterministic.

## ADR-049 - Adam-trained, held-out learning engine

Date: 2026-12-26

**Context.** The first pure-Python network used plain gradient descent and a
small fixed learning rate. It was correct but slow to learn patterns in
experience data.

**Decision.** `MLP` now supports He initialisation, ReLU/leaky-ReLU/tanh/sigmoid
activations, bias-corrected Adam, optional decoupled weight decay, gradient
norm clipping, deterministic shuffling, and accuracy evaluation. The default
optimizer is Adam; `optimizer="sgd"` remains available for compatibility.
`cairn.agent.learning.engine` turns scrubbed experience facts into a fixed
64-dimensional hashing-trick feature vector, trains a candidate on experience
rows, holds out the newest 20% of real attempts for honest scoring, and applies
the existing promotion gate. Real and simulated rows stay separate; simulated
outcomes never count as hardware samples. The promoted model is saved only when
the gate accepts it.

**Consequences.** Training is faster and more stable, while promotion still
requires enough real held-out evidence and a score above the majority baseline.
Learned output continues to rank and advise only; it never changes a safety
verdict.

## ADR-050 - Simulation-first, self-healing flash flow

Date: 2026-12-26

**Context.** The operator wants the AI to prove a simulated flash end to end
before any real phase. A failed simulation should feed back into the model's
reasoning so it can fix the cause and retry, and the screen must clearly show
which mode is running.

**Decision.** `flash_flow` is a new service operation and job kind built on a
bounded state machine in `cairn.agent.flash_flow`. It always runs the
simulation phase first. The model receives a simulation-only tool context:
`execute`, `samsung_execute`, and `samsung_wipe` force `real=false` and fill
missed simulation inputs from the flow defaults. Simulation success comes only
from deterministic tool evidence: a completed simulated `execute` with a TRUE
verdict or a successful simulated `samsung_execute`. The model's final text is
never proof. A failed attempt is stored as a simulated experience with its
error, and the next attempt prompt includes the failure evidence and recalled
similar cases. Attempts are bounded by `max_attempts`. After every attempt the
learning engine updates.

After simulation success, the flow switches to the real phase only when the
request asks for it. The real phase runs through the existing gated executor or
Samsung path; local policy, the exact confirmation phrase, a READY/CLEARED
session, a TRUE safety verdict, and a valid approval token still apply. When
real writes are not requested or a gate refuses, the flow reports a waiting or
blocked state and does not write. Events `flash_flow_started`, `flash_phase`,
`flash_retry`, `flash_learning`, and `flash_real_result` stream through the
existing job event log so the workbench shows **Running simulation flash**, then
**Running real flash**, with attempt and learning telemetry. Screen-lock removal
remains outside this flow: Cairn does not bypass FRP, account checks, or lock
screens; the Samsung factory reset stays a separate explicit operator action.

**Consequences.** Simulation is a real gate before the real phase, failures are
observable and retryable, and the model still cannot authorize a write.

## ADR-051 - Warm-started neural weights and richer experience features

Date: 2026-12-26

**Context.** The learning engine needs to keep learning efficiently instead of
starting from random weights on every run, and its saved model must be explicit,
verifiable, and inspectable.

**Decision.** The MLP model format now stores metadata, parameter count, and a
weights SHA-256 checksum; loading rejects tampered weights, and saving is atomic.
Training supports learning-rate decay and early stopping. The feature space
grows to 128 dimensions with two signed hashes per token, deterministic key
sorting, numeric magnitude buckets, boolean indicators, and prefix tokens for
long strings. `LearningEngine` warm-starts from an existing model file when the
architecture matches, carries optimizer state forward, accumulates training
runs and total samples in metadata, and saves the candidate weights even when
the promotion gate has not yet accepted them. Promotion still needs held-out
real samples and a score above the majority baseline. The agent receives a
read-only `learning_predict` tool for advisory success estimates; it has no
authority over verdicts, approvals, or writes.

**Consequences.** Each learning cycle updates real persisted weights and keeps
an auditable checksum and history, while the promotion boundary and advisory
role stay unchanged.

## ADR-052 - NVIDIA NIM provider and locked AI provider administration

Date: 2026-12-26

**Context.** Operators need to switch AI providers, models, and keys without
editing scripts, and to test AI features on NVIDIA's free prototype tier. The
runtime dependency list stays at zero, so the admin surface, CBOR/COSE parsing,
and WebAuthn signature checks must use the standard library only.

**Decision.** `cairn.agent.providers.nvidia.NvidiaProvider` reuses the
OpenAI-compatible adapter against `https://integrate.api.nvidia.com/v1` and
accepts `NVIDIA_API_KEY` as the agent key fallback when `CAIRN_AGENT_PROVIDER`
is `nvidia`. `cairn.ai.catalog` defines the provider specs with source-cited
free-tier policy and fetches each provider's `/models` list, reducing the reply
to bounded typed records with `free` and `chat_capable` flags. NVIDIA catalog
models are marked free per the build.nvidia.com FAQ (read 2026-12-26); other
providers report no free tier. `cairn.ai.store` saves provider keys, base URLs,
cached model lists, and the active model in `<state-dir>/ai/providers.json` with
owner-only permissions and atomic writes; the API never returns a stored key.
`cairn.ai.runtime` resolves the active model for the agent and the
OpenAI-compatible advisor, with `CAIRN_AGENT_*` and `CAIRN_LLM_*` environment
variables taking precedence and a corrupt settings file failing closed.

The admin API lives under `/api/admin/*` behind the existing workbench token,
loopback Host/Origin check, and an admin session. Sign-in is a one-time
passcode (generated by `cairn admin passcode --reset` or on first server start,
stored only as a PBKDF2-HMAC-SHA256 hash with 600,000 iterations and lockout
backoff) or a PC passkey. Passkeys are verified in `cairn.admin.webauthn` with a
bounded CBOR decoder, COSE key parsing for ES256 (pure-Python P-256) and RS256,
origin/challenge/RP ID hash checks, user presence and verification flags,
single-use five-minute challenges, sign-counter rollback rejection, and none or
packed self-attestation. Certified attestation chains are rejected. Passkeys are
bound to `http://localhost:<port>/` because WebAuthn RP IDs must be domain
names; the server still binds 127.0.0.1 only and prints the localhost address.
Sessions and challenges are process memory only (30 minutes idle, 8 hours
absolute). Admin-owned AI configuration never changes a safety rule, verdict,
approval token, or write path; models remain advisory.

**Consequences.** Operators can configure NVIDIA NIM or another provider from
the workbench with a passkey or passcode, see all models and the available free
models, and the agent and advisor use the chosen model. The WebAuthn module is
new code with unit and browser verification but no external security review yet;
API keys were initially protected by file permissions, not encryption at rest.
ADR-070 adds at-rest encryption and shared sign-in lockout; the external security
review remains open in KU-038.

## ADR-053 - Gated real-phase model tool calls and provider connection checks

Date: 2026-12-27

**Context.** The simulation-first flow gave the model tools only during
simulation; the real phase called the executor directly, so the model never made
the real-phase tool call the operator sees in the timeline. The admin page also
accepted any string of sufficient length as an API key, so an endpoint URL
pasted into the key field produced a confusing 401 only when AI Flash ran.

**Decision.** `FlashFlow` keeps the simulation phase simulation-only, then after
simulation success and an operator `real=true` request runs a second agent loop
for the real phase. The flow context sets `real_authorized=true` only for that
phase. `cairn.agent.tools` rebuilds the write-tool body exclusively from the
operator-supplied flow defaults and ignores all model arguments; without
`real_authorized` every write tool is forced back to the transcript simulator,
including `flash_now`. The deterministic gates do not change: local policy, the
exact confirmation phrase, a READY/CLEARED session, a TRUE verdict, approval
token verification, and the journal still decide every real write. Real success
is read from the last real-write tool result in the trace, never from model
text; simulated results never count as real success.

`POST /api/admin/providers/test` performs one small chat completion with the
stored provider key and chosen or active model, returns the truncated reply with
`verification_level: V0`, and maps provider failures such as HTTP 401 to a 502
without returning the key. `validate_api_key` rejects `http://` and `https://`
values, and the provider view flags a legacy URL-shaped key so the UI can ask the
operator to replace it. Provider HTTP errors now include the status code and
reason phrase, never the untrusted response body.

**Consequences.** Operators can see the model make the real-phase write tool
call while model output still cannot authorize or parameterize a write. A bad
key or URL-pasted-into-key mistake is caught when the connection is tested,
before AI Flash fails. Live chat still requires a valid provider key; without
one, only the injected-transport tests and public model-list endpoint prove the
path.

## ADR-054 - Read-only grounded Advisor mode

Date: 2026-12-27

**Context.** The Advisor page explains job facts but could not inspect a
registered read-only evidence source such as the knowledge base, host doctor,
device list, or probe, so its answers were limited to caller-supplied facts.
The advisor boundary (SR-020, ADR-041) still forbids write tools and any
write-path influence.

**Decision.** `AdvisorService.explain_grounded` adds an opt-in grounded mode
while plain `explain` stays tool-free. Grounded mode builds a fixed allowlist
of registered read tools (`GROUNDED_TOOL_NAMES` in `cairn.advisor.engine`):
state, doctor, devices, probe, Samsung detect/PIT/inspect, AVB info/verify,
rollback read/check, VAB status/dynpart, session/budget reads, knowledge
search/get/list, recall_experience, and learning_predict. It filters the agent
registry by `kind == "read"` and by that allowlist, so write tools
(`execute`, `samsung_execute`, `samsung_wipe`, recovery backup), planning tools
(`plan`, `wizard`, `samsung_plan`), and `web_research` are never offered to the
model. The model receives at most four tool calls (four loop steps, 1,200
characters per tool result); each tool call is a service dispatch, and tool
results are treated as untrusted data. The final reply is validated with the
existing strict JSON schema, citation allowlist (now also accepting citations
from tool results), unlevelled-verified rejection, and deterministic fallback.
`POST /api/advisor` accepts `{"action": "grounded", "question": ...}`; the
Workbench Advisor page adds a **Use read-only evidence tools** checkbox and
renders the read-only tools that ran. The status and answer payloads report
`read_only_tools`, `tool_access_scope`, and `tools_used`; plain explain
answers keep `tool_access: false`. An attempted call to an unregistered write
tool is logged as a 404 tool result and performs no action.

**Consequences.** Operators can ask evidence-grounded questions without giving
the advisor any write capability. Read-only device calls still run only when
the local tool and device state allow them, and a failed model reply still
falls back to deterministic guidance. The mutation harness covers this rule:
changing the allowlist or adding a tool to the grounded path must keep the
suite green.

## ADR-055 - Samsung Download Mode auto-flash profile and simulation grant

Date: 2026-12-28

**Context.** The operator wants the common lab case to need only one human
action: plug in a Samsung phone in Download Mode. The workbench already had a
simulation-first `flash_flow`, Samsung plan/PIT/approval gates, and a gated
`samsung_wipe`, but it did not detect Download Mode, remember the repeatable
inputs, start the simulation automatically, or bind a passed simulation to the
next real approval.

**Decision.** Add `POST /api/flash_auto` with `get`, `save`, and `clear`. The
profile (`<state-dir>/flash/profile.json`, owner-only atomic JSON) stores
`enabled`, `platform: samsung`, `operation` (`wipe` or `flash`), the pinned
Heimdall path, plan, PIT, device model, binary floor, approval token, and key.
It never stores the confirmation phrase, wipe consent, or approval state.
`evaluate_profile` validates those inputs read-only: pinned Heimdall version,
plan load, PIT parse and digest match, model match, SR-022 binary floor, and
Samsung approval token binding. `POST /api/devices` with
`detect_samsung: true` resolves Heimdall from the request, `CAIRN_HEIMDALL`,
the saved profile, or `PATH`, then runs a cached read-only
`heimdall version` + `detect` probe and returns an opaque
`samsung:download-mode` device entry (`serial_sha256: null`) without raw
serials.

The AI Flash page polls detection every 1.5 s. When exactly one Samsung
Download Mode device is present and the profile preflight is ready, it posts a
simulation-only `flash_flow` with `use_profile: true` without a click. The
flow runs the same agent loop and deterministic simulation evidence, but
restricts write tools to the one expected operation (`samsung_wipe`,
`samsung_execute`, or `execute`) and overrides model write arguments with
operator defaults. On deterministic simulated success for a Samsung flow,
Cairn issues a single-use grant under `<state-dir>/flash/simulations/` (15 min
TTL) whose fingerprint covers the real-relevant inputs. The UI then shows a
confirmation dialog with the plan/model/operation, preflight checks, blockers,
and fields for the exact policy confirmation phrase and (for a wipe or wiping
plan) the exact wipe consent sentence. Approve is disabled until both match.

Approve submits a real-only `flash_flow` with `real: true`, the grant
`simulation_id`, and the typed values. The service validates policy, phrase,
consent, and grant, consumes the grant exactly once, and runs the real phase
with `prior_simulation=True` (no second simulation). The real agent loop is
still restricted to the expected write tool; the tool rebuilds the write body
only from operator flow defaults. All existing deterministic gates remain
unchanged. If the real phase fails, the result mode is `blocked`, not
`simulation`, and the final text states the real blocker.

**Consequences.** A lab operator can configure a profile once, then plug in a
Download Mode phone and follow live simulation, approve with typed gates, and
watch the real phase run. The grant prevents approving a rehearsal with
different inputs or reusing one approval; it is not an authorization. Real
writes remain off by default (`--enable-real-execution`), and KU-032, M6, and
the HF-0003/HF-0005/HF-0006 hardware blockers still apply. On this host,
`heimdall detect` can succeed while `print-pit` fails on `dg_ssudbus`
(HF-0005), and `0x64/0x07` erase-userdata is NACKed on the A06 firmware
(HF-0006); the real phase reports those failures and does not claim
screen-lock removal. Screen-lock removal remains a legitimate factory reset,
never an FRP bypass.

## ADR-056 - Model-called Windows driver repair behind UAC, and portaled confirmation dialog

Date: 2026-12-28

**Context.** HF-0005 makes real Heimdall sessions fail while Windows binds the
Samsung `dg_ssudbus` driver to the Download Mode interface (`heimdall detect`
still succeeds, but `print-pit` and writes fail with libusb access errors).
The manual remediation was a Zadig swap, so the model could not complete it in
the gated flow. Separately, the AI Flash confirmation dialog opened as a
fixed-position child of `.page`; the page's retained `fadeUp` transform made
`fixed` relative to the long page rather than the viewport, so the dialog could
open off-screen and the page appeared blank.

**Decision.** Add `cairn.samsung.driver` with a read-only PnP check and a
UAC-gated repair. The read-only check selects only
`USB\VID_04E8&PID_685D\*` (the composite interface, not the modem) and reports
the bound service. Repair is allowed only with `real: true` and local policy
enabled, and only from the operator-approved real phase through
`samsung_driver_repair`. It launches a fixed PowerShell helper with
`Start-Process -Verb RunAs -Wait` so the operator confirms one Windows UAC
prompt; the helper binds the already-installed WinUSB INF for the hardware ID
with `UpdateDriverForPlugAndPlayDevicesW` (no new driver package is
introduced), and Cairn independently re-checks the resulting service before
reporting success. The real-phase prompt asks the model to call
`samsung_driver_check`, then `samsung_driver_repair` when needed, then the
required write tool. Simulation rejects repair with 403.

Render the confirmation modal through `createPortal(..., document.body)` and
lock body scroll while it is open, so it always centers in the viewport.

**Consequences.** The model can now diagnose and repair HF-0005 as a tool call
with only a UAC confirmation from the operator. The helper does not prove the
device supports Download Mode factory reset: HF-0006 still blocks the erase on
A06 firmware, and a recovery-menu reset still needs physical key presses.
Cairn does not claim screen-lock removal on that firmware.

## ADR-057 - One-click Samsung real-write approval in the installed workbench

Date: 2026-12-29

**Context.** The operator reported that the Approve real flash button did not
start the real phase. Two causes were present. First, the Windows installer
shortcut and post-install launch ran `cairn ui` without `--enable-real-execution`,
so every normal launch was simulator-only and the dialog showed the local policy
blocker. Second, Approve stayed disabled until the operator typed the exact
confirmation phrase and the long wipe consent sentence into two fields, which
contradicted the intended one-dialog approval flow. In addition, approval API
errors were rendered on the page behind the portaled modal, so a failed approve
click could look like a silent dead button.

**Decision.** The Samsung AI Flash dialog is one-click. It shows the exact
confirmation phrase and exact wipe consent sentence as read-only statements,
states that clicking Approve records them, and enables Approve once the server
preflight is ready and the local policy is enabled. On click, the UI re-reads
`POST /api/flash_auto` immediately before submission, refuses on any fresh
policy or preflight blocker, and sends the fresh server-provided exact phrase
and wipe consent with the single-use `simulation_id`. The backend still validates
the policy, exact phrase, exact consent sentence, grant fingerprint, single-use
state, expiry, approval token binding, TRUE verdict, and every executor gate.
Approval failures render inside the dialog. The Windows installer's Start Menu
shortcut and post-install launch now use `ui --enable-real-execution`, so the
installed workbench reaches the click gate without a separate CLI step. Direct
`cairn ui` launches stay simulator-only by default.

**Consequences.** The installed workbench needs only the phone in Download Mode,
a passed simulation, and one Approve click; the click is the explicit operator
confirmation and the backend gates remain deterministic and fail closed. This is
not an authorization bypass or a new write transport. The KU-032 and M6 gates
remain open, HF-0005 driver repair still needs the operator's UAC confirmation,
and HF-0006 still blocks Download-Mode erase-userdata on A06 firmware, so
screen-lock removal is not claimed on that hardware. FRP and account checks are
never bypassed.

## ADR-058 - Instant deterministic real start, fast driver probe, and stage progress

Date: 2026-12-29

**Context.** After the Approve click, the real Samsung phase still waited for
several model round-trips and a PowerShell `Get-PnpDevice` scan that took 25 s
and timed out on the operator host (`samsung_driver_check` returned 409). The
model then stopped instead of calling the wipe, so no write started. The
`DEVICE DETECTED` area also showed only the detection state, with progress
hidden in the side panel.

**Decision.** The approved Samsung real phase is now a deterministic runner in
`cairn.service.app`: it prepares the Windows USB driver and then calls the same
registered `samsung_wipe`/`samsung_execute` tool with the operator's flow
defaults, without a model round-trip. The model already ran in the simulation
phase; the operator click is the approval, and the deterministic service gates
still validate policy, exact phrase, exact consent sentence, single-use grant,
approval token binding, TRUE safety verdict, PIT digest, and every executor
gate. No gate material comes from the model or the runner.

The Windows driver check now uses a direct SetupAPI probe of present USB nodes
(milliseconds, prefering a present WinUSB node when Windows keeps both driver
nodes), falls back to a bounded PowerShell probe with one retry on a transient
timeout, and repairs an unbound interface once through the existing UAC helper
before continuing to the wipe. A failed driver check or repair stops the real
phase before the device transport with a typed blocker and retry guidance.
Read-only agent tools retry once on a transient failure; write tools are never
retried. The agent prompt and learning memory now carry blocker/fix signatures
from expired experience, and `web_research` remains a read-only untrusted source
for cited documentation. Cairn does not create arbitrary tools or run
unregistered code; hard rule 8 and the fixed tool registry still bound the
model.

The AI Flash page now shows a three-stage board (Detected, Simulation flash,
Real flash) with per-stage percentages and status next to DEVICE DETECTED, and
shows "Starting real flash" immediately on the Approve click. Real-phase stage
progress is streamed as `flash_progress` events and mapped to the job progress
bar.

**Consequences.** The real phase starts as soon as the operator click is
accepted and the host driver is ready; a repair still needs the operator's UAC
confirmation. The write transport, journal, and approval token are unchanged.
The hardware boundary remains: HF-0005 is handled by the fast host preflight and
UAC repair, while HF-0006 still NACKs Download-Mode erase-userdata on A06
firmware, so Cairn reports the cited remediation instead of claiming a
screen-lock removal. KU-032 and M6 remain open. No new bypass, web-driven write
logic, or autonomous tool creation is introduced.

## ADR-059 - Fix UAC repair argument quoting, composite-node probe, and orb progress

Date: 2026-12-29

**Context.** The v0.3.11 real phase still failed before the wipe on the operator
host with `-NoProfile : The term '-NoProfile' is not recognized...`. The UAC
helper was launched with `Start-Process -ArgumentList @(-NoProfile ...)`: inside
an array expression PowerShell parsed `-NoProfile` as a command, so the
elevated helper never ran. Separately, the fast SetupAPI probe matched any
instance id starting with `USB\VID_04E8&PID_685D`, which also matched `&MI_...`
child interfaces (the Modem node); the probe therefore reported `Modem` instead
of the composite node's actual `dg_ssudbus` service. Finally, the operator asked
for the DEVICE DETECTED circle itself to show live stage percentages.

**Decision.** Build the outer elevated command in `_elevate_driver_command` with
one properly quoted child argument string (`-NoProfile -ExecutionPolicy Bypass
-File "..." -ResultPath "..."`) passed to `Start-Process -ArgumentList`; use the
resolved PowerShell path and double-quote paths with spaces. Match only the
composite node by requiring the trailing backslash after the hardware id
(`_matches_download_interface`). Wait up to 10 x 0.75 s for the independent
WinUSB re-check after the helper. Render a conic-gradient percentage ring in the
DEVICE DETECTED circle with the active stage name and three live rows (Detected,
Simulation flash, Real flash), each showing its own percentage.

**Consequences.** The UAC repair can now launch and the probe reports the true
bound driver service. No safety gate, transport, approval token, or consent
boundary changes. Live UAC elevation was not executed in this development slice;
the operator confirms it at runtime. HF-0006 still NACKs Download-Mode
erase-userdata on A06 firmware, so screen-lock removal via Download Mode is not
claimed on that firmware; FRP is never bypassed. KU-032 and M6 remain open.

## ADR-060 - Provider failures fall back to deterministic simulation rehearsal

Date: 2026-12-29

**Context.** On the installed v0.3.12 workbench the automatic simulation phase
failed on attempt 1 with `ProviderError: provider request timed out after 60 s`
for the active model `z-ai/glm-5.3-flash`. `ProviderError` escaped `AgentLoop` and
`FlashFlow`, so the job ended as failed with no retry, no learning update, no
simulation grant, and no approval dialog. The provider adapter also retried the
60 s timeout twice internally, so 180 s elapsed before the first error reached
the flow. The model is advisory; a slow or unavailable provider must not strand
the operator before the real approval gate.

**Decision.** `AgentLoop` catches `ProviderError`, emits a `provider_error` event,
adds a `provider_error` trace entry, and returns an `AgentResult` with
`stopped_reason="provider_error"` instead of raising. `simulation_outcome`
reports that provider failure as the attempt reason. `FlashFlow` converts any
remaining agent exception into the same failed-attempt result, records learning,
and uses its bounded attempt budget.

The flash flow constructs its provider with `retries=0` because the flow owns
the retry budget; one 60 s request timeout reaches the flow once instead of after
three requests. When a simulation attempt ends with `provider_error` and a
deterministic simulation runner is available, the flow emits `flash_fallback`
and calls the same registered write tool (`samsung_wipe`, `samsung_execute`, or
`execute`) directly with the attempt's simulation-only context and operator
defaults. The tool forces `real=false`, strips confirmation, and every
deterministic gate is unchanged. Simulation success still comes only from that
tool's deterministic evidence; the flow still issues the single-use grant, and
the operator still clicks Approve and passes the exact phrase, wipe consent,
policy, approval token, and TRUE verdict before any real write. The live
timeline renders `provider_error` and `flash_fallback` events.

**Consequences.** A slow or failed provider no longer kills the auto-flash
flow: the deterministic simulation rehearsal completes and the approval dialog
can open. The model remains advisory and no safety gate is weakened. Live model
reasoning is still attempted first, and provider failures are visible in the
timeline. If the deterministic rehearsal also fails (for example missing
simulation inputs), the flow reports a blocked state and does not write. KU-032,
M6, and HF-0006 remain open; screen-lock removal via Download Mode is not
claimed on A06 firmware, and FRP is never bypassed.

## ADR-061 - Nested progress reporters call the captured parent state

Date: 2026-12-29

**Context.** On the installed v0.3.13 workbench the deterministic fallback
reached `samsung_wipe` but failed with status 500 and
`RecursionError: maximum recursion depth exceeded`. The nested runners in
`_flash_flow` bind a child `ProgressState` whose reporter called the global
`report_progress`. That helper resolves the currently bound state, which is the
child itself, so each progress update re-entered the same reporter forever.
The simulation fallback hit this first; `run_real_direct` had the same mapping
through `real_stage_event`.

**Decision.** Capture the parent `ProgressState` before binding the child, and
have the child's reporter call the parent's `report` directly (and, in the real
path, pass the parent as the target of `real_stage_event`). The child still
receives cancellation and event reporting from the parent. No progress value,
safety gate, or write path changes.

**Consequences.** The fallback simulation completes and reports mapped
percentages in the 20-70% simulation band without recursion; the real-direct
phase uses the same safe mapping. The registered simulation tool and all real
gates are unchanged. Live model and hardware flash were not run in this slice;
KU-032, M6, and HF-0006 remain open, screen-lock removal via Download Mode is
not claimed on A06 firmware, and FRP is never bypassed.

## ADR-062 - Reliable UAC driver helper with exact composite-ID INF matching

Date: 2026-12-29

**Context.** On the installed v0.3.14 workbench an approved Samsung real write
stopped before the wipe with `elevated driver helper returned no result`. Two
independent faults caused the miss. First, the elevated helper picked
`C:\Windows\INF\oem19.inf` because it mentions `VID_04E8&PID_685D` and
`winusb`, but that Samsung ADB INF only maps `USB\VID_04E8&PID_685D&ADB`; it has
no model for the composite Download Mode node, so
`UpdateDriverForPlugAndPlayDevicesW` failed with Win32 error 259 (no matching
items). Second, the outer `Start-Process -Verb RunAs` command did not propagate
a launch or UAC-cancel error as a non-zero exit code, and the helper wrote its
result only on the normal path, so failures surfaced as a generic missing-result
error with no diagnostics.

**Decision.** The helper now matches an INF only when a model line maps the
exact composite hardware ID `USB\VID_04E8&PID_685D` (not an `&ADB`, `&MI_xx`,
or `&Modem` child) and the INF references WinUSB. If no installed exact INF
exists, the helper writes a minimal WinUSB INF for that one hardware ID that
uses only the inbox `winusb.inf`/`WINUSB.NT` sections (no third-party binary),
and records whether the INF was installed or generated. The result JSON is
written from a `finally` block into `<state-dir>/flash/driver_repair_result.json`
and removed before each attempt. The outer elevation command uses
`$ErrorActionPreference = 'Stop'`, `-PassThru`, `exit $p.ExitCode`, and a
`catch` that writes the exception to stderr and exits 1. If the result file is
still missing, the Python caller re-checks the actual binding before blocking,
and on failure includes the launcher exit code and stderr/stdout tail.

**Consequences.** The repair can bind the exact composite node without a
manual Zadig run, and a cancelled UAC prompt or an INF that maps the wrong
hardware ID reports an actionable message instead of "no result". The Host
Driver check remains read-only until the operator confirms UAC; no device write,
safety gate, or approval binding changed. The elevated install of the generated
INF on a real Windows host was not confirmed headlessly in this slice (UAC needs
the operator), so that path is tracked as KU-039.

## ADR-064 - Sign the generated WinUSB INF package with a trusted machine certificate

Date: 2026-12-29

**Context.** After ADR-062 generated a minimal WinUSB INF for the composite
Samsung Download Mode node, the elevated helper reached
`UpdateDriverForPlugAndPlayDevicesW` but Windows rejected the install with
Win32 error `-536870353` (`0xE000022F`). `C:\Windows\INF\setupapi.dev.log`
shows the exact cause: "Driver package does not contain a catalog file, and
Code Integrity is enforced", then "The third-party INF does not contain digital
signature information". A generated INF in the state directory has no catalog
signature, so the driver store import fails before the device can bind WinUSB.

**Decision.** The elevated helper now treats the generated INF as a driver
package. It writes the INF into an isolated
`<state-dir>/flash/winusb_pkg` directory with
`CatalogFile = cairn_winusb_04e8_685d.cat`, reuses or creates a machine
code-signing certificate `CN=Cairn WinUSB Driver` in `LocalMachine\My`, adds
its public certificate to `LocalMachine\Root` and
`LocalMachine\TrustedPublisher` (idempotent by thumbprint), builds a version
2.0 catalog with `New-FileCatalog`, signs it with
`Set-AuthenticodeSignature -HashAlgorithm SHA256`, and checks the signature
status before calling `UpdateDriverForPlugAndPlayDevicesW`. The generated
package still references only the inbox `winusb.inf`/`WINUSB.NT` sections; no
third-party driver binary is added. A rejected signature now returns a specific
hint, and the manual Zadig fallback stays in the message. The certificate and
package stay on disk so a later reconnect can install the same package without
recreating trust.

**Consequences.** The generated INF can pass the driver store signature check
when the operator confirms UAC. Adding a machine root certificate is a local
trust change made by the elevated helper; the certificate is limited to code
signing and is named `Cairn WinUSB Driver`. This does not change any device
write path, approval binding, or safety rule. The elevated install has still
not been observed interactively on a real Windows host, so it remains tracked
as KU-039; a non-elevated test verified that a signed catalog created this way
is parsed and reaches the trust check, while the machine-store trust step needs
the UAC elevation.

## ADR-063 - Advanced neural network and self-built advisory features

Date: 2026-12-29

**Context.** The warm-started 128-feature perceptron (ADR-051) used plain ReLU
layers without normalisation and only first-order hashed tokens. The operator
asked for a more capable learning core that can also derive its own features
when the history shows a gap. Learning must stay advisory: no verdict,
approval, or write path may read it (AGENTS.md rule 8).

**Decision.** `MLP` (format v3, v2 files still load) now supports GELU and SiLU
alongside the earlier activations, trainable layer normalisation on hidden
layers, residual skip connections for equal-width hidden layers, optional
inverted dropout, and a cosine learning-rate schedule with warmup. Saved
weights, biases, and norm parameters are checksummed. `LearningEngine` uses
GELU, layer norm, a residual 48-48-24 hidden stack, dropout 0.05, and cosine
annealing, clamps the advisory probability to `[0, 1]`, and adds second-order
interaction tokens to the hashed feature vector. `cairn.evolve.features` derives
boolean feature predicates (`key=value`, `key~substring`, `key#present`) from the
training rows only, accepts at most eight by support and measured information
gain, and persists them in `features.json` plus model metadata. Warm-started
models reuse the stored predicates at predict time. `cairn.evolve` dry runs
report the candidate feature gaps through a read-only analysis.

**Consequences.** The predictor has more capacity and better-conditioned
training while staying pure Python and deterministic. The derived features are
advisory and selected without holdout leakage. Promotion still requires held-out
real samples and the existing gate, and simulated attempts still do not promote
a model. A live `flash_flow` service run with the configured NVIDIA model
(`moonshotai/kimi-k3.1-pro`) timed out at the 60 s request budget and completed
through the documented deterministic simulation fallback, learned a new model
with derived features, and issued the simulation grant; the real phase stayed
gated. The real write was not run.

## ADR-065 - Cited blocker playbooks and persistent Samsung capability memory

Date: 2026-12-30

**Context.** A real gated Samsung run on a Windows host (v0.3.16) completed the
WinUSB driver repair (`driver_repair_result.json` `ok: true`) and then stopped
at `samsung_wipe` with exit 1 and `ERASE_USERDATA_UNSUPPORTED`. HF-0006 already
records that the A06 firmware `A065FXXS7BYJ1` NACKs the Download-Mode
`0x64/0x07` erase-userdata command for every probed variant. Repeating the same
command cannot succeed, but the workbench only showed a raw Heimdall tail and
the preflight still offered the real Approve button for the same plan.

**Decision.** Add `cairn.core.playbooks` with cited `Remedy` records and a
`resolve_blocker` matcher for known operator-facing blockers:
`ERASE_USERDATA_UNSUPPORTED` (HF-0006, non-retryable; use the device recovery
factory reset), `TRANSFER_BUDGET_EXCEEDED` (HF-0003), the Samsung Windows
driver precondition (HF-0005), missing Samsung Download-Mode presence, and
`PROVIDER_UNAVAILABLE` (ADR-060). Every remedy carries citations, steps, a
retryable flag and a route; an unrecognised failure returns `None` and is
reported as `UNKNOWN`. Add `cairn.samsung.capabilities` with the exact
model/firmware/operation `KNOWN_BLOCKERS` entry for HF-0006 and an atomic
per-state `CapabilityMemory` (`<state-dir>/samsung/capabilities.json`) that
records real `ERASE_USERDATA_UNSUPPORTED` observations. `evaluate_profile`
now adds `capability_blocker`, `remedy` and a blocking item and sets
`real_ready = simulation_ready and capability_blocker is None` while keeping
`simulation_ready` unchanged. The real Samsung wipe service path checks the
capability memory before constructing the transport and refuses with a cited
409 error; a real refusal after transport records the observation. The real
wipe error no longer includes the raw Heimdall log tail.

**Consequences.** A known firmware limit is surfaced before the operator types
the confirmation phrase and is never retried blindly. Simulation, learning and
all deterministic gates are unchanged; no protocol hack, gate bypass, loader
bypass, or FRP route is added. A real factory reset remains an operator action
through the device recovery menu (or another cited route), not a Download-Mode
command on this firmware.

## ADR-066 - Cairn Mind: advisory self-observation layer

Date: 2026-12-30

**Context.** The operator asked for the model's work to be reflected back into
its "mind" so it can observe its own actions, recognise blockers, and select a
safe next action instead of looping on a failing call. The agent loop and flash
flow already recorded events, but the model only saw the raw transcript and
had no compact self-state or cited next-action summary.

**Decision.** Add `cairn.agent.mind.CairnMind`, a deterministic bounded working
memory (goal, phase/mode/attempt/step/progress, verdict, confidence, recent
observations/actions, blockers, hypotheses, reflections, exhausted tools,
self-model, next safe action). It observes agent and flash-flow events, resolves
failures through the ADR-065 playbooks, de-duplicates actions, and publishes a
JSON-safe `snapshot()` through an `on_change` callback (used by the service to
stream `mind_state` events for the workbench). `AgentLoop` accepts `mind=` and
injects `mind.observation_message()` as a user message before provider calls
after the first step when observations exist. `FlashFlow` accepts `mind=`,
creates a local one when absent, observes its events and returned tool trace,
merges `mind.prompt_block()` into every prompt and `mind.learning_facts()` into
experience facts. The service creates one mind per `flash_flow`, passes it to
the flow and agent loops, and includes `mind` and `resolution` in the final job
payload. The workbench shows a Cairn Mind card, hides `mind_state` from the
main feed, and renders cited preflight remedies and final resolution steps. The
mind is advisory only: it cannot set a verdict, type an override or consent
phrase, supply gate material, or enable real execution (AGENTS.md rule 8). Its
snapshot is generated from deterministic tool evidence, never from untrusted
text instructions.

**Consequences.** The model sees a compact, cited account of its own progress
and blocker on the next step, and the operator sees the same state live. The
mind never changes safety decisions; deterministic gates remain authoritative.
Uncited failures stay `UNKNOWN`. Tests cover observation, deduplication,
unknown-failure handling, prompt injection, FlashFlow integration, and service
refusal before transport.

## ADR-067 - Higher-capacity neural network with blocker priority weights

Date: 2026-12-30

**Context.** The operator asked for "extremely higher weights" in the learning
network so blocker and failure patterns receive more gradient attention than
routine successes. The package must stay pure Python with no new dependency.

**Decision.** `MLP.train_one` now accepts a finite non-negative `sample_weight`,
scales that sample's gradients and loss by the weight, and `MLP.train` accepts
optional `sample_weights` (validated length and finiteness) with a weighted
mean epoch loss. `LearningEngine` uses a larger residual layer-normalised GELU
stack, `DEFAULT_HIDDEN = (64, 64, 32)` (about 18.5k parameters vs about 10.0k),
and assigns `SAMPLE_WEIGHT_SUCCESS = 1.0`, `SAMPLE_WEIGHT_FAILURE = 2.0`, and
`SAMPLE_WEIGHT_BLOCKER = 4.0` when a failure row carries a blocker/reason.
`LearningReport` and model metadata expose `weighted_samples`,
`max_sample_weight`, and the sample-weight policy; the workbench learning card
shows priority samples. Training remains advisory and promotion still requires
held-out real samples.

**Consequences.** Blocker failures contribute four times the loss and gradient
of a success without changing the architecture's inference format, saved
checksum behavior, or safety boundary. Tests cover weighted loss/gradient
scaling, invalid weights, weighted learning reports, and engine promotion.

## ADR-068 - Provenance-separated deep training with cited real incidents, critical curriculum, and class balancing

Date: 2026-12-30

**Context.** The live experience store held 35 near-duplicate simulated Samsung
wipe rows and no real rows, even though cited real evidence existed in
`docs/HARDWARE_FINDINGS.md` (HF-0001..HF-0007), documented host incidents
(ADR-062, ADR-064), and one real `heimdall-real` journal on this host (the
HF-0006 `ERASE_USERDATA_UNSUPPORTED` failure). The operator asked for real
training now using real experiences, critical moments, and complex scenarios.
A first deep-training attempt with raw priority weights collapsed to
always-failure (loss 0.034 -> 0.069, advisory probes 0.0) because failure rows
outweighed successes about 6:1, and the saved model metadata carried a stale
`format: 2` while the file format was 3.

**Decision.** Add a provenance-separated advisory learning pipeline:

- `ExperienceStore` migrates nullable `source` and `source_key` columns with a
  unique index on `source_key`, adds idempotent `add_if_new`, keeps
  `scrub_value` for facts/errors, and reports per-source counts. Existing rows
  fall back to `real_flow`/`simulated_flow`.
- `cairn.agent.learning.ingest` creates real rows only from cited hardware
  findings HF-0001..HF-0007 (10 rows), documented host incidents ADR-062/064
  (3 rows), and whitelisted session/diagnosis fields of local real journals
  (`heimdall-real` or `fastboot-real`). Simulated journals are ignored; raw
  tool output, plan/token/binding hashes, and serials are excluded, and journal
  provenance keys hash filenames. `cairn.agent.learning.curriculum` supplies 49
  cited scenarios covering SR-001..SR-023 plus HF/ADR lessons; every scenario is
  `simulated=True`, `source="curriculum"`, so it can never satisfy the real
  promotion gate.
- `cairn.agent.learning.training.run_deep_training` ingests then trains with
  source multipliers (real/incident/journal 3x, curriculum 1.5x, simulated 1x)
  and class balancing (`DEEP_FAILURE_CLASS_RATIO = 1.5`: success weights average
  1.0, failure weights average 1.5, preserving within-class priority). Deep
  training defaults to a fresh model (`warm_start=False`) because the
  warm-started run collapsed and the balanced warm-started trial still
  generalized poorly; `--warm-start` opts in. It saves the candidate even when
  unpromoted, records `MODEL_FORMAT_VERSION` (3) in metadata, and exposes source
  counts, held-out counts, class balance, and warm-start state. Promotion uses
  `evaluate_promotion` unchanged: at least 30 real samples, held-out real
  scoring, and better than the majority baseline.
- `cairn evolve --deep-train [--state-dir DIR] [--epochs N] [--seed N]
  [--warm-start] [--json]` bounds epochs to 1..400 (default 48), respects
  `CAIRN_EVOLVE_KILL_SWITCH`, and keeps learning advisory: no verdict, approval,
  or write path reads weights (AGENTS.md rule 8). `FlashFlow` records real-phase
  outcomes as `simulated=False`, `source="flash_flow_real"` without changing
  flow learning reports or gates.

**Live run result.** On 2026-12-30 the live run ingested 63 new rows (10
hardware findings, 3 incidents, 1 real journal row, 49 curriculum rows) beside
35 simulated rows (98 total: 14 real, 84 simulated). Training used 96 samples
(newest 2 real failures held out), loss 0.097638 -> 0.000283 over 48 epochs,
stored-row fit 98/98, held-out real 2/2 at majority baseline 1.0, and advisory
probes 0.9992 for a clean fastboot flash versus 0.0044 for the HF-0006 wipe
failure. The saved candidate has weights sha256
`ff7ca2dc05a0654c81b916466747bbca19490e2452759c25195a233f7dde2925` and
`last_promoted: false`, `last_reason: "not enough data"` because only 14 real
rows exist; in-sample fit is not a generalization claim.

**Consequences.** Learning now grows from cited real evidence and structured
critical rehearsal without mixing simulated/curriculum rows into the real
promotion count or weakening the 30-sample gate. More real hardware/journal
attempts are required before promotion is possible. Deep training is
reproducible via fixed seeds and provenance keys, and prerequisites remain pure
Python stdlib. Tests cover schema migration and dedupe, scrubbing, whitelisted
journal parsing, citation coverage of SR-001..SR-023, idempotent ingestion,
source/class weighting, deep-train report and metadata, kill switch, CLI
wiring, and real `FlashFlow` outcome recording.

## ADR-069 - Cited Samsung Rescue Engine for firmware-blocked factory reset

Date: 2026-12-30

**Context.** The operator confirmed on real hardware that the Windows WinUSB
repair works and the remaining SM-A065F blocker is the HF-0006 NACK on the
Download-Mode erase-userdata command `0x64/0x07`. The operator then reported that
the phone's recovery menu shows no factory-reset option. Repeating the dead
command cannot help, and FRP, loader-authentication, or signature bypass is
forbidden by the product rules. Cairn needs a persistent, evidence-driven way to
find legal routes instead of a single hard-coded dead end.

**Decision.** Add `cairn.samsung.rescue` as a finite, cited route planner and
plan builder:

- It evaluates every route with tri-state evidence (`TRUE`/`FALSE`/`UNKNOWN`) and
  deterministic ordering: `recovery-wipe`, `recovery-reflash`, `sparse-userdata`,
  `fastboot-unlocked`, `odin-style-userdata`, and `official-service`. Missing
  facts stay `UNKNOWN`; `odin-style-userdata` stays `UNKNOWN` until KU-037 has a
  real lab finding; the official-service stop path is always available.
- `recovery-reflash` extracts only the verified stock `recovery` member from an
  official AP package using the PIT mapping and builds a normal non-wipe
  `SamsungFlashPlan`. HF-0002 and HF-0003 observed small partition writes one per
  Download-Mode entry; restoring the stock recovery menu is a cited hypothesis,
  not a hardware-proven result (KU-041).
- `sparse-userdata` builds a one-entry wiping plan from a small Android sparse
  image (`cairn.samsung.sparse`). The encoder uses FILL chunks with a zero fill
  value because DONT_CARE lets a writer skip the blocks. For 16 GiB userdata the
  image is 16,412 bytes, inside the HF-0003 transfer budget. The plan requires
  verified AP plus CSC/HOME_CSC identity, the exact wipe-consent sentence, and an
  explicit size when the PIT reports userdata dynamic (KU-040). Actual firmware
  acceptance is UNKNOWN until a lab finding records it.
- `execute_samsung` validates a sparse image's expanded size against a known PIT
  capacity before any write, not just the compressed file size. Both rescue
  plans reuse the existing approval token, local policy, live-PIT digest,
  safety-rule subset, typed consent, journal, simulator-first execution, and
  V0/SIMULATED labels. The executor still has no path for FRP, loader-auth, or
  signature bypass.
- `cairn samsung rescue` evaluates/builds/simulates plans; `POST /api/samsung`
  action `rescue`, the read/simulate `samsung_rescue` agent tool, and a Samsung
  workbench Rescue card expose the same service. Real writes stay on the existing
  `cairn samsung execute --real` gate stack.

**Consequences.** Cairn now turns the HF-0006 dead end into an evidence-labelled
route search with real buildable plans, without weakening any safety gate or
claiming unverified hardware success. Operators can reflash stock recovery,
simulate a sparse userdata plan, and inspect cited blockers; hardware results
must be recorded as findings before the hypotheses become supported facts.

**Tests.** `tests/test_samsung_rescue.py` covers sparse golden layout and an
independent decoder, the 16 GiB tiny payload, malformed-image refusals, route
matrix and fallbacks, recovery-only plan build, sparse plan build and simulated
execution, explicit size/identity refusals, expanded-size capacity refusal,
CLI plan/simulation flows, and service artifact creation.

## ADR-070 - At-rest protection for stored AI provider keys and shared admin sign-in lockout

Date: 2026-12-31

**Context.** AI provider API keys were stored in plaintext in
`<state-dir>/ai/providers.json` with owner-only POSIX modes and atomic writes
(ADR-052). On Windows `chmod` is mostly a no-op, so a copied settings file or
offline backup exposed every stored key. The stored-file boundary needed
encryption at rest without adding a runtime dependency (ADR-028), and the admin
passcode and passkey sign-in paths needed one shared brute-force lockout instead
of separate counters. KU-038 tracks both the encryption and the pending external
security review of the admin auth and key-protection code.

**Decision.** Add `cairn.ai.keyprotect` and schema 2 of `cairn.ai.store`:

- On Windows the default protector is `dpapi-user-v1`: current-user DPAPI via
  `ctypes` (`CryptProtectData`/`CryptUnprotectData`) with
  `CRYPTPROTECT_UI_FORBIDDEN` and a fixed application entropy value. The
  ciphertext is bound to the Windows account; copying the file to another
  account or an offline backup does not expose the key. A process running as
  the same user can still request decryption, which stays the stated local
  boundary in `SECURITY.md`.
- When `CAIRN_AI_SETTINGS_PASSPHRASE` is set (12..1024 characters, no control
  characters), or on non-Windows hosts where a passphrase must be supplied, the
  envelope scheme is `pbkdf2-hmac-sha256-ctr-v1`: PBKDF2-HMAC-SHA256 with
  600,000 iterations derives 64 bytes split into domain-separated encryption and
  MAC keys; encryption is an HMAC-SHA256-CTR keystream over a 16-byte nonce and
  authentication is an encrypt-then-MAC HMAC-SHA256 tag covering the domain,
  scheme, work factor, salt, nonce, and ciphertext. Envelope parsing is strict
  and bounded (canonical base64url, field sizes, work-factor range 100,000..10M,
  UTF-8 plaintext). This is hand-rolled stdlib cryptography pending the external
  review tracked by KU-032/KU-038, not a claim of review.
- Every saved key is written only as `api_key_protected`; saving fails closed
  with a clear error when no protector is available. Schema 1 plaintext files
  remain readable for migration and are flagged by `protection_status()`;
  `cairn admin protect-keys` re-encrypts legacy plaintext keys and keys stored
  under a different active protector, reporting counts without secrets.
  `protection_status()` distinguishes the stored scheme (`none`, one scheme, or
  `mixed`) from `new_key_scheme`, and the admin status/UI surface the state and
  legacy-key warning without returning keys.
- `AdminAuthStore` applies one exponential lockout (60 s base, 900 s cap) across
  passcode and passkey sign-in. Passkey begin/finish check the lockout, failed
  passkey attempts increment the shared counter, and a successful passkey login
  resets it; successful passcode verification already reset it.

**Consequences.** Windows hosts get OS-backed at-rest encryption by default and
other hosts have an explicit passphrase option; legacy files are discoverable
and migratable in place. The protection depends on the Windows account or the
passphrase strength, and a same-user process can still decrypt the Windows
protector, so this is a local-boundary control, not a defense against a fully
compromised host. The envelope construction, DPAPI integration, WebAuthn
implementation, and admin session handling still require the external KU-038
review; no real-device or hardware claim changes.

**Tests.** `tests/test_admin_ai.py` covers encrypted round trip and redaction,
wrong passphrase and tamper refusal, malformed envelope fields and work
factors, fail-closed saving without a protector, schema boolean and mixed-field
rejection, legacy migration and protector-change re-encryption, CLI
`admin protect-keys`/`status` redaction and failure, Windows DPAPI round
trip/tamper, and shared passcode/passkey lockout.

## ADR-071 - Trustworthy evaluation, pre-decision feature policy, and a stricter promotion gate

Date: 2026-12-31

**Context.** The Phase 0 audit found that the old 2-row holdout was not
statistical evidence and that its scores had influenced earlier design choices.
It also found target leakage: `fix`, `errors`/`blocker`, `failure_class`,
`citations`, and the achieved verification level are assigned after the
outcome but were fed to features and derived predicates. The newest-20% split
put rows that share an event, device, firmware, or operation on both sides.
The gate compared point accuracy to a holdout-computed baseline without any
interval, pairing, margin, or costly-error limit, and warm start could carry
weights trained on past data into the scored candidate.

**Decision.**

- `cairn.agent.learning.policy` defines a versioned pre-decision feature
  allow-list (`FEATURE_POLICY_VERSION = 2`) and drops post-outcome fields from
  features, derived predicates, and inference. The cited rules baseline also
  lives there and uses only pre-decision facts.
- `cairn.agent.learning.policy.grouped_time_split` unions rows that share an
  event key (`hf:HF-xxx`, `adr:ADR-xxx`, journal) or a
  platform/device/firmware/operation fingerprint, then moves whole groups from
  newest to oldest into the holdout. `rows_to_dataset` and
  `evolve.features.propose_features` no longer read `fix`, `errors`, `blocker`,
  or `failure_class`.
- `fit_and_promote` defaults to a fresh model (`warm_start=False`); warm start
  is an explicit opt-in and is never used for a gate candidate by default.
- `cairn.agent.learning.stats` provides Wilson score intervals and the exact
  one-sided McNemar tail; no normal approximations are used at small n.
- `evaluate_promotion` now takes paired truth/candidate/baseline predictions and
  requires: at least 30 holdout rows; lower 95% Wilson bound above every baseline
  score plus 0.10 (`MIN_HOLDOUT_SAMPLES`, `PROMOTION_MARGIN`); exact paired
  p < 0.05 against the majority and cited rules baselines; upper 95% Wilson bound
  of the costly-error rate (predicted success that failed) at most 0.15. The old
  total-real-row floor is replaced by a holdout-size floor, which is stricter.
- `cairn.agent.learning.evaluation` compares majority, cited rules, L2 logistic
  regression, and the MLP on the same grouped split, reports n, raw counts,
  Wilson intervals, and paired exact tests, and runs a seeded gate simulation
  for p = 0.50/0.60/0.80/0.95 at n = 15/30/60/120/300. Simulated rows are
  excluded from evaluation.
- `cairn.agent.learning.reproducibility` records the data SHA-256, code commit,
  configuration, seed, and environment in `cairn evolve --evaluate` and
  `cairn evolve --deep-train` reports.
- `cairn evolve --evaluate [--state-dir DIR] [--json]` is the one read-only
  command that reproduces every reported result.

**Consequences.** All 14 real rows on this host are development data; the
retired 2-row holdout is no longer a promotion basis. The live evaluation
scores the cited rules baseline 7/7 and the MLP 6/7 with one costly error on a
7-row grouped holdout, and the gate refuses promotion (`not enough data`).
Pre-registered criteria and task decisions are in `docs/PROMOTION_POLICY.md`;
results, including failures, are in `docs/EXPERIMENT_LOG.md`. Tests add planted
post-outcome leaks, shuffled-label refusal, shared-entity grouping, exact
interval/p-value checks, gate refusal of a model that does not beat the rules
baseline, deterministic evaluation reproduction, and gate simulation rates.
Phase 2 (data engine and sealed future holdout) is next.

## ADR-072 - Read-only screen capture backends and operator-gated device control

Date: 2026-12-31

**Context.** The model needs to understand the screen of the phone being
flashed. A booted device with authorized USB debugging exposes `adb exec-out
screencap -p`. A locked phone without USB debugging, fastboot, and Samsung
Download mode expose no standard screen API; bypassing those boundaries would
violate hard rules 4 and 5. USB also cannot power on a fully off phone, and
fastboot/Download mode have no standard reboot path.

**Decision.** Add `cairn.adapters.screenshot` with a `ScreenCaptureBackend`
protocol and manager: authorized adb (`device` or `recovery` state, one
offline reconnect retry), external PNG inbox, UVC/HDMI camera through pinned
ffmpeg, HTTP PNG camera, and explicit simulator. Frames are validated as PNG,
bounded, stripped of text/EXIF/time chunks, stored under serial-free names, and
reported with device state and actionable blockers. No lock, FRP, or USB-debug
authorization bypass is implemented. Expose it as `cairn screenshot` and the
read-only agent tool `capture_screenshot`, which accepts only an optional
serial; paths and backends are operator/service controlled.

Add `cairn.adapters.device_control` with explicit-argv adb/fastboot actions
(reboot, recovery, bootloader, Download mode from booted Android via adb,
power-off) behind the exact phrase `I AUTHORIZE CAIRN DEVICE CONTROL`. Refuse
USB-impossible actions (power-on of an off phone, fastboot to Download mode,
power-off in fastboot) with remedies. The agent tool `device_control` is write
kind and needs explicit session authorization and the exact operator
confirmation; model arguments cannot supply it. Then add `cairn control` and
`POST /api/control`.

**Consequences.** Screen capture works on a booted authorized device and
through optical/inbox paths when ADB is unavailable (locked screen, Download
mode, fastboot). It does not produce an image when no capture path exists; it
reports the blocker instead. Device control is state-changing and never
available to the model without an operator grant. Details and real host
observations are in `docs/SCREEN_CAPTURE.md` and `docs/DEVICE_CONTROL.md`.

## ADR-073 - Phase 2-4 learning data, modelling, and rollout controls

Date: 2026-12-31

**Context.** The learning candidate could not be promoted from development
rows. The Phase 1 report had no label metadata, sealed holdout, access log,
prediction log, active-learning view, sample-size estimate, calibration,
abstention, or staged rollout rules.

**Decision.**

- Schema 3 adds `label_source`, `label_confidence`, `label_status`, and
  `dataset_split` to `experiences`, plus `prediction_log` and
  `holdout_access_log`. `list_outcomes` excludes sealed rows by default, so
  training and development evaluation cannot read them.
- `cairn.agent.learning.data_engine` adds label validation (write success needs
  V2+, read success needs evidence, simulated confidence is zero), sealed
  holdout sealing with access logging, datasheet generation, active-learning
  ranking, and an approximate sample-size planner.
- Development evaluation reports calibration, abstention, datasheet, sample
  size, sealed-holdout status, and rollout status; `cairn evolve --evaluate
  --sealed-evaluate` scores dev-trained models on the sealed holdout and logs
  the read.
- `modeling` adds Platt calibration, Brier/ECE calibration metrics, and a 0.10
  abstention band. Engine `assess` now returns a decision and abstention flag.
- `rollout` implements offline -> shadow -> advisory -> limited stage gates
  with shadow/advisory evidence, operator approval, and rollback on kill
  switch, drift, or costly-error limits.
- `fit_and_promote` forces `not promoted` with reason `holdout is not sealed`
  when a gate would otherwise pass on development rows.

**Consequences.** The live 14-row store remains development data with 0 sealed
rows, so the candidate stays unpromoted and offline. The pipeline is ready for
future real sealed rows; it does not fabricate them. Datasheet and model card
are in `docs/DATASET_DATASHEET.md` and `docs/MODEL_CARD.md`.

**Tests.** `tests/test_data_engine.py`, `tests/test_modeling.py`, and
`tests/test_rollout.py` cover label rules, sealed isolation and access logs,
prediction resolution, active learning, sample size, calibration, abstention,
stage gates, rollback, and sealed evaluation.

## ADR-074 - Automatic software search/download and simplified AI Flash surface

Date: 2027-01-02

**Context.** The AI Flash page carried diagnostic panels (self-observation card,
neural-network card, duplicate manual path inputs, uncollapsed model thoughts)
that operators did not need for a plug-and-flash run. When the simulation
lacked the required software (a Samsung plan or a fastboot package), the run
stopped instead of finding and downloading the match. Manual sidebar pages
duplicated steps that the automated flow already performs.

**Decision.**

- Add `cairn.agent.software`: a strict schema-1 software index (local JSON or
  public HTTPS), exact identity matching (normalized model, build, CSC, region,
  platform), ranked selection, bounded streaming HTTPS download with
  SHA-256/MD5 verification, atomic staging, reuse, cooperative cancellation,
  and structured progress events. See `docs/SOFTWARE.md`.
- Expose `POST /api/software` (`search`, `acquire`) and read-only agent tools
  `software_search` and `software_acquire`.
- `FlashFlow` gains optional `software_runner`/`software_needed` hooks. After a
  failed simulation that lacks software, it emits a software phase, searches,
  downloads with live progress, merges only allowed software inputs (`package`,
  `index`, `plan`, `pit`, Samsung role paths, `md5`) into the next simulation
  attempt, and adds one retry. Samsung acquisition builds a normal plan from
  the downloaded package and the PIT; the operator's consent, confirmation,
  token, key, and real-execution flags are never supplied by the hook.
- Simplify the Flash page: remove the Cairn mind and neural-network cards, the
  duplicate manual path inputs, the Learn rail step, and raw telemetry; collapse
  model thoughts by default; add a live software download progress card.
- Reduce the sidebar to Overview, AI Flash, Devices, Jobs, AI Providers, and
  About. Hidden pages remain reachable by hash for advanced operators and tests.

**Consequences.** The run can acquire missing software automatically and show
download progress on the Flash screen, while every write still passes the
existing deterministic gates. A source index must be configured; Cairn does
not scrape arbitrary firmware sites. Real writes still require local policy,
the exact confirmation phrase, typed wipe consent, a TRUE verdict, and an
approval token (ADR-032, ADR-040).

**Tests.** `tests/test_software.py` covers index parsing, SSRF/HTTPS refusal,
ranking, bounded streaming download, hash mismatch cleanup, cancellation,
progress, service search, agent-tool input filtering, and a full service
flash-flow slice that acquires a Samsung package, builds a plan, and retries the
simulation. Browser E2E covers the simplified sidebar, removed panels, collapsed
thoughts, and download card. Live check (2027-01-02): an NVIDIA
`qwen/qwen4-35b-a3b` simulation-only Samsung flash flow completed in 8 steps
with no provider errors and returned `SIMULATED`; a live public-HTTPS software
download verified its SHA-256. The saved active model
`moonshotai/kimi-k3.1-pro` did not respond.
