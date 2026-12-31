# Cairn Safety Rules

**Status:** Draft 2.0, 2026-11-24
**Normative companion:** [SPEC_V2.md](SPEC_V2.md), section 5.

Safety rules consume evidence, never bare booleans. `TRUE` passes, `FALSE` always
blocks, and `UNKNOWN` blocks unless the catalog marks the rule overridable and the
operator supplies a typed reason. A rule without a source reference is encoded as
`UNKNOWN`.

---

## 1. Rule result

```text
RuleResult:
  rule_id:        SR-xxx
  state:          TRUE | FALSE | UNKNOWN
  evidence_ids:   [stable IDs used in the decision]
  source_refs:    [AOSP section, vendor doc, or HF-xxxx]
  reason:         human-readable, no bare "verified"
  warnings:       [non-blocking findings]
  override:       null or OverrideRecord
```

`OverrideRecord` contains the rule ID, operator, typed reason, timestamp, the
evidence snapshot hash, and the exact text shown in the report header.

### Override policy

- `FALSE` is never overridable.
- `UNKNOWN` is overridable only where the rule says so.
- Some rules are never overridable at all (battery below threshold, link failure,
  recovery readiness for bootchain, vault missing before wipe, config mismatch).
- Every override is logged, hashed, and shown in the report header.
- An override does not turn `UNKNOWN` into `TRUE`; it records informed acceptance.

---

## 2. Rule index

| ID | Rule | FALSE | UNKNOWN | Overridable |
| --- | --- | --- | --- | --- |
| SR-001 | Device identity matches package | Block | Block | UNKNOWN only, typed |
| SR-002 | Package provenance | Block | Assist/override | UNKNOWN only |
| SR-003 | AVB chain and VBMeta digest | Block | Block | No |
| SR-004 | Rollback Oracle | Block | Block | No |
| SR-005 | Battery above threshold | Block | Block | No |
| SR-006 | Link soak passed | Block | Block | No |
| SR-007 | Host power stable | Block | Block | Typed |
| SR-008 | Recovery readiness | Block | Block | No for bootchain |
| SR-009 | Vault backup before wipe/relock | Block | Block | No |
| SR-010 | Virtual A/B merge state | Block | Block | No |
| SR-011 | Dynamic partition state | Block | Block | Typed |
| SR-012 | Tool version pinned and supported | Block | Block | No |
| SR-013 | Lock state vs AVB key | Block | Block | Unlocked mismatch = warning |
| SR-014 | Verification level meets requirement | Block | Block | Typed |
| SR-015 | Irreversible action confirmed | Block | Block | Typed twice |
| SR-016 | Samsung Knox risk accepted | Block | Block | Typed, irreversible warning |
| SR-017 | EDL/MediaTek programmer match | Block | Block | No |
| SR-018 | Approval binding valid | Block | Block | No |
| SR-019 | Evidence fresh and usable | Block | Block | Typed |
| SR-020 | Untrusted input handled as data | Block | Block | No |
| SR-021 | Samsung recovery path reachable | Block | Block | Typed service-risk acceptance |
| SR-022 | Package is not below the device's Knox binary floor | Block | Block | Typed floor-unknown acknowledgment |
| SR-023 | No protected Samsung partition is a write target | Block | Block | No |

---

## 3. Rules in detail

### SR-001 - Device identity

**Condition:** package model, region, variant, and expected hardware ID match the
device.

**FALSE:** mismatch. Never overridable.
**UNKNOWN:** block; typed override only after the operator confirms the exact model
and region from a second source.
**Source:** vendor package metadata, device probes.
**Test:** swapped model; swapped region; missing metadata; same model, different
hardware ID.

### SR-002 - Package provenance

**Condition:** package hashes match a vendor-published hash or the signed catalog's
known-good index, and the VBMeta digest matches where published.

**FALSE:** hash mismatch or signature failure. Never overridable.
**UNKNOWN:** unknown-but-valid-looking package is **Assisted**; typed override with
a warning.
**Source:** vendor hash, VBMeta digest, OTA signature, signed catalog.
**Test:** repacked image; modified file; unknown package; catalog index miss.

### SR-003 - AVB chain and VBMeta digest

**Condition:** `avbtool` chain-following verification passes; digest matches where a
published digest exists; lock state is considered.

**FALSE:** verification failure on a locked device, or digest mismatch. Never
overridable.
**UNKNOWN:** verification could not run or lock state is unknown. Block; the report
says "unverified". No override (ADR-020).
**Source:** [AOSP-AVB], pinned `avbtool`.
**Test:** hash descriptor, hashtree descriptor, chained `vbmeta_system`, per-location
rollback index, locked key mismatch, unlocked key mismatch.

### SR-004 - Rollback Oracle

**Condition:** the package cannot lower any AVB/OEM counter on this device, or the
stored counter is known and the package is not lower.

**FALSE:** package definitely lowers a counter. Never overridable.
**UNKNOWN:** package may lower a counter and the stored index is unknown. Hard stop;
catalog proof only. No override (ADR-021).
**Source:** [AOSP-AVB], OEM catalog quirk with HF ID.
**Device read:** only the observed vendor-specific getvar forms are parsed. An
absent variable, conflict, malformed or empty value, truncated output, or failed
command is `UNKNOWN`. OEM signals such as `ap-ar-s` are not AVB locations and are
never mapped to one (ADR-022, KU-030).
**Catalog bounds:** a device catalog entry may carry per-location cited bounds
(`rollback_bounds`, schema v2). A bound is consulted only when the stored value
is unavailable: a maximum at or below the package value proves TRUE, a minimum
above it proves FALSE, and an inconclusive bound stays UNKNOWN. A stored read
outranks a bound; with a stored read present, a bound violation is only a
warning. A bound is caller-supplied anchoring input, never device evidence
(ADR-013), and every catalog entry must cite a source (KU-031).
**Test:** known-safe, definitely-lower, unknown index, per-slot index difference,
OEM counter unknown, vendor variable absent, conflicting values, malformed value,
catalog bound proves safety, catalog bound proves a downgrade, inconclusive bound,
stored read outranks a bound.

### SR-005 - Battery threshold

**Condition:** the battery is above the applicable flashing threshold. Prefer the
device's `battery-soc-ok` (voltage vs. the HAL flashing threshold); otherwise use
`battery-voltage` against a known threshold. `battery-soc` alone is not sufficient.

**FALSE:** observed voltage below threshold, or `battery-soc-ok` is `no`. Never
overridable.
**UNKNOWN:** voltage, `battery-soc-ok`, and threshold cannot be read. Block. (This is
deliberately strict; the fix is a probe or a charged-device confirmation protocol,
not a silent pass.)
**Source:** device threshold, AOSP fastboot HAL, catalog fallback. Record which was
used. [AOSP-FASTBOOT-SRC] confirms `battery-soc-ok` is a voltage comparison, not a
state-of-charge percentage.
**Test:** below, at, above; `battery-soc-ok` yes/no; threshold from device; fallback
threshold; unreadable; `battery-soc` high but voltage low.

### SR-006 - Link soak

**Condition:** the link soak completed within the configured error and throughput
thresholds.

**FALSE:** failed soak. Never overridable.
**UNKNOWN:** soak not run. Block.
**Source:** v1 thresholds plus lab calibration; versioned config.
**Test:** timeout, disconnect, truncated response, error rate above threshold,
throughput below threshold, healthy link.

### SR-007 - Host power

**Condition:** sleep and USB selective suspend are disabled, no VM/WSL passthrough
warning, no known interfering antivirus state.

**FALSE:** a condition known to interrupt USB. Block; typed override allowed only
for read-only jobs.
**UNKNOWN:** cannot inspect. Block; typed override for a write with explicit
acknowledgement.
**Source:** Host Doctor.
**Test:** sleep enabled; hub present; VM detected; unknown platform.

### SR-008 - Recovery readiness

**Condition:** for a bootchain write on a device without a safe A/B path, known-good
recovery assets are hash-verified on the host and a last-resort path is stated.

**FALSE:** assets missing or hash mismatch. Block; no override for bootchain.
**UNKNOWN:** recovery path not stated. Block; no override for bootchain.
**Source:** catalog recovery recipe; HF ID for device entry method.
**Test:** missing firmware; bad hash; no programmer; "test point only" path; A/B
device exempt per catalog.

The wizard's `recovery` stage produces this evidence: `--recovery-asset` with
`--recovery-sha256` is verified on the host and `--last-resort` states the path
(both caller-supplied anchoring inputs, ADR-013, and warned as such); with no
evidence the plan cannot proceed.

### SR-009 - Vault before wipe or relock

**Condition:** readable critical partitions are backed up, encrypted, hashed, and
bound to this device identity before a wipe or relock.

**FALSE:** backup failed or identity mismatch. Block; no override.
**UNKNOWN:** readability unknown. Block; no override for wipe/relock.
**Source:** Vault and device identity probe.
**Test:** missing backup; cross-device restore; corrupt backup; same-device restore.

The wizard's `recovery` stage opens `--vault` with a passphrase file (never a
shell argument) and binds it against the probe stage's device record (product,
serial hash, fingerprint hash); the vault's never-overridable cross-device
refusal (`VaultDeviceMismatch`) maps to FALSE. Coverage against the plan's erase
targets is warned about, not yet enforced.

### SR-010 - Virtual A/B merge state

**Condition:** `snapshot-update-status` is `none`, or the job is an explicit
operator-approved merge/cancel flow with recovery readiness.

**FALSE:** `snapshotted`, `merging`, or `merge_pending` for a normal flash. Block; no
override.
**UNKNOWN:** state cannot be read, or the device reports an unrecognized value.
Block; no override.
**Enforcement:** the safety engine (rule SR-010) and, since the executor's
pre-write reconciliation, the executor itself: before the first write verb it
reads `snapshot-update-status` and `current-slot` through the transport's
read-only seam, journals a `reconciled` record, and aborts on any FALSE
mid-merge state. In the simulator-only executor an UNKNOWN reconciliation
value is journaled as a warning and does not block, consistent with the
SafetyGate semantics (a real-device transport must re-evaluate this).
**Source:** [AOSP-FASTBOOTD], [AOSP-FASTBOOT-SRC]. Observed values: `snapshotted`,
`merging`, `none`; a FAIL (including `not supported`) is `UNKNOWN`. Cairn never
auto-cancels; AOSP documents cancel as potentially unbootable until reflashed.
**Test:** each state, cancel flow with typed approval, merge flow, unknown state,
vendor-specific value.

### SR-011 - Dynamic partition state

**Condition:** `super` metadata is known and matches the job's expectations; mode is
correct (bootloader force for retrofit, fastbootd otherwise).

**FALSE:** metadata mismatch or wrong mode. Block; typed override only with catalog
proof.
**UNKNOWN:** metadata unreadable. Block; typed override.
**Source:** [AOSP-DYNPART], [AOSP-DYNPART-IMPL], [AOSP-FASTBOOTD].
**Test:** retrofit force; fastbootd create/resize/delete; unknown metadata;
`wipe-super`.

### SR-012 - Tool version

**Condition:** every external tool is pinned, hash-verified, at or above the package
minimum, and recorded in the journal.

**FALSE:** hash mismatch or below minimum. Block; no override.
**UNKNOWN:** version or hash unavailable. Block; no override.
**Source:** tool manifest, vendor package requirement.
**Test:** below minimum, missing hash, wrong tool, GPL tool invoked as a library.

### SR-013 - Lock state and AVB key

**Condition:** lock state is known; on a locked device the signing key matches the
trusted key.

**FALSE:** locked device with key mismatch. Block; no override.
**UNKNOWN:** lock state unknown. Block; typed override after an explicit unlock-state
check.
**Warning:** unlocked device with key mismatch is a warning, not a silent pass.
**Source:** [AOSP-AVB], device lock probe.
**Test:** locked/match, locked/mismatch, unlocked/mismatch, unknown.

`cairn avb key-check` is an offline, contextual diagnostic only: both its lock
state and trusted key are caller-supplied. Its output is not `Evidence` and must
not satisfy SR-013.

The wizard's `avb` stage is different: when a VBMeta image and an expected key
are supplied, it builds an SR-013 key check from the probe stage's lock-state
evidence (or a reused probed record) and either `--key` or a catalog entry
selected by the probed fingerprint. An invalid signature with a matching key is
FALSE; a locked mismatch is FALSE; a locked match is TRUE; an unlocked mismatch
and absent, stale, inferred, or unknown lock evidence are UNKNOWN. The
catalog and key are still caller-supplied inputs (ADR-013), so the check carries
that warning; rung 6 (a device-bound anchor) still requires a hardware finding
and is tracked as KU-029.

### SR-014 - Verification level

**Condition:** achieved level is at least the job's required level.

**FALSE:** a write reported success with no acknowledgement. Block.
**UNKNOWN:** level not recorded. Block; typed override only if the catalog lowers the
job requirement.
**Source:** verification model, catalog maximum level.
**Test:** V0 vs required V1; fastboot general partition cannot claim V2; wipe job
cannot claim adb V3.

### SR-015 - Irreversible action

**Condition:** the operator typed the exact irreversible-action confirmation twice.

**FALSE:** confirmation absent or incorrect. Block; no override.
**UNKNOWN:** action classification unknown. Block.
**Source:** Irreversibles list.
**Test:** relock, fuse, calibration erase, wipe; wrong text; single confirmation.

### SR-016 - Samsung Knox

**Condition:** the operator accepts that an unauthorized binary may permanently trip
the Knox warranty bit.

**FALSE:** acceptance absent for an unauthorized binary. Block.
**UNKNOWN:** authorization status unknown. Block.
**Source:** [SAMSUNG-2026], [WIKI-ODIN], vendor docs; HF ID per model.
**Test:** official binary, unauthorized binary, unknown binary, typed acceptance.

### SR-017 - Programmer/DA match

**Condition:** user-supplied programmer/Download Agent hash and target match the
device and catalog entry.

**FALSE:** mismatch. Always veto; no override.
**UNKNOWN:** cannot verify. Block.
**Source:** vendor package, catalog, HF ID.
**Test:** wrong programmer, wrong device, hash mismatch, missing file.

### SR-018 - Approval binding

**Condition:** approval covers plan hash, snapshot hash, package hashes, device-bound
nonce, and tool versions.

**FALSE:** any mismatch. Block; no override.
**UNKNOWN:** binding incomplete. Block.
**Source:** approval design.
**Test:** TOCTOU plan edit; package swap; device swap; stale nonce; tool version
change.

### SR-019 - Evidence freshness

**Condition:** each evidence item is fresh relative to the decision time and not
invalidated by a reboot.

**FALSE:** a probe is known to predate a reboot. Block.
**UNKNOWN:** freshness cannot be established. Block; typed override only after
re-probing.
**Source:** evidence model.
**Test:** stale probe; reboot between probe and decision; inferred evidence; clock
skew.

### SR-020 - Untrusted input

**Condition:** device strings, logs, release notes, and package metadata are treated
as data; LLM output is validated against structured findings, and every LLM tool
call is limited to registered tools. The advisor's plain mode has no tools; its
grounded mode has only the fixed read-only evidence allowlist. No LLM tool call
can reach the write path.

**FALSE:** any path lets untrusted text alter a plan, invoke an unregistered tool,
or invoke a write tool from the advisor. Block; no override.
**UNKNOWN:** provenance of the text is unclear. Block.
**Source:** security review.
**Test:** prompt injection in a device string; injected log line; fabricated finding
in release notes; grounded advisor attempting `execute` or any write tool.

**Implementation (ADR-041, 2026-12-24, updated by ADR-045, ADR-053, ADR-054, ADR-060):** the
agent runs Cairn operations only through a registered tool list. Device strings,
logs, package metadata, web pages, and model output are data; they cannot call an
unregistered tool, change a plan, or supply a consent phrase. The advisory
explainer (`cairn.advisor`) sends only bounded, scrubbed facts to an optional
OpenAI-compatible endpoint, validates model replies against the exact schema,
accepts citations only from the supplied facts or grounded tool results, rejects
unlevelled "verified" wording, and falls back to deterministic safety guidance on
any failure. Grounded mode filters the tool registry by `kind == "read"` and a
fixed allowlist (`GROUNDED_TOOL_NAMES`); write, plan, wizard, and web-research
tools are never offered. Tests prove prompt injection in device strings and web
pages cannot change a plan or supply consent, and that a grounded model calling
`execute` receives a 404 data result with no write. Every write still passes
through the safety engine, approval binding, and journal; the agent cannot set a
verdict, type an override, enable real execution, or bypass a rule. A model
provider timeout or failure during the AI Flash simulation becomes a
`provider_error` attempt failure; the deterministic simulation fallback calls
only the same registered simulation-only write tool with operator defaults,
forces `real=false`, and leaves every real gate and the fixed tool registry
unchanged (ADR-060).

### SR-021 - Samsung recovery path

**Condition:** a recovery path is reachable, or the operator explicitly accepts
service-center risk.

**FALSE:** device cannot boot and Maintenance Mode is gated off. Block.
**UNKNOWN:** reachability unknown. Block; typed service-risk acceptance.
**Source:** [SAMSUNG-2026], [SAMSUNG-XDA], HF ID.
**Test:** bootable with Maintenance Mode; bootable without; unbootable; unknown
model.

**Implementation (T34, 2026-11-28):** the Samsung Download-Mode executor
(`cairn samsung execute`) evaluates SR-021 as part of `SAMSUNG_RULES` (ADR-033).
The typed acceptance is the wipe consent check: a plan that uses the wiping
CSC slot requires the operator to supply the exact sentence
`I ACCEPT THE FULL WIPE OF DEVICE <model> WITH CSC <csc>` (the SR-015
two-typed pattern applied to Samsung service risk). The CLI requires the
sentence to be typed. The Samsung AI Flash workbench dialog shows the exact
sentence and the exact confirmation phrase as read-only statements and records
both on the single Approve click; the service still validates both exact strings,
the single-use grant, local policy, approval token, and TRUE verdict before any
real write (ADR-057). After approval the deterministic real runner prepares the
host USB driver and calls the same gated write tool with the operator's flow
defaults; it never receives gate material from the model and still re-checks
every gate (ADR-058, ADR-059). The check that satisfies SR-021 carries evidence id
`consent:wipe` (or `consent:no-wipe` when the plan does not request a wipe,
including a non-wiping rescue recovery reflash). A refusal or paraphrase is a
refusal, never a warning. The ADR-069 rescue planner builds normal Samsung plans
and does not change this rule: a sparse-userdata rescue plan has `wipe=True` and
needs the exact sentence; recovery reflash has `wipe=False`.

### SR-022 - Samsung Knox binary floor

**Condition:** the package's binary (bootloader revision) version is at or
above the device's Knox binary floor.

**FALSE:** the package would downgrade the device below its fused floor. The
device's Knox eFuse is irreversible and a forced downgrade can hard-brick.
Block; never overridable.
**UNKNOWN:** the operator has not stated the device's floor (read it off the
Download Mode screen), or the package version did not match the version
grammar. Block; typed floor-unknown acknowledgment.
**Source:** [SAMSUNG-BINARY], HF-0001, HF-0002. The revision-character mapping
(digits 1-9 = U1-U9, then letters A-Z = U10-U35) is KU-035 until verified
against a source of record; the *ordering* is monotonic either way, so the
floor comparison is conservative.
**Test:** package below stated floor (FALSE); package at/above (TRUE); floor
unstated (UNKNOWN); unparsable version (UNKNOWN).

### SR-023 - Samsung protected partitions

**Condition:** no plan entry targets a protected Samsung partition (efs,
sec_efs, nvram, nvcfg, nvdata, protect1/2, proinfo, persistent, expdb, frp,
metadata, seccfg, steady, btd, keyrefuge, keydata, efuse, md_udc, boot_para,
rsv1, sec1). Writing these destroys IMEI calibration, FRP state, or the
secure-boot chain — the class of irreversible damage this product refuses.

**FALSE:** any plan entry maps to a protected partition. Block; no override;
the transport also refuses them independently (defense in depth).
**UNKNOWN:** a package member maps to no PIT partition at all. The plan
builder refuses to guess, so this surfaces as a build refusal, not a rule
verdict.
**Source:** HF-0001, HF-0002 (A06 PIT dump), [SAMSUNG-ODIN] slot semantics.
**Test:** member mapping to efs (refused); frp (refused); unmapped member
(refused); all-standard members (TRUE).

---

## 4. Authoring checklist

Every new rule must:

1. have an ID and a one-sentence condition;
2. cite a source or an HF ID;
3. define FALSE, UNKNOWN, and override behavior;
4. consume evidence with provenance and freshness;
5. have at least three mutants that the test suite kills;
6. appear in the report with its evidence IDs;
7. be covered by a simulator scenario and, once available, a hardware scenario.
