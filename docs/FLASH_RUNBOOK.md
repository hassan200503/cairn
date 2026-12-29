# Real-device flash runbook

This is the operating procedure for flashing a real device with Cairn as of
ADR-032. It is written for one operator, one sacrificial device, one package.
**The KU-032 external reviews are still open**; running this on hardware before
they sign off is an explicit operator risk decision (ADR-032), not a supported
configuration. Every step is reversible except the ones that are not — those are
marked.

The local workbench is simulator-only by default when started directly as
`cairn ui`. The Windows installer shortcut and post-install launch start it with
`--enable-real-execution`; the CLI can also set `CAIRN_ENABLE_REAL_EXECUTION=1`.
The Samsung AI Flash dialog shows the exact confirmation phrase
`I ACCEPT A REAL DEVICE WRITE` and wipe consent sentence as read-only statements;
one Approve click records them and starts the deterministic gates. The approved
Samsung real phase prepares the Windows USB driver with a fast SetupAPI probe
and calls the same gated wipe tool directly, without a model round-trip; a
transient read timeout retries once, and an unbound interface is repaired once
through the UAC helper (ADR-058). A READY/CLEARED session or Samsung token and a
TRUE safety verdict are still required (ADR-040, ADR-057). Use the CLI procedure
below for any supported flow until KU-032 and the M6/M7 gates are complete.

## 0. Host preparation (done once)

- Android platform-tools 37.0.3 (pinned minimum) in a local `<platform-tools>` directory.
- Set the tool paths so every Cairn command resolves them:
  ```powershell
  $env:CAIRN_FASTBOOT = "<platform-tools>\fastboot.exe"
  $env:CAIRN_ADB      = "<platform-tools>\adb.exe"
  ```
- `cairn doctor` must report `fastboot-tool: TRUE` before anything else.
- Disable USB selective suspend (Control Panel → Power Options → advanced) when
  `doctor` reports `usb-power: FALSE`; a suspended port mid-write is the classic
  brick vector.

## 1. Read-only evidence pass (device in its normal mode)

```powershell
uv run cairn doctor --adb $env:CAIRN_ADB
uv run cairn probe --capture hardware\<device-lab-id>
uv run cairn vab status
uv run cairn vab dynpart --mode bootloader
```

Keep the capture directory. It is the raw material for
`docs/HARDWARE_FINDINGS.md` (scrubbed; Cairn refuses to record raw serials).

## 2. Recovery backup before any write (SR-009)

Back up every critical partition the plan could touch, into a device-bound
vault. Read the partition sizes from `cairn probe` first; the backup reads
partition images over fastboot into local files, then vaults them:

```powershell
fastboot getvar product
# read the partition image (adjust the partition and size to the probe facts)
fastboot fetch persist persist-backup.img

uv run cairn recovery backup --partition persist --asset persist-backup.img `
  --out vault-persist.json `
  --product <product> --serial-sha256 <sha256-of-serial> --device-fingerprint <sha256> `
  --passphrase-file passphrase.txt
uv run cairn recovery verify vault-persist.json --passphrase-file passphrase.txt
```

The vault refuses to restore to any other device; keep the passphrase file
somewhere that survives the host (a real last resort, never a shell argument).

## 3. Preflight wizard (read-only until the very end)

```powershell
uv run cairn wizard <factory.zip> --index hash-index.json --state wizard.json `
  --recovery-asset <recovery.img> --recovery-sha256 <sha256> --last-resort "<stated path>" `
  --vault vault-persist.json --vault-passphrase-file passphrase.txt
```

The wizard stops at the first FAIL and blocks on any UNKNOWN it cannot
override. A `READY` outcome requires: verified provenance, a probed device
record, TRUE-or-overridden AVB/rollback/VAB checks, and SR-008/SR-009 evidence.
Inspect the session before continuing:

```powershell
uv run cairn approval issue --session wizard.json --key approval.key `
  --operator <you> --reason "<why>"
```

## 4. Approval token

The token is bound to the plan hash, the evidence snapshot, the archive hash,
every entry hash, and the probed device. It is a consistency gate, not an
authorization: issuing it is a human decision recorded in the journal.

## 5. Simulated dry run first, then the real write

Rehearse the exact plan against the transcript recorded from this device:

```powershell
uv run cairn execute --state wizard.json --simulate hardware\<device-lab-id>\transcript.json `
  --token token.json --key approval.key
```

Only when the simulated run completes:

```powershell
uv run cairn execute --state wizard.json --real --token token.json --key approval.key
```

`--real` refuses a SIMULATED wizard session, a non-TRUE safety verdict, an
unreadable pre-write merge state, and any approval mismatch. A completed real
run is reported **V0**: every fastboot step exited OKAY; partition contents were
not read back. If a step fails, the run stops, journals the failure, and the
fallback is the plan's `stop-and-reprobe` — do not retry blindly; re-run the
wizard with `--resume` after re-probing.

## 6. If the device does not boot

Restore the vault to the same device only (`cairn recovery restore`); the
cross-device refusal is never overridable. The stated last-resort path (EDL
entry point, service tooling) is the floor under everything above.

---

## 7. Samsung (Download Mode / Heimdall) — observed real-flash cadence

Proven on the Galaxy A06 (HF-0003, journals real8–real59, 22/23 partitions
written and the device booted afterward). The rules below are device-enforced
budgets, not preferences:

1. **One partition per Download-Mode entry.** After any flash attempt the
   device wedges at the next protocol init until it is power-cycled
   (VolDown+Power ~10 s off → hold VolUp+VolDown and plug in → VolUp at the
   warning). Plan with `--stop-after 1` and move to the next entry per
   partition.
2. **Sequences per session are capped (~3, ~90 MiB).** Any image whose
   transfer needs more sequences (super ≈ 322, userdata ≈ 573) is
   **unflashable through Heimdall on this device class** — do not retry it;
   route it to Samsung Smart Switch emergency recovery, or complete userdata
   with a recovery factory reset (reformats the partition with no host write).
3. **Plan v7 pattern** (all remaining entries, `--already-flashed` +
   `--stop-after 1`) reuses one plan for the whole cadence; each run journals
   `step_done` per partition. `--resume-from` needs a journal containing a
   live-PIT record; a fresh run (print-pit first) is the default and proven
   path.
4. **v1.4.2 vs v2.1.0:** v1.4.2 for images < 4 GiB (32-bit offsets wrap above
   that — never give it a bigger image); v2.1.0 (64-bit build) for the rest.
   v2 always gets `--pit` + `--skip-size-check`; cairn re-checks the fit
   itself with exact integer arithmetic.
5. **Live progress:** the executor tees the flash invocation to
   `<journal>_flash_live.log` as it streams; `grep "seq .* part .* begin"`
   shows the transfer position in real time.
6. **Completion:** after the last small partition, boot the device; if AVB
   passes (no "official binaries" warning), finish userdata with recovery
   factory reset (also clears a forgotten screen lock; FRP requires the
   previously synced Google account). If AVB fails, the pre-existing super is
   incompatible: Samsung Smart Switch → Emergency software recovery reflashes
   everything with the vendor's own transport.
