# Hardware Findings

**Status:** seven observed findings (HF-0001–HF-0007). HF-0001–HF-0003 and
HF-0005–HF-0007 are from Samsung Galaxy A06 lab devices; HF-0004 is a read-only
ADB observation of a second Samsung model (Galaxy A05). Every other device-dependent
claim remains a hypothesis.

Every real-device run produces a finding, even a boring one. Findings feed the
catalog, the simulators, and the safety rules. A rule that depends on device behavior
and has no finding ID is `UNKNOWN`.

---

## 1. Safety and privacy rules

- Never publish IMEI, serial numbers, MAC addresses, phone numbers, account names, or
  personal data. Use a lab ID and a model/codename.
- Store device-bound identity only in the local Vault, not in this file.
- Scrub screenshots, logs, and transcripts before committing. Replace unique
  identifiers with stable placeholders.
- Use sacrificial devices. Never a daily driver.
- Read-only probes are allowed before M6. Supported writes are not; a real write
  before the M6 gate is an explicit owner risk decision recorded as a finding.

---

## 2. Finding template

Copy this block into the table below and fill every field. Unknown fields are written
as `unknown`, not omitted.

```yaml
id: HF-0001
date: 2026-11-24
status: observed | reproduced | confirmed | retired
category: capability | identity | rollback | recovery | quirk | failure
device:
  model: Pixel 8
  codename: shiba
  region: US
  firmware_build: AP1A.xxxx
  bootloader_lock: locked | unlocked | unknown
  slots: 2
  dynamic_partitions: true
host:
  os: Windows 11 24H2
  platform_tools: 36.0.0
  cable_port: rear USB 3, direct
commands:
  - cmd: getvar max-fetch-size
    expected: unknown
    observed: "0"
result:
  max_verification_level: V1
  writes_performed: none
  artifacts: [scrubbed transcript path]
safety_impact: >
  Fastboot V2 is not available; catalog must not advertise it.
source_refs: [AOSP-FASTBOOTD]
notes: >
  Reproduced twice. Serial redacted.
```

---

## 3. Status definitions

| Status | Meaning |
| --- | --- |
| observed | Seen once, on one device, by one operator |
| reproduced | Seen again on a second run or a second device of the same model |
| confirmed | Reproduced and reviewed; may feed a catalog entry and a safety rule |
| retired | No longer true for the pinned firmware/tool versions |

Promotion to the catalog requires `confirmed`. A safety rule may cite an `observed`
finding only as a warning, never as a pass.

---

## 4. Findings

| ID | Date | Device | Category | Summary | Status |
| --- | --- | --- | --- | --- | --- |
| HF-0001 | 2026-11-28 | Samsung Galaxy A06 (SM-A06x, model unverified; lab ID a06-lab1) | capability | Samsung Download Mode exposes only a CDC/Modem serial interface (Odin protocol); no fastboot and no adb. Cairn's read-only fastboot probe cannot enumerate it. Also surfaced an adb version-parse bug (fixed in the same change). | observed |
| HF-0002 | 2026-11-28 | Samsung Galaxy A06 (lab ID a06-lab1), host-side package observation | format | The `.tar.md5` firmware archives shipped by samfw.com for this device are plain USTAR tars with no per-member digests; download integrity is a single md5sum-format line (`<32-hex>  <archive name>`) appended after the tar's end-of-archive blocks. The package inspector assumed a per-member appended-digest layout and refused every real archive; it now verifies the whole-archive line (fail closed) and accepts publisher-supplied whole-file MD5 for archives stripped of the line. | observed |
| HF-0003 | 2026-11-30 | Samsung Galaxy A06 (lab ID a06-lab1), real flash session | capability | This Loke grants at most one cleanly confirmed file transfer per Download-Mode entry and ~3 file-transfer sequences (~90 MiB) per flash session; sequence 4's begin is confirmed but its data is USB-NAKed indefinitely. 22 of 23 partitions were flashed partition-per-entry (journals real8–real59) and the device booted normally afterward; super/userdata cannot pass through Heimdall on this device (needs hundreds of sequences) and userdata was completed by a recovery factory reset. | observed |
| HF-0004 | 2026-12-22 | Samsung Galaxy A05 (SM-A055F, lab ID a05-lab1) | capability | In ADB mode the A05 enumerates (product `a05m`, device `a05mxx`) and answers read-only `adb shell getprop`; `fastboot devices` is empty and Samsung exposes no fastboot interface. Bootloader is locked, verified boot is green, dynamic partitions are enabled, and there is no A/B slot (MediaTek mt6768, Android 15). Read-only observation only; no writes. | observed |
| HF-0005 | 2026-12-22 | Samsung Galaxy A06 (lab ID a06-lab2) | capability | In Download Mode the A06 first binds to Samsung's `dg_ssudbus` driver. Heimdall v1.4.2 `detect` succeeds, but `print-pit` fails with libusb error -12. After the documented Zadig WinUSB swap (select `SAMSUNG USB`, USB ID 04E8:685D, target `WinUSB`), `detect` and `print-pit` succeed; the 57-entry PIT digest matches the committed fixture. No writes. | observed |
| HF-0006 | 2026-12-25 | Samsung Galaxy A06 (lab ID a06-lab2, SM-A065F) | capability | The Odin session command `0x64/0x07` (NAND_ERASE / erase userdata) is rejected on this firmware. Heimdall v2.1.0 sends the command; the device replies with an 8-byte NACK `FF FF FF FF 00 00 00 00` (cmd_id=0xFFFFFFFF, status=0) instead of the expected `0x64` echo. All five probed variants (0, 3, 4, 5, 6) return the same NACK. Treating the NACK as success and running the erase did not wipe userdata: the device rebooted but the screen lock remained. The device does not support factory reset via Download Mode on this firmware. | observed |

### HF-0001 detail

```yaml
id: HF-0001
date: 2026-11-28
status: observed
category: capability
device:
  model: Samsung Galaxy A06
  codename: unknown (SM-A06x series)
  region: unknown
  firmware_build: unknown
  bootloader_lock: locked   # Download Mode screen: "OEM LOCK: ON(L)"
  slots: unknown
  dynamic_partitions: unknown
host:
  os: Windows 11
  platform_tools: 37.0.3-16887417
  cable_port: direct USB, direct port
commands:
  - cmd: fastboot devices
    expected: unknown
    observed: "no devices listed while the phone sits on the Download Mode screen"
  - cmd: adb devices
    expected: unknown
    observed: "empty list; Download Mode exposes no adb interface"
  - cmd: cairn probe (read-only getvar all)
    expected: unknown
    observed: "fastboot timed out; 0 of 25 facts readable; probe failed read-only"
  - cmd: Get-PnpDevice (present only)
    expected: unknown
    observed: "VID_04E8 PID_685D enumerates as 'SAMSUNG Mobile USB CDC Composite Device' + Modem serial class, no fastboot/adb interface"
result:
  max_verification_level: V0
  writes_performed: none
  artifacts: []   # session-local; no transcript captured (probe requires a fastboot interface)
safety_impact: >
  The real fastboot transport (ADR-032) can never reach this device or any
  Samsung in Download Mode: the Odin protocol is a different interface. Any
  future Samsung support (M9) needs its own transport and gates. Do not point
  the wizard at a Samsung and expect evidence; SR-012/SR-013 stay UNKNOWN and
  the plan stays non-executable.
source_refs: [SAFETY_RULES SR-012, SAFETY_RULES SR-013, ADR-032, ROADMAP M9]
notes: >
  First real-device observation on this host. Side effect: `cairn doctor` with
  platform-tools 37.0.3 reported `adb-tool: FALSE, version 1.0.41 is below
  37.0.3` because adb's first output line is the frozen wire-protocol version;
  parse_tool_version now prefers the line-start platform-tools "Version" line,
  with a regression test. Serials and PnP instance IDs scrubbed; lab ID only.
```

---

## 5. Read-only probe checklist

For the first pass on any device, record:

- `getvar all` (scrubbed)
- `getvar current-slot`
- `getvar slot-count`
- `getvar slot-successful:*`
- `getvar slot-unbootable:*`
- `getvar slot-retry-count:*`
- `getvar unlocked` / lock-state equivalent
- `getvar max-download-size`
- `getvar max-fetch-size` (presence and value)
- `getvar battery-voltage`, `battery-soc`, `battery-status` (whatever exists)
- `getvar is-userspace`
- `getvar super-partition-name`
- `getvar partition-size:*` for key partitions
- `getvar product`, `variant`, `version-bootloader`, `version-baseband`
- dynamic partition capability, if exposed

`cairn probe --capture DIR` runs this checklist automatically: it journals every
invocation in a transcript, scrubs serials, and writes a §2-template finding
draft (`finding.yaml`) next to the transcript with its SHA-256. Review the draft
before promoting it into §4 — a capture is one observation; a finding needs
reproduction (§3).

Do not run `fetch` on a locked production device: AOSP restricts it to `vendor_boot`
on debuggable, unlocked devices. Record the refusal if you test it.

---

## 6. From finding to catalog

1. Add the finding here with a scrubbed transcript.
2. Open a catalog change that cites the finding ID.
3. Add or update a simulator fixture.
4. If a safety rule changes, add a mutation test.
5. Link the finding in the release report.

### HF-0002 detail

```yaml
id: HF-0002
date: 2026-11-28
status: observed
category: format
device:
  model: Samsung Galaxy A06 (lab ID a06-lab1)   # host-side observation; no device writes
  codename: unknown
  firmware_build: A065FXXS7BYJ1 (binary U7), region AFR
host:
  os: Windows 11
  source: samfw.com download of official Samsung firmware
observations:
  - "BL/AP/CP/CSC .tar.md5 files are USTAR tars; every member header is standard ustar"
  - "no per-member digests anywhere: the 512-byte padding after member data is zeros"
  - "after the end-of-archive zero blocks sits one md5sum-format line: <32-hex>  <archive-name-without-.md5>"
  - "verified: md5(tar bytes before the line) == the appended digest for BL (3e150dfc...) and structure holds across AP/CP/CSC"
result:
  max_verification_level: V0
  writes_performed: none
safety_impact: >
  Package integrity is established at whole-archive level only. A distributor
  archive without the appended line is 'unverified' and the plan builder
  refuses it unless the publisher's whole-file MD5 is supplied and matches.
  A per-member digest assumption silently accepted garbage; this closes it.
source_refs: [SAFETY_RULES SR-021, ADR-033]
notes: >
  Found when the first real inspect run refused preloader.img.lz4. The old
  per-member layout survives in some older packages; if one appears, the
  walker reports it honestly rather than accepting unknown padding bytes.
```

### HF-0004 detail

```yaml
id: HF-0004
date: 2026-12-22
status: observed
category: capability
device:
  model: Samsung Galaxy A05 (SM-A055F)
  codename: a05m (product name a05mxx)
  region: unknown
  firmware_build: A055FXXSKDZL1 (Android 15, SDK 35, security patch 2026-11-05)
  bootloader_lock: locked
  slots: 1
  dynamic_partitions: true
host:
  os: Windows 11
  platform_tools: 37.0.3-16887417
  cable_port: direct USB
commands:
  - cmd: adb devices -l
    expected: unknown
    observed: "one device in state 'device' (serial redacted by adb; model SM_A055F, product a05mxx, device a05m)"
  - cmd: adb shell getprop ro.product.model / ro.build.fingerprint
    expected: unknown
    observed: "SM-A055F; samsung/a05mxx/a05m:15/AP3A.240905.015.A2/A055FXXSKDZL1:user/release-keys"
  - cmd: adb shell getprop ro.boot.flash.locked / ro.boot.verifiedbootstate / ro.boot.vbmeta.device_state
    expected: unknown
    observed: "1 / green / locked"
  - cmd: adb shell getprop ro.boot.dynamic_partitions / ro.boot.slot_suffix / ro.build.ab_update
    expected: unknown
    observed: "true / empty / empty"
  - cmd: fastboot devices
    expected: unknown
    observed: "empty list; the device answers ADB, not fastboot"
  - cmd: cairn doctor --adb <platform-tools>\\adb.exe --json
    expected: unknown
    observed: "verdict UNKNOWN; fastboot-tool and adb-tool TRUE; link-soak UNKNOWN because no fastboot device was detected"
result:
  max_verification_level: V0
  writes_performed: none
  artifacts: []   # read-only getprop output only; no transcript captured (probe requires a fastboot interface)
safety_impact: >
  A second Samsung model is observed, but only in ADB mode. It exposes no
  fastboot interface, so cairn probe --capture cannot build evidence for it and
  SR-012/SR-013 remain UNKNOWN. Real flashing for this model must use the
  Download Mode/Heimdall path (Odin), which on this model is not yet observed;
  M9 still needs a second model with Download Mode PIT/detect evidence. The
  locked bootloader and green verified boot mean a userdata factory reset will
  not remove a FRP lock; no lock-screen or FRP bypass was attempted.
source_refs: [SAFETY_RULES SR-012, SAFETY_RULES SR-013, ADR-032, ROADMAP M9]
notes: >
  Read-only observation on a connected phone. `adb devices -l` reported no
  serial; no persistent identifiers were recorded. Heimdall is not installed on
  this host, so the Download Mode path could not be checked.
```

### HF-0003 detail

```
id: HF-0003
date: 2026-11-30
status: observed
category: capability
device:
  model: Samsung Galaxy A06 (lab ID a06-lab1)
  codename: unknown
  firmware_build: pre-flash version unverified (binary floor U5 per Download screen); flashed to A065FXXS7BYJ1 (U7) partitions
host:
  os: Windows 11
  source: Heimdall v2.1.0 custom build (64-bit patches) + v1.4.2 pinned release
observations:
  - "per Download-Mode entry, Loke reliably confirms at most ONE file transfer cleanly; a second transfer in the same entry degrades (end-of-transfer confirmation never arrives, exit 1 with upload evidence intact)"
  - "per flash SESSION, this Loke accepts at most ~3 file-transfer sequences (~90 MiB at 1 MiB x 30 MiB): sequence 4's begin is confirmed but its first part is USB-NAKed forever (libusb -7, transferred 0/1048576, stable across retries spanning >5 minutes)"
  - "boot (64 MiB raw, 3 sequences) and prism (146.7 MiB sparse, 1 sequence) are the complete set of multi-sequence successes; every >3-sequence transfer dies at the same boundary class"
  - "single-sequence begins above ~1 GiB are rejected by the device (it allocates sequenceTotalByteCount); 146.7 MiB confirmed OK"
  - "sparse-vs-raw is NOT the failure variable: raw multi-sequence transfers die identically to sparse ones at sequence >= 4"
  - "22 of 23 partitions were flashed partition-per-entry across power-cycles (journals real8-real59); the device then booted normally, so the pre-existing super was compatible with the flashed U7 boot/vbmeta/vbmeta_system/vendor_boot chain"
  - "consequence: super (9.65 GiB, 322 sequences) and userdata (16 GiB, 573 sequences) can never pass through Heimdall's file-transfer path on this Loke; userdata was completed by the standard recovery factory reset instead, which reformats it without a host write"
result:
  max_verification_level: V0
  writes_performed: 22 partitions (real, journaled)
safety_impact: >
  Samsung transports must treat per-entry and per-session transfer budgets as
  device-enforced limits, not tuning knobs. Flash plans for Samsung devices
  must be partition-per-entry with a stop-after of one, and any partition whose
  image exceeds ~3 sequences must be routed to the vendor tool (Smart Switch
  emergency recovery) or completed by a recovery-side wipe rather than
  retried. The executor's stop-after and journal resume are the safety
  mechanism that makes this cadence usable; do not remove them to 'save time'.
source_refs: [SAFETY_RULES SR-008, ADR-033, ADR-034]
notes: >
  Established over ~60 real flash attempts on one device with manual
  power-cycles between attempts. The budget is the device's, not the client's:
  begin-confirmation arrives for sequence 4, the data never does. Serials and
  PnP instance IDs scrubbed; lab ID only.
```

### HF-0005 detail

```yaml
id: HF-0005
date: 2026-12-22
status: observed
category: capability
device:
  model: Samsung Galaxy A06 (exact model string not exposed by Download Mode PIT)
  codename: unknown
  region: unknown
  firmware_build: unknown
  bootloader_lock: unknown
  slots: unknown
  dynamic_partitions: unknown
host:
  os: Windows 11
  platform_tools: 37.0.3-16887417 (adb, fastboot)
  heimdall: v1.4.2 (cairn-tools/heimdall/heimdall-windows.exe)
  cable_port: direct USB
commands:
  - cmd: PnP before swap
    expected: unknown
    observed: "SAMSUNG Mobile USB CDC Composite Device, VID_04E8 PID_685D, service dg_ssudbus"
  - cmd: cairn samsung detect --heimdall heimdall-windows.exe
    expected: unknown
    observed: "heimdall v1.4.2: Samsung Download Mode device detected"
  - cmd: cairn samsung pit --heimdall heimdall-windows.exe --json (before swap)
    expected: unknown
    observed: "failed: libusb error -12 (WinUSB driver not bound)"
  - cmd: Zadig 2.9.788 (elevated, zadig.ini list_all=true, include_hubs=true)
    expected: unknown
    observed: "selected item 'SAMSUNG USB' with USB ID 04E8:685D; current driver dg_ssudbus (v2.21.4.0); target WinUSB (v6.1.7600.16385); clicked Replace Driver"
  - cmd: PnP after swap
    expected: unknown
    observed: "USBDevice 'SAMSUNG USB', service=WinUSB"
  - cmd: cairn samsung pit --heimdall heimdall-windows.exe --json (after swap)
    expected: unknown
    observed: "57 partitions, digest d18ce6eab646ea45a46710b3f2ae587093c058a7e7db9ac0c2efa0f434e708aa; matches tests/fixtures/samsung/a06_pit.txt"
result:
  max_verification_level: V0
  writes_performed: none
  artifacts: []   # PIT digest matches the committed fixture; no new transcript committed
safety_impact: >
  Heimdall's read-only detect is not proof of device access: under the Samsung
  driver detect succeeds while print-pit fails with libusb error -12. The
  documented WinUSB swap is required on Windows and removes the Samsung driver,
  so Odin and Smart Switch cannot see the phone in Download Mode until the
  Samsung driver is reinstalled. No write, unlock, or FRP action was attempted;
  M9 still needs Download Mode evidence from a second model.
source_refs: [ADR-033, HF-0002, ROADMAP M9]
notes: >
  Observed on a freshly connected A06 in Download Mode. The host driver swap
  was done with explicit operator consent through Zadig; the original Samsung
  driver can be restored from Device Manager (uninstall device, rescan) or the
  Samsung driver installer. Serials and PnP instance IDs scrubbed; lab ID only.
```
| HF-0007 | 2026-12-30 | Samsung Galaxy A06 (lab ID a06-lab2, SM-A065F) | host + capability | On Windows, the v0.3.16 elevated WinUSB repair completed (`driver_repair_result.json` `ok: true`, composite `USB\VID_04E8&PID_685D` bound to WinUSB). The gated real phase then reached `samsung_wipe` and was refused with exit 1 and `ERASE_USERDATA_UNSUPPORTED` (NACK `FF FF FF FF 00 00 00 00` on `0x64/0x07`), confirming HF-0006 on firmware `A065FXXS7BYJ1`. | observed |

```yaml
id: HF-0007
date: 2026-12-30
status: observed
category: host-capability
device:
  model: Samsung Galaxy A06 (SM-A065F)
  firmware_build: A065FXXS7BYJ1
host:
  os: Windows 11
  repair_result: "<state-dir>/flash/driver_repair_result.json ok: true"
commands:
  - cmd: cairn workbench real flash approval
    expected: WinUSB bound; gated wipe proceeds
    observed: "driver repair ok; samsung_wipe exit 1 ERASE_USERDATA_UNSUPPORTED"
result:
  max_verification_level: V0
  writes_performed: none
  artifacts: []
safety_impact: >
  Confirms the Windows driver repair path works on this host and isolates the
  remaining real-flash blocker to HF-0006 firmware capability. No write was
  performed; FRP and account checks were not bypassed.
source_refs: [HF-0006, ADR-064, ADR-065]
notes: >
  Observed on a freshly connected A06 in Download Mode after operator UAC
  confirmation. The workbench now refuses the known command before transport
  and shows the cited recovery route. Serials and PnP instance IDs scrubbed.
```
