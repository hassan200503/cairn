# Known Unknowns

**Status as of 2026-12-22.** No item here may be quietly assumed in code. If a fact is
unknown, the rule result is `UNKNOWN`, and `UNKNOWN` blocks.

| ID | Unknown | Impact | How to resolve | Gate |
| --- | --- | --- | --- | --- |
| KU-001 | Which devices expose `max-fetch-size`, and under which lock/build states | Determines whether any fastboot V2 is possible | Read-only probes across Tier A/B devices | M1 |
| KU-002 | Which devices expose `battery-soc-ok`, `battery-voltage`, and `battery-soc`, in what units, and with which HAL thresholds. AOSP semantics are now confirmed (`battery-soc-ok` is voltage vs. flashing threshold) | Battery rule false blocks or false passes | Probe matrix; compare with AOSP fastboot HAL | M1 |
| KU-003 | Exact `avbtool` flags and digest algorithms per package generation | Provenance and AVB verification may reject valid packages | Pin AOSP tools; corpus tests; compare with `pixel_factory_image_verify.py` | M2 |
| KU-004 | Whether bootloaders and fastbootd on Android 13-16 report `snapshot-update-status` with the AOSP strings (`snapshotted`, `merging`, `none`) or vendor variants | Merge-state rule may misclassify | OTA docs, emulator, hardware probes | M6 |
| KU-005 | OEM rollback counters: Xiaomi ARB, Samsung SWREV/binary version, Qualcomm fuses | Anti-brick rule may be blind | Community docs + hardware findings; never guess | M4/M9 |
| KU-006 | Samsung Maintenance Mode reachability when Android cannot boot | Samsung recovery may be impossible; SR-021 | Hardware tests on sacrificial devices; service docs | M9 |
| KU-007 | Samsung binary version / SWREV mapping to package versions | Downgrade detection | Vendor metadata, hardware findings | M9 |
| KU-008 | Knox warranty bit detection and which binaries trip it | Irreversible warning accuracy | Vendor/community docs, hardware findings | M9 |
| KU-009 | Xiaomi anti-rollback values and region differences | Wrong-package brick risk | Community docs, read-only probes, catalog | M4 |
| KU-010 | MediaTek DA authentication matrix and which official flows accept user files | Assisted-tier scope | Vendor docs, hardware findings, legal review | M10 |
| KU-011 | Unisoc download/recovery behavior | Experimental scope only | Read-only research | M12 |
| KU-012 | Which vendor packages ship `fastboot-info.txt` v1 versus an image list, and whether any vendor extends the AOSP grammar. The AOSP v1 grammar itself is now pinned from source | Planner baseline may be wrong | Vendor packages, pinned fastboot differential tests | M1/M3 |
| KU-013 | Fastboot binary behavior changes across platform-tools releases | Silent protocol drift | Pin versions, differential tests, changelog review | M1 |
| KU-014 | Link soak thresholds that predict write failure | Host Doctor false pass/fail | Lab calibration on USB 2/3, hubs, bad cables | M1 |
| KU-015 | Trustworthy post-wipe V3 signals per device. AOSP fastbootd's `slot-successful` is inverted relative to its name, so semantics must be confirmed per device | V3 may be overclaimed | Read-only and wipe drills on sacrificial devices | M6 |
| KU-016 | Dynamic partition metadata versions and edge cases | Wrong create/resize/delete behavior | AOSP docs, `lpmake`/`lpdump` oracles, hardware | M6 |
| KU-017 | Retrofit force-mode behavior per bootloader | Wrong mode for retrofit devices | Vendor docs, hardware findings | M3/M6 |
| KU-018 | Catalog key rotation and revocation. The signature format is decided (ADR-030, detached HMAC-SHA256 over exact file bytes) and rotation semantics are tested (`tests/test_catalog.py`): re-signing under a new key is the whole procedure, and an operator trusting only the new key rejects the old signature. Still unknown: how rotated keys and revocations are *distributed* to operators (no public-key infrastructure; HMAC keys are shared secrets, so revoking a compromised key cannot untrust catalogs already signed with it) | A compromised HMAC key forges catalogs until every operator manually adopts the new key | If catalogs become a distributed public asset: asymmetric signatures (ADR-030's stated upgrade path), key ids inside the format, and a revocation story | M11 |
| KU-019 | Windows driver packaging, signing, and uninstall behavior | Host Doctor setup friction | Lab testing, legal review | M1/M11 |
| KU-020 | Telemetry privacy and consent requirements by market | Legal risk | Counsel review, data minimization | M11 |
| KU-021 | Thor session-reuse limits and device coverage | Samsung backend selection | Repo docs, hardware tests | M9 |
| KU-022 | Heimdall model coverage and failure modes | Samsung backend selection | Hardware tests | M9 |
| KU-023 | OTA payload metadata fields for downgrade checks | Native-path safety | AOSP OTA docs, payload dumps, hardware | M2/M8 |
| KU-024 | EDL programmer/DA matching rules per OEM | Assisted safety | Vendor docs, hardware findings | M10 |
| KU-025 | EDL/MediaTek partition read-back reliability | V2 claims | Hardware tests | M10 |
| KU-026 | Contents of nested factory image zips, where real Pixel packages may keep `fastboot-info.txt` | Factory manifests can be incomplete | Real packages, streaming nested-zip reader | M1/T08 |
| KU-027 | Source, signing, and rotation of the local vendor hash index | Index can be stale or tampered; a match is not authenticity | Vendor artifact hashes, signed catalog design | M2/M11 |
| KU-028 | Per-device slot resolution and fallback sequencing for planner v0 | Non-executable or wrong plan | Hardware findings, fastboot differential tests | M3/M6 |
| KU-029 | AVB trust establishment: `cairn avb key-check` evaluates a valid signature and expected key under a caller-supplied lock-state context. The wizard now feeds SR-013 from a probed lock state plus a caller or catalog-anchored key, but the catalog and key remain caller-supplied, and no key is anchored to a device | A self-consistent image can be mistaken for a device-trusted one | `avbtool` chain corpus, read-only lock-state probe, bootloader-key hardware findings | M2/T09 |
| KU-030 | Generic acquisition of a device's stored rollback indexes and the per-OEM counter policies. A vendor-specific reader now parses observed `stored_rollback_index` and `avb_stored_rollback_indexes` getvar forms, but AOSP fastboot has no standard variable, some SKUs need an EDL path, and Pixel `ap-ar-s` is an OEM fuse count with no known AVB mapping (Xiaomi ARB, Samsung SWREV/binary version, Qualcomm fuses remain unknown) | SR-004 can be TRUE only on devices exposing an observed AVB variable; devices without one, and all OEM counters, stay UNKNOWN and block | Vendor documentation, real scrubbed transcripts, hardware findings, signed catalog; EDL fallback as a separate GPL process | M4/T12 |
| KU-031 | The catalog schema half is built (`cairn.catalog`, strict source-cited schema v2 with per-location rollback bounds, `cairn catalog check`, `cairn catalog sign/verify` (detached HMAC-SHA256, ADR-030), `cairn avb key-check --catalog` anchoring, `cairn rollback check --catalog` bounds, `cairn wizard --catalog` anchoring) but the catalog is empty: no real package identities, AVB chains, rollback images, or device probes are recorded; HMAC signing is integrity-only and does not protect against an operator who holds the key | `cairn plan` can evaluate its available provenance evidence but must leave SR-001/003/012/013 UNKNOWN and non-executable until real catalog data exists; SR-004 can now be proven by catalog bounds alone | Collect real packages and scrubbed device probes (via `cairn probe --capture`); bind each safety input to fresh evidence; decide on asymmetric signing if catalogs become a distributed public asset | M4/T11 |
| KU-032 | The recovery-vault crypto (hand-rolled HMAC-SHA256-CTR; PBKDF2-HMAC-SHA256 stretch at 600,000 iterations since format v2, ADR-029) and the SR-008/SR-009 enforcement have had only this project's own review and tests | A flaw in the vault could make a backup unreadable when needed, or restorable to the wrong device; no real-device write may depend on it | External crypto review of `src/cairn/recovery/vault.py` and external safety review of the M6 drill against `docs/RECOVERY_THREAT_MODEL.md`; the review package is `docs/REVIEW_BUNDLE.md` | M6/T15 |
| KU-033 | RESOLVED for the tool gap: no Debian or Ubuntu package ships `lpmake`/`lpunpack` (checked via packages.debian.org and packages.ubuntu.com, 2026-11-27), so the official AOSP `lpmake` is instead built from pinned source in CI (`tools/oracle/`, pins in `tools/oracle/PINNED.md`) as the differential oracle. `cairn.vab.super_meta` is differentially tested against it. Still unknown: real-device `super.img`/`super_empty.img` metadata variants (vendor metadata versions, retrofit layouts) — no factory fixtures yet | A parser correct against AOSP main could still meet vendor metadata variants it has never seen; a real-device layout could differ from anything the fixture corpus covers | Real factory `super.img`/`super_empty.img` fixtures from devices, verified with the oracle; hardware findings | M6/T21+ |
| KU-034 | The Windows installer (`CairnSetup-<version>.exe`, built by `tools/installer/build.ps1` from a PyInstaller onedir bundle) is unsigned: no Authenticode certificate, so SmartScreen shows an "unknown publisher" warning and the bundled exe has no Windows version resource (the installer version is passed from pyproject.toml explicitly). The PyInstaller runtime is also not reproducible byte-for-byte | An unsigned installer cannot prove to a skeptical operator that it came from this repository's build, only that it runs | Buy an Authenticode code-signing certificate and sign both the bundled exe and the installer; consider reproducible-build tooling if distribution demands it | Release/distribution |

| KU-035 | Samsung package binary-version letter mapping (digits 1-9 = U1-U9, letters A-Z = U10-U35) is inferred from observed package names, not yet confirmed against a vendor source of record | A wrong binary comparison could misjudge a downgrade or floor | Vendor firmware metadata, differential package corpus, hardware findings | M9 |
| KU-036 | RESOLVED (ADR-039): Samsung Download-Mode plans now have a dedicated bound approval token covering plan hash, PIT digest, image hashes, model, binary floor, Heimdall version, and wipe consent | The binding is a consistency boundary; it does not replace SR-001/SR-021/SR-022/SR-023 or the device reads | Closed in code by ADR-039; real use still waits for M6/KU-032 | M9 |
| KU-037 | Whether the HF-0003 ~90 MiB / 3-sequence wall is a Loke device limit or a Heimdall transfer-configuration artifact is not settled: Odin flashes `super` as 300+ sequences and the Loke protocol exposes flash-count reset (`0x64/0x01`), erase userdata (`0x64/0x07`), dynamic-partition pre-flight (`0x6a`), and protocol v4 secure-download auth (`0x69`), none of which Heimdall v2.1.0 implements. An extended Heimdall v2.1.0 build (ADR-044) with flash-count reset, erase-userdata, configurable packet/sequence size, protocol-version print, pipe-halt clear, and timing trace is built, but neither the wall's cause nor the A06's acceptance of `0x64/0x07` is observed on hardware yet | The executor may refuse `super`/`userdata` that the device would actually accept, or the extended build may still hit a real device wall; a factory reset could fail or leave FRP | Real A06 runs with the extended build: protocol version, per-sequence timing, erase-userdata confirmation, and a super transfer past sequence 3; record as HF-0006+ | M5/M9 |

---

## Promotion rule

An unknown becomes a catalog fact only when:

1. it has a hardware finding ID;
2. the observation is reproducible on a second run or a second device of the same
   model;
3. the source and method are recorded;
4. a safety rule that uses it cites the finding;
5. the finding has a review date and an expiry or re-check trigger.

Until then, it stays here and the rule stays `UNKNOWN`.
