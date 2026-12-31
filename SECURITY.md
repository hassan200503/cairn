# Security Policy

## Reporting

Report vulnerabilities privately through GitHub Security Advisories:

https://github.com/hassan200503/cairn/security/advisories/new

Do not open a public issue for an unpatched vulnerability. Include:

- affected version or commit;
- a reproduction, with secrets and device identifiers removed;
- impact on the safety rules, journal, approval binding, or write path;
- whether a real device could be bricked or data could cross devices.

## Scope

In scope:

- bypassing a safety rule or approval binding;
- causing a write without a valid approval;
- verification-level misreporting;
- journal/reconcile bugs that can re-run a non-idempotent operation;
- cross-device Vault restore or data leakage;
- leaking a stored AI provider API key through the admin API, settings
  migration, or at-rest protection, or bypassing admin authentication/lockout;
- prompt injection that changes a plan or invokes a tool;
- supply-chain issues in pinned tools or the catalog.

Out of scope:

- requests for FRP bypass, IMEI changes, carrier-lock circumvention, loader
  authentication bypass, or signature-check defeat;
- attacks that require a already-fully-compromised host with the same privileges as
  Cairn; approval is a consistency boundary, not a defense against a malicious local
  user;
- physical attacks on the device.

## Design boundaries

- The per-session approval key protects against bugs and TOCTOU drift, not against a
  malicious local user.
- Stored AI provider keys are encrypted at rest (ADR-070, KU-038): Windows uses
  current-user DPAPI, and when `CAIRN_AI_SETTINGS_PASSPHRASE` is set (or on
  non-Windows hosts) a PBKDF2-HMAC-SHA256 + HMAC-SHA256-CTR envelope
  protects them. A process running as the same user can still ask DPAPI to
  decrypt, and the envelope's strength depends on the passphrase. Legacy
  plaintext settings files stay readable for migration and are flagged by
  `cairn admin status` until `cairn admin protect-keys` is run.
- The admin passcode/passkey WebAuthn code and the key-protection envelope have
  unit/browser tests but no external security review yet (KU-038); passkeys are
  localhost-bound, and admin sessions/challenges are in memory and end on
  restart.
- The signed catalog is a trust root; its signing keys must be protected and rotated.
- GPL-3.0 tools are separate processes; their vulnerabilities are reported upstream
  and mitigated with version pinning where possible.

## Disclosure

We aim to acknowledge a report within 72 hours and to publish an advisory after a fix
is available. Credit is given unless the reporter asks otherwise.
