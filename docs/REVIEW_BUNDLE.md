# External Review Bundle (KU-032 and KU-038)

**Status:** prepared, awaiting reviewers. This bundle exists so that an external
cryptographer and a safety reviewer can audit the recovery-vault, M6-drill, and
admin key-protection/authentication design without hunting through the
repository. The M6 gate (no real-device writes) stays closed until both KU-032
sign-offs exist; the external review tracked by KU-038 stays open until the
admin/key-protection scope is also signed off. This file records what is offered
for review and what a sign-off must state.

## 1. Scope

| Item | What it is | Why it needs review |
| --- | --- | --- |
| `src/cairn/recovery/vault.py` | Encrypted, device-bound backup container (format v2, ADR-028/ADR-029) | Hand-rolled encrypt-then-MAC over HMAC-SHA256-CTR; PBKDF2-HMAC-SHA256 stretch at 600,000 iterations; device binding via `product` + `serial_sha256` + `fingerprint_sha256` |
| `src/cairn/recovery/assets.py` | SR-008 recovery-asset verification (tri-state) | A FALSE/UNKNOWN here must never let a wipe or relock proceed |
| `src/cairn/recovery/drill.py` | The M6 drill: verify → backup → same-device restore → cross-device refusal | The drill is the evidence the M6 gate requires; its logic must match the threat model |
| `docs/RECOVERY_THREAT_MODEL.md` | The threat model the above implement | Reviewers check the code against the model, not against marketing |
| `docs/SAFETY_RULES.md` SR-008/SR-009 | The rules the safety engine evaluates | Check the FALSE/UNKNOWN/block defaults |
| `src/cairn/ai/keyprotect.py` | At-rest protection for stored AI provider keys (DPAPI or passphrase envelope, ADR-070) | Hand-rolled encrypt-then-MAC over HMAC-SHA256-CTR and a stdlib `ctypes` DPAPI call; same crypto-review questions as the vault (KU-038) |
| `src/cairn/ai/store.py` | Schema 2 settings store and migration | Must never write plaintext on save, fail closed without a protector, flag legacy keys, and re-encrypt safely on protector change |
| `src/cairn/admin/auth.py`, `src/cairn/admin/service.py`, `src/cairn/admin/webauthn.py` | Passcode/passkey admin authentication, shared lockout, WebAuthn verification | New auth/WebAuthn code with tests but no external security review; sessions and challenges live in memory and end on restart |
| `SECURITY.md` | Stated local boundary and scope | Reviewers check that code claims do not exceed the threat model |

## 2. What a sign-off must state

A review sign-off (recorded in `docs/KNOWN_UNKNOWNS.md` and `docs/STATE.md`) must
state, explicitly:

1. **Scope and version.** The exact commit SHA and files reviewed.
2. **Verdict per finding.** Each finding classified as `blocker`, `advisory`, or
   `informational`, with a recommended fix.
3. **Crypto verdict.** Whether the vault construction is acceptable for its
   stated boundary (casual access and tampering, NOT a compromised host —
   ADR-014), or must be replaced (e.g., move to AES-256-GCM with a reviewed
   dependency before M6).
4. **Safety verdict.** Whether the drill proves what the M6 gate requires, and
   whether the same-device-only restore refusal is correctly never-overridable.
5. **Residual risk.** What the reviewers could not check (they have no hardware).
6. **Admin/key-protection verdict (KU-038).** Whether the DPAPI usage and
   passphrase envelope are acceptable for the stated local boundary, and whether
   the passcode/passkey/WebAuthn/session/lockout implementation has blockers;
   each finding classified `blocker`, `advisory`, or `informational`.

## 3. How to reproduce the claims

```console
uv sync
uv run pytest -q                       # full suite; recovery tests in tests/test_recovery.py, tests/test_cli_recovery.py; admin/key tests in tests/test_admin_ai.py
python tools/mutation_check.py         # 66/66 safety-rule and approval-binding mutants killed
uv run ruff check . && uv run ruff format --check . && uv run mypy src
```

The vault round trip, wrong-passphrase refusal, every-byte tamper refusal,
kdf-edit tamper refusal, v1-file refusal, and same-device-only restore are
pinned by tests in `tests/test_recovery.py`. The drill's cross-device refusal is
pinned in the same file. Key-protection round trip, tamper/wrong-passphrase
refusal, legacy migration, fail-closed save behavior, CLI redaction, and shared
passcode/passkey lockout are pinned in `tests/test_admin_ai.py`.

## 4. Known limitations (stated up front)

- The keystream is HMAC-SHA256-CTR, not AES-GCM: stdlib-only by policy (ADR-028).
  A reviewed `cryptography` dependency adoption is a separate decision record.
  The provider-key envelope in `cairn.ai.keyprotect` uses the same stdlib-only
  construction and awaits the same external crypto review.
- The device binding hashes identity strings; it is as strong as the probe that
  produced them, and a probed identity is evidence, not proof (ADR-013).
- The passphrase is the user's; PBKDF2 at 600,000 iterations raises the offline
  cost but cannot save a one-word passphrase. On Windows, DPAPI binds ciphertext
  to the current Windows account, but a process already running as that user can
  still ask the OS to decrypt it; this is the stated local boundary in
  `SECURITY.md`.
- The admin WebAuthn/passcode implementation and in-memory sessions/challenges
  have unit and browser coverage but no external security review yet (KU-038).
- The drill writes only through the transcript simulator (ADR-027); it proves the
  flow, not flash hardware behavior.

## 5. Specific questions for the KU-038 admin/key-protection review

- Is the `pbkdf2-hmac-sha256-ctr-v1` envelope construction (PBKDF2 600,000
  iterations, domain-separated HMAC-SHA256 encryption/MAC keys, 16-byte
  salt/nonce, HMAC-SHA256-CTR keystream, encrypt-then-MAC tag over the header
  and ciphertext) acceptable for the stated casual-access/tamper boundary, or
  should provider keys move to a reviewed AEAD dependency?
- Is the Windows DPAPI call correct (`CryptProtectData`/`CryptUnprotectData`,
  current-user scope, `CRYPTPROTECT_UI_FORBIDDEN`, application entropy,
  `LocalFree`, bounded output) and do the schema 2 migration/status paths fail
  closed without leaking keys?
- Does the shared passcode/passkey exponential lockout, localhost/Host check,
  origin/RP-ID verification, CBOR/COSE parsing, challenge lifecycle, and
  in-memory session handling meet the admin boundary, or are there blockers?
