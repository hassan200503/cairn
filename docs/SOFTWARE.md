# Automatic Software Search and Download

Cairn can acquire the right firmware/package automatically during an AI Flash
run. The flow triggers acquisition after a simulation attempt fails because the
operator inputs lack the software (a Samsung plan, or a fastboot package for a
transcripted run). The workbench shows search and download progress live on the
Flash screen.

This does not weaken any gate. A downloaded file is untrusted input. It is
matched, hash-checked when the index publishes a digest, staged under the state
directory, and then passes the same plan, inspect, provenance, safety, approval,
and policy gates as an operator-supplied file. Real writes still need local
policy, the exact confirmation phrase, typed wipe consent (for a wipe), a TRUE
verdict, and an approval token.

## Index configuration

Cairn never crawls arbitrary pages for firmware. It reads one or more JSON index
sources from:

1. the request field `software_sources` (comma-separated paths/URLs or list), or
2. the environment variable `CAIRN_SOFTWARE_INDEX` (comma-separated), or
3. `<state-dir>/software/index.json` when present.

Supported sources are local JSON files and public HTTPS URLs. HTTP, private
addresses, loopback, and link-local targets are refused. One broken source does
not hide candidates from another source; its error is returned in
`source_errors`.

### Schema 1

```json
{
  "schema_version": 1,
  "entries": [
    {
      "id": "a065f-build7",
      "platform": "samsung",
      "kind": "samsung_package",
      "brand": "samsung",
      "model": "SM-A065F",
      "product": "a065f",
      "region": "EU",
      "csc": "A065FOJM7BYJ1",
      "firmware_build": "A065FXXS7BYJ1",
      "version": "Android 15",
      "official": true,
      "citation": "official vendor firmware index",
      "files": [
        {
          "role": "AP",
          "url": "https://example.com/AP_A065FXXS7BYJ1.tar.md5",
          "filename": "AP_A065FXXS7BYJ1.tar.md5",
          "sha256": "64-hex",
          "md5": "32-hex",
          "size_bytes": 123456789
        }
      ]
    }
  ]
}
```

- `kind` is `samsung_package` (roles `BL`, `AP`, `CP`, `CSC`, or `HOME_CSC`)
  or `fastboot_package` (one file with role `package`).
- `citation` is required for every candidate.
- Every file URL must be a public HTTPS URL.
- `sha256`, `md5`, and `size_bytes` are optional, but when supplied they are
  enforced during the download.

## Matching and selection

The query uses `platform`, `brand`, `model` (or `device_model`), `product`,
`firmware_build`, `region`, and `csc`. Model tokens are normalized so
`SM-A065F` and `A065F` match. The model must match exactly, and a wrong
firmware build or CSC is never selected when the query supplies one. Remaining
candidates are ranked by exact build, CSC, region, product, official flag, and
whether published hashes exist. The best match is selected.

## Download behavior

- Public HTTPS only; redirects are re-checked against the same rule.
- A bounded response size (8 GiB default) and declared size check.
- Streams to a `.part` temporary file under
  `<state-dir>/software/downloads/<candidate-id>/`, hashes while streaming, and
  renames atomically only after verification.
- Verifies the published SHA-256/MD5; a mismatch deletes the partial file.
- Cooperative cancellation deletes the partial file.
- Reuses an existing file only after re-checking its published hash.
- Emits `software_search`, `software_download`, `software_ready`, and
  `software_error` events with percent, bytes, total, speed, filename, and
  citation.

## Service and agent surface

- `POST /api/software` with `action: "search"` or `action: "acquire"`.
- Read-only agent tools `software_search` and `software_acquire`.
- The flash flow retries simulation once with the acquired inputs. Software
  discovery never supplies confirmation, consent, token, key, or real-execution
  flags.

## Safety boundary

Download integrity is not device verification. Every result is labelled `V0`
until the existing deterministic verification paths run. The model remains
advisory and cannot enable a real write.
