"""Deterministic demo workspace for the workbench's one-click preflight.

The package, hash index, and transcript are synthetic and clearly labelled. The
wizard still evaluates them through the normal audited service path; nothing here
is device evidence or a write path.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from cairn.package.archive import load_package

_INFO_TEXT = "version 1\nflash boot boot.img\nupdate-super\nerase cache\nreboot bootloader\n"
_BOOT_BYTES = b"boot-image-bytes"

_GETVAR_ALL_STDERR = (
    "(bootloader) version:0.4\n"
    "(bootloader) version-bootloader:ripcurrent-15.0-12345678\n"
    "(bootloader) version-baseband:g5300q-12345-123456\n"
    "(bootloader) product:shiba\n"
    "(bootloader) serialno:SIM123\n"
    "(bootloader) variant:US\n"
    "(bootloader) hw-revision:MP1.0\n"
    "(bootloader) secure:yes\n"
    "(bootloader) unlocked:yes\n"
    "(bootloader) current-slot:b\n"
    "(bootloader) slot-count:2\n"
    "(bootloader) is-userspace:yes\n"
    "(bootloader) max-download-size:0x20000000\n"
    "(bootloader) super-partition-name:super\n"
    "(bootloader) snapshot-update-status:none\n"
    "(bootloader) dynamic-partition:yes\n"
    "(bootloader) treble-enabled:yes\n"
    "(bootloader) battery-voltage:4301\n"
    "(bootloader) battery-soc:87\n"
    "(bootloader) battery-soc-ok:yes\n"
    "(bootloader) system-fingerprint:"
    "google/shiba/shiba:15/AP3A.241105.008/12345678:user/release-keys\n"
    "(bootloader) vendor-fingerprint:"
    "google/shiba/shiba:15/AP3A.241105.008/12345678:user/release-keys\n"
    "(bootloader) security-patch-level:2024-11-05\n"
    "(bootloader) first-api-level:34\n"
    "(bootloader) has-slot:boot:yes\n"
    "(bootloader) partition-size:boot_a:0x10000000\n"
    "(bootloader) slot-successful:a:yes\n"
    "(bootloader) slot-unbootable:a:no\n"
    "(bootloader) slot-retry-count:a:3\n"
)


def _step(argv: list[str], stderr: str, *, stdout: str = "") -> dict[str, object]:
    return {"argv": argv, "exit_code": 0, "stdout": stdout, "stderr": stderr}


_TRANSCRIPT: dict[str, object] = {
    "schema_version": 1,
    "device": {
        "name": "Synthetic demo fixture",
        "note": "Fabricated values for the workbench demo. This is not a real device transcript.",
        "created": "2026-12-22",
    },
    "steps": [
        _step(["devices"], "", stdout="SIM123\tfastboot\n"),
        _step(["-s", "SIM123", "getvar", "all"], _GETVAR_ALL_STDERR),
        _step(
            ["-s", "SIM123", "getvar", "snapshot-update-status"],
            "(bootloader) snapshot-update-status:none\n",
        ),
        _step(["-s", "SIM123", "getvar", "unlocked"], "(bootloader) unlocked:yes\n"),
        _step(["-s", "SIM123", "getvar", "is-userspace"], "(bootloader) is-userspace:yes\n"),
        _step(
            ["-s", "SIM123", "getvar", "dynamic-partition"],
            "(bootloader) dynamic-partition:yes\n",
        ),
        _step(
            ["-s", "SIM123", "getvar", "super-partition-name"],
            "(bootloader) super-partition-name:super\n",
        ),
    ],
}


def prepare_demo_workspace(directory: Path) -> dict[str, str]:
    """Create the synthetic demo inputs under ``directory`` and return their paths."""
    directory.mkdir(parents=True, exist_ok=True)
    package = directory / "factory.zip"
    with zipfile.ZipFile(package, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("boot.img", _BOOT_BYTES)
        archive.writestr("fastboot-info.txt", _INFO_TEXT)
    manifest = load_package(package, hash_files=True, hash_archive=True)
    index = directory / "index.json"
    index_payload = {
        "schema_version": 1,
        "packages": [
            {
                "id": "cairn-demo",
                "archive_sha256": manifest.archive_sha256,
                "entries": {entry.name: entry.sha256 for entry in manifest.entries},
            }
        ],
    }
    index.write_text(json.dumps(index_payload, indent=2), encoding="utf-8")
    simulate = directory / "probe.json"
    simulate.write_text(json.dumps(_TRANSCRIPT, indent=2), encoding="utf-8")
    state = directory / "session.json"
    state.unlink(missing_ok=True)
    return {
        "package": str(package.resolve()),
        "index": str(index.resolve()),
        "state": str(state.resolve()),
        "simulate": str(simulate.resolve()),
        "serial": "SIM123",
    }
