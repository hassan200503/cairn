"""Reproducibility metadata for learning runs.

Every evaluation and training report records the data hash, code commit,
configuration, seed, and runtime environment so a result can be reproduced or
disproved later.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

_HASHED_ROW_FIELDS = (
    "created_at",
    "device_facts",
    "errors",
    "fix",
    "firmware_hash",
    "id",
    "outcome",
    "simulated",
    "source",
    "source_key",
    "strategy",
    "device_class",
)


def dataset_sha256(rows: Sequence[Mapping[str, Any]]) -> str:
    """Canonical hash of the rows a run saw, independent of query order."""
    canonical: list[dict[str, Any]] = []
    for row in rows:
        item = {field: row.get(field) for field in _HASHED_ROW_FIELDS}
        canonical.append(item)
    canonical.sort(
        key=lambda item: (
            str(item.get("created_at")),
            str(item.get("source_key") or ""),
            str(item.get("id") or ""),
            json.dumps(item, sort_keys=True, default=str),
        )
    )
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def code_commit(repo: Path | None = None) -> str:
    """Read the current git commit without running a subprocess."""
    root = Path.cwd() if repo is None else Path(repo)
    git_dir = root / ".git"
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
    if not head.startswith("ref:"):
        return head or "unknown"
    reference = head.split(":", 1)[1].strip()
    try:
        return (git_dir / reference).read_text(encoding="utf-8").strip() or "unknown"
    except OSError:
        try:
            packed = (git_dir / "packed-refs").read_text(encoding="utf-8").splitlines()
        except OSError:
            return "unknown"
        for line in packed:
            parts = line.split()
            if len(parts) == 2 and parts[1] == reference:
                return parts[0]
        return "unknown"


def environment_info() -> dict[str, str]:
    return {
        "python_version": sys.version.split()[0],
        "python_implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }


def provenance(
    rows: Sequence[Mapping[str, Any]],
    *,
    config: Mapping[str, Any],
    seed: int,
    repo: Path | None = None,
) -> dict[str, Any]:
    return {
        "dataset_sha256": dataset_sha256(rows),
        "code_commit": code_commit(repo),
        "config": dict(config),
        "seed": int(seed),
        "environment": environment_info(),
    }
