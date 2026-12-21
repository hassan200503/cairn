"""Resolve pinned external tool paths shared by the CLI and the service layer."""

from __future__ import annotations

import os
import shutil
from pathlib import Path


def resolve_tool(name: str, explicit: Path | None, env_var: str) -> Path | None:
    if explicit is not None:
        return explicit
    env_value = os.environ.get(env_var)
    if env_value:
        return Path(env_value)
    found = shutil.which(name)
    return Path(found) if found is not None else None


def resolve_fastboot(explicit: Path | None) -> Path | None:
    return resolve_tool("fastboot", explicit, "CAIRN_FASTBOOT")
