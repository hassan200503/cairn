"""Self-improvement policy: protected paths, limits, kill switch."""

from __future__ import annotations

import os

PROTECTED_PATHS = (
    "src/cairn/safety/",
    "src/cairn/approval/",
    "src/cairn/executor/",
    "src/cairn/recovery/",
    "src/cairn/samsung/",
    "src/cairn/service/policy.py",
    "src/cairn/agent/tools.py",
    "tools/mutation_check.py",
    ".github/",
    "AGENTS.md",
    "docs/SAFETY_RULES.md",
)
PROTECTED_TESTS_PREFIX = "tests/"


def is_protected_path(path: str) -> bool:
    normalized = path.replace("\\", "/").lstrip("./")
    for protected in PROTECTED_PATHS:
        if normalized == protected.rstrip("/") or normalized.startswith(protected):
            return True
    return False


def kill_switch_enabled(env: dict[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    return source.get("CAIRN_EVOLVE_KILL_SWITCH", "").strip().lower() in {"1", "true", "yes", "on"}


def evolve_enabled(env: dict[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    return source.get("CAIRN_EVOLVE_ENABLED", "").strip().lower() in {"1", "true", "yes", "on"}


def daily_limits(env: dict[str, str] | None = None) -> dict[str, int]:
    source = os.environ if env is None else env

    def _int(name: str, default: int) -> int:
        try:
            return int(source.get(name, str(default)))
        except ValueError:
            return default

    return {
        "max_cycles": _int("CAIRN_EVOLVE_MAX_CYCLES", 1),
        "max_releases": _int("CAIRN_EVOLVE_MAX_RELEASES", 0),
    }
