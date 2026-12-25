"""Runner for the bounded evolution cycle."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any


def run_gates(cwd: Path) -> list[dict[str, Any]]:
    commands = [
        ["uv", "run", "ruff", "check", "."],
        ["uv", "run", "ruff", "format", "--check", "."],
        ["uv", "run", "mypy", "src"],
        ["uv", "run", "pytest", "-q"],
    ]
    results: list[dict[str, Any]] = []
    for command in commands:
        completed = subprocess.run(  # noqa: S603
            command,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=600,
        )
        results.append(
            {
                "command": " ".join(command),
                "returncode": completed.returncode,
                "stdout_tail": completed.stdout[-500:],
                "stderr_tail": completed.stderr[-500:],
            }
        )
        if completed.returncode != 0:
            break
    return results


def run_evolution(*, repo: Path, dry_run: bool = True) -> dict[str, Any]:
    from cairn.evolve.policy import evolve_enabled, kill_switch_enabled

    if kill_switch_enabled():
        return {"status": "stopped", "reason": "kill switch enabled"}
    if not evolve_enabled():
        return {
            "status": "disabled",
            "reason": "set CAIRN_EVOLVE_ENABLED=1 to allow evolution",
        }
    if dry_run:
        return {"status": "dry_run", "reason": "no measured gap supplied; no change made"}
    gates = run_gates(repo)
    failed = [item for item in gates if item["returncode"] != 0]
    return {
        "status": "gates_failed" if failed else "gates_passed",
        "gates": gates,
    }
