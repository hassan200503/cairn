"""Runner for the bounded evolution cycle."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any


def _default_state_dir() -> Path:
    configured = os.environ.get("CAIRN_STATE_DIR")
    if configured:
        return Path(configured)
    return Path.home() / ".cairn"


def analyze_feature_gaps(state_dir: Path) -> dict[str, Any]:
    """Analyse scrubbed experiences and rank self-built feature predicates.

    This is read-only. Candidates are accepted only by measured support and
    information gain, and they feed the advisory success predictor only.
    """
    from cairn.agent.learning.experience import ExperienceStore
    from cairn.evolve.features import propose_features

    path = state_dir / "agent" / "learning" / "experiences.sqlite3"
    if not path.is_file():
        return {"samples": 0, "accepted": [], "candidates": [], "note": "no experience store"}
    try:
        with ExperienceStore(path) as store:
            rows = store.list_outcomes(limit=500)
    except Exception as exc:  # diagnostics only; never break the evolve command
        return {"samples": 0, "accepted": [], "candidates": [], "error": str(exc)}
    candidates = propose_features(rows)
    return {
        "samples": len(rows),
        "accepted": [item.token for item in candidates],
        "candidates": [item.to_dict() for item in candidates],
    }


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


def run_evolution(
    *, repo: Path, dry_run: bool = True, state_dir: Path | None = None
) -> dict[str, Any]:
    from cairn.evolve.policy import evolve_enabled, kill_switch_enabled

    if kill_switch_enabled():
        return {"status": "stopped", "reason": "kill switch enabled"}
    feature_proposal = analyze_feature_gaps(state_dir or _default_state_dir())
    if not evolve_enabled():
        return {
            "status": "disabled",
            "reason": "set CAIRN_EVOLVE_ENABLED=1 to allow evolution",
            "feature_proposal": feature_proposal,
        }
    if dry_run:
        return {
            "status": "dry_run",
            "reason": "no measured gap supplied; no source change made",
            "feature_proposal": feature_proposal,
        }
    gates = run_gates(repo)
    failed = [item for item in gates if item["returncode"] != 0]
    return {
        "status": "gates_failed" if failed else "gates_passed",
        "gates": gates,
        "feature_proposal": feature_proposal,
    }
