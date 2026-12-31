"""Deep training entry point for the advisory learning model.

Deep training ingests cited real hardware findings, documented real host
incidents, real (non-simulated) journals on this host, and the cited
critical-scenario curriculum, then warm-starts and trains the pure-Python MLP
with source-weighted samples. It saves the candidate for advisory use only.
Promotion uses the stricter ADR-071 gate: a fresh model scored on a grouped,
time-ordered real holdout with at least 30 rows, Wilson lower-bound margin,
exact paired tests against the majority and cited rules baselines, and a
costly-error upper limit. Simulated and curriculum rows never count as real.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from cairn.agent.learning.curriculum import CURRICULUM_VERSION
from cairn.agent.learning.engine import LearningEngine, LearningReport
from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.learning.ingest import ingest_all
from cairn.agent.learning.policy import FEATURE_POLICY_VERSION
from cairn.agent.learning.reproducibility import provenance
from cairn.evolve.policy import kill_switch_enabled

DEFAULT_DEEP_EPOCHS = 48
# The failure-heavy critical-scenario curriculum outweighs successes by about
# 6:1 before balancing; an un-balanced warm run collapsed to always-failure.
# Averaging successes to 1.0 and failures to 1.5 keeps blocker priority inside
# each class while giving both labels real gradient.
DEEP_FAILURE_CLASS_RATIO = 1.5

# Real observations and cited host incidents carry more gradient than
# near-duplicate simulated rows; curriculum rehearsal sits between them.
DEEP_SOURCE_WEIGHT_MULTIPLIERS: dict[str, float] = {
    "hardware_finding": 3.0,
    "incident": 3.0,
    "real_journal": 3.0,
    "flash_flow_real": 3.0,
    "real_flow": 3.0,
    "curriculum": 1.5,
    "flash_flow": 1.0,
    "simulated_flow": 1.0,
}


def _default_state_dir() -> Path:
    configured = os.environ.get("CAIRN_STATE_DIR")
    if configured:
        return Path(configured)
    return Path.home() / ".cairn"


def _advisory_probes(engine: LearningEngine) -> dict[str, Any] | None:
    if engine.model is None:
        return None
    clean = {
        "platform": "fastboot",
        "operation": "flash",
        "required_tool": "execute",
        "verdict": "TRUE",
        "device_match": True,
        "package_provenance": "trusted",
        "bootloader": "unlocked",
        "battery_percent": 82,
        "link_soak": "passed",
        "host_power": "stable",
        "recovery_ready": True,
        "vault_backup": "present",
        "verification_level": "V2",
        "approval_state": "valid",
        "tool_version_pinned": True,
        "evidence_fresh": True,
        "avb_state": "chain_ok",
        "rollback_state": "ok",
        "failure_class": "safe_write",
    }
    firmware_limit = {
        "platform": "samsung",
        "operation": "wipe",
        "required_tool": "samsung_wipe",
        "device_class": "a065f",
        "firmware_build": "A065FXXS7BYJ1",
        "transport": "heimdall",
        "failure_class": "firmware_limit",
        "blocker": "erase_userdata_unsupported",
    }
    return {
        "clean_fastboot_flash": round(engine.predict_success(clean), 4),
        "samsung_a06_firmware_limit_wipe": round(engine.predict_success(firmware_limit), 4),
        "note": "in-sample advisory probes only; not a promotion test and not a verdict",
    }


def run_deep_training(
    *,
    state_dir: Path | None = None,
    epochs: int = DEFAULT_DEEP_EPOCHS,
    seed: int = 7,
    warm_start: bool = False,
    save_candidate: bool = True,
) -> dict[str, Any]:
    """Ingest and deeply train the advisory model under the state directory."""
    if kill_switch_enabled():
        return {
            "status": "stopped",
            "reason": "kill switch enabled",
            "advisory_only": True,
        }
    try:
        bounded_epochs = int(epochs)
    except (TypeError, ValueError):
        bounded_epochs = DEFAULT_DEEP_EPOCHS
    bounded_epochs = max(1, min(bounded_epochs, 400))
    root = state_dir if state_dir is not None else _default_state_dir()
    learning_dir = root / "agent" / "learning"
    learning_dir.mkdir(parents=True, exist_ok=True)
    experience_path = learning_dir / "experiences.sqlite3"
    model_path = learning_dir / "model.json"
    with ExperienceStore(experience_path) as store:
        ingest = ingest_all(store, state_dir=root)
        summary = store.summary()
        engine = LearningEngine(store, seed=seed)
        report: LearningReport = engine.fit_and_promote(
            epochs=bounded_epochs,
            model_path=model_path,
            warm_start=warm_start,
            max_training_rows=5000,
            save_candidate=save_candidate,
            source_weight_multipliers=DEEP_SOURCE_WEIGHT_MULTIPLIERS,
            class_balance_ratio=DEEP_FAILURE_CLASS_RATIO,
        )
        probes = _advisory_probes(engine)
        all_rows = store.list_outcomes(limit=10000)
        run_provenance = provenance(
            all_rows,
            config={
                "command": "evolve --deep-train",
                "epochs": bounded_epochs,
                "warm_start": warm_start,
                "max_training_rows": 5000,
                "feature_policy_version": FEATURE_POLICY_VERSION,
                "source_weight_multipliers": dict(DEEP_SOURCE_WEIGHT_MULTIPLIERS),
                "class_balance_ratio": DEEP_FAILURE_CLASS_RATIO,
            },
            seed=seed,
        )
    payload: dict[str, Any] = {
        "status": "trained" if report.training_samples > 0 else "no_data",
        "promoted": report.promoted,
        "promotion_reason": report.reason,
        "ingest": ingest.to_dict(),
        "store_summary": summary,
        "learning": report.to_dict(),
        "curriculum_version": CURRICULUM_VERSION,
        "source_weight_multipliers": dict(DEEP_SOURCE_WEIGHT_MULTIPLIERS),
        "class_balance_ratio": DEEP_FAILURE_CLASS_RATIO,
        "warm_started": warm_start,
        "advisory_probes": probes,
        "model_path": str(model_path),
        "advisory_only": True,
        "real_promotion_gate_unchanged": True,
        "provenance": run_provenance,
    }
    if not report.promoted:
        payload["promotion_note"] = (
            "candidate saved for advisory warm start; promotion still requires "
            "held-out real samples to meet the unchanged gate"
        )
    return payload


__all__ = [
    "DEEP_FAILURE_CLASS_RATIO",
    "DEEP_SOURCE_WEIGHT_MULTIPLIERS",
    "DEFAULT_DEEP_EPOCHS",
    "run_deep_training",
]
