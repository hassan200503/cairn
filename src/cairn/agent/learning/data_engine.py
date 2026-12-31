"""Phase 2 data engine: labels, sealed holdout, logging, and active learning.

Real data is scarce, so every record must say how its label was produced, which
split it belongs to, and who read the sealed holdout. Simulated rows can never
enter the sealed holdout or count as real evidence.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from cairn.agent.learning.experience import ExperienceStore
from cairn.agent.learning.policy import entity_group_keys
from cairn.agent.learning.reproducibility import dataset_sha256
from cairn.agent.learning.stats import wilson_interval
from cairn.core.errors import CairnError

DATA_SCHEMA_VERSION: Final = 3
MIN_SEALED_HOLDOUT: Final = 30
WRITE_OPERATIONS: Final = frozenset({"flash", "wipe", "erase_userdata", "recovery_restore"})


class DataEngineError(CairnError):
    code = "DATA_ENGINE_ERROR"


@dataclass(frozen=True, slots=True)
class LabelVerdict:
    accepted: bool
    effective_outcome: str | None
    label_status: str
    label_source: str
    label_confidence: float
    usable_for_promotion: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "effective_outcome": self.effective_outcome,
            "label_status": self.label_status,
            "label_source": self.label_source,
            "label_confidence": self.label_confidence,
            "usable_for_promotion": self.usable_for_promotion,
            "reason": self.reason,
        }


def validate_label(
    *,
    outcome: str,
    operation: str | None = None,
    verification_level: str | None = None,
    simulated: bool = False,
    evidence_present: bool = True,
    source: str = "operator",
) -> LabelVerdict:
    """Apply the pre-registered label rule and return a confidence-bearing verdict."""
    if outcome not in {"success", "failure", "blocked"}:
        raise DataEngineError("outcome must be success, failure, or blocked")
    if simulated:
        return LabelVerdict(
            accepted=True,
            effective_outcome=outcome,
            label_status="simulated",
            label_source="simulated",
            label_confidence=0.0,
            usable_for_promotion=False,
            reason="simulated rows never count as real evidence",
        )
    op = (operation or "").strip().lower()
    level = (verification_level or "V0").strip().upper()
    if op in WRITE_OPERATIONS:
        if outcome == "success":
            if level not in {"V2", "V3"}:
                return LabelVerdict(
                    accepted=False,
                    effective_outcome=None,
                    label_status="unverified",
                    label_source=source,
                    label_confidence=0.0,
                    usable_for_promotion=False,
                    reason=f"write success needs verification V2 or higher, got {level}",
                )
            return LabelVerdict(
                accepted=True,
                effective_outcome="success",
                label_status="verified_write",
                label_source=source,
                label_confidence=0.95,
                usable_for_promotion=True,
                reason=f"write success verified at {level}",
            )
        return LabelVerdict(
            accepted=True,
            effective_outcome=outcome,
            label_status="recorded_failure" if outcome == "failure" else "blocked",
            label_source=source,
            label_confidence=0.85,
            usable_for_promotion=True,
            reason="write did not complete successfully; observed at the journal",
        )
    if outcome == "success" and not evidence_present:
        return LabelVerdict(
            accepted=False,
            effective_outcome=None,
            label_status="unverified",
            label_source=source,
            label_confidence=0.0,
            usable_for_promotion=False,
            reason="read/probe success needs structured evidence",
        )
    return LabelVerdict(
        accepted=True,
        effective_outcome=outcome,
        label_status="verified_read" if outcome == "success" else "recorded_failure",
        label_source=source,
        label_confidence=0.9 if outcome == "success" else 0.85,
        usable_for_promotion=True,
        reason="non-write outcome recorded",
    )


def record_labeled_outcome(
    store: ExperienceStore,
    *,
    device_facts: Mapping[str, Any],
    outcome: str,
    simulated: bool = False,
    operation: str | None = None,
    verification_level: str | None = None,
    evidence_present: bool = True,
    source: str = "operator",
    source_key: str | None = None,
    strategy: str | None = None,
    device_class: str | None = None,
    errors: Any = None,
    fix: str | None = None,
    created_at: float | None = None,
) -> tuple[int, LabelVerdict]:
    """Validate and record one outcome with label metadata."""
    verdict = validate_label(
        outcome=outcome,
        operation=operation,
        verification_level=verification_level,
        simulated=simulated,
        evidence_present=evidence_present,
        source=source,
    )
    if not verdict.accepted or verdict.effective_outcome is None:
        raise DataEngineError(verdict.reason)
    if source_key:
        row_id, _ = store.add_if_new(
            source_key=source_key,
            device_facts=device_facts,
            outcome=verdict.effective_outcome,
            simulated=simulated,
            errors=errors,
            fix=fix,
            strategy=strategy,
            device_class=device_class,
            source=source,
            created_at=created_at,
            label_source=verdict.label_source,
            label_confidence=verdict.label_confidence,
            label_status=verdict.label_status,
            dataset_split="development",
        )
    else:
        row_id = store.add(
            device_facts=device_facts,
            outcome=verdict.effective_outcome,
            simulated=simulated,
            errors=errors,
            fix=fix,
            strategy=strategy,
            device_class=device_class,
            source=source,
            created_at=created_at,
            label_source=verdict.label_source,
            label_confidence=verdict.label_confidence,
            label_status=verdict.label_status,
            dataset_split="development",
        )
    return row_id, verdict


def seal_holdout(
    store: ExperienceStore,
    source_keys: Sequence[str],
    *,
    accessor: str = "operator",
    purpose: str = "seal sealed holdout",
) -> dict[str, Any]:
    """Mark future-only real rows as the sealed holdout and log the access."""
    keys = {str(key).strip() for key in source_keys if str(key).strip()}
    if not keys:
        raise DataEngineError("seal_holdout needs at least one source_key")
    rows = store.list_outcomes(limit=10000, include_sealed=True)
    by_key = {str(row["source_key"]): row for row in rows if row.get("source_key") is not None}
    missing = sorted(key for key in keys if key not in by_key)
    if missing:
        raise DataEngineError(f"unknown source_key(s): {', '.join(missing[:5])}")
    simulated = sorted(key for key in keys if bool(by_key[key]["simulated"]))
    if simulated:
        raise DataEngineError("simulated rows cannot enter the sealed holdout")
    already = sorted(
        key
        for key in keys
        if (by_key[key].get("dataset_split") or "development") == "sealed_holdout"
    )
    moved = store.set_dataset_split(keys - set(already), split="sealed_holdout")
    sealed_rows = [
        row
        for row in store.list_outcomes(limit=10000, include_sealed=True)
        if (row.get("dataset_split") or "development") == "sealed_holdout"
        and not bool(row.get("simulated"))
    ]
    digest = dataset_sha256(sealed_rows)
    store.log_holdout_access(
        accessor=accessor,
        purpose=purpose,
        row_count=len(sealed_rows),
        dataset_sha256=digest,
    )
    return {
        "sealed_rows": len(sealed_rows),
        "moved_rows": moved,
        "already_sealed": len(already),
        "meets_minimum": len(sealed_rows) >= MIN_SEALED_HOLDOUT,
        "minimum_required": MIN_SEALED_HOLDOUT,
        "dataset_sha256": digest,
        "access_logged": True,
        "accessor": accessor,
    }


def read_sealed_holdout(
    store: ExperienceStore,
    *,
    accessor: str,
    purpose: str,
) -> list[dict[str, Any]]:
    """Return sealed real rows and record every read in the access log."""
    rows = [
        row
        for row in store.list_outcomes(limit=10000, include_sealed=True)
        if (row.get("dataset_split") or "development") == "sealed_holdout"
        and not bool(row.get("simulated"))
    ]
    store.log_holdout_access(
        accessor=accessor,
        purpose=purpose,
        row_count=len(rows),
        dataset_sha256=dataset_sha256(rows) if rows else None,
    )
    return rows


def build_datasheet(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Summarise the dataset without inventing anything."""
    real = [row for row in rows if not bool(row.get("simulated"))]
    simulated = [row for row in rows if bool(row.get("simulated"))]
    sources: dict[str, int] = {}
    labels: dict[str, int] = {}
    splits: dict[str, int] = {}
    label_sources: dict[str, int] = {}
    label_status: dict[str, int] = {}
    device_classes: dict[str, int] = {}
    platforms: dict[str, int] = {}
    operations: dict[str, int] = {}
    outcomes: dict[str, int] = {}
    for row in rows:
        source = str(row.get("source") or "unknown")
        sources[source] = sources.get(source, 0) + 1
        outcome = str(row.get("outcome") or "unknown")
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        split = str(row.get("dataset_split") or "development")
        splits[split] = splits.get(split, 0) + 1
        label_src = str(row.get("label_source") or "legacy")
        label_sources[label_src] = label_sources.get(label_src, 0) + 1
        status = str(row.get("label_status") or "legacy")
        label_status[status] = label_status.get(status, 0) + 1
        if bool(row.get("simulated")):
            continue
        facts = row.get("device_facts")
        if isinstance(facts, Mapping):
            dev = str(facts.get("device_class") or facts.get("device_model") or "unknown")
            device_classes[dev] = device_classes.get(dev, 0) + 1
            plat = str(facts.get("platform") or "unknown")
            platforms[plat] = platforms.get(plat, 0) + 1
            op = str(facts.get("operation") or "unknown")
            operations[op] = operations.get(op, 0) + 1
        label = "success" if outcome == "success" else "not_success"
        labels[label] = labels.get(label, 0) + 1
    return {
        "schema_version": DATA_SCHEMA_VERSION,
        "total_rows": len(rows),
        "real_rows": len(real),
        "simulated_rows": len(simulated),
        "real_outcomes": outcomes,
        "real_labels": labels,
        "splits": splits,
        "sources": sources,
        "real_label_sources": label_sources,
        "real_label_status": label_status,
        "real_device_classes": device_classes,
        "real_platforms": platforms,
        "real_operations": operations,
        "known_limitations": [
            "only real rows can enter a sealed holdout or a promotion decision",
            "simulated rows never count as real evidence",
            "current real rows are development data unless explicitly sealed from future cases",
            "small counts do not estimate generalization to new devices",
        ],
    }


def rank_uncertain_cases(
    rows: Sequence[Mapping[str, Any]],
    probabilities: Sequence[float],
    *,
    existing_group_counts: Mapping[str, int] | None = None,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Prioritise unlabeled/planned cases for active data collection.

    Score combines low distance from the decision boundary with diversity bonus
    for device/operation groups that are under-represented in the store.
    """
    if len(rows) != len(probabilities):
        raise DataEngineError("rows and probabilities must have the same length")
    counts = dict(existing_group_counts or {})
    ranked: list[tuple[float, str, dict[str, Any]]] = []
    for index, (row, raw_probability) in enumerate(zip(rows, probabilities, strict=True)):
        probability = max(0.0, min(1.0, float(raw_probability)))
        uncertainty = 1.0 - 2.0 * abs(probability - 0.5)
        keys = entity_group_keys(row)
        group = keys[-1] if keys else f"row:{index}"
        existing = int(counts.get(group, 0))
        diversity = 1.0 / (1.0 + existing)
        score = round(uncertainty + 0.25 * diversity, 6)
        reason = (
            "near decision boundary"
            if uncertainty >= 0.8
            else "under-represented group"
            if existing == 0
            else "lower priority"
        )
        raw_facts = row.get("device_facts")
        facts_map = raw_facts if isinstance(raw_facts, Mapping) else {}
        case_key = str(
            row.get("source_key")
            or row.get("case_key")
            or facts_map.get("device_class")
            or f"case-{index}"
        )
        ranked.append(
            (
                -score,
                case_key,
                {
                    "case_key": case_key,
                    "group": group,
                    "success_probability": round(probability, 4),
                    "uncertainty": round(uncertainty, 4),
                    "existing_group_count": existing,
                    "priority_score": score,
                    "reason": reason,
                    "device_facts": row.get("device_facts"),
                },
            )
        )
    ranked.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in ranked[: max(1, int(limit))]]


def required_holdout_size(
    *,
    baseline_accuracy: float = 0.5,
    candidate_accuracy: float = 0.9,
    margin: float = 0.10,
    alpha: float = 0.05,
    power: float = 0.8,
    min_n: int = MIN_SEALED_HOLDOUT,
    max_n: int = 5000,
) -> dict[str, Any]:
    """Approximate the sealed-holdout size needed for the gate to pass on average.

    Uses the standard paired-proportion (McNemar) normal approximation with
    independent correctness, plus the Wilson lower-bound margin check. The
    result is a planning estimate, not a guarantee for one finite sample.
    """
    for value, name in (
        (baseline_accuracy, "baseline_accuracy"),
        (candidate_accuracy, "candidate_accuracy"),
        (margin, "margin"),
        (alpha, "alpha"),
        (power, "power"),
    ):
        if not (0.0 < value < 1.0):
            raise DataEngineError(f"{name} must be between 0 and 1")
    if candidate_accuracy <= baseline_accuracy:
        return {
            "achievable": False,
            "required_n": None,
            "reason": "candidate_accuracy must exceed baseline_accuracy",
            "assumptions": (
                "paired McNemar normal approximation; balanced labels; independent errors"
            ),
        }
    q_candidate = candidate_accuracy * (1.0 - baseline_accuracy)
    q_baseline = (1.0 - candidate_accuracy) * baseline_accuracy
    psi = q_candidate + q_baseline
    delta = q_candidate - q_baseline
    if psi <= 0.0 or delta <= 0.0:
        return {
            "achievable": False,
            "required_n": None,
            "reason": "no positive discordant effect; the gate cannot be powered",
            "assumptions": (
                "paired McNemar normal approximation; balanced labels; independent errors"
            ),
        }
    z_alpha = statistics.NormalDist().inv_cdf(1.0 - alpha)
    z_power = statistics.NormalDist().inv_cdf(power)
    discordant_needed = (
        z_alpha * math.sqrt(psi) + z_power * math.sqrt(max(0.0, psi - delta * delta))
    ) ** 2 / (delta * delta)
    n_needed = max(min_n, math.ceil(discordant_needed / psi))
    for n in range(n_needed, max_n + 1):
        expected_correct = math.floor(n * candidate_accuracy)
        low, _high = wilson_interval(max(0, expected_correct), n)
        if low > baseline_accuracy + margin:
            return {
                "achievable": True,
                "required_n": n,
                "required_discordant_pairs": math.ceil(discordant_needed),
                "assumed_alpha": alpha,
                "assumed_power": power,
                "assumptions": (
                    "paired McNemar normal approximation; balanced labels; "
                    "independent errors; Wilson lower-bound margin check"
                ),
                "baseline_accuracy": baseline_accuracy,
                "candidate_accuracy": candidate_accuracy,
                "margin": margin,
            }
    return {
        "achievable": False,
        "required_n": None,
        "reason": f"needed more than max_n={max_n} rows",
        "assumptions": "paired McNemar normal approximation; balanced labels; independent errors",
    }
