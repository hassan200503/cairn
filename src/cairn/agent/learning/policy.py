"""Pre-decision feature policy and grouped split helpers for learning.

Features may use only facts that are known before the operation outcome is
known. Post-outcome fields (for example the written ``fix`` narrative, the
error/blocker code, ``failure_class`` derived from the error, and the achieved
verification level) leak the label and must never reach a feature vector or a
derived predicate. The allow-list is versioned so an evaluation report can cite
the exact feature policy that produced it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

FEATURE_POLICY_VERSION = 2

PRE_DECISION_FIELDS = frozenset(
    {
        "platform",
        "strategy",
        "operation",
        "category",
        "device_class",
        "device_model",
        "product",
        "required_tool",
        "transport",
        "interface",
        "driver",
        "bootloader",
        "slot_count",
        "dynamic_partitions",
        "boot_state",
        "firmware_build",
        "format",
        "publisher",
        "partition",
        "mode",
        "tool_version",
        "verdict",
        "device_match",
        "package_provenance",
        "battery_percent",
        "link_soak",
        "host_power",
        "recovery_ready",
        "vault_backup",
        "verification_level",
        "approval_state",
        "tool_version_pinned",
        "evidence_fresh",
        "avb_state",
        "rollback_state",
    }
)

POST_OUTCOME_FIELDS = frozenset(
    {
        "fix",
        "blocker",
        "errors",
        "failure_class",
        "citations",
        "source_kind",
        "max_verification_level",
        "writes_performed",
        "win32_error",
        "partition_count",
        "exit_code",
        "retryable",
    }
)


def predecision_facts(facts: Mapping[str, Any]) -> dict[str, Any]:
    """Return only scalar facts that are valid before the outcome is known."""
    result: dict[str, Any] = {}
    for raw_key, value in facts.items():
        key = str(raw_key).strip().lower()
        if key not in PRE_DECISION_FIELDS:
            continue
        if value is None or isinstance(value, (dict, list, tuple)):
            continue
        result[key] = value
    return result


def rule_predicts_success(row: Mapping[str, Any]) -> bool:
    """Cited rules baseline using only pre-decision facts.

    Rules come from documented hardware findings and incidents: Samsung probes
    and wipes fail (HF-0001, HF-0004, HF-0006), a tar.md5 archive inspect fails
    the digest rule (HF-0002), an oversized Heimdall super flash fails
    (HF-0003), and driver operations succeed only with WinUSB bound
    (HF-0005, ADR-062, ADR-064).
    """
    raw = row.get("device_facts")
    facts = predecision_facts(raw) if isinstance(raw, Mapping) else {}
    platform = str(facts.get("platform") or "").strip().lower()
    operation = str(facts.get("operation") or "").strip().lower()
    driver = str(facts.get("driver") or "").strip().lower()
    partition = str(facts.get("partition") or "").strip().lower()
    transport = str(facts.get("transport") or "").strip().lower()
    archive_format = str(facts.get("format") or "").strip().lower()
    if platform != "samsung":
        return True
    if operation in {"probe", "wipe"}:
        return False
    if operation in {"print_pit", "driver_repair"}:
        return driver == "winusb"
    if operation == "flash" and transport == "heimdall" and partition == "super":
        return False
    return not (operation == "inspect_package" and archive_format == "tar.md5")


def _event_key(row: Mapping[str, Any]) -> str | None:
    source_key = row.get("source_key")
    if not isinstance(source_key, str) or not source_key.strip():
        return None
    parts = source_key.strip().split(":")
    if len(parts) >= 2 and parts[0] in {"hf", "adr"}:
        return f"event:{parts[0]}:{parts[1]}"
    if len(parts) >= 2 and parts[0] == "curriculum":
        return f"event:curriculum:{parts[1]}:{parts[2] if len(parts) > 2 else ''}"
    return f"event:{source_key.strip()}"


def _fingerprint_key(row: Mapping[str, Any]) -> str | None:
    raw = row.get("device_facts")
    facts = predecision_facts(raw) if isinstance(raw, Mapping) else {}
    platform = str(facts.get("platform") or "").strip().lower()
    operation = str(facts.get("operation") or "").strip().lower()
    if not platform and not operation:
        return None
    device = (
        str(facts.get("device_class") or facts.get("device_model") or facts.get("product") or "")
        .strip()
        .lower()
    )
    firmware = str(facts.get("firmware_build") or "").strip().lower()
    return f"fingerprint:{platform}|{device}|{firmware}|{operation}"


def entity_group_keys(row: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the shared-entity keys for one row (event id and device signature)."""
    keys: list[str] = []
    event = _event_key(row)
    if event is not None:
        keys.append(event)
    fingerprint = _fingerprint_key(row)
    if fingerprint is not None:
        keys.append(fingerprint)
    return tuple(keys)


def grouped_time_split(
    rows: Sequence[Mapping[str, Any]], *, holdout_fraction: float = 0.2
) -> tuple[list[int], list[int]]:
    """Split rows into (train indices, holdout indices) by entity and time.

    Rows that share an event key or a device/operation fingerprint stay in the
    same side. Whole groups are moved to the holdout from newest to oldest
    until the target holdout size is reached, so the split respects time order
    and never leaks a shared entity across the boundary.
    """
    count = len(rows)
    if count == 0:
        return [], []
    parent = list(range(count))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(first: int, second: int) -> None:
        root_a, root_b = find(first), find(second)
        if root_a != root_b:
            parent[max(root_a, root_b)] = min(root_a, root_b)

    first_seen: dict[str, int] = {}
    for index, row in enumerate(rows):
        for key in entity_group_keys(row):
            if key in first_seen:
                union(first_seen[key], index)
            else:
                first_seen[key] = index

    groups: dict[int, list[int]] = {}
    for index in range(count):
        groups.setdefault(find(index), []).append(index)
    if len(groups) <= 1:
        return list(range(count)), []

    def group_time(members: list[int]) -> float:
        times: list[float] = []
        for index in members:
            value = rows[index].get("created_at")
            if isinstance(value, (int, float)):
                times.append(float(value))
        return max(times) if times else 0.0

    ordered = sorted(
        groups.values(),
        key=lambda members: (-group_time(members), min(members)),
    )
    target = max(1, round(count * holdout_fraction))
    holdout: set[int] = set()
    for position, members in enumerate(ordered):
        if position == len(ordered) - 1:
            break
        holdout.update(members)
        if len(holdout) >= target:
            break
    train_indices = [index for index in range(count) if index not in holdout]
    holdout_indices = sorted(holdout)
    return train_indices, holdout_indices
