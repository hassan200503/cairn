"""Bounded feature construction over scrubbed experience rows.

The learning engine can ask this module to derive new boolean feature predicates
from failure and success history before training. A candidate token is accepted
only when it has enough support and a measurable information gain against the
success label on the training rows. Accepted tokens are advisory features for
the success predictor only; they never change a safety rule, a verdict, or a
write path (AGENTS.md rule 8).
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MAX_DERIVED_FEATURES = 8
MIN_SUPPORT = 3
MIN_INFORMATION_GAIN = 0.02

# Facts that are useful for deriving predicates. Device identifiers are already
# scrubbed by ExperienceStore, and only scalar values are considered.
_CANDIDATE_KEYS = (
    "product",
    "device_class",
    "device_model",
    "platform",
    "operation",
    "category",
    "failure_class",
    "strategy",
    "bootloader",
    "fix",
    "blocker",
)


@dataclass(frozen=True, slots=True)
class FeatureCandidate:
    token: str
    support: int
    information_gain: float
    accepted: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "support": self.support,
            "information_gain": round(self.information_gain, 6),
            "accepted": self.accepted,
        }


def _row_facts(row: Mapping[str, Any]) -> dict[str, str]:
    """Normalise a scrubbed experience row into scalar text facts."""
    facts: dict[str, str] = {}
    raw = row.get("device_facts")
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            if isinstance(value, (str, int, float, bool)) and value is not None:
                text = " ".join(str(value).strip().lower().split())
                if text:
                    facts[str(key).strip().lower()] = text
    for key in ("strategy", "device_class"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            facts[key] = " ".join(value.strip().lower().split())
    fix = row.get("fix")
    if isinstance(fix, str) and fix.strip():
        facts["fix"] = " ".join(fix.lower().split())[:120]
    errors = row.get("errors")
    blocker = ""
    if isinstance(errors, Mapping):
        reason = errors.get("reason") or errors.get("error")
        if isinstance(reason, str):
            blocker = reason
    elif isinstance(errors, str):
        blocker = errors
    if blocker.strip():
        facts["blocker"] = " ".join(blocker.lower().split())[:120]
    return facts


def _entropy(positive: int, negative: int) -> float:
    total = positive + negative
    if total == 0:
        return 0.0
    result = 0.0
    for count in (positive, negative):
        if count:
            probability = count / total
            result -= probability * math.log2(probability)
    return result


def _lookup_fact(facts: Mapping[str, Any], key: str) -> Any:
    if key in facts:
        return facts[key]
    for raw_key, value in facts.items():
        if str(raw_key).strip().lower() == key:
            return value
    return None


def token_matches(token: str, facts: Mapping[str, Any]) -> bool:
    """Evaluate one derived predicate token against a fact mapping.

    Supported forms:
    - ``key=value`` exact (case-insensitive) match on a scalar fact.
    - ``key~value`` substring match on a text fact.
    - ``key#present`` true when the fact exists and is non-empty.
    """
    if "=" in token:
        key, _, value = token.partition("=")
        raw = _lookup_fact(facts, key)
        if raw is None or isinstance(raw, (dict, list, tuple)):
            return False
        text = " ".join(str(raw).strip().lower().split())
        return text == value
    if "~" in token:
        key, _, value = token.partition("~")
        raw = _lookup_fact(facts, key)
        if raw is None or isinstance(raw, (dict, list, tuple)):
            return False
        return value in " ".join(str(raw).strip().lower().split())
    if token.endswith("#present"):
        key = token[: -len("#present")]
        raw = _lookup_fact(facts, key)
        if raw is None or isinstance(raw, (dict, list, tuple)):
            return False
        return bool(str(raw).strip())
    return False


def propose_features(rows: Sequence[Mapping[str, Any]]) -> list[FeatureCandidate]:
    """Rank and accept derived predicates by support and information gain."""
    if not rows:
        return []
    labels: list[int] = [1 if row.get("outcome") == "success" else 0 for row in rows]
    positives = sum(labels)
    negatives = len(labels) - positives
    base_entropy = _entropy(positives, negatives)
    fact_rows = [_row_facts(row) for row in rows]
    candidates: list[str] = []
    for facts in fact_rows:
        for key in _CANDIDATE_KEYS:
            value = facts.get(key)
            if not value:
                continue
            if len(value) <= 40:
                candidates.append(f"{key}={value}")
            else:
                candidates.append(f"{key}~{value[:40]}")
            for word in value.split():
                if len(word) >= 4:
                    candidates.append(f"{key}~{word}")
        for key in ("fix", "blocker"):
            if facts.get(key):
                candidates.append(f"{key}#present")
    scored: list[FeatureCandidate] = []
    seen: set[str] = set()
    for token in dict.fromkeys(candidates):
        if token in seen:
            continue
        seen.add(token)
        present_positive = 0
        present_negative = 0
        for facts, label in zip(fact_rows, labels, strict=True):
            if token_matches(token, facts):
                if label:
                    present_positive += 1
                else:
                    present_negative += 1
        support = present_positive + present_negative
        if support < MIN_SUPPORT:
            continue
        absent_positive = positives - present_positive
        absent_negative = negatives - present_negative
        present_total = support
        absent_total = len(rows) - support
        conditional = 0.0
        conditional += present_total / len(rows) * _entropy(present_positive, present_negative)
        if absent_total:
            conditional += absent_total / len(rows) * _entropy(absent_positive, absent_negative)
        gain = max(0.0, base_entropy - conditional)
        scored.append(
            FeatureCandidate(
                token=token,
                support=support,
                information_gain=gain,
                accepted=gain >= MIN_INFORMATION_GAIN,
            )
        )
    scored.sort(key=lambda item: (-item.information_gain, -item.support, item.token))
    accepted = [item for item in scored if item.accepted][:MAX_DERIVED_FEATURES]
    return accepted


def derive_feature_tokens(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """Return the accepted predicate tokens for a training row set."""
    return [candidate.token for candidate in propose_features(rows)]


def save_feature_spec(tokens: Sequence[str], path: str | Path) -> Path:
    """Write the derived feature list as a small deterministic JSON spec."""
    import json

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"format": 1, "tokens": list(tokens)}
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(json.dumps(payload, sort_keys=True, indent=2), encoding="utf-8")
    temporary.replace(target)
    return target


def load_feature_spec(path: str | Path) -> list[str]:
    """Read a feature spec; unknown or malformed content yields no tokens."""
    import json

    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(payload, dict) or payload.get("format") != 1:
        return []
    tokens = payload.get("tokens")
    if not isinstance(tokens, list):
        return []
    return [str(token) for token in tokens if isinstance(token, str)][:MAX_DERIVED_FEATURES]


__all__ = [
    "FeatureCandidate",
    "derive_feature_tokens",
    "load_feature_spec",
    "propose_features",
    "save_feature_spec",
    "token_matches",
]
