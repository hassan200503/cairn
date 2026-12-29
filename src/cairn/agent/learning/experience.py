"""Scrubbed experience store for agent attempts."""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

_SCRUBBED_KEYS = {
    "serial",
    "serial_sha256",
    "device_key",
    "fingerprint",
    "device_fingerprint",
    "nonce",
    "token",
    "path",
    "journal_path",
}


def scrub_value(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        return "<depth-limit>"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if key_text.lower() in _SCRUBBED_KEYS or "serial" in key_text.lower():
                continue
            result[key_text] = scrub_value(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [scrub_value(item, depth + 1) for item in value[:100]]
    if isinstance(value, str):
        if len(value) > 500:
            return value[:500] + "<truncated>"
        return value
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:200]


class ExperienceStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS experiences (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at REAL NOT NULL,
                device_facts TEXT NOT NULL,
                firmware_hash TEXT,
                plan TEXT,
                steps TEXT,
                errors TEXT,
                hypotheses TEXT,
                fix TEXT,
                outcome TEXT NOT NULL,
                simulated INTEGER NOT NULL,
                strategy TEXT,
                device_class TEXT
            )
            """
        )
        self._conn.commit()

    def add(
        self,
        *,
        device_facts: Mapping[str, Any],
        firmware_hash: str | None = None,
        plan: Any = None,
        steps: Any = None,
        errors: Any = None,
        hypotheses: Any = None,
        fix: str | None = None,
        outcome: str,
        simulated: bool,
        strategy: str | None = None,
        device_class: str | None = None,
    ) -> int:
        if outcome not in {"success", "failure", "blocked"}:
            raise ValueError("outcome must be success, failure, or blocked")
        facts = scrub_value(dict(device_facts))
        cur = self._conn.execute(
            """
            INSERT INTO experiences
            (
                created_at,
                device_facts,
                firmware_hash,
                plan,
                steps,
                errors,
                hypotheses,
                fix,
                outcome,
                simulated,
                strategy,
                device_class
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                time.time(),
                json.dumps(facts, sort_keys=True),
                firmware_hash,
                None if plan is None else json.dumps(plan, default=str),
                None if steps is None else json.dumps(steps, default=str),
                None if errors is None else json.dumps(errors, default=str),
                None if hypotheses is None else json.dumps(hypotheses, default=str),
                fix,
                outcome,
                1 if simulated else 0,
                strategy,
                device_class,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def recall(self, facts: Mapping[str, Any], *, limit: int = 5) -> list[dict[str, Any]]:
        query_facts = scrub_value(dict(facts))
        rows = self._conn.execute(
            "SELECT * FROM experiences ORDER BY created_at DESC LIMIT 200"
        ).fetchall()
        scored: list[tuple[float, sqlite3.Row]] = []
        for row in rows:
            try:
                stored = json.loads(row["device_facts"])
            except (TypeError, json.JSONDecodeError):
                stored = {}
            score = self._similarity(query_facts, stored)
            scored.append((score, row))
        scored.sort(key=lambda item: (-item[0], -item[1]["created_at"]))
        result: list[dict[str, Any]] = []
        for score, row in scored[:limit]:
            blocker = ""
            raw_errors = row["errors"]
            if isinstance(raw_errors, str) and raw_errors:
                try:
                    parsed_errors = json.loads(raw_errors)
                except (TypeError, json.JSONDecodeError):
                    parsed_errors = None
                if isinstance(parsed_errors, dict):
                    reason = parsed_errors.get("reason")
                    if isinstance(reason, str):
                        blocker = reason
                    detail = parsed_errors.get("error")
                    if isinstance(detail, str) and not blocker:
                        blocker = detail
                elif isinstance(parsed_errors, str):
                    blocker = parsed_errors
            result.append(
                {
                    "id": row["id"],
                    "created_at": row["created_at"],
                    "device_facts": json.loads(row["device_facts"]),
                    "firmware_hash": row["firmware_hash"],
                    "outcome": row["outcome"],
                    "simulated": bool(row["simulated"]),
                    "strategy": row["strategy"],
                    "device_class": row["device_class"],
                    "fix": row["fix"],
                    "blocker": scrub_value(" ".join(blocker.split()))[:240],
                    "similarity": score,
                    "provenance": f"experience:{row['id']}",
                }
            )
        return result

    def list_outcomes(self, *, limit: int = 1000, real_only: bool = False) -> list[dict[str, Any]]:
        """Return scrubbed rows for offline training, newest first."""
        query = "SELECT * FROM experiences"
        if real_only:
            query += " WHERE simulated = 0"
        query += " ORDER BY created_at DESC LIMIT ?"
        rows = self._conn.execute(query, (max(1, min(int(limit), 10000)),)).fetchall()
        result: list[dict[str, Any]] = []
        for row in rows:
            try:
                facts = json.loads(row["device_facts"])
            except (TypeError, json.JSONDecodeError):
                facts = {}
            raw_errors = row["errors"]
            errors: Any = None
            if isinstance(raw_errors, str) and raw_errors:
                try:
                    errors = json.loads(raw_errors)
                except (TypeError, json.JSONDecodeError):
                    errors = None
            result.append(
                {
                    "id": row["id"],
                    "device_facts": facts,
                    "strategy": row["strategy"],
                    "device_class": row["device_class"],
                    "outcome": row["outcome"],
                    "simulated": bool(row["simulated"]),
                    "fix": row["fix"],
                    "errors": errors,
                }
            )
        return result

    @staticmethod
    def _similarity(a: dict[str, Any], b: dict[str, Any]) -> float:
        keys = set(a) | set(b)
        if not keys:
            return 0.0
        matches = 0
        total = 0
        for key in keys:
            if key in a and key in b:
                total += 1
                if a[key] == b[key]:
                    matches += 1
            else:
                total += 1
        return matches / total if total else 0.0

    def summary(self, *, real_only: bool = False) -> dict[str, Any]:
        if real_only:
            rows = self._conn.execute(
                "SELECT outcome, simulated, COUNT(*) AS n "
                "FROM experiences WHERE simulated = 0 "
                "GROUP BY outcome, simulated"
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT outcome, simulated, COUNT(*) AS n "
                "FROM experiences GROUP BY outcome, simulated"
            ).fetchall()
        counts: dict[str, int] = {"success": 0, "failure": 0, "blocked": 0}
        simulated_counts: dict[str, int] = {"success": 0, "failure": 0, "blocked": 0}
        for row in rows:
            bucket = counts if not row["simulated"] else simulated_counts
            bucket[row["outcome"]] = bucket.get(row["outcome"], 0) + int(row["n"])
        return {"real": counts, "simulated": simulated_counts}

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> ExperienceStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
