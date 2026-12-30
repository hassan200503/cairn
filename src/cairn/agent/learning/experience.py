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
    "token_sha256",
    "binding_sha256",
    "key_id",
    "path",
    "journal_path",
}

_SCRUBBED_SUBSTRINGS = (
    "serial",
    "secret",
    "passphrase",
    "password",
    "private_key",
    "api_key",
)


def scrub_value(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        return "<depth-limit>"
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            lowered = key_text.lower()
            if lowered in _SCRUBBED_KEYS or any(part in lowered for part in _SCRUBBED_SUBSTRINGS):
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


def _fallback_source(simulated: bool) -> str:
    return "simulated_flow" if simulated else "real_flow"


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
                device_class TEXT,
                source TEXT,
                source_key TEXT
            )
            """
        )
        columns = {
            str(row["name"])
            for row in self._conn.execute("PRAGMA table_info(experiences)").fetchall()
        }
        if "source" not in columns:
            self._conn.execute("ALTER TABLE experiences ADD COLUMN source TEXT")
        if "source_key" not in columns:
            self._conn.execute("ALTER TABLE experiences ADD COLUMN source_key TEXT")
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_experiences_source_key "
            "ON experiences(source_key)"
        )
        self._conn.commit()

    def _insert(
        self,
        *,
        device_facts: Mapping[str, Any],
        firmware_hash: str | None,
        plan: Any,
        steps: Any,
        errors: Any,
        hypotheses: Any,
        fix: str | None,
        outcome: str,
        simulated: bool,
        strategy: str | None,
        device_class: str | None,
        source: str | None,
        source_key: str | None,
        created_at: float | None,
    ) -> int:
        if outcome not in {"success", "failure", "blocked"}:
            raise ValueError("outcome must be success, failure, or blocked")
        facts = scrub_value(dict(device_facts))
        timestamp = time.time() if created_at is None else float(created_at)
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
                device_class,
                source,
                source_key
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                json.dumps(facts, sort_keys=True),
                firmware_hash,
                None if plan is None else json.dumps(plan, default=str),
                None if steps is None else json.dumps(steps, default=str),
                None if errors is None else json.dumps(scrub_value(errors), default=str),
                None if hypotheses is None else json.dumps(hypotheses, default=str),
                fix,
                outcome,
                1 if simulated else 0,
                strategy,
                device_class,
                source,
                source_key,
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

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
        source: str | None = None,
        source_key: str | None = None,
        created_at: float | None = None,
    ) -> int:
        return self._insert(
            device_facts=device_facts,
            firmware_hash=firmware_hash,
            plan=plan,
            steps=steps,
            errors=errors,
            hypotheses=hypotheses,
            fix=fix,
            outcome=outcome,
            simulated=simulated,
            strategy=strategy,
            device_class=device_class,
            source=source,
            source_key=source_key,
            created_at=created_at,
        )

    def add_if_new(
        self,
        *,
        source_key: str,
        device_facts: Mapping[str, Any],
        outcome: str,
        simulated: bool,
        firmware_hash: str | None = None,
        plan: Any = None,
        steps: Any = None,
        errors: Any = None,
        hypotheses: Any = None,
        fix: str | None = None,
        strategy: str | None = None,
        device_class: str | None = None,
        source: str | None = None,
        created_at: float | None = None,
    ) -> tuple[int, bool]:
        """Insert a provenance-keyed row once; return (row_id, was_created)."""
        key = source_key.strip()
        if not key:
            raise ValueError("source_key must not be empty")
        existing = self._conn.execute(
            "SELECT id FROM experiences WHERE source_key = ?", (key,)
        ).fetchone()
        if existing is not None:
            return int(existing["id"]), False
        try:
            row_id = self._insert(
                device_facts=device_facts,
                firmware_hash=firmware_hash,
                plan=plan,
                steps=steps,
                errors=errors,
                hypotheses=hypotheses,
                fix=fix,
                outcome=outcome,
                simulated=simulated,
                strategy=strategy,
                device_class=device_class,
                source=source,
                source_key=key,
                created_at=created_at,
            )
        except sqlite3.IntegrityError:
            self._conn.rollback()
            existing = self._conn.execute(
                "SELECT id FROM experiences WHERE source_key = ?", (key,)
            ).fetchone()
            if existing is not None:
                return int(existing["id"]), False
            raise
        return row_id, True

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
            simulated = bool(row["simulated"])
            source = row["source"] or _fallback_source(simulated)
            result.append(
                {
                    "id": row["id"],
                    "created_at": row["created_at"],
                    "device_facts": json.loads(row["device_facts"]),
                    "firmware_hash": row["firmware_hash"],
                    "outcome": row["outcome"],
                    "simulated": simulated,
                    "strategy": row["strategy"],
                    "device_class": row["device_class"],
                    "source": source,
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
            simulated = bool(row["simulated"])
            source = row["source"] or _fallback_source(simulated)
            result.append(
                {
                    "id": row["id"],
                    "created_at": row["created_at"],
                    "device_facts": facts,
                    "strategy": row["strategy"],
                    "device_class": row["device_class"],
                    "outcome": row["outcome"],
                    "simulated": simulated,
                    "source": source,
                    "source_key": row["source_key"],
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
                "SELECT outcome, simulated, COUNT(*) AS n FROM experiences "
                "WHERE simulated = 0 GROUP BY outcome, simulated"
            ).fetchall()
            source_rows = self._conn.execute(
                "SELECT source, simulated, COUNT(*) AS n FROM experiences "
                "WHERE simulated = 0 GROUP BY source, simulated"
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT outcome, simulated, COUNT(*) AS n FROM experiences "
                "GROUP BY outcome, simulated"
            ).fetchall()
            source_rows = self._conn.execute(
                "SELECT source, simulated, COUNT(*) AS n FROM experiences "
                "GROUP BY source, simulated"
            ).fetchall()
        counts: dict[str, int] = {"success": 0, "failure": 0, "blocked": 0}
        simulated_counts: dict[str, int] = {"success": 0, "failure": 0, "blocked": 0}
        for row in rows:
            bucket = counts if not row["simulated"] else simulated_counts
            bucket[row["outcome"]] = bucket.get(row["outcome"], 0) + int(row["n"])
        sources: dict[str, int] = {}
        for row in source_rows:
            key = row["source"] or _fallback_source(bool(row["simulated"]))
            sources[key] = sources.get(key, 0) + int(row["n"])
        return {"real": counts, "simulated": simulated_counts, "sources": sources}

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> ExperienceStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
