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
        migrations = {
            "source": "ALTER TABLE experiences ADD COLUMN source TEXT",
            "source_key": "ALTER TABLE experiences ADD COLUMN source_key TEXT",
            "label_source": "ALTER TABLE experiences ADD COLUMN label_source TEXT",
            "label_confidence": ("ALTER TABLE experiences ADD COLUMN label_confidence REAL"),
            "label_status": "ALTER TABLE experiences ADD COLUMN label_status TEXT",
            "dataset_split": (
                "ALTER TABLE experiences ADD COLUMN dataset_split TEXT DEFAULT 'development'"
            ),
        }
        for name, statement in migrations.items():
            if name not in columns:
                self._conn.execute(statement)
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_experiences_source_key "
            "ON experiences(source_key)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS prediction_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at REAL NOT NULL,
                source_key TEXT,
                model_sha256 TEXT,
                stage TEXT NOT NULL,
                decision TEXT NOT NULL,
                abstained INTEGER NOT NULL,
                success_probability REAL NOT NULL,
                facts_json TEXT NOT NULL,
                actual_outcome TEXT,
                resolved_at REAL,
                label_status TEXT
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS holdout_access_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                accessed_at REAL NOT NULL,
                accessor TEXT NOT NULL,
                purpose TEXT NOT NULL,
                row_count INTEGER NOT NULL,
                dataset_sha256 TEXT
            )
            """
        )
        self._conn.execute("PRAGMA user_version = 3")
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
        label_source: str | None = None,
        label_confidence: float | None = None,
        label_status: str | None = None,
        dataset_split: str = "development",
    ) -> int:
        if outcome not in {"success", "failure", "blocked"}:
            raise ValueError("outcome must be success, failure, or blocked")
        if dataset_split not in {"development", "sealed_holdout"}:
            raise ValueError("dataset_split must be development or sealed_holdout")
        if label_confidence is not None and not (0.0 <= float(label_confidence) <= 1.0):
            raise ValueError("label_confidence must be between 0 and 1")
        facts = scrub_value(dict(device_facts))
        if label_confidence is None:
            label_confidence = 0.0 if simulated else 0.7
        if label_source is None:
            label_source = "simulated" if simulated else "legacy"
        if label_status is None:
            label_status = "simulated" if simulated else "legacy"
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
                source_key,
                label_source,
                label_confidence,
                label_status,
                dataset_split
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                label_source,
                float(label_confidence),
                label_status,
                dataset_split,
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
        label_source: str | None = None,
        label_confidence: float | None = None,
        label_status: str | None = None,
        dataset_split: str = "development",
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
            label_source=label_source,
            label_confidence=label_confidence,
            label_status=label_status,
            dataset_split=dataset_split,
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
        label_source: str | None = None,
        label_confidence: float | None = None,
        label_status: str | None = None,
        dataset_split: str = "development",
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
                label_source=label_source,
                label_confidence=label_confidence,
                label_status=label_status,
                dataset_split=dataset_split,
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

    def list_outcomes(
        self,
        *,
        limit: int = 1000,
        real_only: bool = False,
        include_sealed: bool = False,
    ) -> list[dict[str, Any]]:
        """Return scrubbed rows for offline training, newest first.

        Sealed holdout rows are excluded by default so training and development
        evaluation can never read them. Only the logged sealed-read path passes
        ``include_sealed=True``.
        """
        query = "SELECT * FROM experiences"
        clauses: list[str] = []
        if real_only:
            clauses.append("simulated = 0")
        if not include_sealed:
            clauses.append("(dataset_split IS NULL OR dataset_split != 'sealed_holdout')")
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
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
                    "label_source": row["label_source"],
                    "label_confidence": row["label_confidence"],
                    "label_status": row["label_status"],
                    "dataset_split": row["dataset_split"] or "development",
                }
            )
        return result

    def set_dataset_split(self, source_keys: set[str], *, split: str) -> int:
        """Move non-simulated rows to a split; refuse to split sealed rows back."""
        if split not in {"development", "sealed_holdout"}:
            raise ValueError("split must be development or sealed_holdout")
        if not source_keys:
            return 0
        placeholders = ",".join("?" for _ in source_keys)
        keys = sorted(source_keys)
        rows = self._conn.execute(
            f"SELECT id, simulated, dataset_split FROM experiences "  # noqa: S608
            f"WHERE source_key IN ({placeholders})",
            keys,
        ).fetchall()
        if any(bool(row["simulated"]) for row in rows):
            raise ValueError("simulated rows cannot enter the sealed holdout")
        if split == "development" and any(
            (row["dataset_split"] or "development") == "sealed_holdout" for row in rows
        ):
            raise ValueError("sealed holdout rows cannot return to development")
        cur = self._conn.execute(
            f"UPDATE experiences SET dataset_split = ? "  # noqa: S608
            f"WHERE source_key IN ({placeholders})",
            [split, *keys],
        )
        self._conn.commit()
        return int(cur.rowcount or 0)

    def log_holdout_access(
        self,
        *,
        accessor: str,
        purpose: str,
        row_count: int,
        dataset_sha256: str | None = None,
        accessed_at: float | None = None,
    ) -> int:
        timestamp = time.time() if accessed_at is None else float(accessed_at)
        cur = self._conn.execute(
            "INSERT INTO holdout_access_log "
            "(accessed_at, accessor, purpose, row_count, dataset_sha256) "
            "VALUES (?, ?, ?, ?, ?)",
            (timestamp, accessor[:120], purpose[:200], int(row_count), dataset_sha256),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def holdout_access_log(self, *, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM holdout_access_log ORDER BY accessed_at DESC LIMIT ?",
            (max(1, min(int(limit), 1000)),),
        ).fetchall()
        return [dict(row) for row in rows]

    def log_prediction(
        self,
        *,
        model_sha256: str | None,
        stage: str,
        decision: str,
        abstained: bool,
        success_probability: float,
        device_facts: Mapping[str, Any],
        source_key: str | None = None,
        created_at: float | None = None,
    ) -> int:
        if not (0.0 <= float(success_probability) <= 1.0):
            raise ValueError("success_probability must be between 0 and 1")
        timestamp = time.time() if created_at is None else float(created_at)
        cur = self._conn.execute(
            "INSERT INTO prediction_log "
            "(created_at, source_key, model_sha256, stage, decision, abstained, "
            "success_probability, facts_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                timestamp,
                source_key,
                model_sha256,
                stage[:40],
                decision[:40],
                1 if abstained else 0,
                float(success_probability),
                json.dumps(scrub_value(dict(device_facts)), sort_keys=True),
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def resolve_prediction(
        self,
        prediction_id: int,
        *,
        actual_outcome: str,
        label_status: str = "verified",
        resolved_at: float | None = None,
    ) -> bool:
        if actual_outcome not in {"success", "failure", "blocked"}:
            raise ValueError("actual_outcome must be success, failure, or blocked")
        timestamp = time.time() if resolved_at is None else float(resolved_at)
        cur = self._conn.execute(
            "UPDATE prediction_log SET actual_outcome = ?, resolved_at = ?, "
            "label_status = ? WHERE id = ? AND actual_outcome IS NULL",
            (actual_outcome, timestamp, label_status, int(prediction_id)),
        )
        self._conn.commit()
        return bool(cur.rowcount)

    def split_counts(self) -> dict[str, int]:
        rows = self._conn.execute(
            "SELECT COALESCE(dataset_split, 'development') AS split, COUNT(*) AS n "
            "FROM experiences WHERE simulated = 0 GROUP BY split"
        ).fetchall()
        return {str(row["split"]): int(row["n"]) for row in rows}

    def list_predictions(self, *, limit: int = 500) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM prediction_log ORDER BY created_at DESC LIMIT ?",
            (max(1, min(int(limit), 10000)),),
        ).fetchall()
        return [dict(row) for row in rows]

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
