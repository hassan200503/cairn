"""SQLite-backed durable job store with an append-only event log.

The store is deliberately stdlib-only (``sqlite3`` in WAL mode). It records
job state and events for the local workbench; it never stores a request body,
because request bodies may carry passphrases, serials, or approval material.
A queued or running job found after a restart is failed closed as interrupted:
the operator must re-run it, never guess whether a write started.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from cairn.jobs.errors import JobStateError, JobStoreError
from cairn.jobs.models import Job, JobEvent, JobState

_SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    device_key TEXT,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    progress INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    result_json TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS job_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_job_events_job_seq ON job_events(job_id, seq);
CREATE INDEX IF NOT EXISTS idx_jobs_created ON jobs(created_at DESC);
"""

_SCHEMA_VERSION = 1


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class JobStore:
    """Thread-safe job persistence with a monotonic per-job event sequence."""

    def __init__(self, path: Path | str) -> None:
        self._path = str(path)
        if self._path != ":memory:":
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        try:
            self._conn = sqlite3.connect(
                self._path,
                check_same_thread=False,
                isolation_level=None,
                timeout=5.0,
            )
        except sqlite3.Error as exc:
            raise JobStoreError(f"cannot open jobs database: {exc}") from exc
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._event_callback: Callable[[JobEvent], None] | None = None
        try:
            self._initialize()
        except Exception:
            self._conn.close()
            raise

    @property
    def path(self) -> str:
        return self._path

    def _initialize(self) -> None:
        with self._lock:
            try:
                self._conn.execute("PRAGMA foreign_keys = ON")
                self._conn.execute("PRAGMA busy_timeout = 5000")
                if self._path != ":memory:":
                    self._conn.execute("PRAGMA journal_mode = WAL")
                row = self._conn.execute("PRAGMA user_version").fetchone()
                version = int(row[0]) if row is not None else 0
                if version == 0:
                    self._conn.executescript(_SCHEMA)
                    self._conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                elif version != _SCHEMA_VERSION:
                    raise JobStoreError(
                        f"unsupported jobs database schema version {version}; expected "
                        f"{_SCHEMA_VERSION}"
                    )
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot initialize jobs database: {exc}") from exc

    def set_event_callback(self, callback: Callable[[JobEvent], None] | None) -> None:
        with self._lock:
            self._event_callback = callback

    def close(self) -> None:
        with self._lock:
            self._event_callback = None
            try:
                self._conn.close()
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot close jobs database: {exc}") from exc

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot begin job transaction: {exc}") from exc
            try:
                yield self._conn
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise JobStoreError(f"jobs database error: {exc}") from exc
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            else:
                try:
                    self._conn.execute("COMMIT")
                except sqlite3.Error as exc:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK")
                    raise JobStoreError(f"cannot commit job transaction: {exc}") from exc

    def _emit(self, event: JobEvent) -> None:
        callback = self._event_callback
        if callback is not None:
            callback(event)

    def _append_event_in_tx(
        self,
        conn: sqlite3.Connection,
        job_id: str,
        kind: str,
        payload: dict[str, object] | None = None,
    ) -> JobEvent:
        body: dict[str, object] = dict(payload or {})
        at = _now()
        try:
            cursor = conn.execute(
                "INSERT INTO job_events (job_id, at, kind, payload_json) VALUES (?, ?, ?, ?)",
                (
                    job_id,
                    at,
                    kind,
                    json.dumps(body, sort_keys=True, separators=(",", ":"), default=str),
                ),
            )
        except sqlite3.Error as exc:
            raise JobStoreError(f"cannot append job event: {exc}") from exc
        seq = cursor.lastrowid
        if seq is None:
            raise JobStoreError("jobs database did not return an event sequence")
        return JobEvent(seq=int(seq), job_id=job_id, at=at, kind=kind, payload=body)

    @staticmethod
    def _row_to_job(row: sqlite3.Row) -> Job:
        result: dict[str, object] | None = None
        raw_result = row["result_json"]
        if raw_result is not None:
            try:
                loaded = json.loads(str(raw_result))
            except json.JSONDecodeError as exc:
                raise JobStoreError(f"job {row['id']} has corrupt result JSON") from exc
            if not isinstance(loaded, dict):
                raise JobStoreError(f"job {row['id']} result is not a JSON object")
            result = cast(dict[str, object], loaded)
        try:
            state = JobState(str(row["state"]))
        except ValueError as exc:
            raise JobStoreError(f"job {row['id']} has an unknown state") from exc
        return Job(
            id=str(row["id"]),
            kind=str(row["kind"]),
            device_key=None if row["device_key"] is None else str(row["device_key"]),
            state=state,
            created_at=str(row["created_at"]),
            started_at=None if row["started_at"] is None else str(row["started_at"]),
            finished_at=None if row["finished_at"] is None else str(row["finished_at"]),
            progress=int(row["progress"]),
            message=str(row["message"]),
            result=result,
            error=None if row["error"] is None else str(row["error"]),
        )

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> JobEvent:
        try:
            loaded = json.loads(str(row["payload_json"]))
        except json.JSONDecodeError as exc:
            raise JobStoreError(f"event {row['seq']} has corrupt payload JSON") from exc
        if not isinstance(loaded, dict):
            raise JobStoreError(f"event {row['seq']} payload is not a JSON object")
        return JobEvent(
            seq=int(row["seq"]),
            job_id=str(row["job_id"]),
            at=str(row["at"]),
            kind=str(row["kind"]),
            payload=cast(dict[str, object], loaded),
        )

    def create_job(
        self,
        kind: str,
        *,
        device_key: str | None = None,
        message: str = "queued",
    ) -> Job:
        kind_text = kind.strip()
        if not kind_text:
            raise JobStoreError("job kind must not be empty")
        job_id = uuid.uuid4().hex
        created_at = _now()
        event: JobEvent
        with self._transaction() as conn:
            try:
                conn.execute(
                    "INSERT INTO jobs "
                    "(id, kind, device_key, state, created_at, progress, message) "
                    "VALUES (?, ?, ?, ?, ?, 0, ?)",
                    (
                        job_id,
                        kind_text,
                        device_key,
                        JobState.QUEUED.value,
                        created_at,
                        message,
                    ),
                )
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot create job: {exc}") from exc
            event = self._append_event_in_tx(conn, job_id, "created", {"kind": kind_text})
        self._emit(event)
        job = self.get_job(job_id)
        if job is None:
            raise JobStoreError(f"job {job_id} disappeared after creation")
        return job

    def get_job(self, job_id: str) -> Job | None:
        with self._lock:
            try:
                row = self._conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot read job: {exc}") from exc
        return None if row is None else self._row_to_job(row)

    def list_jobs(self, *, limit: int = 50) -> list[Job]:
        bounded = max(1, min(int(limit), 500))
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT * FROM jobs ORDER BY created_at DESC, id DESC LIMIT ?",
                    (bounded,),
                ).fetchall()
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot list jobs: {exc}") from exc
        return [self._row_to_job(row) for row in rows]

    def list_events(
        self,
        job_id: str,
        *,
        after_seq: int = 0,
        limit: int = 1000,
    ) -> list[JobEvent]:
        bounded = max(1, min(int(limit), 5000))
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT * FROM job_events WHERE job_id = ? AND seq > ? "
                    "ORDER BY seq ASC LIMIT ?",
                    (job_id, max(0, int(after_seq)), bounded),
                ).fetchall()
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot list job events: {exc}") from exc
        return [self._row_to_event(row) for row in rows]

    def append_event(
        self,
        job_id: str,
        kind: str,
        payload: dict[str, object] | None = None,
    ) -> JobEvent:
        event: JobEvent
        with self._transaction() as conn:
            exists = conn.execute("SELECT 1 FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if exists is None:
                raise JobStoreError(f"unknown job {job_id}")
            event = self._append_event_in_tx(conn, job_id, kind, payload)
        self._emit(event)
        return event

    def mark_running(self, job_id: str) -> Job:
        event: JobEvent
        with self._transaction() as conn:
            row = conn.execute("SELECT state FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if row is None:
                raise JobStoreError(f"unknown job {job_id}")
            if str(row["state"]) != JobState.QUEUED.value:
                raise JobStateError(f"job {job_id} is {row['state']}; only a queued job can start")
            now = _now()
            try:
                conn.execute(
                    "UPDATE jobs SET state = ?, started_at = ?, progress = 0, message = ? "
                    "WHERE id = ?",
                    (JobState.RUNNING.value, now, "running", job_id),
                )
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot start job: {exc}") from exc
            event = self._append_event_in_tx(conn, job_id, "started", {"state": "running"})
        self._emit(event)
        return self._require_job(job_id)

    def mark_succeeded(
        self,
        job_id: str,
        result: dict[str, object],
        *,
        message: str = "completed",
    ) -> Job:
        event: JobEvent
        with self._transaction() as conn:
            row = conn.execute("SELECT state FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if row is None:
                raise JobStoreError(f"unknown job {job_id}")
            if str(row["state"]) != JobState.RUNNING.value:
                raise JobStateError(
                    f"job {job_id} is {row['state']}; only a running job can succeed"
                )
            now = _now()
            try:
                conn.execute(
                    "UPDATE jobs SET state = ?, finished_at = ?, progress = 100, message = ?, "
                    "result_json = ?, error = NULL WHERE id = ?",
                    (
                        JobState.SUCCEEDED.value,
                        now,
                        message,
                        json.dumps(result, sort_keys=True, separators=(",", ":"), default=str),
                        job_id,
                    ),
                )
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot finish job: {exc}") from exc
            event = self._append_event_in_tx(
                conn, job_id, "finished", {"state": "succeeded", "message": message}
            )
        self._emit(event)
        return self._require_job(job_id)

    def mark_failed(
        self,
        job_id: str,
        error: str,
        *,
        result: dict[str, object] | None = None,
        message: str = "failed",
        event_kind: str = "failed",
    ) -> Job:
        event: JobEvent
        with self._transaction() as conn:
            row = conn.execute("SELECT state FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if row is None:
                raise JobStoreError(f"unknown job {job_id}")
            current = str(row["state"])
            if current not in (JobState.QUEUED.value, JobState.RUNNING.value):
                raise JobStateError(f"job {job_id} is {current}; it cannot fail")
            now = _now()
            try:
                conn.execute(
                    "UPDATE jobs SET state = ?, finished_at = ?, message = ?, result_json = ?, "
                    "error = ? WHERE id = ?",
                    (
                        JobState.FAILED.value,
                        now,
                        message,
                        None
                        if result is None
                        else json.dumps(result, sort_keys=True, separators=(",", ":"), default=str),
                        error,
                        job_id,
                    ),
                )
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot fail job: {exc}") from exc
            event = self._append_event_in_tx(
                conn, job_id, event_kind, {"state": "failed", "error": error}
            )
        self._emit(event)
        return self._require_job(job_id)

    def mark_cancelled(
        self,
        job_id: str,
        *,
        message: str = "cancelled",
        allow_running: bool = False,
    ) -> Job:
        """Cancel a queued job; only a cooperative worker may pass allow_running.

        The HTTP cancel endpoint never passes allow_running: a queued job is
        cancelled immediately, and a running job is cancelled only when its
        worker reaches a safe checkpoint and calls back with allow_running.
        """
        event: JobEvent
        allowed = (
            (JobState.QUEUED.value, JobState.RUNNING.value)
            if allow_running
            else (JobState.QUEUED.value,)
        )
        with self._transaction() as conn:
            row = conn.execute("SELECT state FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if row is None:
                raise JobStoreError(f"unknown job {job_id}")
            if str(row["state"]) not in allowed:
                condition = "queued or running" if allow_running else "queued"
                raise JobStateError(
                    f"job {job_id} is {row['state']}; only a {condition} job can be cancelled"
                )
            now = _now()
            try:
                conn.execute(
                    "UPDATE jobs SET state = ?, finished_at = ?, message = ? WHERE id = ?",
                    (JobState.CANCELLED.value, now, message, job_id),
                )
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot cancel job: {exc}") from exc
            event = self._append_event_in_tx(conn, job_id, "cancelled", {"state": "cancelled"})
        self._emit(event)
        return self._require_job(job_id)

    def update_progress(self, job_id: str, progress: int, message: str) -> Job:
        bounded = max(0, min(int(progress), 100))
        event: JobEvent
        with self._transaction() as conn:
            row = conn.execute("SELECT state FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if row is None:
                raise JobStoreError(f"unknown job {job_id}")
            if str(row["state"]) != JobState.RUNNING.value:
                raise JobStateError(
                    f"job {job_id} is {row['state']}; only a running job has progress"
                )
            try:
                conn.execute(
                    "UPDATE jobs SET progress = ?, message = ? WHERE id = ?",
                    (bounded, message, job_id),
                )
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot update job progress: {exc}") from exc
            event = self._append_event_in_tx(
                conn,
                job_id,
                "progress",
                {"progress": bounded, "message": message},
            )
        self._emit(event)
        return self._require_job(job_id)

    def recover_interrupted(self) -> list[Job]:
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT id FROM jobs WHERE state IN (?, ?)",
                    (JobState.QUEUED.value, JobState.RUNNING.value),
                ).fetchall()
            except sqlite3.Error as exc:
                raise JobStoreError(f"cannot inspect interrupted jobs: {exc}") from exc
        recovered: list[Job] = []
        for row in rows:
            job_id = str(row["id"])
            try:
                recovered.append(
                    self.mark_failed(
                        job_id,
                        "interrupted by server restart; re-run the operation",
                        message="interrupted",
                        event_kind="interrupted",
                    )
                )
            except JobStateError:
                continue
        return recovered

    def _require_job(self, job_id: str) -> Job:
        job = self.get_job(job_id)
        if job is None:
            raise JobStoreError(f"job {job_id} disappeared")
        return job
