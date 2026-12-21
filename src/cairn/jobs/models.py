"""Job records and lifecycle states."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class JobState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_STATES: frozenset[JobState] = frozenset(
    {JobState.SUCCEEDED, JobState.FAILED, JobState.CANCELLED}
)


@dataclass(frozen=True, slots=True)
class Job:
    id: str
    kind: str
    device_key: str | None
    state: JobState
    created_at: str
    started_at: str | None
    finished_at: str | None
    progress: int
    message: str
    result: dict[str, object] | None
    error: str | None

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "kind": self.kind,
            "device_key": self.device_key,
            "state": self.state.value,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "progress": self.progress,
            "message": self.message,
            "result": self.result,
            "error": self.error,
        }


@dataclass(frozen=True, slots=True)
class JobEvent:
    seq: int
    job_id: str
    at: str
    kind: str
    payload: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return {
            "seq": self.seq,
            "job_id": self.job_id,
            "at": self.at,
            "kind": self.kind,
            "payload": self.payload,
        }
