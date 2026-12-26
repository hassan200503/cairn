"""In-process job manager: durable queue, workers, and per-device locks.

The queue is intentionally not resumable across process restarts. A queued or
running job found at startup is marked interrupted (fail closed); only the
journal-backed executor can resume a write, and it does so under its own
explicit operator flow. This layer coordinates read-only checks and simulator
flows and serializes jobs that target the same device key.
"""

from __future__ import annotations

import contextlib
import queue
import threading
from collections.abc import Callable

from cairn.core.progress import OperationCancelled, ProgressState, bind_progress
from cairn.jobs.errors import JobError, JobStateError, JobStoreError
from cairn.jobs.models import TERMINAL_STATES, Job, JobEvent, JobState
from cairn.jobs.store import JobStore

JobHandler = Callable[[str, dict[str, object]], tuple[int, dict[str, object]]]


class JobManager:
    """Run submitted jobs on background threads and stream their events."""

    def __init__(
        self,
        store: JobStore,
        handler: JobHandler,
        *,
        workers: int = 2,
    ) -> None:
        if workers < 1:
            raise ValueError("workers must be at least 1")
        self._store = store
        self._handler = handler
        self._workers = workers
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._requests: dict[str, dict[str, object]] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._locks_guard = threading.Lock()
        self._condition = threading.Condition()
        self._version = 0
        self._threads: list[threading.Thread] = []
        self._started = False
        self._closed = False
        self._store.set_event_callback(self._on_event)

    @property
    def store(self) -> JobStore:
        return self._store

    @property
    def version(self) -> int:
        with self._condition:
            return self._version

    def _on_event(self, _event: JobEvent) -> None:
        with self._condition:
            self._version += 1
            self._condition.notify_all()

    def start(self) -> None:
        if self._started:
            return
        if self._closed:
            raise JobError("job manager is closed")
        self._store.recover_interrupted()
        self._started = True
        for index in range(self._workers):
            thread = threading.Thread(
                target=self._worker,
                name=f"cairn-job-worker-{index + 1}",
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._started:
            for _ in self._threads:
                self._queue.put(None)
            for thread in self._threads:
                thread.join(timeout=10.0)
            self._threads.clear()
            self._started = False
        self._store.close()

    def __enter__(self) -> JobManager:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def submit(
        self,
        kind: str,
        request: dict[str, object],
        *,
        device_key: str | None = None,
    ) -> Job:
        if self._closed:
            raise JobError("job manager is closed")
        job = self._store.create_job(kind, device_key=device_key)
        self._requests[job.id] = dict(request)
        self._cancel_events[job.id] = threading.Event()
        self._queue.put(job.id)
        return job

    def get_job(self, job_id: str) -> Job | None:
        return self._store.get_job(job_id)

    def list_jobs(self, *, limit: int = 50) -> list[Job]:
        return self._store.list_jobs(limit=limit)

    def list_events(
        self,
        job_id: str,
        *,
        after_seq: int = 0,
        limit: int = 1000,
    ) -> list[JobEvent]:
        return self._store.list_events(job_id, after_seq=after_seq, limit=limit)

    def cancel(self, job_id: str) -> Job | None:
        """Cancel a queued job immediately; a running job needs request_cancel."""
        try:
            job = self._store.mark_cancelled(job_id)
        except JobStateError:
            return None
        self._requests.pop(job_id, None)
        self._cancel_events.pop(job_id, None)
        return job

    def request_cancel(self, job_id: str) -> Job | None:
        """Ask a running job to stop at its next safe checkpoint.

        A queued job is cancelled immediately. A running job returns unchanged
        with its cancellation flag set; its worker observes the flag at the
        next checkpoint and records the terminal cancelled state. Terminal jobs
        return None.
        """
        job = self._store.get_job(job_id)
        if job is None or job.state in TERMINAL_STATES:
            return None
        if job.state is JobState.QUEUED:
            return self.cancel(job_id)
        event = self._cancel_events.get(job_id)
        if event is None:
            return None
        if not event.is_set():
            event.set()
            with contextlib.suppress(JobStoreError):
                self._store.append_event(job_id, "cancel_requested", {"state": "running"})
        return self._store.get_job(job_id)

    def wait_for_change(self, after_version: int, *, timeout: float) -> bool:
        with self._condition:
            if self._version != after_version:
                return True
            self._condition.wait(timeout=timeout)
            return self._version != after_version

    def _device_lock(self, device_key: str | None) -> threading.Lock | None:
        if device_key is None:
            return None
        with self._locks_guard:
            lock = self._locks.get(device_key)
            if lock is None:
                lock = threading.Lock()
                self._locks[device_key] = lock
            return lock

    def _worker(self) -> None:
        while True:
            job_id = self._queue.get()
            try:
                if job_id is None:
                    return
                self._run_one(job_id)
            finally:
                self._queue.task_done()

    def _run_one(self, job_id: str) -> None:
        try:
            self._run_one_inner(job_id)
        finally:
            self._cancel_events.pop(job_id, None)

    def _run_one_inner(self, job_id: str) -> None:
        try:
            job = self._store.get_job(job_id)
        except JobStoreError:
            return
        if job is None or job.state is not JobState.QUEUED:
            return
        request = self._requests.pop(job_id, None)
        if request is None:
            self._fail(job_id, "request was lost before the job started")
            return
        lock = self._device_lock(job.device_key)
        if lock is not None:
            lock.acquire()
        try:
            try:
                running = self._store.mark_running(job_id)
            except (JobStateError, JobStoreError):
                return
            cancel_event = self._cancel_events.get(job_id)
            if cancel_event is None:
                cancel_event = threading.Event()
            state = ProgressState(
                reporter=self._reporter_for(job_id),
                event_reporter=self._event_reporter_for(job_id),
                cancel_event=cancel_event,
            )
            try:
                with bind_progress(state):
                    status, payload = self._handler(running.kind, request)
            except OperationCancelled:
                self._mark_cancelled(job_id)
                return
            except Exception as exc:  # the worker must survive a handler bug
                self._fail(job_id, f"{type(exc).__name__}: {exc}")
                return
            if status >= 400:
                raw_error = payload.get("error")
                error = (
                    raw_error
                    if isinstance(raw_error, str) and raw_error
                    else f"operation failed with status {status}"
                )
                self._fail(job_id, error, result=payload)
                return
            try:
                self._store.mark_succeeded(job_id, payload)
            except (JobStateError, JobStoreError) as exc:
                self._fail(job_id, f"cannot record job result: {exc}")
        finally:
            if lock is not None:
                lock.release()

    def _reporter_for(self, job_id: str) -> Callable[[int, str], None]:
        def report(percent: int, message: str) -> None:
            try:
                self._store.update_progress(job_id, percent, message)
            except (JobStateError, JobStoreError):
                return

        return report

    def _event_reporter_for(self, job_id: str) -> Callable[[str, dict[str, object]], None]:
        def report(kind: str, payload: dict[str, object]) -> None:
            try:
                self._store.append_event(job_id, kind, payload)
            except (JobStateError, JobStoreError):
                return

        return report

    def _mark_cancelled(self, job_id: str) -> None:
        try:
            self._store.mark_cancelled(
                job_id,
                message="cancelled by operator at a safe checkpoint",
                allow_running=True,
            )
        except (JobStateError, JobStoreError):
            return

    def _fail(
        self,
        job_id: str,
        error: str,
        *,
        result: dict[str, object] | None = None,
    ) -> None:
        try:
            self._store.mark_failed(job_id, error, result=result)
        except (JobStateError, JobStoreError):
            return
