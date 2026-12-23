"""Tests for the durable job store, worker manager, and job API."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from cairn.core.progress import checkpoint, report_progress
from cairn.jobs import (
    TERMINAL_STATES,
    Job,
    JobHandler,
    JobManager,
    JobState,
    JobStateError,
    JobStore,
    JobStoreError,
)
from cairn.service import ServiceError, job_device_key, submit_job
from cairn.service.policy import CONFIRMATION_PHRASE, RealExecutionPolicy
from cairn.ui.server import _Handler, _Server


def _wait_for(
    manager: JobManager,
    job_id: str,
    state: JobState,
    *,
    timeout: float = 5.0,
) -> Job:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = manager.get_job(job_id)
        if job is not None and job.state is state:
            return job
        time.sleep(0.01)
    raise AssertionError(f"job {job_id} did not reach {state.value}")


def test_store_persists_jobs_and_events_across_reopen(tmp_path: Path) -> None:
    path = tmp_path / "jobs.sqlite3"
    store = JobStore(path)
    job = store.create_job("probe", device_key="fingerprint:abc")
    events = store.list_events(job.id)
    assert job.state is JobState.QUEUED
    assert [event.kind for event in events] == ["created"]
    store.close()

    reopened = JobStore(path)
    loaded = reopened.get_job(job.id)
    assert loaded == job
    assert reopened.list_jobs()[0].id == job.id
    assert reopened.list_events(job.id)[0].seq == events[0].seq
    reopened.close()


def test_manager_runs_job_and_records_result(tmp_path: Path) -> None:
    store = JobStore(tmp_path / "jobs.sqlite3")
    seen: list[tuple[str, dict[str, object]]] = []

    def handler(kind: str, request: dict[str, object]) -> tuple[int, dict[str, object]]:
        seen.append((kind, request))
        return 200, {"verdict": "TRUE"}

    with JobManager(store, handler, workers=1) as manager:
        job = manager.submit("probe", {"simulate": "transcript.json"})
        done = _wait_for(manager, job.id, JobState.SUCCEEDED)
        assert done.result == {"verdict": "TRUE"}
        assert done.progress == 100
        assert done.error is None
        assert seen == [("probe", {"simulate": "transcript.json"})]
        assert [event.kind for event in manager.list_events(job.id)] == [
            "created",
            "started",
            "finished",
        ]


def test_handler_error_marks_job_failed_with_the_operation_error(tmp_path: Path) -> None:
    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        return 409, {"error": "blocked by safety"}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=1) as manager:
        job = manager.submit("execute", {})
        failed = _wait_for(manager, job.id, JobState.FAILED)
        assert failed.error == "blocked by safety"
        assert failed.result == {"error": "blocked by safety"}


def test_handler_exception_fails_the_job_and_the_worker_survives(tmp_path: Path) -> None:
    calls = 0

    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("boom")
        return 200, {"ok": True}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=1) as manager:
        first = manager.submit("probe", {})
        failed = _wait_for(manager, first.id, JobState.FAILED)
        assert "RuntimeError: boom" in (failed.error or "")
        second = manager.submit("probe", {})
        succeeded = _wait_for(manager, second.id, JobState.SUCCEEDED)
        assert succeeded.result == {"ok": True}


def test_queued_job_can_be_cancelled_before_it_starts(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()
    calls: list[object] = []

    def handler(_kind: str, request: dict[str, object]) -> tuple[int, dict[str, object]]:
        calls.append(request.get("name"))
        if request.get("name") == "first":
            started.set()
            release.wait(5)
        return 200, {"ok": True}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=2) as manager:
        first = manager.submit("probe", {"name": "first"}, device_key="device:1")
        assert started.wait(2)
        second = manager.submit("probe", {"name": "second"}, device_key="device:1")
        time.sleep(0.1)
        assert manager.get_job(second.id).state is JobState.QUEUED
        cancelled = manager.cancel(second.id)
        assert cancelled is not None
        assert cancelled.state is JobState.CANCELLED
        release.set()
        _wait_for(manager, first.id, JobState.SUCCEEDED)
        time.sleep(0.1)
        assert manager.get_job(second.id).state is JobState.CANCELLED
        assert calls == ["first"]


def test_running_job_cannot_be_cancelled(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()

    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        started.set()
        release.wait(5)
        return 200, {"ok": True}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=1) as manager:
        job = manager.submit("probe", {})
        assert started.wait(2)
        assert manager.cancel(job.id) is None
        assert manager.get_job(job.id).state is JobState.RUNNING
        release.set()
        _wait_for(manager, job.id, JobState.SUCCEEDED)


def test_running_job_progress_and_cooperative_cancel(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()

    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        report_progress(35, "reading device state")
        started.set()
        release.wait(5)
        checkpoint()
        return 200, {"ok": True}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=1) as manager:
        job = manager.submit("probe", {})
        assert started.wait(2)
        requested = manager.request_cancel(job.id)
        assert requested is not None
        assert requested.state is JobState.RUNNING
        again = manager.request_cancel(job.id)
        assert again is not None
        assert again.state is JobState.RUNNING
        release.set()
        cancelled = _wait_for(manager, job.id, JobState.CANCELLED)
        assert "safe checkpoint" in cancelled.message
        kinds = [event.kind for event in manager.list_events(job.id)]
        assert kinds == ["created", "started", "progress", "cancel_requested", "cancelled"]
        progress = [event for event in manager.list_events(job.id) if event.kind == "progress"]
        assert progress[0].payload == {"progress": 35, "message": "reading device state"}
        assert manager.request_cancel(job.id) is None


def test_cooperative_cancel_does_not_interrupt_a_running_write(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()

    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        started.set()
        release.wait(5)
        return 200, {"ok": True}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=1) as manager:
        job = manager.submit("probe", {})
        assert started.wait(2)
        requested = manager.request_cancel(job.id)
        assert requested is not None
        assert requested.state is JobState.RUNNING
        release.set()
        succeeded = _wait_for(manager, job.id, JobState.SUCCEEDED)
        assert succeeded.result == {"ok": True}
        kinds = [event.kind for event in manager.list_events(job.id)]
        assert kinds == ["created", "started", "cancel_requested", "finished"]


def test_request_cancel_cancels_a_queued_job_immediately(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()

    def handler(_kind: str, request: dict[str, object]) -> tuple[int, dict[str, object]]:
        if request.get("name") == "first":
            started.set()
            release.wait(5)
        return 200, {"ok": True}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=1) as manager:
        first = manager.submit("probe", {"name": "first"})
        assert started.wait(2)
        second = manager.submit("probe", {"name": "second"})
        cancelled = manager.request_cancel(second.id)
        assert cancelled is not None
        assert cancelled.state is JobState.CANCELLED
        release.set()
        _wait_for(manager, first.id, JobState.SUCCEEDED)
        assert manager.get_job(second.id).state is JobState.CANCELLED


def test_same_device_jobs_serialize(tmp_path: Path) -> None:
    first_started = threading.Event()
    release_first = threading.Event()
    active = 0
    max_active = 0
    guard = threading.Lock()

    def handler(_kind: str, request: dict[str, object]) -> tuple[int, dict[str, object]]:
        nonlocal active, max_active
        with guard:
            active += 1
            max_active = max(max_active, active)
        try:
            if request.get("name") == "first":
                first_started.set()
                release_first.wait(5)
            return 200, {"ok": True}
        finally:
            with guard:
                active -= 1

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=2) as manager:
        first = manager.submit("probe", {"name": "first"}, device_key="device:1")
        assert first_started.wait(2)
        second = manager.submit("probe", {"name": "second"}, device_key="device:1")
        time.sleep(0.1)
        assert manager.get_job(second.id).state is JobState.QUEUED
        release_first.set()
        _wait_for(manager, first.id, JobState.SUCCEEDED)
        _wait_for(manager, second.id, JobState.SUCCEEDED)
        assert max_active == 1


def test_different_devices_can_run_concurrently(tmp_path: Path) -> None:
    barrier = threading.Barrier(2, timeout=5)

    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        barrier.wait()
        return 200, {"ok": True}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=2) as manager:
        first = manager.submit("probe", {}, device_key="device:1")
        second = manager.submit("probe", {}, device_key="device:2")
        _wait_for(manager, first.id, JobState.SUCCEEDED)
        _wait_for(manager, second.id, JobState.SUCCEEDED)


def test_restart_fails_queued_and_running_jobs_closed(tmp_path: Path) -> None:
    path = tmp_path / "jobs.sqlite3"
    store = JobStore(path)
    queued = store.create_job("probe")
    running = store.create_job("probe")
    store.mark_running(running.id)
    store.close()

    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        return 200, {}

    with JobManager(JobStore(path), handler, workers=1) as manager:
        for job_id in (queued.id, running.id):
            job = manager.get_job(job_id)
            assert job is not None
            assert job.state is JobState.FAILED
            assert "interrupted" in (job.error or "")
            assert any(event.kind == "interrupted" for event in manager.list_events(job_id))


def test_state_machine_refuses_invalid_transitions(tmp_path: Path) -> None:
    store = JobStore(tmp_path / "jobs.sqlite3")
    job = store.create_job("probe")
    with pytest.raises(JobStateError):
        store.mark_succeeded(job.id, {})
    with pytest.raises(JobStoreError):
        store.mark_running("missing")
    store.close()


def test_terminal_states_are_stable() -> None:
    assert JobState.SUCCEEDED in TERMINAL_STATES
    assert JobState.FAILED in TERMINAL_STATES
    assert JobState.CANCELLED in TERMINAL_STATES
    assert JobState.QUEUED not in TERMINAL_STATES
    assert JobState.RUNNING not in TERMINAL_STATES


def test_ui_adapter_exposes_the_service_dispatch() -> None:
    from cairn.service import dispatch as service_dispatch
    from cairn.ui.app import dispatch as ui_dispatch

    assert ui_dispatch is service_dispatch


def test_job_device_key_hashes_serials_and_separates_simulations() -> None:
    key = job_device_key({"serial": "ABC123"})
    assert key is not None
    assert key.startswith("serial:")
    assert "ABC123" not in key
    fingerprint = "f" * 64
    assert (
        job_device_key({"device_fingerprint": fingerprint}) == f"device_fingerprint:{fingerprint}"
    )
    assert job_device_key({"simulate": "a.json"}) != job_device_key({"simulate": "b.json"})
    assert job_device_key({}) is None


def test_submit_job_validates_kind_and_request(tmp_path: Path) -> None:
    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        return 200, {}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=1) as manager:
        with pytest.raises(ServiceError, match="job kind"):
            submit_job(manager, {"kind": "rm-rf", "request": {}})
        with pytest.raises(ServiceError, match="JSON object"):
            submit_job(manager, {"kind": "probe", "request": []})
        job = submit_job(manager, {"kind": "probe", "request": {"simulate": "t.json"}})
        _wait_for(manager, job.id, JobState.SUCCEEDED)


class _JobServer:
    def __init__(self, tmp_path: Path, handler: JobHandler) -> None:
        self.manager = JobManager(
            JobStore(tmp_path / "jobs.sqlite3"),
            handler,
            workers=1,
        )
        self.manager.start()
        self.server = _Server(("127.0.0.1", 0), _Handler)
        self.server.cairn_token = "test-token"
        self.server.jobs = self.manager
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.manager.close()

    def get(
        self,
        path: str,
        *,
        token: bool = True,
    ) -> tuple[int, bytes]:
        headers = {"X-Cairn-Token": "test-token"} if token else {}
        request = urllib.request.Request(f"{self.url}{path}", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def post(self, path: str, body: dict[str, object]) -> tuple[int, dict[str, object]]:
        request = urllib.request.Request(
            f"{self.url}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-Cairn-Token": "test-token",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as exc:
            return exc.code, json.load(exc)


def test_job_api_and_sse_stream(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()

    def handler(kind: str, request: dict[str, object]) -> tuple[int, dict[str, object]]:
        started.set()
        release.wait(5)
        return 200, {"kind": kind, "echo": request.get("value")}

    handle = _JobServer(tmp_path, handler)
    try:
        status, created = handle.post(
            "/api/jobs",
            {"kind": "probe", "request": {"value": 7, "simulate": "t.json"}},
        )
        assert status == 202
        job = created["job"]
        assert isinstance(job, dict)
        job_id = str(job["id"])
        assert job["state"] == "queued"
        assert started.wait(2)

        assert handle.get("/api/jobs", token=False)[0] == 403
        status, body = handle.get("/api/jobs")
        assert status == 200
        listed = json.loads(body)
        assert listed["jobs"][0]["id"] == job_id

        request = urllib.request.Request(
            f"{handle.url}/api/jobs/{job_id}/events?after=0",
            headers={"X-Cairn-Token": "test-token"},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            assert response.headers["Content-Type"].startswith("text/event-stream")
            release.set()
            stream = response.read().decode("utf-8")
        assert "event: created" in stream
        assert "event: started" in stream
        assert "event: finished" in stream
        assert "event: done" in stream

        status, body = handle.get(f"/api/jobs/{job_id}")
        assert status == 200
        detail = json.loads(body)
        assert detail["job"]["state"] == "succeeded"
        assert detail["job"]["result"] == {"kind": "probe", "echo": 7}
        assert [event["kind"] for event in detail["events"]] == [
            "created",
            "started",
            "finished",
        ]
    finally:
        handle.close()


def test_job_api_cancel_requests_a_running_job_stop(tmp_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()

    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        started.set()
        release.wait(5)
        checkpoint()
        return 200, {}

    handle = _JobServer(tmp_path, handler)
    try:
        status, created = handle.post("/api/jobs", {"kind": "probe", "request": {}})
        assert status == 202
        job = created["job"]
        assert isinstance(job, dict)
        job_id = str(job["id"])
        assert started.wait(2)
        status, payload = handle.post(f"/api/jobs/{job_id}/cancel", {})
        assert status == 202
        assert payload["cancelled"] is False
        assert payload["cancel_requested"] is True
        detail = json.loads(handle.get(f"/api/jobs/{job_id}")[1])
        assert [event["kind"] for event in detail["events"]] == [
            "created",
            "started",
            "cancel_requested",
        ]
        release.set()
        cancelled = _wait_for(handle.manager, job_id, JobState.CANCELLED)
        assert cancelled.state is JobState.CANCELLED
        status, payload = handle.post(f"/api/jobs/{job_id}/cancel", {})
        assert status == 409
        assert payload["cancel_requested"] is False
    finally:
        release.set()
        handle.close()


def test_submit_job_rejects_real_jobs_before_queue_when_policy_is_off(tmp_path: Path) -> None:
    def handler(_kind: str, _request: dict[str, object]) -> tuple[int, dict[str, object]]:
        return 200, {}

    with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=1) as manager:
        for kind in ("execute", "samsung"):
            with pytest.raises(ServiceError) as disabled:
                submit_job(manager, {"kind": kind, "request": {"real": True}})
            assert disabled.value.status == 403
            with pytest.raises(ServiceError) as phrase:
                submit_job(
                    manager,
                    {"kind": kind, "request": {"real": True, "confirmation": "yes"}},
                    policy=RealExecutionPolicy(enabled=True),
                )
            assert phrase.value.status == 400
            assert CONFIRMATION_PHRASE in str(phrase.value)
            job = submit_job(
                manager,
                {
                    "kind": kind,
                    "request": {"real": True, "confirmation": CONFIRMATION_PHRASE},
                },
                policy=RealExecutionPolicy(enabled=True),
            )
            _wait_for(manager, job.id, JobState.SUCCEEDED)
