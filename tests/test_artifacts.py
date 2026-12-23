"""Tests for the content-addressed artifact workspace and its HTTP API."""

from __future__ import annotations

import hashlib
import io
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

import pytest

from cairn.jobs import JobManager, JobState, JobStore
from cairn.service import submit_job
from cairn.service.app import dispatch
from cairn.ui.server import _Handler, _Server
from cairn.workspace import (
    ArtifactInvalid,
    ArtifactNotFound,
    ArtifactStore,
    ArtifactTooLarge,
)
from cairn.workspace.artifacts import sanitize_artifact_name


def test_artifact_store_roundtrip_deduplicates_and_persists(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "ws", max_bytes=1024)
    artifact = store.add_bytes("package", "My Factory (1).zip", b"payload")
    assert artifact.id.startswith("art_")
    assert len(artifact.id) == 36
    assert artifact.name == "My_Factory_1_.zip"
    assert artifact.kind == "package"
    assert artifact.size == 7
    assert artifact.sha256 == hashlib.sha256(b"payload").hexdigest()
    assert store.path(artifact.id).read_bytes() == b"payload"
    assert store.open_bytes(artifact.id) == b"payload"
    listed = artifact.to_dict()
    assert listed["url"] == f"/api/artifacts/{artifact.id}"
    assert "path" not in listed

    duplicate = store.add_bytes("index", "same-bytes.json", b"payload")
    assert duplicate.id != artifact.id
    assert duplicate.sha256 == artifact.sha256
    assert store.path(duplicate.id) == store.path(artifact.id)
    assert store.delete(artifact.id) is True
    assert store.path(duplicate.id).read_bytes() == b"payload"
    assert store.delete(duplicate.id) is True
    assert store.get(duplicate.id) is None
    with pytest.raises(ArtifactNotFound):
        store.path(duplicate.id)

    empty = store.add_bytes("transcript", "empty.json", b"")
    assert empty.size == 0
    assert store.path(empty.id).read_bytes() == b""
    store.close()

    reopened = ArtifactStore(tmp_path / "ws", max_bytes=1024)
    loaded = reopened.get(empty.id)
    assert loaded == empty
    assert reopened.list()[0].id == empty.id
    stats = reopened.stats()
    assert stats["count"] == 1
    assert stats["total_bytes"] == 0
    assert stats["max_bytes"] == 1024
    reopened.close()


def test_artifact_names_and_kinds_are_sanitized_and_validated() -> None:
    assert sanitize_artifact_name("../../etc/passwd") == "passwd"
    assert sanitize_artifact_name("..\\..\\windows\\system32\\cmd.exe") == "cmd.exe"
    assert sanitize_artifact_name("...") == "artifact.bin"
    assert sanitize_artifact_name("visible /name?.zip") == "name_.zip"
    long_name = sanitize_artifact_name("a" * 200 + ".zip")
    assert len(long_name) <= 120
    assert long_name.endswith(".zip")


def test_artifact_store_enforces_bounds_and_rejects_bad_streams(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "ws", max_bytes=8)
    with pytest.raises(ArtifactTooLarge):
        store.add_bytes("package", "big.zip", b"x" * 9)
    with pytest.raises(ArtifactTooLarge):
        store.save_stream("package", "big.zip", io.BytesIO(b"x" * 9), length=9)
    with pytest.raises(ArtifactInvalid):
        store.add_bytes("not-a-kind", "x.bin", b"ok")
    with pytest.raises(ArtifactInvalid):
        store.save_stream("index", "short.json", io.BytesIO(b"abc"), length=5)
    assert store.list() == []
    temp_dir = tmp_path / "ws" / "artifacts" / "tmp"
    assert list(temp_dir.iterdir()) == []
    with pytest.raises(ArtifactNotFound):
        store.path("art_" + "0" * 32)
    assert store.get("not-an-id") is None
    assert store.delete("not-an-id") is False
    store.close()


class _ArtifactServer:
    def __init__(
        self,
        workspace: Path,
        *,
        max_bytes: int = 1024,
        token: str | None = None,
    ) -> None:
        self.store = ArtifactStore(workspace, max_bytes=max_bytes)
        self.server = _Server(("127.0.0.1", 0), _Handler)
        self.server.cairn_token = token
        self.server.artifacts = self.store
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.store.close()

    def get(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes, dict[str, str]]:
        request = urllib.request.Request(f"{self.url}{path}", headers=headers or {})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, response.read(), dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), dict(exc.headers)

    def post(
        self,
        path: str,
        data: bytes = b"{}",
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, object]]:
        merged = {"Content-Type": "application/json", **(headers or {})}
        request = urllib.request.Request(
            f"{self.url}{path}", data=data, headers=merged, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                loaded = json.load(response)
                assert isinstance(loaded, dict)
                return response.status, loaded
        except urllib.error.HTTPError as exc:
            loaded = json.load(exc)
            assert isinstance(loaded, dict)
            return exc.code, loaded

    def upload(
        self,
        name: str,
        kind: str,
        data: bytes,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, object]]:
        query = urllib.parse.urlencode({"name": name, "kind": kind})
        return self.post(
            f"/api/artifacts?{query}",
            data,
            headers={"Content-Type": "application/octet-stream", **(headers or {})},
        )


def test_artifact_http_upload_list_download_delete(tmp_path: Path) -> None:
    handle = _ArtifactServer(tmp_path / "ws")
    try:
        data = b"hello artifacts"
        status, uploaded = handle.upload("Factory ROM.zip", "package", data)
        assert status == 201
        artifact = uploaded["artifact"]
        assert isinstance(artifact, dict)
        artifact_id = str(artifact["id"])
        assert artifact["name"] == "Factory_ROM.zip"
        assert artifact["sha256"] == hashlib.sha256(data).hexdigest()
        assert artifact["size"] == len(data)
        assert artifact["url"] == f"/api/artifacts/{artifact_id}"
        assert "path" not in artifact

        status, body, _headers = handle.get("/api/artifacts")
        assert status == 200
        listed = json.loads(body)
        assert listed["max_bytes"] == 1024
        assert listed["artifacts"][0]["id"] == artifact_id

        status, downloaded, headers = handle.get(str(artifact["url"]))
        assert status == 200
        assert downloaded == data
        assert headers["Content-Type"].startswith("application/octet-stream")
        assert "Factory_ROM.zip" in headers["Content-Disposition"]
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["Cache-Control"] == "no-store"

        status, deleted = handle.post(f"/api/artifacts/{artifact_id}/delete")
        assert status == 200
        assert deleted == {"deleted": True, "id": artifact_id}
        status, _body, _headers = handle.get(str(artifact["url"]))
        assert status == 404
        status, _missing = handle.post(f"/api/artifacts/{artifact_id}/delete")
        assert status == 404

        status, _body, _headers = handle.get("/api/artifacts/not-an-id")
        assert status == 404
    finally:
        handle.close()


def test_artifact_http_upload_validation_and_bounds(tmp_path: Path) -> None:
    handle = _ArtifactServer(tmp_path / "ws", max_bytes=4)
    try:
        status, payload = handle.post(
            "/api/artifacts?kind=package",
            b"1234",
            headers={"Content-Type": "application/octet-stream"},
        )
        assert status == 400
        assert "name" in str(payload["error"])
        status, payload = handle.post(
            "/api/artifacts?name=a.zip",
            b"1234",
            headers={"Content-Type": "application/octet-stream"},
        )
        assert status == 400
        assert "kind" in str(payload["error"])
        status, payload = handle.upload("a.zip", "not-a-kind", b"1234")
        assert status == 400
        assert "kind" in str(payload["error"])
        status, payload = handle.upload("big.zip", "package", b"12345")
        assert status == 413
        assert payload["max_bytes"] == 4
        assert handle.store.list() == []

        status, uploaded = handle.upload("ok.zip", "package", b"1234")
        assert status == 201
        assert uploaded["artifact"]
    finally:
        handle.close()


def test_artifact_http_requires_the_injected_token(tmp_path: Path) -> None:
    handle = _ArtifactServer(tmp_path / "ws", token="secret-token")
    try:
        status, _payload = handle.upload("a.zip", "package", b"data")
        assert status == 403
        status, _body, _headers = handle.get("/api/artifacts")
        assert status == 403
        status, uploaded = handle.upload(
            "a.zip", "package", b"data", headers={"X-Cairn-Token": "secret-token"}
        )
        assert status == 201
        artifact = uploaded["artifact"]
        assert isinstance(artifact, dict)
        status, _body, _headers = handle.get(
            f"/api/artifacts/{artifact['id']}", headers={"X-Cairn-Token": "secret-token"}
        )
        assert status == 200
    finally:
        handle.close()


def _package(path: Path) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("boot.img", b"boot-image-bytes")
        archive.writestr(
            "fastboot-info.txt",
            "version 1\nflash boot boot.img\nerase cache\nreboot bootloader\n",
        )
    return path


def _index(path: Path, package: Path) -> Path:
    from cairn.package.archive import load_package

    manifest = load_package(package, hash_files=True, hash_archive=True)
    payload = {
        "schema_version": 1,
        "packages": [
            {
                "id": "artifact-test",
                "archive_sha256": manifest.archive_sha256,
                "entries": {entry.name: entry.sha256 for entry in manifest.entries},
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_artifact_references_resolve_for_service_operations(tmp_path: Path) -> None:
    package = _package(tmp_path / "factory.zip")
    index = _index(tmp_path / "index.json", package)
    store = ArtifactStore(tmp_path / "ws")
    try:
        package_artifact = store.add_bytes("package", "factory.zip", package.read_bytes())
        index_artifact = store.add_bytes("index", "index.json", index.read_bytes())
        status, payload = dispatch(
            "POST",
            "plan",
            {
                "package_artifact": package_artifact.id,
                "index_artifact": index_artifact.id,
            },
            artifacts=store,
        )
        assert status == 200, payload
        assert payload["plan_sha256"]

        status, payload = dispatch(
            "POST",
            "plan",
            {
                "package": str(package),
                "package_artifact": package_artifact.id,
                "index_artifact": index_artifact.id,
            },
            artifacts=store,
        )
        assert status == 400
        assert "not both" in str(payload["error"])

        status, payload = dispatch(
            "POST",
            "plan",
            {"package_artifact": "art_" + "f" * 32, "index_artifact": index_artifact.id},
            artifacts=store,
        )
        assert status == 400
        assert "unknown artifact" in str(payload["error"])

        status, payload = dispatch(
            "POST",
            "plan",
            {"package_artifact": package_artifact.id, "index_artifact": index_artifact.id},
        )
        assert status == 503
        assert "artifact workspace" in str(payload["error"])
    finally:
        store.close()


def test_submit_job_resolves_artifact_references_for_the_worker(tmp_path: Path) -> None:
    store = ArtifactStore(tmp_path / "ws")
    artifact = store.add_bytes("transcript", "sim.json", b"{}")
    seen: list[tuple[str, dict[str, object]]] = []

    def handler(kind: str, request: dict[str, object]) -> tuple[int, dict[str, object]]:
        seen.append((kind, dict(request)))
        return 200, {"ok": True}

    try:
        with JobManager(JobStore(tmp_path / "jobs.sqlite3"), handler, workers=1) as manager:
            job = submit_job(
                manager,
                {"kind": "probe", "request": {"simulate_artifact": artifact.id}},
                artifacts=store,
            )
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                current = manager.get_job(job.id)
                if current is not None and current.state in (JobState.SUCCEEDED, JobState.FAILED):
                    break
                time.sleep(0.01)
            assert current is not None
            assert current.state is JobState.SUCCEEDED
            assert seen == [("probe", {"simulate": str(store.path(artifact.id))})]
    finally:
        store.close()
