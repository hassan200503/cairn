"""The UI's HTTP server: localhost-only, stdlib-only.

The server binds the loopback interface exclusively — the workbench is a local
single-user tool, not a network service — and refuses request bodies above
1 MiB. It serves the embedded dashboard, the JSON API, and the durable job
event stream (SSE). A per-process token injected into the dashboard and a
loopback Host/Origin check protect the API from cross-site requests. Writes use
the transcript simulator unless the local operator explicitly enables gated
real execution (ADR-032, KU-032 reviews remain open).
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import secrets
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import SplitResult, parse_qs, urlsplit

from cairn.admin import AdminService
from cairn.advisor import AdvisorError, AdvisorService
from cairn.core.errors import CairnError
from cairn.jobs import TERMINAL_STATES, JobManager, JobState, JobStore
from cairn.service.app import ServiceError, dispatch, submit_job
from cairn.service.policy import RealExecutionPolicy
from cairn.ui.app import MAX_BODY_BYTES
from cairn.ui.demo import prepare_demo_workspace
from cairn.workspace import (
    ARTIFACT_KINDS,
    ArtifactError,
    ArtifactInvalid,
    ArtifactStore,
    ArtifactTooLarge,
)

_STATIC_DIR = Path(__file__).parent / "static"
_STATIC_ROOT = _STATIC_DIR.resolve()
_ASSET_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".map": "application/json; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
}
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
        "form-action 'none'"
    ),
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


class _Server(ThreadingHTTPServer):
    cairn_token: str | None = None
    jobs: JobManager | None = None
    demo_dir: Path | None = None
    artifacts: ArtifactStore | None = None
    real_policy: RealExecutionPolicy | None = None
    admin: AdminService | None = None


class _Handler(BaseHTTPRequestHandler):
    server_version = "cairn-ui"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        # Quiet by default; a flashing workbench should not splatter request
        # lines (which can carry paths) into arbitrary terminals.
        pass

    def handle(self) -> None:
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def _send_security_headers(self) -> None:
        for name, value in _SECURITY_HEADERS.items():
            self.send_header(name, value)

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _host_and_origin_allowed(self) -> bool:
        host = self.headers.get("Host")
        if host is None:
            return False
        host = host.strip().lower()
        if host.startswith("["):
            end = host.find("]")
            if end == -1:
                return False
            hostname = host[1:end]
        else:
            hostname = host.rsplit(":", 1)[0]
        if hostname not in _LOOPBACK_HOSTS:
            return False
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        return origin.rstrip("/").lower() in (f"http://{host}", f"https://{host}")

    def _server_token(self) -> str | None:
        token = getattr(self.server, "cairn_token", None)
        return token if isinstance(token, str) and token else None

    def _token_allowed(self) -> bool:
        token = self._server_token()
        if token is None:
            return True
        supplied = self.headers.get("X-Cairn-Token", "")
        return hmac.compare_digest(supplied, token)

    def _jobs(self) -> JobManager | None:
        jobs = getattr(self.server, "jobs", None)
        return jobs if isinstance(jobs, JobManager) else None

    def _artifacts(self) -> ArtifactStore | None:
        artifacts = getattr(self.server, "artifacts", None)
        return artifacts if isinstance(artifacts, ArtifactStore) else None

    def _serve_demo(self) -> None:
        directory = getattr(self.server, "demo_dir", None)
        if not isinstance(directory, Path):
            self._send_json(503, {"error": "the demo workspace is not configured"})
            return
        try:
            payload = prepare_demo_workspace(directory / f"run-{secrets.token_hex(8)}")
        except (OSError, CairnError) as exc:
            self._send_json(500, {"error": f"the demo workspace could not be created: {exc}"})
            return
        self._send_json(200, payload)

    def _serve_dashboard(self) -> None:
        try:
            body = (_STATIC_DIR / "index.html").read_bytes()
        except OSError:
            self._send_json(500, {"error": "the dashboard asset is missing"})
            return
        token = self._server_token()
        body = body.replace(b"__CAIRN_TOKEN__", token.encode("ascii") if token else b"")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, relative: str) -> None:
        candidate = (_STATIC_DIR / relative).resolve()
        if not candidate.is_relative_to(_STATIC_ROOT) or not candidate.is_file():
            self._send_json(404, {"error": "not found"})
            return
        try:
            body = candidate.read_bytes()
        except OSError:
            self._send_json(404, {"error": "not found"})
            return
        content_type = _ASSET_TYPES.get(candidate.suffix.lower(), "application/octet-stream")
        immutable = relative.startswith("assets/")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Cache-Control",
            "public, max-age=31536000, immutable" if immutable else "no-cache",
        )
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _stream_job_events(self, job_id: str, after: int) -> None:
        jobs = self._jobs()
        if jobs is None:
            self._send_json(503, {"error": "the job manager is not running"})
            return
        job = jobs.get_job(job_id)
        if job is None:
            self._send_json(404, {"error": f"unknown job {job_id}"})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self._send_security_headers()
        self.end_headers()
        self.close_connection = True
        seq = after
        try:
            while True:
                version = jobs.version
                for event in jobs.list_events(job_id, after_seq=seq):
                    data = json.dumps(
                        event.payload,
                        sort_keys=True,
                        separators=(",", ":"),
                        default=str,
                    )
                    frame = f"id: {event.seq}\nevent: {event.kind}\ndata: {data}\n\n"
                    self.wfile.write(frame.encode("utf-8"))
                    self.wfile.flush()
                    seq = event.seq
                current = jobs.get_job(job_id)
                if current is None:
                    break
                if current.state in TERMINAL_STATES:
                    for event in jobs.list_events(job_id, after_seq=seq):
                        data = json.dumps(
                            event.payload,
                            sort_keys=True,
                            separators=(",", ":"),
                            default=str,
                        )
                        frame = f"id: {event.seq}\nevent: {event.kind}\ndata: {data}\n\n"
                        self.wfile.write(frame.encode("utf-8"))
                        self.wfile.flush()
                        seq = event.seq
                    data = json.dumps(
                        current.to_dict(),
                        sort_keys=True,
                        separators=(",", ":"),
                        default=str,
                    )
                    self.wfile.write(f"event: done\ndata: {data}\n\n".encode())
                    self.wfile.flush()
                    break
                if not jobs.wait_for_change(version, timeout=15.0):
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _list_artifacts(self, query: dict[str, list[str]]) -> None:
        artifacts = self._artifacts()
        if artifacts is None:
            self._send_json(503, {"error": "the artifact workspace is not configured"})
            return
        raw_limit = query.get("limit", ["100"])[0]
        try:
            limit = int(raw_limit)
        except ValueError:
            self._send_json(400, {"error": "limit must be an integer"})
            return
        try:
            listed = [artifact.to_dict() for artifact in artifacts.list(limit=limit)]
        except ArtifactError as exc:
            self._send_json(500, {"error": str(exc)})
            return
        self._send_json(200, {"artifacts": listed, "max_bytes": artifacts.max_bytes})

    def _download_artifact(self, artifact_id: str) -> None:
        artifacts = self._artifacts()
        if artifacts is None:
            self._send_json(503, {"error": "the artifact workspace is not configured"})
            return
        try:
            artifact = artifacts.get(artifact_id)
            if artifact is None:
                self._send_json(404, {"error": f"unknown artifact {artifact_id}"})
                return
            blob = artifacts.path(artifact_id)
        except ArtifactError as exc:
            self._send_json(404, {"error": str(exc)})
            return
        try:
            size = blob.stat().st_size
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{artifact.name}"',
            )
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self.end_headers()
            with blob.open("rb") as source:
                while chunk := source.read(1024 * 1024):
                    self.wfile.write(chunk)
        except (OSError, BrokenPipeError, ConnectionResetError):
            return

    def _admin_service(self) -> AdminService | None:
        admin = getattr(self.server, "admin", None)
        return admin if isinstance(admin, AdminService) else None

    def _serve_admin_get(self, action: str) -> None:
        admin = self._admin_service()
        if admin is None:
            self._send_json(503, {"error": "the admin service is not configured"})
            return
        status, payload = admin.handle_get(
            action,
            session_token=self.headers.get("X-Cairn-Admin"),
            host=self.headers.get("Host"),
        )
        self._send_json(status, payload)

    def _serve_api_get(self, target: str) -> None:
        parsed = urlsplit(target)
        path = parsed.path
        query = parse_qs(parsed.query)
        if path.startswith("/api/admin/"):
            self._serve_admin_get(path.removeprefix("/api/admin/").strip("/"))
            return
        if path == "/api/artifacts":
            self._list_artifacts(query)
            return
        if path.startswith("/api/artifacts/"):
            artifact_id = path.removeprefix("/api/artifacts/")
            if not artifact_id or "/" in artifact_id:
                self._send_json(404, {"error": "not found"})
                return
            self._download_artifact(artifact_id)
            return
        jobs = self._jobs()
        if jobs is None:
            self._send_json(503, {"error": "the job manager is not running"})
            return
        if path == "/api/jobs":
            raw_limit = query.get("limit", ["50"])[0]
            try:
                limit = int(raw_limit)
            except ValueError:
                self._send_json(400, {"error": "limit must be an integer"})
                return
            jobs_payload = {"jobs": [job.to_dict() for job in jobs.list_jobs(limit=limit)]}
            self._send_json(200, jobs_payload)
            return
        if not path.startswith("/api/jobs/"):
            self._send_json(404, {"error": "not found"})
            return
        parts = path.removeprefix("/api/jobs/").split("/")
        job_id = parts[0]
        if not job_id:
            self._send_json(404, {"error": "not found"})
            return
        if len(parts) == 1:
            job = jobs.get_job(job_id)
            if job is None:
                self._send_json(404, {"error": f"unknown job {job_id}"})
                return
            job_payload = {
                "job": job.to_dict(),
                "events": [event.to_dict() for event in jobs.list_events(job_id)],
            }
            self._send_json(200, job_payload)
            return
        if len(parts) == 2 and parts[1] == "events":
            raw_after = query.get("after", [self.headers.get("Last-Event-ID", "0")])[0]
            try:
                after = max(0, int(raw_after))
            except ValueError:
                self._send_json(400, {"error": "after must be an integer"})
                return
            self._stream_job_events(job_id, after)
            return
        self._send_json(404, {"error": "not found"})

    def do_GET(self) -> None:
        if not self._host_and_origin_allowed():
            self._send_json(403, {"error": "forbidden host or origin"})
            return
        parsed = urlsplit(self.path)
        if parsed.path in ("/", "/index.html"):
            self._serve_dashboard()
            return
        if parsed.path == "/favicon.svg" or parsed.path.startswith("/assets/"):
            self._serve_static(parsed.path.lstrip("/"))
            return
        if parsed.path.startswith("/api/"):
            if not self._token_allowed():
                self._send_json(403, {"error": "missing or invalid X-Cairn-Token"})
                return
            self._serve_api_get(self.path)
            return
        self._send_json(404, {"error": "not found"})

    def _post_advisor(self, body: dict[str, object]) -> None:
        if body.get("action") != "explain_job":
            status, payload = dispatch(
                "POST",
                "advisor",
                body,
                artifacts=self._artifacts(),
                policy=getattr(self.server, "real_policy", None),
            )
            self._send_json(status, payload)
            return
        jobs = self._jobs()
        if jobs is None:
            self._send_json(503, {"error": "the job manager is not running"})
            return
        job_id = body.get("job_id")
        if not isinstance(job_id, str) or not job_id.strip():
            self._send_json(400, {"error": "explain_job requires a job_id string"})
            return
        job = jobs.get_job(job_id.strip())
        if job is None:
            self._send_json(404, {"error": f"unknown job {job_id}"})
            return
        events = [event.to_dict() for event in jobs.list_events(job.id, limit=500)]
        try:
            payload = AdvisorService().explain_job(job.to_dict(), events)
        except AdvisorError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        self._send_json(200, payload)

    def _post_jobs(self, body: dict[str, object]) -> None:
        jobs = self._jobs()
        if jobs is None:
            self._send_json(503, {"error": "the job manager is not running"})
            return
        try:
            job = submit_job(
                jobs,
                body,
                artifacts=self._artifacts(),
                policy=getattr(self.server, "real_policy", None),
            )
        except ServiceError as exc:
            self._send_json(exc.status, {"error": str(exc)})
            return
        self._send_json(202, {"job": job.to_dict()})

    def _cancel_job(self, job_id: str) -> None:
        jobs = self._jobs()
        if jobs is None:
            self._send_json(503, {"error": "the job manager is not running"})
            return
        current = jobs.get_job(job_id)
        if current is None:
            self._send_json(404, {"error": f"unknown job {job_id}"})
            return
        job = jobs.request_cancel(job_id)
        if job is None:
            self._send_json(
                409,
                {
                    "cancelled": False,
                    "cancel_requested": False,
                    "job": current.to_dict(),
                    "error": "the job is not queued or running; it cannot be cancelled",
                },
            )
            return
        if job.state is JobState.CANCELLED:
            self._send_json(
                200,
                {"cancelled": True, "cancel_requested": False, "job": job.to_dict()},
            )
            return
        self._send_json(
            202,
            {"cancelled": False, "cancel_requested": True, "job": job.to_dict()},
        )

    def _drain_small_body(self) -> None:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            return
        try:
            length = int(length_header)
        except ValueError:
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            return
        with contextlib.suppress(OSError):
            self.rfile.read(length)

    def _reject_unauthorized(self, message: str) -> None:
        self._drain_small_body()
        self.close_connection = True
        self._send_json(403, {"error": message})

    def _receive_artifact(self, parsed: SplitResult) -> None:
        artifacts = self._artifacts()
        if artifacts is None:
            self._drain_small_body()
            self.close_connection = True
            self._send_json(503, {"error": "the artifact workspace is not configured"})
            return
        query = parse_qs(parsed.query)
        kind = (query.get("kind") or [""])[0]
        name = (query.get("name") or [""])[0]
        if not name.strip():
            self._drain_small_body()
            self.close_connection = True
            self._send_json(400, {"error": "artifact name is required"})
            return
        if not kind.strip():
            self._drain_small_body()
            self.close_connection = True
            self._send_json(400, {"error": "artifact kind is required"})
            return
        if kind.strip().lower() not in ARTIFACT_KINDS:
            self._drain_small_body()
            self.close_connection = True
            allowed = ", ".join(sorted(ARTIFACT_KINDS))
            self._send_json(
                400, {"error": f"unsupported artifact kind {kind!r}; allowed kinds: {allowed}"}
            )
            return
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            self.close_connection = True
            self._send_json(411, {"error": "Content-Length is required for an artifact upload"})
            return
        try:
            length = int(length_header)
        except ValueError:
            self.close_connection = True
            self._send_json(400, {"error": "invalid Content-Length"})
            return
        if length < 0:
            self.close_connection = True
            self._send_json(400, {"error": "invalid Content-Length"})
            return
        if length > artifacts.max_bytes:
            self._drain_small_body()
            self.close_connection = True
            self._send_json(
                413,
                {"error": "artifact is too large", "max_bytes": artifacts.max_bytes},
            )
            return
        try:
            self.connection.settimeout(120.0)
            artifact = artifacts.save_stream(kind, name, self.rfile, length=length)
        except ArtifactTooLarge as exc:
            self.close_connection = True
            self._send_json(
                413,
                {"error": str(exc), "max_bytes": artifacts.max_bytes},
            )
            return
        except ArtifactInvalid as exc:
            self.close_connection = True
            self._send_json(400, {"error": str(exc)})
            return
        except ArtifactError as exc:
            self._send_json(500, {"error": str(exc)})
            return
        except OSError as exc:
            self.close_connection = True
            self._send_json(400, {"error": f"artifact upload failed: {exc}"})
            return
        finally:
            with contextlib.suppress(OSError):
                self.connection.settimeout(None)
        self._send_json(201, {"artifact": artifact.to_dict()})

    def _delete_artifact(self, artifact_id: str) -> None:
        artifacts = self._artifacts()
        if artifacts is None:
            self._send_json(503, {"error": "the artifact workspace is not configured"})
            return
        try:
            removed = artifacts.delete(artifact_id)
        except ArtifactError as exc:
            self._send_json(500, {"error": str(exc)})
            return
        if not removed:
            self._send_json(404, {"error": f"unknown artifact {artifact_id}"})
            return
        self._send_json(200, {"deleted": True, "id": artifact_id})

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        if not parsed.path.startswith("/api/"):
            self.close_connection = True
            self._send_json(404, {"error": "not found"})
            return
        name = parsed.path.removeprefix("/api/").strip("/")
        if name == "artifacts":
            if not self._host_and_origin_allowed():
                self._reject_unauthorized("forbidden host or origin")
                return
            if not self._token_allowed():
                self._reject_unauthorized("missing or invalid X-Cairn-Token")
                return
            self._receive_artifact(parsed)
            return
        length_header = self.headers.get("Content-Length")
        try:
            length = int(length_header) if length_header is not None else 0
        except ValueError:
            self.close_connection = True
            self._send_json(400, {"error": "invalid Content-Length"})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self.close_connection = True
            self._send_json(413, {"error": "request body is too large"})
            return
        raw = self.rfile.read(length) if length else b"{}"
        if not self._host_and_origin_allowed():
            self._send_json(403, {"error": "forbidden host or origin"})
            return
        if not self._token_allowed():
            self._send_json(403, {"error": "missing or invalid X-Cairn-Token"})
            return
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "request body is not valid JSON"})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"error": "request body must be a JSON object"})
            return
        if name.startswith("admin/"):
            admin = self._admin_service()
            if admin is None:
                self._send_json(503, {"error": "the admin service is not configured"})
                return
            status, payload = admin.handle_post(
                name.removeprefix("admin/").strip("/"),
                body,
                session_token=self.headers.get("X-Cairn-Admin"),
                host=self.headers.get("Host"),
            )
            self._send_json(status, payload)
            return
        if name == "demo":
            self._serve_demo()
            return
        if name == "advisor":
            self._post_advisor(body)
            return
        if name == "jobs":
            self._post_jobs(body)
            return
        if name.startswith("artifacts/") and name.endswith("/delete"):
            artifact_id = name.removeprefix("artifacts/").removesuffix("/delete").strip("/")
            if not artifact_id or "/" in artifact_id:
                self._send_json(404, {"error": "not found"})
                return
            self._delete_artifact(artifact_id)
            return
        if name.startswith("jobs/") and name.endswith("/cancel"):
            job_id = name.removeprefix("jobs/").removesuffix("/cancel").strip("/")
            if not job_id or "/" in job_id:
                self._send_json(404, {"error": "not found"})
                return
            self._cancel_job(job_id)
            return
        status, payload = dispatch(
            "POST",
            name,
            body,
            artifacts=self._artifacts(),
            policy=getattr(self.server, "real_policy", None),
        )
        self._send_json(status, payload)


def _job_handler(kind: str, request: dict[str, object]) -> tuple[int, dict[str, object]]:
    return dispatch("POST", kind, dict(request))


def _serve_job_handler(
    policy: RealExecutionPolicy,
    artifacts: ArtifactStore | None = None,
) -> Callable[[str, dict[str, object]], tuple[int, dict[str, object]]]:
    def handler(kind: str, request: dict[str, object]) -> tuple[int, dict[str, object]]:
        return dispatch("POST", kind, dict(request), artifacts=artifacts, policy=policy)

    return handler


def _default_state_dir() -> Path:
    configured = os.environ.get("CAIRN_STATE_DIR")
    return Path(configured) if configured else Path.home() / ".cairn"


def serve(
    port: int = 8722,
    *,
    open_browser: bool = True,
    state_dir: Path | None = None,
    enable_real_execution: bool = False,
) -> None:
    """Serve the dashboard and job API on the loopback interface."""
    directory = state_dir if state_dir is not None else _default_state_dir()
    directory.mkdir(parents=True, exist_ok=True)
    policy = RealExecutionPolicy.from_env()
    if enable_real_execution:
        policy = RealExecutionPolicy(enabled=True)
    artifacts = ArtifactStore(directory)
    try:
        store = JobStore(directory / "jobs.sqlite3")
        manager = JobManager(store, _serve_job_handler(policy, artifacts), workers=2)
        try:
            manager.start()
        except Exception:
            manager.close()
            raise
        server = _Server(("127.0.0.1", port), _Handler)
        actual_port = int(server.server_address[1])
        passkey_url = f"http://localhost:{actual_port}/"
        admin = AdminService(directory, origin=passkey_url)
        passcode, passcode_created = admin.auth.ensure_passcode()
        server.cairn_token = secrets.token_urlsafe(32)
        server.jobs = manager
        server.artifacts = artifacts
        server.real_policy = policy
        server.demo_dir = directory / "demo"
        server.admin = admin
        url = f"http://127.0.0.1:{actual_port}/"
        print(f"cairn ui: serving the local workbench at {url} (loopback only)")
        print(f"cairn ui: job store {store.path}")
        print(f"cairn ui: for PC passkeys open {passkey_url} (Admin -> AI Providers)")
        if passcode_created and passcode is not None:
            print()
            print(f"  Admin passcode (shown once): {passcode}")
            print("  Store it now; reset later with: cairn admin passcode --reset")
            print()
        else:
            print("cairn ui: admin passcode is configured (reset: cairn admin passcode --reset)")
        if policy.enabled:
            print(
                "cairn ui: real execution enabled by local operator policy "
                "(KU-032 reviews remain open)"
            )
        else:
            print(
                "cairn ui: simulator-only writes; --enable-real-execution or "
                "CAIRN_ENABLE_REAL_EXECUTION=1 enables the gated real path"
            )
        print("read-only checks and simulator writes; close with Ctrl+C")
        if open_browser:
            # Localhost is the WebAuthn-valid origin for PC passkeys; the server
            # still binds the loopback interface only.
            webbrowser.open(passkey_url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            manager.close()
    finally:
        artifacts.close()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Serve the Cairn local workbench")
    parser.add_argument("--port", type=int, default=8722)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--state-dir", type=Path, help="directory for state")
    parser.add_argument(
        "--enable-real-execution",
        action="store_true",
        help="allow gated real-device execution from this local session (ADR-032; KU-032 open)",
    )
    arguments = parser.parse_args()
    serve(
        arguments.port,
        open_browser=not arguments.no_browser,
        state_dir=arguments.state_dir,
        enable_real_execution=arguments.enable_real_execution,
    )
