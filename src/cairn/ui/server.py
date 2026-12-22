"""The UI's HTTP server: localhost-only, stdlib-only.

The server binds the loopback interface exclusively — the workbench is a local
single-user tool, not a network service — and refuses request bodies above
1 MiB. It serves the embedded dashboard, the JSON API, and the durable job
event stream (SSE). A per-process token injected into the dashboard and a
loopback Host/Origin check protect the API from cross-site requests; every
operation is read-only or simulator-gated by construction (ADR-031).
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cairn.core.errors import CairnError
from cairn.jobs import TERMINAL_STATES, JobManager, JobStore
from cairn.service.app import ServiceError, dispatch, submit_job
from cairn.ui.app import MAX_BODY_BYTES
from cairn.ui.demo import prepare_demo_workspace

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

    def _serve_api_get(self, target: str) -> None:
        jobs = self._jobs()
        if jobs is None:
            self._send_json(503, {"error": "the job manager is not running"})
            return
        parsed = urlsplit(target)
        path = parsed.path
        query = parse_qs(parsed.query)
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

    def _post_jobs(self, body: dict[str, object]) -> None:
        jobs = self._jobs()
        if jobs is None:
            self._send_json(503, {"error": "the job manager is not running"})
            return
        try:
            job = submit_job(jobs, body)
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
        cancelled = jobs.cancel(job_id)
        if cancelled is None:
            self._send_json(
                409,
                {
                    "cancelled": False,
                    "job": current.to_dict(),
                    "error": "only a queued job can be cancelled",
                },
            )
            return
        self._send_json(200, {"cancelled": True, "job": cancelled.to_dict()})

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        if not parsed.path.startswith("/api/"):
            self.close_connection = True
            self._send_json(404, {"error": "not found"})
            return
        name = parsed.path.removeprefix("/api/").strip("/")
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
        if name == "demo":
            self._serve_demo()
            return
        if name == "jobs":
            self._post_jobs(body)
            return
        if name.startswith("jobs/") and name.endswith("/cancel"):
            job_id = name.removeprefix("jobs/").removesuffix("/cancel").strip("/")
            if not job_id or "/" in job_id:
                self._send_json(404, {"error": "not found"})
                return
            self._cancel_job(job_id)
            return
        status, payload = dispatch("POST", name, body)
        self._send_json(status, payload)


def _job_handler(kind: str, request: dict[str, object]) -> tuple[int, dict[str, object]]:
    return dispatch("POST", kind, dict(request))


def _default_state_dir() -> Path:
    configured = os.environ.get("CAIRN_STATE_DIR")
    return Path(configured) if configured else Path.home() / ".cairn"


def serve(
    port: int = 8722,
    *,
    open_browser: bool = True,
    state_dir: Path | None = None,
) -> None:
    """Serve the dashboard and job API on the loopback interface."""
    directory = state_dir if state_dir is not None else _default_state_dir()
    directory.mkdir(parents=True, exist_ok=True)
    store = JobStore(directory / "jobs.sqlite3")
    manager = JobManager(store, _job_handler, workers=2)
    try:
        manager.start()
    except Exception:
        manager.close()
        raise
    server = _Server(("127.0.0.1", port), _Handler)
    server.cairn_token = secrets.token_urlsafe(32)
    server.jobs = manager
    server.demo_dir = directory / "demo"
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"cairn ui: serving the local workbench at {url} (loopback only)")
    print(f"cairn ui: job store {store.path}")
    print("read-only checks and simulator-gated writes; close with Ctrl+C")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        manager.close()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Serve the Cairn local workbench")
    parser.add_argument("--port", type=int, default=8722)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--state-dir", type=Path, help="directory for the job store")
    arguments = parser.parse_args()
    serve(
        arguments.port,
        open_browser=not arguments.no_browser,
        state_dir=arguments.state_dir,
    )
