"""Content-addressed artifact workspace for the local workbench (ADR-038).

The dashboard cannot make the browser read arbitrary host paths, so uploads land
in a bounded, content-addressed store under the Cairn state directory. Artifact
bytes are addressed by their SHA-256, metadata lives in SQLite, and every
lookup validates an opaque ID before touching the filesystem. The store holds
untrusted operator inputs only: Cairn still parses, verifies, and safety-gates
every artifact through the same audited core as path-based CLI input.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Protocol, cast

from cairn.core.errors import CairnError

_ARTIFACT_SCHEMA_VERSION: Final = 1
_CHUNK_BYTES: Final = 1024 * 1024
DEFAULT_MAX_ARTIFACT_BYTES: Final = 4 * 1024**3
_MAX_NAME_CHARS: Final = 120
_ID_PATTERN = re.compile(r"^art_[0-9a-f]{32}$")
_SHA_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_NAME_DISALLOWED = re.compile(r"[^A-Za-z0-9._-]+")

ARTIFACT_KINDS: frozenset[str] = frozenset(
    {
        "package",
        "index",
        "transcript",
        "catalog",
        "catalog_key",
        "catalog_signature",
        "vbmeta",
        "recovery_asset",
        "approval_token",
        "approval_key",
        "samsung_bl",
        "samsung_ap",
        "samsung_cp",
        "samsung_csc",
        "samsung_home_csc",
        "samsung_pit",
        "samsung_plan",
        "samsung_approval_token",
        "session",
    }
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifacts_created ON artifacts(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_artifacts_sha ON artifacts(sha256);
"""


class ArtifactError(CairnError):
    code = "ARTIFACT_ERROR"


class ArtifactNotFound(ArtifactError):
    code = "ARTIFACT_NOT_FOUND"


class ArtifactInvalid(ArtifactError):
    code = "ARTIFACT_INVALID"


class ArtifactTooLarge(ArtifactError):
    code = "ARTIFACT_TOO_LARGE"


class ReadableStream(Protocol):
    def read(self, size: int, /) -> bytes: ...


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def sanitize_artifact_name(name: str) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    cleaned = _NAME_DISALLOWED.sub("_", base).strip("._-")
    if not cleaned:
        cleaned = "artifact.bin"
    if len(cleaned) > _MAX_NAME_CHARS:
        suffix = Path(cleaned).suffix[:16]
        keep = max(1, _MAX_NAME_CHARS - len(suffix))
        cleaned = cleaned[:keep].rstrip("._-") + suffix
    return cleaned


def normalize_kind(kind: str) -> str:
    normalized = kind.strip().lower()
    if normalized not in ARTIFACT_KINDS:
        allowed = ", ".join(sorted(ARTIFACT_KINDS))
        raise ArtifactInvalid(f"unsupported artifact kind {kind!r}; allowed kinds: {allowed}")
    return normalized


@dataclass(frozen=True, slots=True)
class Artifact:
    id: str
    name: str
    kind: str
    size: int
    sha256: str
    created_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "size": self.size,
            "sha256": self.sha256,
            "created_at": self.created_at,
            "url": f"/api/artifacts/{self.id}",
        }


class ArtifactStore:
    """SQLite metadata plus content-addressed blobs under one workspace dir."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    ) -> None:
        if max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        self._state_dir = Path(state_dir)
        self._state_dir.mkdir(parents=True, exist_ok=True)
        self._root = self._state_dir / "artifacts"
        self._blobs = self._root / "blobs"
        self._tmp = self._root / "tmp"
        self._blobs.mkdir(parents=True, exist_ok=True)
        self._tmp.mkdir(parents=True, exist_ok=True)
        self._db_path = self._state_dir / "artifacts.sqlite3"
        self._max_bytes = int(max_bytes)
        self._lock = threading.RLock()
        try:
            self._conn = sqlite3.connect(
                str(self._db_path),
                check_same_thread=False,
                isolation_level=None,
                timeout=5.0,
            )
        except sqlite3.Error as exc:
            raise ArtifactError(f"cannot open artifact database: {exc}") from exc
        self._conn.row_factory = sqlite3.Row
        try:
            self._initialize()
        except Exception:
            self._conn.close()
            raise

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def state_dir(self) -> Path:
        return self._state_dir

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _initialize(self) -> None:
        with self._lock:
            try:
                self._conn.execute("PRAGMA busy_timeout = 5000")
                self._conn.execute("PRAGMA journal_mode = WAL")
                row = self._conn.execute("PRAGMA user_version").fetchone()
                version = int(row[0]) if row is not None else 0
                if version == 0:
                    self._conn.executescript(_SCHEMA)
                    self._conn.execute(f"PRAGMA user_version = {_ARTIFACT_SCHEMA_VERSION}")
                elif version != _ARTIFACT_SCHEMA_VERSION:
                    raise ArtifactError(
                        f"unsupported artifact database schema version {version}; "
                        f"expected {_ARTIFACT_SCHEMA_VERSION}"
                    )
            except sqlite3.Error as exc:
                raise ArtifactError(f"cannot initialize artifact database: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error as exc:
                raise ArtifactError(f"cannot close artifact database: {exc}") from exc

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise ArtifactError(f"cannot begin artifact transaction: {exc}") from exc
            try:
                yield self._conn
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise ArtifactError(f"artifact database error: {exc}") from exc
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
                    raise ArtifactError(f"cannot commit artifact transaction: {exc}") from exc

    @staticmethod
    def _row_to_artifact(row: sqlite3.Row) -> Artifact:
        return Artifact(
            id=str(row["id"]),
            name=str(row["name"]),
            kind=str(row["kind"]),
            size=int(row["size"]),
            sha256=str(row["sha256"]),
            created_at=str(row["created_at"]),
        )

    def _blob_path_for(self, sha256: str) -> Path:
        if not _SHA_PATTERN.fullmatch(sha256):
            raise ArtifactInvalid("artifact metadata has an invalid sha256")
        return self._blobs / sha256[:2] / sha256

    def add_bytes(self, kind: str, name: str, data: bytes) -> Artifact:
        """Store small in-memory bytes (tests and server-side generation)."""
        if len(data) > self._max_bytes:
            raise ArtifactTooLarge(
                f"artifact is {len(data)} bytes; the limit is {self._max_bytes} bytes"
            )
        return self.save_stream(kind, name, io.BytesIO(data), length=len(data))

    def save_stream(
        self,
        kind: str,
        name: str,
        stream: ReadableStream,
        *,
        length: int | None = None,
    ) -> Artifact:
        """Stream bytes to a temp file, enforcing the size bound and hashing."""
        normalized_kind = normalize_kind(kind)
        safe_name = sanitize_artifact_name(name)
        if length is not None:
            if length < 0:
                raise ArtifactInvalid("artifact length must not be negative")
            if length > self._max_bytes:
                raise ArtifactTooLarge(
                    f"artifact is {length} bytes; the limit is {self._max_bytes} bytes"
                )
        temp_path = self._tmp / f"upload-{uuid.uuid4().hex}.part"
        hasher = hashlib.sha256()
        size = 0
        try:
            with temp_path.open("wb") as sink:
                while True:
                    wanted = (
                        _CHUNK_BYTES if length is None else min(_CHUNK_BYTES, max(1, length - size))
                    )
                    if length is not None and size >= length:
                        break
                    chunk = stream.read(wanted)
                    if not chunk:
                        break
                    if size + len(chunk) > self._max_bytes:
                        raise ArtifactTooLarge(
                            f"artifact exceeds the limit of {self._max_bytes} bytes"
                        )
                    if length is not None and size + len(chunk) > length:
                        raise ArtifactInvalid("artifact stream exceeded its declared length")
                    sink.write(chunk)
                    hasher.update(chunk)
                    size += len(chunk)
            if length is not None and size != length:
                raise ArtifactInvalid(
                    f"artifact upload ended early: received {size} of {length} bytes"
                )
            return self._commit_blob(
                temp_path, normalized_kind, safe_name, size, hasher.hexdigest()
            )
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise

    def _commit_blob(
        self,
        temp_path: Path,
        kind: str,
        name: str,
        size: int,
        sha256: str,
    ) -> Artifact:
        blob_path = self._blob_path_for(sha256)
        blob_path.parent.mkdir(parents=True, exist_ok=True)
        if not blob_path.exists():
            os.replace(temp_path, blob_path)
        else:
            temp_path.unlink(missing_ok=True)
        artifact = Artifact(
            id=f"art_{uuid.uuid4().hex}",
            name=name,
            kind=kind,
            size=size,
            sha256=sha256,
            created_at=_now(),
        )
        try:
            with self._transaction() as conn:
                conn.execute(
                    "INSERT INTO artifacts (id, name, kind, size, sha256, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        artifact.id,
                        artifact.name,
                        artifact.kind,
                        artifact.size,
                        artifact.sha256,
                        artifact.created_at,
                    ),
                )
        except ArtifactError:
            blob_path.unlink(missing_ok=True)
            raise
        return artifact

    def get(self, artifact_id: str) -> Artifact | None:
        if not _ID_PATTERN.fullmatch(artifact_id):
            return None
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT * FROM artifacts WHERE id = ?", (artifact_id,)
                ).fetchone()
            except sqlite3.Error as exc:
                raise ArtifactError(f"cannot read artifact: {exc}") from exc
        return None if row is None else self._row_to_artifact(row)

    def list(self, *, limit: int = 100) -> list[Artifact]:
        bounded = max(1, min(int(limit), 500))
        with self._lock:
            try:
                rows = self._conn.execute(
                    "SELECT * FROM artifacts ORDER BY created_at DESC, id DESC LIMIT ?",
                    (bounded,),
                ).fetchall()
            except sqlite3.Error as exc:
                raise ArtifactError(f"cannot list artifacts: {exc}") from exc
        return [self._row_to_artifact(row) for row in rows]

    def path(self, artifact_id: str) -> Path:
        artifact = self.get(artifact_id)
        if artifact is None:
            raise ArtifactNotFound(f"unknown artifact {artifact_id!r}")
        blob = self._blob_path_for(artifact.sha256)
        if not blob.is_file():
            raise ArtifactNotFound(f"artifact {artifact_id!r} has no stored blob; upload it again")
        return blob

    def open_bytes(self, artifact_id: str) -> bytes:
        return self.path(artifact_id).read_bytes()

    def delete(self, artifact_id: str) -> bool:
        if not _ID_PATTERN.fullmatch(artifact_id):
            return False
        blob_to_remove: Path | None = None
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT sha256 FROM artifacts WHERE id = ?", (artifact_id,)
            ).fetchone()
            if row is None:
                return False
            sha256 = str(row["sha256"])
            conn.execute("DELETE FROM artifacts WHERE id = ?", (artifact_id,))
            remaining = conn.execute(
                "SELECT COUNT(*) FROM artifacts WHERE sha256 = ?", (sha256,)
            ).fetchone()
            if remaining is not None and int(remaining[0]) == 0:
                blob_to_remove = self._blob_path_for(sha256)
        if blob_to_remove is not None:
            blob_to_remove.unlink(missing_ok=True)
        return True

    def stats(self) -> dict[str, object]:
        with self._lock:
            try:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS count, COALESCE(SUM(size), 0) AS total FROM artifacts"
                ).fetchone()
            except sqlite3.Error as exc:
                raise ArtifactError(f"cannot read artifact stats: {exc}") from exc
        return {
            "count": 0 if row is None else int(cast(sqlite3.Row, row)["count"]),
            "total_bytes": 0 if row is None else int(cast(sqlite3.Row, row)["total"]),
            "max_bytes": self._max_bytes,
        }
