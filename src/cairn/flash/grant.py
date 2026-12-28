"""Single-use grants that connect a passed simulation to the real phase.

A grant is issued only after the deterministic simulation evidence succeeds. It
binds the exact operator inputs and expires quickly; the real phase consumes it
exactly once. It is a consistency boundary, not an authorization: the local
policy, typed confirmation phrase, typed wipe consent, safety verdict, and
approval token are still checked by the deterministic gates at execution time.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from cairn.core.errors import CairnError

GRANT_SCHEMA_VERSION: Final = 1
DEFAULT_TTL_S: Final = 900
MAX_RECORDS: Final = 200
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


class SimulationGrantError(CairnError):
    code = "SIMULATION_GRANT_ERROR"


@dataclass(frozen=True, slots=True)
class SimulationGrant:
    simulation_id: str
    fingerprint: str
    created_at: str
    expires_at: str
    metadata: dict[str, Any]
    used_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": GRANT_SCHEMA_VERSION,
            "simulation_id": self.simulation_id,
            "fingerprint": self.fingerprint,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "used_at": self.used_at,
            "metadata": dict(self.metadata),
        }


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
    descriptor, temp_name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink(missing_ok=True)


def _parse_time(value: object) -> datetime:
    if not isinstance(value, str) or not value:
        raise SimulationGrantError("simulation grant has no timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise SimulationGrantError("simulation grant timestamp is invalid") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


class SimulationGrantStore:
    """Atomic, single-use simulation grants under ``<state>/flash/simulations``."""

    def __init__(
        self,
        state_dir: Path,
        *,
        ttl_s: int = DEFAULT_TTL_S,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.directory = self.state_dir / "flash" / "simulations"
        self.ttl_s = max(1, int(ttl_s))
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()

    def _now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        return now

    def issue(self, fingerprint: str, metadata: Mapping[str, Any] | None = None) -> SimulationGrant:
        if not isinstance(fingerprint, str) or len(fingerprint) != 64:
            raise SimulationGrantError("simulation fingerprint must be a 64-character sha256")
        now = self._now()
        grant = SimulationGrant(
            simulation_id=secrets.token_urlsafe(24),
            fingerprint=fingerprint,
            created_at=now.isoformat(),
            expires_at=(now + timedelta(seconds=self.ttl_s)).isoformat(),
            metadata=dict(metadata or {}),
        )
        with self._lock:
            self._prune(now)
            _atomic_write(
                self.directory / f"{grant.simulation_id}.json",
                json.dumps(grant.to_dict(), indent=2, sort_keys=True) + "\n",
            )
        return grant

    def consume(self, simulation_id: str, fingerprint: str) -> SimulationGrant:
        """Mark a grant used and return it. Any mismatch refuses."""
        if not isinstance(simulation_id, str) or _ID_RE.fullmatch(simulation_id) is None:
            raise SimulationGrantError("simulation_id has an invalid shape")
        path = self.directory / f"{simulation_id}.json"
        with self._lock:
            if not path.is_file():
                raise SimulationGrantError(
                    "no simulation grant with that id; run the simulation phase first"
                )
            try:
                raw: object = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise SimulationGrantError(f"simulation grant is unreadable: {exc}") from exc
            if not isinstance(raw, Mapping) or raw.get("schema_version") != GRANT_SCHEMA_VERSION:
                raise SimulationGrantError("simulation grant has an unsupported format")
            grant = SimulationGrant(
                simulation_id=str(raw.get("simulation_id") or ""),
                fingerprint=str(raw.get("fingerprint") or ""),
                created_at=str(raw.get("created_at") or ""),
                expires_at=str(raw.get("expires_at") or ""),
                metadata=dict(raw.get("metadata") or {}),
                used_at=raw.get("used_at") if isinstance(raw.get("used_at"), str) else None,
            )
            if grant.simulation_id != simulation_id:
                raise SimulationGrantError("simulation grant id mismatch")
            if grant.used_at is not None:
                raise SimulationGrantError(
                    "this simulation grant was already used; run the simulation phase again"
                )
            now = self._now()
            if now > _parse_time(grant.expires_at):
                raise SimulationGrantError(
                    "this simulation grant expired; run the simulation phase again"
                )
            if not hmac.compare_digest(grant.fingerprint, fingerprint):
                raise SimulationGrantError(
                    "this simulation grant was issued for different inputs; run the "
                    "simulation phase again"
                )
            used = SimulationGrant(
                simulation_id=grant.simulation_id,
                fingerprint=grant.fingerprint,
                created_at=grant.created_at,
                expires_at=grant.expires_at,
                metadata=grant.metadata,
                used_at=now.isoformat(),
            )
            _atomic_write(
                path,
                json.dumps(used.to_dict(), indent=2, sort_keys=True) + "\n",
            )
            return used

    def _prune(self, now: datetime) -> None:
        if not self.directory.is_dir():
            return
        try:
            paths = sorted(self.directory.glob("*.json"), key=lambda p: p.stat().st_mtime)
        except OSError:
            return
        for path in paths[: max(0, len(paths) - MAX_RECORDS)]:
            with contextlib.suppress(OSError):
                path.unlink()
        for path in paths:
            if path.exists():
                try:
                    if now.timestamp() - path.stat().st_mtime > 24 * 3600:
                        path.unlink()
                except OSError:
                    continue
