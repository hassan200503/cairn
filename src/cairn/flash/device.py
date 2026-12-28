"""Samsung Download-Mode discovery and cached read-only detection.

``heimdall detect`` is read-only and proves enumeration, not bulk access: on
Windows the Samsung ``dg_ssudbus`` driver still lets detect succeed while
``print-pit`` fails (HF-0005). The real phase reports that access failure and
its remediation; detection never claims more than enumeration.
"""

from __future__ import annotations

import os
import shutil
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cairn.flash.profile import FlashProfile
from cairn.samsung.heimdall import HeimdallTool
from cairn.tools.runner import ToolRunner

DETECT_CACHE_TTL_S: Final = 0.75
_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, SamsungDownloadProbe]] = {}


@dataclass(frozen=True, slots=True)
class SamsungDownloadProbe:
    available: bool
    detected: bool
    version: str | None
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {
            "available": self.available,
            "detected": self.detected,
            "version": self.version,
            "detail": self.detail,
        }


def clear_detection_cache() -> None:
    with _LOCK:
        _CACHE.clear()


def discover_heimdall(
    explicit: Path | str | None = None,
    *,
    env: Mapping[str, str] | None = None,
    profile: FlashProfile | None = None,
) -> Path | None:
    """Resolve the pinned Heimdall binary from request, environment, profile, PATH."""
    source: Mapping[str, str] = os.environ if env is None else env
    candidates: list[str] = []
    if explicit not in (None, ""):
        candidates.append(str(explicit))
    configured = (source.get("CAIRN_HEIMDALL") or "").strip()
    if configured:
        candidates.append(configured)
    if profile is not None and profile.heimdall:
        candidates.append(profile.heimdall)
    found = shutil.which("heimdall")
    if found:
        candidates.append(found)
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file():
            return path
    return None


def probe_download_mode(
    binary: Path,
    *,
    ttl_s: float = DETECT_CACHE_TTL_S,
    runner: ToolRunner | None = None,
    clock: Callable[[], float] | None = None,
) -> SamsungDownloadProbe:
    """Run the pinned ``heimdall version`` + ``detect`` pair, cached briefly."""
    key = str(Path(binary).resolve())
    now = (clock or time.monotonic)()
    if runner is None:
        with _LOCK:
            cached = _CACHE.get(key)
            if cached is not None and now - cached[0] <= ttl_s:
                return cached[1]
    probe = _probe_uncached(Path(binary), runner=runner)
    if runner is None:
        with _LOCK:
            _CACHE[key] = (now, probe)
    return probe


def _probe_uncached(binary: Path, *, runner: ToolRunner | None) -> SamsungDownloadProbe:
    tool = HeimdallTool(binary, runner=runner)
    try:
        version = tool.require_pinned_version()
    except Exception as exc:
        return SamsungDownloadProbe(
            available=False,
            detected=False,
            version=None,
            detail=f"heimdall version check failed: {exc}",
        )
    try:
        detected = tool.detect()
    except Exception as exc:
        return SamsungDownloadProbe(
            available=True,
            detected=False,
            version=version,
            detail=f"heimdall detect failed: {exc}",
        )
    return SamsungDownloadProbe(
        available=True,
        detected=detected,
        version=version,
        detail=(
            f"Samsung Download Mode detected (Heimdall {version})"
            if detected
            else "no Samsung Download Mode device detected"
        ),
    )
