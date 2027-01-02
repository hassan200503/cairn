"""Automatic software discovery and download for the flash flow.

The software index is untrusted data, like every other external input. Matching
is exact on the normalized device identity, and a candidate is selected only
when its model (and firmware build when known) matches the device. Downloads use
public HTTPS only, follow no unsafe redirects, stream into a bounded temporary
file, and are checked against the published SHA-256/MD5 when the index supplies
one. The result is never trusted for a device write: the existing deterministic
inspect, provenance, safety, approval, and policy gates still decide.

Progress events are structured so the workbench can show live download progress
on the flash screen.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cairn.agent.research import is_safe_url
from cairn.core.errors import CairnError

MAX_INDEX_BYTES: int = 2_000_000
MAX_DOWNLOAD_BYTES: int = 8 * 1024**3
CHUNK_BYTES: int = 256 * 1024
DEFAULT_TIMEOUT_S: float = 30.0

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MD5_RE = re.compile(r"^[0-9a-f]{32}$")
_ROLE_RE = re.compile(r"^[A-Za-z0-9_]{1,16}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")

_SAMSUNG_ROLES: frozenset[str] = frozenset({"BL", "AP", "CP", "CSC", "HOME_CSC"})
_PLATFORMS: frozenset[str] = frozenset({"fastboot", "samsung"})
_KINDS: frozenset[str] = frozenset({"fastboot_package", "samsung_package"})

ProgressCallback = Callable[[dict[str, Any]], None]
EventCallback = Callable[[str, dict[str, Any]], None]


class SoftwareError(CairnError):
    """A software search or download that fails closed."""

    code = "SOFTWARE_ERROR"


@dataclass(frozen=True, slots=True)
class SoftwareFile:
    role: str
    url: str
    filename: str
    sha256: str | None = None
    md5: str | None = None
    size_bytes: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "url": self.url,
            "filename": self.filename,
            "sha256": self.sha256,
            "md5": self.md5,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True)
class SoftwareCandidate:
    id: str
    platform: str
    kind: str
    brand: str
    model: str
    product: str
    region: str
    csc: str
    firmware_build: str
    version: str
    official: bool
    citation: str
    files: tuple[SoftwareFile, ...]

    def filename_summary(self) -> str:
        model = self.model or "UNKNOWN"
        version = self.firmware_build or self.version or self.id
        return f"{model} {version}".strip()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "platform": self.platform,
            "kind": self.kind,
            "brand": self.brand,
            "model": self.model,
            "product": self.product,
            "region": self.region,
            "csc": self.csc,
            "firmware_build": self.firmware_build,
            "version": self.version,
            "official": self.official,
            "citation": self.citation,
            "files": [item.to_dict() for item in self.files],
        }


@dataclass(slots=True)
class DownloadStream:
    final_url: str
    content_length: int | None
    chunks: Iterator[bytes]
    close: Callable[[], None] = field(default_factory=lambda: lambda: None)


StreamOpener = Callable[[str, float], DownloadStream]
IndexTransport = Callable[[str, float], bytes]


def normalize_model(value: object) -> str:
    """Normalize a model token for exact comparison (SM-A065F and A065F match)."""
    if not isinstance(value, str):
        return ""
    upper = re.sub(r"[^A-Za-z0-9]", "", value.upper())
    if upper.startswith("SM") and len(upper) > 2:
        upper = upper[2:]
    return upper


def sanitize_filename(value: str, fallback: str = "software.bin") -> str:
    base = value.replace("\\", "/").rsplit("/", 1)[-1].strip()
    cleaned = _FILENAME_RE.sub("_", base).strip("._-")
    if not cleaned:
        cleaned = fallback
    if len(cleaned) > 120:
        suffix = Path(cleaned).suffix[:16]
        cleaned = cleaned[: max(1, 120 - len(suffix))] + suffix
    return cleaned


def _clean_text(raw: Mapping[str, object], key: str, *, required: bool = False) -> str:
    value = raw.get(key, "")
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value.strip()
    else:
        raise SoftwareError(f"software index field {key!r} must be a string")
    if len(text) > 512:
        raise SoftwareError(f"software index field {key!r} is too long")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise SoftwareError(f"software index field {key!r} contains control characters")
    if required and not text:
        raise SoftwareError(f"software index field {key!r} is required")
    return text


def _parse_file(raw: object, *, candidate_id: str) -> SoftwareFile:
    if not isinstance(raw, Mapping):
        raise SoftwareError(f"software candidate {candidate_id}: file must be an object")
    role = _clean_text(raw, "role", required=True).upper()
    if _ROLE_RE.fullmatch(role) is None:
        raise SoftwareError(f"software candidate {candidate_id}: invalid file role {role!r}")
    url = _clean_text(raw, "url", required=True)
    if not is_safe_url(url):
        raise SoftwareError(
            f"software candidate {candidate_id}: file url must be a public https URL"
        )
    filename = sanitize_filename(
        _clean_text(raw, "filename", required=True) or url.rsplit("/", 1)[-1]
    )
    sha256_raw = _clean_text(raw, "sha256").lower() or None
    if sha256_raw is not None and _SHA256_RE.fullmatch(sha256_raw) is None:
        raise SoftwareError(f"software candidate {candidate_id}: invalid sha256 digest")
    md5_raw = _clean_text(raw, "md5").lower() or None
    if md5_raw is not None and _MD5_RE.fullmatch(md5_raw) is None:
        raise SoftwareError(f"software candidate {candidate_id}: invalid md5 digest")
    size_raw = raw.get("size_bytes")
    size_bytes: int | None
    if size_raw in (None, ""):
        size_bytes = None
    elif isinstance(size_raw, bool) or not isinstance(size_raw, int) or size_raw <= 0:
        raise SoftwareError(f"software candidate {candidate_id}: invalid size_bytes")
    else:
        size_bytes = size_raw
    return SoftwareFile(
        role=role,
        url=url,
        filename=filename,
        sha256=sha256_raw,
        md5=md5_raw,
        size_bytes=size_bytes,
    )


def _parse_candidate(raw: object) -> SoftwareCandidate:
    if not isinstance(raw, Mapping):
        raise SoftwareError("software index entry must be an object")
    candidate_id = _clean_text(raw, "id", required=True)
    if _ID_RE.fullmatch(candidate_id) is None:
        raise SoftwareError(f"software candidate id {candidate_id!r} is not safe")
    platform = _clean_text(raw, "platform", required=True).lower()
    if platform not in _PLATFORMS:
        raise SoftwareError(
            f"software candidate {candidate_id}: platform must be one of "
            f"{', '.join(sorted(_PLATFORMS))}"
        )
    kind = _clean_text(raw, "kind", required=True).lower()
    if kind not in _KINDS:
        raise SoftwareError(
            f"software candidate {candidate_id}: kind must be one of {', '.join(sorted(_KINDS))}"
        )
    files_raw = raw.get("files")
    if not isinstance(files_raw, list) or not files_raw:
        raise SoftwareError(f"software candidate {candidate_id}: files must be a non-empty list")
    files = tuple(_parse_file(item, candidate_id=candidate_id) for item in files_raw)
    roles = [item.role for item in files]
    if len(set(roles)) != len(roles):
        raise SoftwareError(f"software candidate {candidate_id}: duplicate file roles")
    if kind == "fastboot_package" and roles != ["PACKAGE"]:
        raise SoftwareError(
            f"software candidate {candidate_id}: fastboot_package needs one file with role package"
        )
    if kind == "samsung_package":
        if any(role not in _SAMSUNG_ROLES for role in roles):
            raise SoftwareError(
                f"software candidate {candidate_id}: samsung_package accepts only "
                "BL, AP, CP, CSC, or HOME_CSC files"
            )
        if "CSC" in roles and "HOME_CSC" in roles:
            raise SoftwareError(
                f"software candidate {candidate_id}: supply either CSC or HOME_CSC, not both"
            )
    official_raw = raw.get("official", False)
    if not isinstance(official_raw, bool):
        raise SoftwareError(f"software candidate {candidate_id}: official must be a boolean")
    citation = _clean_text(raw, "citation", required=True)
    return SoftwareCandidate(
        id=candidate_id,
        platform=platform,
        kind=kind,
        brand=_clean_text(raw, "brand").lower(),
        model=_clean_text(raw, "model", required=True),
        product=_clean_text(raw, "product").lower(),
        region=_clean_text(raw, "region").upper(),
        csc=_clean_text(raw, "csc").upper(),
        firmware_build=_clean_text(raw, "firmware_build").upper(),
        version=_clean_text(raw, "version"),
        official=official_raw,
        citation=citation,
        files=files,
    )


def parse_software_index(raw: object) -> list[SoftwareCandidate]:
    """Parse a strict schema-1 software index document."""
    if not isinstance(raw, Mapping):
        raise SoftwareError("software index must be a JSON object")
    if raw.get("schema_version") != 1:
        raise SoftwareError("software index schema_version must be 1")
    entries = raw.get("entries")
    if not isinstance(entries, list):
        raise SoftwareError("software index entries must be a list")
    candidates: list[SoftwareCandidate] = []
    seen: set[str] = set()
    for entry in entries:
        candidate = _parse_candidate(entry)
        if candidate.id in seen:
            raise SoftwareError(f"duplicate software candidate id {candidate.id!r}")
        seen.add(candidate.id)
        candidates.append(candidate)
    return candidates


def _read_local_index(path: Path, max_bytes: int) -> bytes:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise SoftwareError(f"cannot read software index {path}: {exc}") from exc
    if size > max_bytes:
        raise SoftwareError(f"software index {path} is above the size limit")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise SoftwareError(f"cannot read software index {path}: {exc}") from exc


def _fetch_https_bytes(url: str, timeout_s: float) -> bytes:
    if not is_safe_url(url):
        raise SoftwareError("software index URL must be a public https host")
    request = urllib.request.Request(url, headers={"User-Agent": "cairn-software/1"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:  # noqa: S310
            final = response.geturl()
            if final != url and not is_safe_url(final):
                raise SoftwareError("software index redirect target is not allowed")
            data = response.read(MAX_INDEX_BYTES + 1)
    except SoftwareError:
        raise
    except Exception as exc:
        raise SoftwareError(f"software index fetch failed: {type(exc).__name__}: {exc}") from exc
    if len(data) > MAX_INDEX_BYTES:
        raise SoftwareError("software index is above the size limit")
    return bytes(data)


def load_software_index(
    sources: Sequence[str],
    *,
    transport: IndexTransport | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> tuple[list[SoftwareCandidate], list[str]]:
    """Load and merge index sources; one broken source does not hide good ones."""
    candidates: list[SoftwareCandidate] = []
    errors: list[str] = []
    seen: set[str] = set()
    if not sources:
        return [], [
            "no software index is configured; set CAIRN_SOFTWARE_INDEX or place "
            "index.json in <state-dir>/software"
        ]
    fetch = transport or _fetch_https_bytes
    for source in sources:
        text = str(source).strip()
        if not text:
            continue
        try:
            if text.startswith("https://"):
                data = fetch(text, timeout_s)
                if len(data) > MAX_INDEX_BYTES:
                    raise SoftwareError("software index is above the size limit")
            elif "://" in text:
                raise SoftwareError("software index source must be an https URL or local path")
            else:
                data = _read_local_index(Path(text), MAX_INDEX_BYTES)
            try:
                raw = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SoftwareError(f"software index is not valid JSON: {exc}") from exc
            parsed = parse_software_index(raw)
        except SoftwareError as exc:
            errors.append(f"{text}: {exc}")
            continue
        for candidate in parsed:
            if candidate.id in seen:
                continue
            seen.add(candidate.id)
            candidates.append(candidate)
    return candidates, errors


def index_sources(
    state_dir: Path | None = None,
    explicit: object = None,
    *,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Resolve software index sources from request, environment, and state dir."""
    if explicit is not None:
        if isinstance(explicit, str):
            items = [item.strip() for item in explicit.split(",") if item.strip()]
        elif isinstance(explicit, list) and all(isinstance(item, str) for item in explicit):
            items = [item.strip() for item in explicit if item.strip()]
        else:
            raise SoftwareError("software sources must be a comma-separated string or a list")
        if items:
            return items
    source = os.environ if env is None else env
    configured = (source.get("CAIRN_SOFTWARE_INDEX") or "").strip()
    if configured:
        return [item.strip() for item in configured.split(",") if item.strip()]
    if state_dir is not None:
        default = Path(state_dir) / "software" / "index.json"
        if default.is_file():
            return [str(default)]
    return []


def search_software(
    candidates: Sequence[SoftwareCandidate],
    query: Mapping[str, Any],
) -> list[SoftwareCandidate]:
    """Rank candidates that match the device identity exactly."""
    platform = str(query.get("platform") or "").strip().lower()
    brand = str(query.get("brand") or "").strip().lower()
    model_raw = query.get("model") or query.get("device_model") or ""
    product = str(query.get("product") or "").strip().lower()
    firmware_build = str(query.get("firmware_build") or "").strip().upper()
    region = str(query.get("region") or "").strip().upper()
    csc = str(query.get("csc") or "").strip().upper()
    model = normalize_model(model_raw)
    if not (model or product or firmware_build):
        raise SoftwareError(
            "device identity is required: supply model, product, or firmware_build to search"
        )
    matched: list[tuple[int, str, SoftwareCandidate]] = []
    for candidate in candidates:
        if platform and candidate.platform != platform:
            continue
        if brand and candidate.brand and candidate.brand != brand:
            continue
        if model:
            if normalize_model(candidate.model) != model:
                continue
        elif product and candidate.product != product:
            continue
        if product and candidate.product and candidate.product != product:
            continue
        if (
            firmware_build
            and candidate.firmware_build
            and candidate.firmware_build.upper() != firmware_build
        ):
            continue
        if csc and candidate.csc and candidate.csc != csc:
            continue
        score = 1
        if firmware_build and candidate.firmware_build.upper() == firmware_build:
            score += 100
        if csc and candidate.csc == csc:
            score += 40
        if region and candidate.region == region:
            score += 25
        if product and candidate.product == product:
            score += 20
        if model and normalize_model(candidate.model) == model:
            score += 15
        if candidate.official:
            score += 10
        if all(file.sha256 or file.md5 for file in candidate.files):
            score += 5
        matched.append((score, candidate.id, candidate))
    matched.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in matched]


def open_https_stream(url: str, timeout_s: float) -> DownloadStream:
    """Open a bounded public-HTTPS download stream with redirect validation."""
    if not is_safe_url(url):
        raise SoftwareError("software download URL must be a public https host")
    request = urllib.request.Request(url, headers={"User-Agent": "cairn-software/1"})  # noqa: S310
    try:
        response = urllib.request.urlopen(request, timeout=timeout_s)  # noqa: S310
    except urllib.error.HTTPError as exc:
        raise SoftwareError(f"software download failed: HTTP {exc.code}") from exc
    except Exception as exc:
        raise SoftwareError(f"software download failed: {type(exc).__name__}: {exc}") from exc
    final = response.geturl()
    if final != url and not is_safe_url(final):
        response.close()
        raise SoftwareError("software download redirect target is not allowed")
    status = getattr(response, "status", 200)
    if status != 200:
        response.close()
        raise SoftwareError(f"software download failed: HTTP {status}")
    raw_length = response.headers.get("Content-Length")
    content_length: int | None = None
    if raw_length is not None:
        try:
            parsed = int(raw_length)
        except ValueError:
            parsed = -1
        if parsed < 0:
            response.close()
            raise SoftwareError("software download has an invalid Content-Length")
        content_length = parsed

    def chunks() -> Iterator[bytes]:
        try:
            while True:
                chunk = response.read(CHUNK_BYTES)
                if not chunk:
                    break
                yield chunk
        finally:
            response.close()

    return DownloadStream(
        final_url=final,
        content_length=content_length,
        chunks=chunks(),
        close=response.close,
    )


def _verify_existing(path: Path, item: SoftwareFile) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    sha = hashlib.sha256()
    md5 = hashlib.md5()  # noqa: S324 - integrity check of untrusted input
    size = 0
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(CHUNK_BYTES), b""):
                sha.update(chunk)
                md5.update(chunk)
                size += len(chunk)
    except OSError:
        return None
    digest = sha.hexdigest()
    if item.sha256 and digest != item.sha256:
        return None
    if item.md5 and md5.hexdigest() != item.md5:
        return None
    return {
        "role": item.role,
        "path": str(path),
        "filename": path.name,
        "sha256": digest,
        "md5": md5.hexdigest() if item.md5 else None,
        "size_bytes": size,
        "url": item.url,
        "reused": True,
    }


def download_candidate(
    candidate: SoftwareCandidate,
    dest_dir: Path,
    *,
    on_progress: ProgressCallback | None = None,
    cancel_check: Callable[[], bool] | None = None,
    opener: StreamOpener | None = None,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Stream every candidate file into ``dest_dir`` with progress and hashing."""
    root = Path(dest_dir)
    try:
        root.mkdir(parents=True, exist_ok=True)
        with_ok = root.resolve()
    except OSError as exc:
        raise SoftwareError(f"cannot create software download directory: {exc}") from exc
    open_stream = opener or open_https_stream
    total_files = len(candidate.files)
    results: list[dict[str, Any]] = []
    cancelled = cancel_check or (lambda: False)
    report = on_progress or (lambda _payload: None)

    for index, item in enumerate(candidate.files):
        if cancelled():
            raise SoftwareError("software download cancelled")
        filename = sanitize_filename(item.filename)
        dest = root / filename
        if dest.resolve().parent != with_ok:
            raise SoftwareError(f"software filename escapes the download directory: {filename!r}")
        report(
            {
                "phase": "started",
                "candidate_id": candidate.id,
                "filename": filename,
                "role": item.role,
                "file_index": index,
                "file_count": total_files,
                "percent": int(index / total_files * 100),
                "message": f"Downloading {filename}",
                "citation": candidate.citation,
            }
        )
        existing = _verify_existing(dest, item)
        if existing is not None:
            existing["role"] = item.role
            results.append(existing)
            report(
                {
                    "phase": "progress",
                    "candidate_id": candidate.id,
                    "filename": filename,
                    "role": item.role,
                    "bytes": existing["size_bytes"],
                    "total": existing["size_bytes"],
                    "percent": int((index + 1) / total_files * 100),
                    "file_index": index + 1,
                    "file_count": total_files,
                    "speed_bps": 0,
                    "message": f"Reusing verified download {filename}",
                    "citation": candidate.citation,
                }
            )
            continue
        if item.size_bytes is not None and item.size_bytes > max_bytes:
            raise SoftwareError(f"software file {filename} is above the size limit")
        try:
            stream = open_stream(item.url, timeout_s)
        except SoftwareError:
            raise
        except Exception as exc:
            raise SoftwareError(
                f"cannot open software download {filename}: {type(exc).__name__}: {exc}"
            ) from exc
        if stream.content_length is not None and stream.content_length > max_bytes:
            stream.close()
            raise SoftwareError(f"software file {filename} is above the size limit")
        temp = root / f".{filename}.{uuid.uuid4().hex}.part"
        sha = hashlib.sha256()
        md5 = hashlib.md5()  # noqa: S324 - integrity check of untrusted input
        size = 0
        started = clock()
        last_report = started
        last_percent = -1
        try:
            with temp.open("wb") as sink:
                for chunk in stream.chunks:
                    if cancelled():
                        raise SoftwareError("software download cancelled")
                    if not chunk:
                        continue
                    size += len(chunk)
                    if size > max_bytes:
                        raise SoftwareError(f"software file {filename} is above the size limit")
                    if item.size_bytes is not None and size > item.size_bytes:
                        raise SoftwareError(
                            f"software download {filename} exceeded its declared size"
                        )
                    sink.write(chunk)
                    sha.update(chunk)
                    md5.update(chunk)
                    now = clock()
                    total = item.size_bytes or stream.content_length
                    file_percent = int(size / total * 100) if total and total > 0 else 0
                    overall = int((index + file_percent / 100) / total_files * 100)
                    if now - last_report >= 0.15 or file_percent != last_percent:
                        elapsed = max(0.001, now - started)
                        last_report = now
                        last_percent = file_percent
                        report(
                            {
                                "phase": "progress",
                                "candidate_id": candidate.id,
                                "filename": filename,
                                "role": item.role,
                                "bytes": size,
                                "total": total,
                                "percent": overall,
                                "file_percent": file_percent,
                                "file_index": index + 1,
                                "file_count": total_files,
                                "speed_bps": int(size / elapsed),
                                "message": f"Downloading {filename} · {file_percent}%",
                                "citation": candidate.citation,
                            }
                        )
                sink.flush()
                os.fsync(sink.fileno())
            if item.size_bytes is not None and size != item.size_bytes:
                raise SoftwareError(
                    f"software download {filename} ended early: "
                    f"received {size} of {item.size_bytes} bytes"
                )
            digest = sha.hexdigest()
            md5_digest = md5.hexdigest()
            if item.sha256 and digest != item.sha256:
                raise SoftwareError(f"software download {filename} failed SHA-256 verification")
            if item.md5 and md5_digest != item.md5:
                raise SoftwareError(f"software download {filename} failed MD5 verification")
            temp.replace(dest)
            results.append(
                {
                    "role": item.role,
                    "path": str(dest),
                    "filename": filename,
                    "sha256": digest,
                    "md5": md5_digest if item.md5 else None,
                    "size_bytes": size,
                    "url": item.url,
                    "reused": False,
                }
            )
            report(
                {
                    "phase": "progress",
                    "candidate_id": candidate.id,
                    "filename": filename,
                    "role": item.role,
                    "bytes": size,
                    "total": size,
                    "percent": int((index + 1) / total_files * 100),
                    "file_percent": 100,
                    "file_index": index + 1,
                    "file_count": total_files,
                    "speed_bps": 0,
                    "message": f"Downloaded {filename}",
                    "citation": candidate.citation,
                }
            )
        except SoftwareError:
            temp.unlink(missing_ok=True)
            raise
        except OSError as exc:
            temp.unlink(missing_ok=True)
            raise SoftwareError(f"cannot store software download {filename}: {exc}") from exc
        finally:
            with_close = getattr(stream, "close", None)
            if callable(with_close):
                with_close()

    integrity = (
        "sha256_matched"
        if all(item.sha256 for item in candidate.files)
        else "md5_matched"
        if all(item.md5 for item in candidate.files)
        else "unverified_no_published_hash"
    )
    return {
        "ok": True,
        "candidate": candidate.to_dict(),
        "files": results,
        "dest_dir": str(root),
        "citation": candidate.citation,
        "download_integrity": integrity,
        "untrusted": True,
        "verification_level": "V0",
    }


def _inputs_from_download(
    candidate: SoftwareCandidate, files: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    by_role = {str(item.get("role") or "").upper(): item for item in files}
    if candidate.kind == "fastboot_package":
        package = by_role.get("PACKAGE")
        if package is None or not isinstance(package.get("path"), str):
            raise SoftwareError("downloaded fastboot package has no package file")
        return {"package": package["path"]}
    inputs: dict[str, Any] = {}
    md5: dict[str, str] = {}
    for role in sorted(_SAMSUNG_ROLES):
        item = by_role.get(role)
        if item is not None and isinstance(item.get("path"), str):
            inputs[role.lower()] = item["path"]
            digest = item.get("md5")
            if isinstance(digest, str) and digest:
                md5[role] = digest
    if not any(key in inputs for key in ("bl", "ap", "cp", "csc", "home_csc")):
        raise SoftwareError("downloaded Samsung package has no usable files")
    if md5:
        inputs["md5"] = md5
    return inputs


def acquire_software(
    query: Mapping[str, Any],
    *,
    state_dir: Path,
    sources: Sequence[str] | None = None,
    on_event: EventCallback | None = None,
    on_progress: ProgressCallback | None = None,
    cancel_check: Callable[[], bool] | None = None,
    opener: StreamOpener | None = None,
    index_transport: IndexTransport | None = None,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    clock: Callable[[], float] = time.monotonic,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Search the configured indexes for the best match and download it."""
    emit = on_event or (lambda _kind, _payload: None)
    progress = on_progress or (lambda _payload: None)
    resolved_sources = (
        list(sources) if sources is not None else index_sources(Path(state_dir), env=env)
    )
    try:
        emit(
            "software_search",
            {
                "state": "running",
                "message": "Searching software indexes for the best match",
                "query": {
                    key: str(query[key])
                    for key in (
                        "platform",
                        "brand",
                        "model",
                        "device_model",
                        "product",
                        "firmware_build",
                        "region",
                        "csc",
                    )
                    if query.get(key) not in (None, "")
                },
                "verification_level": "V0",
            },
        )
        candidates, errors = load_software_index(
            resolved_sources, transport=index_transport, timeout_s=timeout_s
        )
        matches = search_software(candidates, query)
        if not matches:
            detail = "; ".join(errors) if errors else "no candidate matched the device identity"
            raise SoftwareError(f"no matching software was found: {detail}")
        candidate = matches[0]
        emit(
            "software_search",
            {
                "state": "succeeded",
                "message": f"Selected {candidate.filename_summary()}",
                "candidate": candidate.to_dict(),
                "match_count": len(matches),
                "citation": candidate.citation,
                "verification_level": "V0",
            },
        )
        dest_dir = Path(state_dir) / "software" / "downloads" / candidate.id

        def relay(payload: dict[str, Any]) -> None:
            emit(
                "software_download",
                {
                    **payload,
                    "state": "succeeded" if payload.get("percent") == 100 else "running",
                    "verification_level": "V0",
                },
            )
            progress(payload)

        downloaded = download_candidate(
            candidate,
            dest_dir,
            on_progress=relay,
            cancel_check=cancel_check,
            opener=opener,
            max_bytes=max_bytes,
            timeout_s=timeout_s,
            clock=clock,
        )
        inputs = _inputs_from_download(candidate, downloaded["files"])
        emit(
            "software_ready",
            {
                "state": "succeeded",
                "message": f"Software ready: {candidate.files[0].filename}",
                "candidate": candidate.to_dict(),
                "files": downloaded["files"],
                "inputs": inputs,
                "citation": candidate.citation,
                "download_integrity": downloaded["download_integrity"],
                "untrusted": True,
                "verification_level": "V0",
            },
        )
        return downloaded | {"inputs": inputs}
    except SoftwareError as exc:
        emit(
            "software_error",
            {
                "state": "blocked",
                "message": str(exc),
                "error": str(exc),
                "verification_level": "V0",
            },
        )
        raise
