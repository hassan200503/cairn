"""Web research with safety limits."""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser

MAX_PAGE_BYTES = 1_000_000
DEFAULT_TIMEOUT_S = 10.0


class ResearchError(Exception):
    """A research request that is blocked or fails."""


@dataclass(frozen=True, slots=True)
class ResearchResult:
    url: str
    final_url: str
    status: int
    title: str
    text: str
    fetched_at: str
    citation: str


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []
        self.title = ""
        self._in_title = False
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "noscript"}:
            self._skip += 1
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "noscript"} and self._skip > 0:
            self._skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._skip > 0:
            return
        text = data.strip()
        if not text:
            return
        if self._in_title:
            self.title += text + " "
        else:
            self.parts.append(text)


def is_safe_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme != "https":
        return False
    if not parsed.hostname:
        return False
    hostname = parsed.hostname
    if hostname in {"localhost"}:
        return False
    try:
        addresses = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False
    for _family, _type, _proto, _canon, sockaddr in addresses:
        ip_text = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            return False
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    # block raw IP hostnames that are private too (covered above)
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        ip = ipaddress.ip_address(hostname)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False
    return True


def fetch_url(
    url: str,
    *,
    transport: Callable[[str, float], bytes] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_bytes: int = MAX_PAGE_BYTES,
) -> ResearchResult:
    if not is_safe_url(url):
        raise ResearchError("URL is not allowed (https public host required)")
    if transport is None:

        def transport_impl(target: str, timeout: float) -> bytes:
            request = urllib.request.Request(target, headers={"User-Agent": "cairn-research/1"})  # noqa: S310
            with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
                # check redirects
                final = response.geturl()
                if final != target and not is_safe_url(final):
                    raise ResearchError("redirect target is not allowed")
                data = response.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise ResearchError("page is above the size limit")
                return bytes(data)

        transport = transport_impl

    try:
        data = transport(url, timeout_s)
    except Exception as exc:
        raise ResearchError(f"fetch failed: {type(exc).__name__}") from exc
    if len(data) > max_bytes:
        raise ResearchError("page is above the size limit")
    try:
        text_html = data.decode("utf-8", errors="replace")
    except Exception as exc:
        raise ResearchError(f"decode failed: {type(exc).__name__}") from exc
    parser = _TextExtractor()
    parser.feed(text_html)
    text = " ".join(parser.parts)
    text = " ".join(text.split())
    if len(text) > 4000:
        text = text[:4000] + " <truncated>"
    fetched_at = datetime.now(UTC).isoformat()
    citation = f"{url} (fetched {fetched_at})"
    return ResearchResult(
        url=url,
        final_url=url,
        status=200,
        title=parser.title.strip(),
        text=text,
        fetched_at=fetched_at,
        citation=citation,
    )
