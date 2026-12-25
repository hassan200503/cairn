"""Source-cited plain-language knowledge base (ADR-043).

Read-only explanations for every safety rule (SR-001..SR-023), hardware
finding (HF-0001..HF-0005), and verification level (V0..V3). The module is
static data plus lookup helpers: it evaluates nothing, changes no verdict, and
never touches a device or the write path.
"""

from __future__ import annotations

from cairn.core.errors import CairnError
from cairn.knowledge.entries import (
    ENTRIES,
    FINDINGS,
    LEVELS,
    RULES,
    ExplainEntry,
)

__all__ = [
    "ENTRIES",
    "FINDINGS",
    "LEVELS",
    "RULES",
    "ExplainEntry",
    "KnowledgeError",
    "explain_entry",
    "list_entries",
    "search_entries",
]

_MAX_QUERY_CHARS = 120
_KINDS = frozenset({"rule", "finding", "level"})


class KnowledgeError(CairnError):
    code = "KNOWLEDGE_ERROR"


def explain_entry(entry_id: str) -> ExplainEntry:
    """Return one entry by ID (case-insensitive); raise on an unknown ID."""
    key = entry_id.strip().upper()
    entry = ENTRIES_BY_ID.get(key)
    if entry is None:
        raise KnowledgeError(
            f"unknown entry {entry_id!r}; use a rule (SR-001..SR-023), a finding "
            "(HF-0001..HF-0006), or a verification level (V0..V3)"
        )
    return entry


def list_entries(kind: str | None = None) -> tuple[ExplainEntry, ...]:
    """Return all entries, optionally filtered to one kind."""
    if kind is None:
        return ENTRIES
    normalized = kind.strip().lower()
    if normalized not in _KINDS:
        raise KnowledgeError(f"unknown kind {kind!r}; use rule, finding, or level")
    return tuple(entry for entry in ENTRIES if entry.kind == normalized)


def search_entries(query: str, kind: str | None = None) -> tuple[ExplainEntry, ...]:
    """Case-insensitive substring search over ID, title, text, and sources."""
    text = " ".join(query.split())
    if not text:
        raise KnowledgeError("search query must not be empty")
    if len(text) > _MAX_QUERY_CHARS:
        raise KnowledgeError(f"search query is too long ({len(text)} > {_MAX_QUERY_CHARS})")
    needle = text.lower()
    matches: list[ExplainEntry] = []
    for entry in list_entries(kind):
        haystack = " ".join(
            (
                entry.id,
                entry.title,
                entry.plain,
                entry.blocks,
                entry.next_action,
                entry.override,
                " ".join(entry.sources),
            )
        ).lower()
        if needle in haystack:
            matches.append(entry)
    return tuple(matches)


ENTRIES_BY_ID: dict[str, ExplainEntry] = {entry.id: entry for entry in ENTRIES}
