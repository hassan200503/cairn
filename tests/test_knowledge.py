"""Tests for the source-cited knowledge base (ADR-043)."""

from __future__ import annotations

import json
import re

import pytest

from cairn.cli import EXIT_OK, EXIT_UNKNOWN, main
from cairn.knowledge import (
    ENTRIES,
    KnowledgeError,
    explain_entry,
    list_entries,
    search_entries,
)
from cairn.service.app import dispatch

_BARE_VERIFIED = re.compile(r"\bverified\b", re.IGNORECASE)


def test_every_rule_finding_and_level_has_a_cited_entry() -> None:
    ids = {entry.id for entry in ENTRIES}
    assert {f"SR-{number:03d}" for number in range(1, 24)} <= ids
    assert {f"HF-{number:04d}" for number in range(1, 6)} <= ids
    assert {"V0", "V1", "V2", "V3"} <= ids
    for entry in ENTRIES:
        assert entry.title
        assert entry.plain
        assert entry.blocks
        assert entry.next_action
        assert entry.override
        assert entry.sources
        assert all(source.strip() for source in entry.sources)
        text = json.dumps(entry.to_dict())
        assert _BARE_VERIFIED.search(text) is None, (
            f"{entry.id} uses the word 'verified' without a level"
        )


def test_explain_entry_is_case_insensitive_and_fails_closed() -> None:
    assert explain_entry("sr-004").title == "Rollback Oracle"
    assert explain_entry("hf-0003").kind == "finding"
    assert explain_entry("v1").kind == "level"
    with pytest.raises(KnowledgeError) as excinfo:
        explain_entry("SR-999")
    assert excinfo.value.code == "KNOWLEDGE_ERROR"


def test_search_and_list_filters() -> None:
    assert "SR-004" in {entry.id for entry in search_entries("rollback")}
    assert "HF-0005" in {entry.id for entry in search_entries("WinUSB")}
    assert {entry.kind for entry in list_entries("finding")} == {"finding"}
    assert len(list_entries("level")) == 4
    with pytest.raises(KnowledgeError):
        search_entries("   ")
    with pytest.raises(KnowledgeError):
        search_entries("x" * 121)
    with pytest.raises(KnowledgeError):
        list_entries("unknown")


def test_cli_explain_commands(capsys) -> None:
    assert main(["explain", "SR-004", "--json"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["id"] == "SR-004"
    assert payload["sources"][0].endswith("#sr-004")

    assert main(["explain", "HF-0003"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "HF-0003 (finding)" in out
    assert "recovery factory reset" in out

    assert main(["explain"]) == EXIT_OK
    listing = capsys.readouterr().out
    assert "SR-001" in listing
    assert "V3" in listing

    assert main(["explain", "--kind", "level"]) == EXIT_OK
    assert "V0" in capsys.readouterr().out

    assert main(["explain", "--search", "WinUSB"]) == EXIT_OK
    assert "HF-0005" in capsys.readouterr().out

    assert main(["explain", "SR-999"]) == EXIT_UNKNOWN
    assert "unknown entry" in capsys.readouterr().err


def test_service_explain_actions() -> None:
    status, payload = dispatch("POST", "explain", {"action": "get", "entry": "SR-004"})
    assert status == 200, payload
    assert payload["entry"]["id"] == "SR-004"

    status, payload = dispatch("POST", "explain", {"action": "list", "kind": "rule"})
    assert status == 200
    assert payload["count"] == 23

    status, payload = dispatch("POST", "explain", {"action": "search", "query": "transfer budget"})
    assert status == 200
    assert any(entry["id"] == "HF-0003" for entry in payload["entries"])

    status, error = dispatch("POST", "explain", {"action": "get", "entry": "nope"})
    assert status == 400
    assert "unknown entry" in str(error.get("error"))

    status, _ = dispatch("POST", "explain", {"action": "bogus"})
    assert status == 400
