"""Offline tests for the URLhaus connector (no network, no OpenCTI)."""

import itertools
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import connector as mod  # noqa: E402


@pytest.fixture
def conn():
    """Input: none. Process: build the connector on a mocked helper. Output: the connector."""
    helper = MagicMock()
    api = helper.api
    api.marking_definition.read.return_value = {"id": "tlp-clear"}
    api.identity.read.return_value = {"id": "abuse-ch"}
    counter = itertools.count()
    api.stix_cyber_observable.create.side_effect = lambda **kw: {"id": f"obs-{next(counter)}"}
    api.stix_core_relationship.create.side_effect = lambda **kw: {"id": f"rel-{next(counter)}"}
    created = {}

    def malware_create(**kw):
        """Input: create kwargs. Output: a stable id per created name."""
        created.setdefault(kw["name"], f"mal-{len(created)}")
        return {"id": created[kw["name"]]}

    api.malware.read.return_value = None
    api.malware.create.side_effect = malware_create
    with patch.object(mod, "OpenCTIConnectorHelper", return_value=helper), \
            patch.object(mod, "URLHausClient"):
        c = mod.URLHausConnector()
    c._created = created
    return c


def test_family_key():
    """Spellings that differ in case and separators share one key."""
    assert mod.family_key("AgentTesla") == mod.family_key("agent_tesla") == "agenttesla"
    assert mod.family_key("Agent-Tesla") == mod.family_key(mod.normalize_tag("agenttesla"))
    assert mod.family_key("") == ""


def test_tag_takes_signature_spelling(conn):
    """A URL tag naming the same family as a payload signature uses the signature spelling."""
    conn._learn_family_spellings([{"signature": "AgentTesla"}, {"signature": ""}])
    conn._ingest_url_entry(
        {"url": "http://x.test/a", "host": "x.test", "tags": ["agenttesla", "exe"]}, {}
    )
    conn._ingest_payload_entry({"sha256_hash": "a" * 64, "signature": "AgentTesla"}, {})
    names = [c.kwargs["name"] for c in conn.helper.api.malware.create.call_args_list]
    assert names == ["AgentTesla"]


def test_unknown_tag_keeps_title_case(conn):
    """A tag with no matching signature keeps its existing title-cased name."""
    conn._ingest_url_entry({"url": "http://x.test/b", "host": "", "tags": ["mozi"]}, {})
    names = [c.kwargs["name"] for c in conn.helper.api.malware.create.call_args_list]
    assert names == ["Mozi"]


def test_cache_shared_across_spellings(conn):
    """Once resolved, other spellings of the same family hit the cache, not the graph."""
    first = conn._get_or_create_malware("AgentTesla")
    calls = conn.helper.api.malware.read.call_count
    assert conn._get_or_create_malware("Agenttesla") == first
    assert conn._get_or_create_malware("Agent Tesla") == first
    assert conn.helper.api.malware.read.call_count == calls


def test_first_signature_spelling_wins(conn):
    """The first spelling recorded for a key is kept."""
    conn._learn_family_spellings([{"signature": "RedLineStealer"}, {"signature": "RedlineStealer"}])
    assert conn._family_name("redline_stealer") == "RedLineStealer"
    assert conn._family_name("Unknown Family") == "Unknown Family"


def test_tool_routing_unchanged(conn):
    """Tool tags still route to Tool, not Malware."""
    conn.helper.api.tool.read.return_value = {"id": "tool-1"}
    conn._ingest_url_entry({"url": "http://x.test/c", "host": "", "tags": ["github"]}, {})
    conn.helper.api.malware.create.assert_not_called()
