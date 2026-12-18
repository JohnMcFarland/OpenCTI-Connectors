"""Offline tests for the Obsidian Export connector (no network, no OpenCTI)."""

import os
import sys
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from graph_fetcher import GraphFetcher  # noqa: E402
from note_builder import NoteBuilder  # noqa: E402


def container(markings=None):
    """Input: a marking list. Output: a minimal Report container dict."""
    return {"id": "r1", "name": "A Report", "objectMarking": markings or []}


def note(markings=None, **extra):
    """Input: markings and extra graph keys. Output: the built note text."""
    data = {"container": container(markings), "entity_type": "Report",
            "objects_by_type": {}, "relationships": []}
    data.update(extra)
    return NoteBuilder(helper=MagicMock()).build_note(data)


def frontmatter(text):
    """Input: note text. Output: the frontmatter lines."""
    return text.split("---\n")[1].splitlines()


def test_tlp_from_container():
    """The container's TLP marking is written as is."""
    text = note([{"definition": "TLP:GREEN", "definition_type": "TLP"}])
    assert "tlp: TLP:GREEN" in frontmatter(text)
    assert "> **TLP:** TLP:GREEN  " in text


def test_tlp_none_when_unmarked():
    """No TLP marking gives an explicit none, never an invented level."""
    text = note([])
    assert "tlp: none" in frontmatter(text)
    assert "AMBER" not in text


def test_tlp_none_with_only_other_markings():
    """A non-TLP marking alone does not produce a TLP level."""
    text = note([{"definition": "PAP:RED", "definition_type": "PAP"}])
    assert "tlp: none" in frontmatter(text)


def test_no_truncation_notice_by_default():
    """A complete export has no warning and no truncated key."""
    text = note(truncated=False, total_objects=3, max_objects=500)
    assert "Incomplete export" not in text
    assert "truncated: true" not in text


def test_truncation_visible_in_note():
    """A truncated export says so in the frontmatter and in a callout."""
    text = note(truncated=True, total_objects=812, max_objects=500)
    assert "truncated: true" in frontmatter(text)
    assert "> [!warning] Incomplete export" in text
    assert "holds 812 objects; only the first 500 were exported" in text


def test_fetcher_reports_truncation():
    """GraphFetcher caps the objects and returns the counts."""
    helper = MagicMock()
    objs = [{"id": f"o{i}", "entity_type": "Malware"} for i in range(5)]
    fetcher = GraphFetcher(helper=helper, max_objects=3)
    with patch.object(fetcher, "_fetch_container_entity", return_value={"objects": objs}), \
            patch.object(fetcher, "_fetch_entity", side_effect=lambda i, t: {"id": i, "name": i}), \
            patch.object(fetcher, "_fetch_relationships", return_value=[]):
        data = fetcher.fetch_container("r1", "Report")
    assert data["truncated"] is True
    assert data["total_objects"] == 5 and data["max_objects"] == 3
    assert len(data["objects_by_type"]["Malware"]) == 3


def test_fetcher_not_truncated():
    """Under the cap, truncated is False."""
    fetcher = GraphFetcher(helper=MagicMock(), max_objects=10)
    with patch.object(fetcher, "_fetch_container_entity",
                      return_value={"objects": [{"id": "o1", "entity_type": "Tool"}]}), \
            patch.object(fetcher, "_fetch_entity", return_value={"id": "o1", "name": "x"}), \
            patch.object(fetcher, "_fetch_relationships", return_value=[]):
        data = fetcher.fetch_container("r1", "Report")
    assert data["truncated"] is False and data["total_objects"] == 1
