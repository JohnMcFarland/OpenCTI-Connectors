"""Offline unit tests for the Regional Cybersecurity connector run logic.

The OpenCTI helper, the pdf-renderer and every HTTP call are mocked; no
network is used.
Run: PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider test_main.py
"""

import os
import sys
from dataclasses import replace
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pycti import Report  # noqa: E402

import main  # noqa: E402
from scrapers import DiscoveredEntry  # noqa: E402
from sources import SOURCES  # noqa: E402

CISA = next(s for s in SOURCES if s.key == "cisa")


def make_connector():
    """
    Input:  none.
    Process: builds the connector with a mocked helper, a resolved global
             marking and one author per source.
    Output: the connector.
    """
    with mock.patch.object(main, "OpenCTIConnectorHelper"):
        c = main.RegionalCybersecurity()
    c.helper = mock.MagicMock()
    c.marking_id = "m-clear"
    c.author_ids = {s.key: "author-" + s.key for s in SOURCES}
    c.request_delay = 0
    c.helper.api.external_reference.create.return_value = {"id": "ext-1"}
    c.helper.api.report.create.return_value = {"id": "rep-1"}
    return c


class TestDedup:
    def test_no_reference(self):
        c = make_connector()
        c.helper.api.external_reference.list.return_value = []
        assert c._already_ingested("https://x.test/a") is False
        c.helper.api.report.read.assert_not_called()

    def test_reference_without_report_is_retried(self):
        c = make_connector()
        c.helper.api.external_reference.list.return_value = [{"id": "ext-1"}]
        c.helper.api.report.read.return_value = None
        assert c._already_ingested("https://x.test/a") is False
        flt = c.helper.api.report.read.call_args.kwargs["filters"]["filters"][0]
        assert flt == {"key": "externalReferences", "values": ["ext-1"]}

    def test_reference_with_report(self):
        c = make_connector()
        c.helper.api.external_reference.list.return_value = [{"id": "ext-1"}]
        c.helper.api.report.read.return_value = {"id": "rep-1"}
        assert c._already_ingested("https://x.test/a") is True

    def test_lookup_error_counts_as_ingested(self):
        c = make_connector()
        c.helper.api.external_reference.list.return_value = [{"id": "ext-1"}]
        c.helper.api.report.read.side_effect = RuntimeError("bad filter")
        assert c._already_ingested("https://x.test/a") is True


class TestIngest:
    def test_explicit_id_and_render_timeout(self):
        c = make_connector()
        c.pdf_render_timeout = 77
        pub = datetime(2026, 3, 15, 10, 0, tzinfo=timezone.utc)
        with mock.patch.object(main, "render_live_pdf", return_value=b"%PDF") as r, \
                mock.patch.object(main, "attach_pdf") as att, \
                mock.patch.dict(os.environ, {"CRUCIBLE_COLLECTOR_URL": ""}):
            c._ingest_report(CISA, "https://x.test/a", "Title A", pub, "s")
        assert r.call_args.kwargs["timeout"] == 77
        kw = c.helper.api.report.create.call_args.kwargs
        assert kw["stix_id"] == Report.generate_id("Title A", "2026-03-15T10:00:00.000Z")
        assert kw["published"] == "2026-03-15T10:00:00Z"
        assert kw["objectMarking"] == ["m-clear"]
        assert att.call_args.args[4] == "m-clear"

    def test_source_tlp_used(self):
        c = make_connector()
        src = replace(CISA, tlp="TLP:GREEN")
        c.source_marking_ids = {"cisa": "m-green"}
        with mock.patch.object(main, "render_live_pdf", return_value=None), \
                mock.patch.dict(os.environ, {"CRUCIBLE_COLLECTOR_URL": ""}):
            c._ingest_report(src, "https://x.test/a", "T", datetime(2026, 1, 1, tzinfo=timezone.utc), "")
        assert c.helper.api.report.create.call_args.kwargs["objectMarking"] == ["m-green"]

    def test_source_tlp_resolved_at_start(self):
        c = make_connector()
        c.enabled_keys = {"cisa"}
        c.helper.api.marking_definition.read.side_effect = (
            lambda **kw: {"id": "id-" + kw["filters"]["filters"][0]["values"][0]})
        c.helper.api.identity.create.return_value = {"id": "a"}
        with mock.patch.object(main, "SOURCES", [replace(CISA, tlp="TLP:GREEN")]):
            c._resolve_graph_references()
        assert c.marking_id == "id-TLP:CLEAR"
        assert c.source_marking_ids == {"cisa": "id-TLP:GREEN"}


class FeedEntry(dict):
    """Minimal feedparser-like entry: dict access plus attributes."""

    def __getattr__(self, name):
        """
        Input:  name -- attribute name.
        Process: maps attribute access onto the dict.
        Output: the value, or None when missing.
        """
        return self.get(name)


class TestUndated:
    def test_feed_entry_without_date_skipped(self):
        c = make_connector()
        c._already_ingested = lambda url: False
        c._fetch_feed = lambda url: [FeedEntry(link="https://x.test/a", title="A")]
        with mock.patch.object(c, "_ingest_report") as ing:
            ingested, skipped, errors = c._process_feed_source(CISA, set())
        ing.assert_not_called()
        assert (ingested, skipped, errors) == (0, 1, 0)

    def test_feed_entry_with_date_ingested(self):
        c = make_connector()
        c._already_ingested = lambda url: False
        c._fetch_feed = lambda url: [FeedEntry(
            link="https://x.test/a", title="A",
            published_parsed=(2026, 3, 15, 10, 0, 0, 0, 0, 0))]
        with mock.patch.object(c, "_ingest_report") as ing:
            ingested, _, _ = c._process_feed_source(CISA, set())
        assert ingested == 1
        assert ing.call_args.args[3] == datetime(2026, 3, 15, 10, 0, tzinfo=timezone.utc)

    def test_scraper_entry_without_date_skipped(self):
        c = make_connector()
        c._already_ingested = lambda url: False
        c._get = lambda url, timeout=30: None
        src = replace(CISA, scraper="enisa")
        entries = [DiscoveredEntry(url="https://x.test/a", title="A")]
        with mock.patch.dict(main.SCRAPER_REGISTRY, {"enisa": lambda *a: entries}), \
                mock.patch.object(c, "_ingest_report") as ing:
            ingested, skipped, errors = c._process_scraper_source(src, set())
        ing.assert_not_called()
        assert (ingested, skipped, errors) == (0, 1, 0)
