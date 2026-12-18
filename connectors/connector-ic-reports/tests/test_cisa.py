"""Offline unit tests for the IC Reports connector (CISA plugin).

OpenCTI and every HTTP call are mocked; no network is used.
Run from the connector folder:
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider tests
"""

import logging
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)

from pycti import Report  # noqa: E402

import connector as connector_mod  # noqa: E402
import report_builder  # noqa: E402
from base_plugin import EnrichedReport, RawReport  # noqa: E402
from plugins import cisa  # noqa: E402

LOG = logging.getLogger("test")


def rss(items):
    """
    Input:  items -- list of (url, title, pubdate or None).
    Process: renders a minimal RSS 2.0 document.
    Output: RSS text.
    """
    out = ['<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>']
    for url, title, date in items:
        out.append("<item><title>%s</title><link>%s</link>" % (title, url))
        if date:
            out.append("<pubDate>%s</pubDate>" % date)
        out.append("<description>feed summary</description></item>")
    out.append("</channel></rss>")
    return "".join(out)


def make_plugin(cfg=None):
    """
    Input:  cfg -- plugin config dict.
    Process: builds a CISAPlugin with the HTTP session left unused.
    Output: the plugin.
    """
    return cisa.CISAPlugin(config=cfg or {}, logger=LOG)


ALL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
ICS = "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml"
DATE = "Fri, 20 Feb 2026 12:00:00 GMT"


class DiscoveryTests(unittest.TestCase):
    def feeds(self):
        """
        Input:  none.
        Process: maps the two feed URLs to canned RSS (4 general items, 2 ICS
                 items, one URL in both feeds).
        Output: a safe_get replacement.
        """
        a = [("https://www.cisa.gov/news-events/alerts/a%d" % i, "A%d" % i, DATE)
             for i in range(4)]
        b = [("https://www.cisa.gov/news-events/ics-advisories/icsa-26-001-0%d" % i,
              "I%d" % i, DATE) for i in range(2)]
        a.append(b[0])
        bodies = {ALL: rss(a), ICS: rss(b)}

        def fake_get(session, url, **kwargs):
            resp = mock.MagicMock()
            resp.text = bodies[url]
            return resp
        return fake_get

    def test_interleaved_uncapped_unique(self):
        p = make_plugin({"feeds": [ALL, ICS], "max_per_run": 2})
        with mock.patch.object(cisa, "safe_get", side_effect=self.feeds()):
            out = p.fetch_new_reports()
        titles = [r.title for r in out]
        self.assertEqual(titles, ["A0", "I0", "A1", "I1", "A2", "A3"])

    def test_rate_limit_delay_honoured(self):
        p = make_plugin({"feeds": [ALL], "rate_limit_delay": 4.5})
        with mock.patch.object(cisa, "safe_get", side_effect=self.feeds()) as g:
            p.fetch_new_reports()
        self.assertEqual(g.call_args.kwargs["rate_limit_delay"], 4.5)

    def test_pdf_fetch_uses_delay(self):
        p = make_plugin({"rate_limit_delay": 3.0})
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(
            '<a href="/sites/default/files/2026-02/x.pdf">p</a>', "html.parser")
        with mock.patch.object(cisa, "fetch_pdf", return_value=b"%PDF") as f:
            data, name = p._find_and_download_pdf(soup, "https://www.cisa.gov/a")
        self.assertEqual(data, b"%PDF")
        self.assertEqual(f.call_args.kwargs["rate_limit_delay"], 3.0)


class LabelTests(unittest.TestCase):
    def labels(self, url):
        """
        Input:  url -- advisory URL.
        Process: runs the label rule on a RawReport with no tags.
        Output: the label set.
        """
        return set(make_plugin()._extract_labels(RawReport(url=url, title="t")))

    def test_ics_paths(self):
        self.assertIn("ICS", self.labels(
            "https://www.cisa.gov/news-events/ics-advisories/icsa-26-050-01"))
        self.assertIn("ICS", self.labels(
            "https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-01"))

    def test_ics_not_substring(self):
        for url in ("https://www.cisa.gov/topics/election-security",
                    "https://www.cisa.gov/news-events/alerts/2026/02/20/ethics-update",
                    "https://www.physics.cisa.gov/news/x"):
            self.assertNotIn("ICS", self.labels(url), url)


class EnrichTests(unittest.TestCase):
    def test_page_summary_kept(self):
        p = make_plugin()
        page = mock.MagicMock()
        page.text = ('<html><div class="field--body">  Page   body\n text </div>'
                     '<time datetime="2026-02-19T00:00:00Z"></time></html>')
        raw = RawReport(url="https://www.cisa.gov/a", title="t", summary="feed")
        with mock.patch.object(cisa, "safe_get", return_value=page):
            e = p.enrich_report(raw)
        self.assertEqual(e.summary, "Page body text")


def make_builder():
    """
    Input:  none.
    Process: builds a ReportBuilder over a mocked API with markings resolved.
    Output: (builder, api mock).
    """
    api = mock.MagicMock()
    helper = mock.MagicMock()
    helper.api = api
    api.marking_definition.read.return_value = {"id": "m-clear"}
    b = report_builder.ReportBuilder(opencti_api=api, helper=helper)
    api.identity.read.return_value = {"id": "author-1"}
    api.external_reference.list.return_value = []
    api.report.create.return_value = {"id": "rep-1"}
    api.external_reference.create.return_value = {"id": "ext-1"}
    return b, api


class IngestTests(unittest.TestCase):
    def test_undated_item_skipped(self):
        b, api = make_builder()
        raw = RawReport(url="https://www.cisa.gov/a", title="t")
        self.assertIsNone(b.ingest(EnrichedReport(raw=raw), cisa.CISAPlugin))
        api.report.create.assert_not_called()

    def test_deterministic_id_and_page_summary(self):
        b, api = make_builder()
        pub = datetime(2026, 2, 20, 12, 0, tzinfo=timezone.utc)
        raw = RawReport(url="https://www.cisa.gov/a", title="Advisory X",
                        published=pub, summary="feed")
        with mock.patch.dict(os.environ, {"CRUCIBLE_COLLECTOR_URL": ""}):
            rid = b.ingest(EnrichedReport(raw=raw, summary="page"), cisa.CISAPlugin)
        self.assertEqual(rid, "rep-1")
        kw = api.report.create.call_args.kwargs
        self.assertEqual(kw["stix_id"],
                         Report.generate_id("Advisory X", "2026-02-20T12:00:00.000Z"))
        self.assertEqual(kw["published"], "2026-02-20T12:00:00Z")
        self.assertEqual(kw["description"], "page")

    def test_same_item_same_id(self):
        ids = []
        for _ in range(2):
            b, api = make_builder()
            raw = RawReport(url="https://www.cisa.gov/a", title="Advisory X",
                            published=datetime(2026, 2, 20, tzinfo=timezone.utc))
            b.ingest(EnrichedReport(raw=raw), cisa.CISAPlugin)
            ids.append(api.report.create.call_args.kwargs["stix_id"])
        self.assertEqual(ids[0], ids[1])


class CapTests(unittest.TestCase):
    def test_cap_after_dedup(self):
        c = connector_mod.ICReportsConnector.__new__(connector_mod.ICReportsConnector)
        c.log = mock.MagicMock()
        c.builder = mock.MagicMock()
        existing = {"u0", "u1", "u2"}
        c.builder.report_exists_for_url.side_effect = lambda u: u in existing
        c.builder.ingest.return_value = "rep"
        plugin = mock.MagicMock()
        plugin.name = "CISA"
        plugin.max_per_run = 2
        plugin.fetch_new_reports.return_value = [
            RawReport(url="u%d" % i, title="t%d" % i) for i in range(6)]
        plugin.enrich_report.side_effect = lambda r: EnrichedReport(raw=r)
        ingested, skipped, errors = c._run_plugin(plugin)
        enriched_urls = [call.args[0].url for call in plugin.enrich_report.call_args_list]
        self.assertEqual(enriched_urls, ["u3", "u4"])
        self.assertEqual((ingested, skipped, errors), (2, 3, 0))


if __name__ == "__main__":
    unittest.main()
