"""Offline unit tests for the CIA Studies in Intelligence PDF connector.

OpenCTI, downloads and the listing page are mocked; no network is used.
Run from the connector folder:
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider tests
"""

import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import cis_pdf  # noqa: E402
from cis_pdf import (  # noqa: E402
    issue_date_from_name,
    pdf_creation_date,
    readable_title,
)


def utc(y, m, d=1):
    """
    Input:  y, m, d -- date parts.
    Process: builds a UTC datetime.
    Output: the datetime.
    """
    return datetime(y, m, d, tzinfo=timezone.utc)


class DateAndTitleTests(unittest.TestCase):
    def test_month_and_year(self):
        self.assertEqual(issue_date_from_name("Studies-Extracts-59-2-June2015.pdf"), utc(2015, 6))
        self.assertEqual(issue_date_from_name("Studies-65-3-Extracts-25-September-2021.pdf"), utc(2021, 9))
        self.assertEqual(issue_date_from_name("Studies-52-3-Sep08.pdf"), utc(2008, 9))
        self.assertEqual(issue_date_from_name("Studies_v51no2_2007-5Jun.pdf"), utc(2007, 6))

    def test_volume_and_number(self):
        self.assertEqual(issue_date_from_name("studies49_04.pdf"), utc(2005, 12))
        self.assertEqual(issue_date_from_name("Studies-53-2.pdf"), utc(2009, 6))
        self.assertEqual(issue_date_from_name("StudiesExtracts-vol56-no4.pdf"), utc(2012, 12))

    def test_year_only_and_none(self):
        self.assertEqual(issue_date_from_name("unclass1992.pdf"), utc(1992, 1))
        self.assertIsNone(issue_date_from_name("document.pdf"))

    def test_titles(self):
        self.assertEqual(
            readable_title("Studies-Extracts-59-2-June2015.pdf", utc(2015, 6)),
            "Studies in Intelligence Vol. 59, No. 2 (June 2015), Unclassified Extracts",
        )
        self.assertEqual(
            readable_title("Studies-60-3-Sept2016.pdf", utc(2016, 9)),
            "Studies in Intelligence Vol. 60, No. 3 (September 2016)",
        )
        self.assertEqual(readable_title("unclass1992.pdf", utc(1992, 1)),
                         "Studies in Intelligence: unclass1992")

    def test_pdf_creation_date(self):
        self.assertEqual(pdf_creation_date(b"%PDF-1.4 /CreationDate (D:20190314120000Z)"),
                         utc(2019, 3, 14))
        self.assertIsNone(pdf_creation_date(b"%PDF-1.4"))


class Base(unittest.TestCase):
    def setUp(self):
        """
        Input:  none.
        Process: builds a connector with a mocked helper, state and download
                 folders in a temporary directory, and a three-URL seed file.
        Output: None; sets self.c and self.tmp.
        """
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        seed = self.tmp / "seeds.txt"
        seed.write_text("https://x.test/a/Studies-60-3-Sept2016.pdf\n"
                        "https://x.test/a/unclass1992.pdf\n"
                        "https://x.test/a/Studies-53-2.pdf\n", encoding="utf-8")
        env = {
            "CIS_SEED_FILE": str(seed),
            "CIS_STATE_DIR": str(self.tmp / "state"),
            "CIS_DOWNLOAD_DIR": str(self.tmp / "dl"),
            "CIS_MAX_INGEST_PER_CYCLE": "10",
        }
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(cis_pdf, "OpenCTIConnectorHelper"):
            self.c = cis_pdf.CISPdfConnector()
        self.c.helper = mock.MagicMock()
        self.c.log = mock.MagicMock()

    def tearDown(self):
        self.tmpdir.cleanup()


class ConfigTests(unittest.TestCase):
    def test_defaults(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            cfg = cis_pdf.Config.from_env()
        self.assertEqual(cfg.seed_file_path, "/opt/connector/seeds_urls.txt")
        self.assertEqual(cfg.report_type, "open-source-reporting")

    def test_dockerfile_ships_seed_at_default_path(self):
        here = os.path.dirname(os.path.abspath(__file__))
        text = open(os.path.join(here, "..", "Dockerfile"), encoding="utf-8").read()
        self.assertIn("COPY seeds_urls.txt /opt/connector/seeds_urls.txt", text)


class DedupTests(Base):
    def test_no_reference(self):
        with mock.patch.object(self.c, "get_external_reference_id_by_url", return_value=None):
            self.assertFalse(self.c.url_already_ingested("u"))

    def test_reference_without_report(self):
        self.c.helper.api.report.read.return_value = None
        with mock.patch.object(self.c, "get_external_reference_id_by_url", return_value="ext-1"):
            self.assertFalse(self.c.url_already_ingested("u"))
        flt = self.c.helper.api.report.read.call_args.kwargs["filters"]["filters"][0]
        self.assertEqual(flt, {"key": "externalReferences", "values": ["ext-1"]})

    def test_reference_with_report(self):
        self.c.helper.api.report.read.return_value = {"id": "rep-1"}
        with mock.patch.object(self.c, "get_external_reference_id_by_url", return_value="ext-1"):
            self.assertTrue(self.c.url_already_ingested("u"))

    def test_lookup_error(self):
        self.c.helper.api.report.read.side_effect = RuntimeError("x")
        with mock.patch.object(self.c, "get_external_reference_id_by_url", return_value="ext-1"):
            self.assertTrue(self.c.url_already_ingested("u"))


class IngestTests(Base):
    def test_published_and_title(self):
        pdf = self.tmp / "Studies-60-3-Sept2016.pdf"
        pdf.write_bytes(b"%PDF")
        c = self.c
        with mock.patch.object(c, "url_already_ingested", return_value=False), \
                mock.patch.object(c, "download_pdf", return_value=pdf), \
                mock.patch.object(c, "create_external_reference", return_value="ext-1"), \
                mock.patch.object(c, "create_report", return_value="rep-1") as cr, \
                mock.patch.object(c, "attach_pdf_to_report", return_value=True):
            ok, reason = c.ingest_one_url("https://x.test/a/Studies-60-3-Sept2016.pdf", "auth")
        self.assertEqual((ok, reason), (True, "ingested"))
        kw = cr.call_args.kwargs
        self.assertEqual(kw["published_iso"], "2016-09-01T00:00:00Z")
        self.assertEqual(kw["title"], "Studies in Intelligence Vol. 60, No. 3 (September 2016)")

    def test_published_from_pdf_metadata(self):
        pdf = self.tmp / "document.pdf"
        pdf.write_bytes(b"%PDF /CreationDate (D:20200102)")
        self.assertEqual(self.c.resolve_published(pdf)[0], "2020-01-02T00:00:00Z")

    def test_report_type_default(self):
        self.c.helper.api.query.return_value = {"data": {"reportAdd": {"id": "r"}}}
        self.c.create_report("a", "t", "d", "2020-01-01T00:00:00Z", ["e"])
        variables = self.c.helper.api.query.call_args.args[1]
        self.assertEqual(variables["input"]["report_types"], ["open-source-reporting"])


class RetryTests(Base):
    def test_failed_seed_item_queued_and_retried(self):
        c = self.c
        results = iter([(True, "ingested"), (False, "download_failed"), (True, "ingested")])
        with mock.patch.object(c, "ingest_one_url", side_effect=lambda *a, **k: next(results)):
            c.run_seed_ingestion("auth")
        self.assertTrue(c.state.seed_complete)
        self.assertEqual(list(c.state.pending), ["https://x.test/a/unclass1992.pdf"])
        with mock.patch.object(c, "ingest_one_url", return_value=(True, "ingested")) as ing:
            c.drain_pending("auth")
        self.assertEqual(ing.call_args.args[0], "https://x.test/a/unclass1992.pdf")
        self.assertEqual(c.state.pending, {})

    def test_dropped_after_max_attempts(self):
        c = self.c
        c.state.pending["u"] = 0
        with mock.patch.object(c, "ingest_one_url", return_value=(False, "download_failed")):
            for _ in range(cis_pdf.PENDING_MAX_ATTEMPTS):
                c.drain_pending("auth")
        self.assertNotIn("u", c.state.pending)

    def test_state_survives_reload(self):
        c = self.c
        c.state.pending["u"] = 1
        c.state.save()
        again = cis_pdf.StateStore(c.state.state_dir, mock.MagicMock())
        self.assertEqual(again.pending, {"u": 1})


class MonthlyTests(Base):
    def test_queues_all_new_listing_and_missing_seed_urls(self):
        c = self.c
        c.state.seed_complete = True
        listing = ["https://x.test/new1.pdf", "https://x.test/new2.pdf",
                   "https://x.test/a/Studies-53-2.pdf"]
        have = {"https://x.test/a/Studies-53-2.pdf", "https://x.test/a/Studies-60-3-Sept2016.pdf"}
        with mock.patch.object(c, "fetch_listing_pdf_urls", return_value=listing), \
                mock.patch.object(c, "url_already_ingested", side_effect=lambda u: u in have):
            c.run_monthly_check("auth")
        self.assertEqual(list(c.state.pending), [
            "https://x.test/new1.pdf", "https://x.test/new2.pdf",
            "https://x.test/a/unclass1992.pdf"])

    def test_listing_collects_all_pdfs(self):
        html = (b'<a href="/resources/csi/static/x/one.pdf">1</a>'
                b"<a href='https://www.cia.gov/two.pdf'>2</a>"
                b'<a href="/resources/csi/static/x/one.pdf">dup</a>')
        resp = mock.MagicMock()
        resp.read.return_value = html
        resp.__enter__.return_value = resp
        with mock.patch.object(cis_pdf.urllib.request, "urlopen", return_value=resp):
            urls = self.c.fetch_listing_pdf_urls()
        self.assertEqual(urls, ["https://www.cia.gov/resources/csi/static/x/one.pdf",
                                "https://www.cia.gov/two.pdf"])


if __name__ == "__main__":
    unittest.main()
