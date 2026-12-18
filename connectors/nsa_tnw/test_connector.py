"""Offline unit tests for the NSA The Next Wave connector (no network)."""

import json
import os
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")
sys.path.insert(0, SRC)

import connector  # noqa: E402
import opencti_publish  # noqa: E402
from tnw_fetch import extract_govinfo_pdfs  # noqa: E402

LISTING_HTML = """
<html><body>
  <a href="https://www.govinfo.gov/content/pkg/GPO-TNW-24-1-2023/pdf/GPO-TNW-24-1-2023-1.pdf">
    The Next Wave Vol 24 No 1</a>
  <a href="https://www.govinfo.gov/content/pkg/GPO-TNW-23-2-2021/pdf/GPO-TNW-23-2-2021.pdf">PDF</a>
  <a href="https://www.govinfo.gov/content/pkg/GPO-TNW-24-1-2023/pdf/GPO-TNW-24-1-2023-1.pdf">dup</a>
  <a href="https://example.com/other.pdf">not govinfo</a>
  <a href="https://www.govinfo.gov/app/details/GPO-TNW">not a pdf</a>
</body></html>
"""


@pytest.fixture(autouse=True)
def _env(monkeypatch, tmp_path):
    monkeypatch.delenv("CRUCIBLE_COLLECTOR_URL", raising=False)
    monkeypatch.setenv("TNW_LISTING_URL", "https://listing.test/research/tnw")
    monkeypatch.setenv("TNW_MIN_SECONDS_BETWEEN_REQUESTS", "0")
    monkeypatch.setenv("TNW_JITTER_SECONDS", "0")
    monkeypatch.setenv("NSA_STATE_PATH", str(tmp_path / "missing" / "dir" / "state.json"))


def _fake_helper(existing=None):
    """Mock helper: report.read returns existing (a dict) for every id, else None."""
    helper = MagicMock()
    helper.api.report.read.return_value = existing
    helper.api.report.create.side_effect = lambda **kw: {"id": "internal-" + kw["stix_id"]}
    helper.api.identity.create.return_value = {"id": "author-id"}
    helper.api.marking_definition.read.return_value = {"id": "marking-id"}
    return helper


def _run_cycle(helper):
    with patch.object(connector, "OpenCTIConnectorHelper", return_value=helper), \
         patch.object(connector, "fetch_listing", return_value=LISTING_HTML):
        connector.run_once()


# --------------------------------------------------------------------------- #
# Imports
# --------------------------------------------------------------------------- #

class TestImports:
    def test_script_mode_import_has_no_cycle(self):
        """Run connector.py the way the image does (as a script), minus main()."""
        code = (
            "import runpy, sys; sys.path.insert(0, %r); "
            "runpy.run_path(%r, run_name='script_check'); print('ok')"
            % (SRC, os.path.join(SRC, "connector.py"))
        )
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        out = subprocess.run([sys.executable, "-c", code], capture_output=True,
                             text=True, env=env, cwd=HERE, timeout=120)
        assert out.returncode == 0, out.stderr
        assert out.stdout.strip().endswith("ok")

    def test_publish_does_not_import_connector(self):
        with open(os.path.join(SRC, "opencti_publish.py"), encoding="utf-8") as fh:
            assert "from connector import" not in fh.read()

    def test_util_now_iso_is_utc(self):
        from tnw_util import _utc_now_iso
        assert _utc_now_iso().endswith("+00:00")


# --------------------------------------------------------------------------- #
# Listing parsing (lxml)
# --------------------------------------------------------------------------- #

class TestExtract:
    def test_govinfo_pdfs_deduplicated(self):
        items = extract_govinfo_pdfs(LISTING_HTML)
        assert [i["external_id"] for i in items] == ["GPO-TNW-24-1-2023", "GPO-TNW-23-2-2021"]
        assert items[1]["pdf_url"].startswith("https://www.govinfo.gov/content/pkg/")
        assert items[0]["title"] == "The Next Wave Vol 24 No 1"


# --------------------------------------------------------------------------- #
# Report id and issue date
# --------------------------------------------------------------------------- #

class TestIdsAndDates:
    def test_stix_id_deterministic_from_pdf_url(self):
        a = {"pdf_url": "https://www.govinfo.gov/x.pdf", "external_id": "A", "title": "t1"}
        b = {"pdf_url": "https://www.govinfo.gov/x.pdf", "external_id": "B", "title": "t2"}
        c = {"pdf_url": "https://www.govinfo.gov/y.pdf", "external_id": "A"}
        assert opencti_publish.report_stix_id(a) == opencti_publish.report_stix_id(b)
        assert opencti_publish.report_stix_id(a) != opencti_publish.report_stix_id(c)
        assert opencti_publish.report_stix_id(a).startswith("report--")

    def test_issue_date_from_package_year(self):
        item = {"external_id": "GPO-TNW-24-1-2023"}
        assert opencti_publish.issue_date_iso(item) == "2023-01-01T00:00:00+00:00"

    def test_issue_date_missing(self):
        assert opencti_publish.issue_date_iso({"external_id": "https://x/y.pdf"}) is None
        assert opencti_publish.issue_date_iso({}) is None

    def test_issue_date_future_year_rejected(self):
        assert opencti_publish.issue_date_iso({"external_id": "GPO-TNW-1-1-2099"}) is None

    def test_existing_report_id(self):
        helper = _fake_helper(existing={"id": "abc"})
        assert opencti_publish.existing_report_id(helper, {"pdf_url": "u"}) == "abc"
        helper.api.report.read.assert_called_once_with(
            id=opencti_publish.report_stix_id({"pdf_url": "u"})
        )
        assert opencti_publish.existing_report_id(_fake_helper(), {"pdf_url": "u"}) is None


class TestCreateReport:
    def test_fields(self):
        helper = _fake_helper()
        item = extract_govinfo_pdfs(LISTING_HTML)[0]
        rid = opencti_publish.create_report_from_item(helper, item, now_iso="2026-12-18T00:00:00+00:00")
        kw = helper.api.report.create.call_args.kwargs
        assert rid == "internal-" + opencti_publish.report_stix_id(item)
        assert kw["stix_id"] == opencti_publish.report_stix_id(item)
        assert kw["published"] == "2023-01-01T00:00:00+00:00"
        assert kw["name"] == "NSA TNW | The Next Wave Vol 24 No 1"
        assert kw["report_types"] == ["technical-report"]
        assert kw["objectMarking"] == ["marking-id"]
        assert kw["externalReferences"][0]["external_id"] == "GPO-TNW-24-1-2023"
        assert kw["update"] is True

    def test_no_issue_date_uses_import_time(self):
        helper = _fake_helper()
        item = {"external_id": "https://www.govinfo.gov/x.pdf", "pdf_url": "https://www.govinfo.gov/x.pdf",
                "title": "PDF"}
        opencti_publish.create_report_from_item(helper, item, now_iso="2026-12-18T00:00:00+00:00")
        assert helper.api.report.create.call_args.kwargs["published"] == "2026-12-18T00:00:00+00:00"


# --------------------------------------------------------------------------- #
# One cycle against mocks
# --------------------------------------------------------------------------- #

class TestRunOnce:
    def test_cycle_creates_reports_and_state_folder(self):
        helper = _fake_helper()
        _run_cycle(helper)

        assert helper.api.report.create.call_count == 2
        path = os.environ["NSA_STATE_PATH"]
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
        assert state["known_external_ids"] == ["GPO-TNW-23-2-2021", "GPO-TNW-24-1-2023"]
        assert state["heartbeat_count"] == 1

    def test_second_cycle_uses_state(self):
        _run_cycle(_fake_helper())
        helper = _fake_helper()
        _run_cycle(helper)
        helper.api.report.create.assert_not_called()
        helper.api.report.read.assert_not_called()

    def test_lost_state_does_not_duplicate(self):
        _run_cycle(_fake_helper())
        os.remove(os.environ["NSA_STATE_PATH"])
        helper = _fake_helper(existing={"id": "already"})
        _run_cycle(helper)
        helper.api.report.create.assert_not_called()
        assert helper.api.report.read.call_count == 2

    def test_unwritable_state_does_not_raise_or_duplicate(self, tmp_path, monkeypatch):
        blocker = tmp_path / "blocker"
        blocker.write_text("a file, not a folder", encoding="utf-8")
        monkeypatch.setenv("NSA_STATE_PATH", str(blocker / "state.json"))

        first = _fake_helper()
        _run_cycle(first)
        assert first.api.report.create.call_count == 2

        # Nothing was saved; next cycle finds the Reports by their ids instead.
        second = _fake_helper(existing={"id": "already"})
        _run_cycle(second)
        second.api.report.create.assert_not_called()

    def test_create_failure_not_recorded(self):
        helper = _fake_helper()
        helper.api.report.create.side_effect = RuntimeError("platform down")
        _run_cycle(helper)
        with open(os.environ["NSA_STATE_PATH"], encoding="utf-8") as fh:
            assert json.load(fh)["known_external_ids"] == []

    def test_max_ingest(self, monkeypatch):
        monkeypatch.setenv("TNW_MAX_INGEST_PER_CYCLE", "1")
        helper = _fake_helper()
        _run_cycle(helper)
        assert helper.api.report.create.call_count == 1

    def test_no_step_label_in_logs(self, capsys):
        _run_cycle(_fake_helper())
        assert "Step 4" not in capsys.readouterr().out

    def test_helper_config_from_yaml_and_env(self, monkeypatch):
        cfg = connector._helper_config("https://octi.test", "tok", "cid")
        assert cfg["opencti"] == {"url": "https://octi.test", "token": "tok"}
        assert cfg["connector"]["id"] == "cid"
        assert cfg["connector"]["type"] == "EXTERNAL_IMPORT"
        assert cfg["connector"]["scope"] == "report"
