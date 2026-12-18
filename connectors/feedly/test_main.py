"""Unit tests for the Feedly connector (offline; Feedly, OpenCTI and HTTP are mocked)."""

import os
import sys
import types
from pathlib import Path
from typing import Annotated
from unittest.mock import MagicMock, patch

import pytest
import yaml
from pydantic import BeforeValidator

HERE = Path(__file__).parent


def _install_stubs():
    """
    Input: none.
    Process: register stand-ins for the libraries the image installs but the
        test machine may not have: feedly-client, Markdown and connectors-sdk.
    Output: None; sys.modules is updated for the modules that are missing.
    """
    def _stub(name, **attrs):
        """
        Input: a module name and attributes.
        Process: create an empty module with those attributes, unless one is already loaded.
        Output: None.
        """
        mod = types.ModuleType(name)
        for key, value in attrs.items():
            setattr(mod, key, value)
        sys.modules.setdefault(name, mod)

    _stub("feedly.api_client")
    _stub("feedly.api_client.enterprise")
    _stub("feedly.api_client.enterprise.indicators_of_compromise", StixIoCDownloader=MagicMock())
    _stub("feedly.api_client.session", FeedlySession=MagicMock())
    try:
        import markdown  # noqa: F401
    except ImportError:
        _stub("markdown", markdown=lambda text: f"<p>{text}</p>")
    try:
        import connectors_sdk  # noqa: F401
    except ImportError:
        def _split(value):
            """
            Input: a comma-separated string or a list.
            Process: split the string on commas and drop blanks.
            Output: the list.
            """
            if isinstance(value, str):
                return [v.strip() for v in value.split(",") if v.strip()]
            return value
        _stub("connectors_sdk", ListFromString=Annotated[list[str], BeforeValidator(_split)])


_install_stubs()
sys.path.insert(0, str(HERE))

from feedly.opencti_connector import connector as conn  # noqa: E402

CLEAR = conn.TLP_MARKING_IDS["TLP:CLEAR"]


def _report(n, name=None):
    """
    Input: a number and an optional title.
    Process: build a Feedly-style STIX Report with a Feedly link and an article link.
    Output: the Report dict.
    """
    return {
        "type": "report",
        "id": f"report--0000000{n}-0000-4000-8000-000000000000",
        "name": name or f"Story {n}",
        "description": f"Summary {n}",
        "published": f"2026-12-0{n}T00:00:00Z",
        "report_types": ["threat-report"],
        "labels": ["feedly-label"],
        "object_refs": ["indicator--1"],
        "external_references": [
            {"source_name": "feedly", "url": f"https://feedly.com/i/entry/{n}"},
            {"source_name": "Example News", "url": f"https://news.example/story-{n}"},
        ],
    }


def _bundle(*reports):
    """
    Input: Report dicts.
    Process: wrap them in a bundle with one indicator that must be dropped.
    Output: the bundle dict.
    """
    return {
        "type": "bundle",
        "objects": list(reports) + [{"type": "indicator", "id": "indicator--1"}],
    }


@pytest.fixture
def helper():
    """
    Input: none.
    Process: build a mocked OpenCTI helper whose marking lookup succeeds.
    Output: the mock.
    """
    h = MagicMock()
    h.api.marking_definition.read.return_value = {"id": "internal-marking-id"}
    return h


@pytest.fixture
def connector(helper):
    """
    Input: the mocked helper.
    Process: build a FeedlyConnector with PDFs on.
    Output: the connector.
    """
    return conn.FeedlyConnector("key", helper, attach_pdf=True)


def _serve(c, bundle, existing=()):
    """
    Input: a connector, the bundle Feedly returns, and the STIX ids already in OpenCTI.
    Process: mock the Feedly download and the Report lookups by standard_id.
    Output: None; the connector's collaborators are patched in place.
    """
    downloader = MagicMock()
    downloader.return_value.download_all.return_value = bundle

    def _read(filters=None, **kw):
        """
        Input: the report.read filters.
        Process: answer lookups for the Reports the test treats as present.
        Output: a Report dict or None.
        """
        values = filters["filters"][0]["values"]
        key = filters["filters"][0]["key"]
        if key == "standard_id" and values[0] in existing:
            return {"id": "internal-" + values[0], "standard_id": values[0]}
        if key == "standard_id" and values[0] in _serve.created:
            return {"id": "internal-" + values[0], "standard_id": values[0]}
        return None

    _serve.created = set()
    c.cti_helper.api.report.read.side_effect = _read
    c.cti_helper.send_stix2_bundle.side_effect = lambda b: _serve.created.update(
        o["id"] for o in __import__("json").loads(b)["objects"] if o.get("type") == "report"
    )
    return patch.object(conn, "StixIoCDownloader", downloader)


class TestDuplicateCheckBeforeClassifier:
    def test_classifier_called_for_new_reports_only(self, connector):
        """
        Input: a bundle with one new and one known Report.
        Process: run fetch_and_publish.
        Output: the classifier is called once, for the new Report.
        """
        new, old = _report(1), _report(2)
        with _serve(connector, _bundle(new, old), existing={old["id"]}), \
                patch.object(conn, "classify_report", return_value=["threat-report"]) as clf, \
                patch.object(connector, "_render_pdf", return_value=b"%PDF"):
            connector.fetch_and_publish("stream/1", None)
        assert clf.call_count == 1
        assert clf.call_args.kwargs["title"] == "Story 1"

    def test_existing_report_type_left_out_of_bundle(self, connector):
        """
        Input: a bundle with one new and one known Report.
        Process: run fetch_and_publish and read the sent bundle.
        Output: the new Report has the classified type; the known one has no report_types.
        """
        new, old = _report(1), _report(2)
        with _serve(connector, _bundle(new, old), existing={old["id"]}), \
                patch.object(conn, "classify_report", return_value=["threat-report"]), \
                patch.object(connector, "_render_pdf", return_value=b"%PDF"):
            connector.fetch_and_publish("stream/1", None)
        import json
        sent = json.loads(connector.cti_helper.send_stix2_bundle.call_args.args[0])
        reports = {o["id"]: o for o in sent["objects"] if o["type"] == "report"}
        assert reports[new["id"]]["report_types"] == ["threat-report"]
        assert "report_types" not in reports[old["id"]]

    def test_all_known_means_no_classifier_call(self, connector):
        """
        Input: a bundle of known Reports only.
        Process: run fetch_and_publish.
        Output: no classifier call, no PDF render, the bundle is still sent.
        """
        old = _report(1)
        with _serve(connector, _bundle(old), existing={old["id"]}), \
                patch.object(conn, "classify_report") as clf, \
                patch.object(connector, "_render_pdf") as render:
            connector.fetch_and_publish("stream/1", None)
        clf.assert_not_called()
        render.assert_not_called()
        connector.cti_helper.send_stix2_bundle.assert_called_once()


class TestDefaultReportType:
    def test_default_type_is_open_source_reporting(self, connector):
        """
        Input: a classifier that answers its default.
        Process: run fetch_and_publish.
        Output: the default is open-source-reporting and lands on the Report.
        """
        with _serve(connector, _bundle(_report(1))), \
                patch.object(conn, "classify_report", side_effect=lambda **kw: kw["default_types"]) as clf, \
                patch.object(connector, "_render_pdf", return_value=b"%PDF"):
            connector.fetch_and_publish("stream/1", None)
        assert clf.call_args.kwargs["default_types"] == ["open-source-reporting"]
        import json
        sent = json.loads(connector.cti_helper.send_stix2_bundle.call_args.args[0])
        report = next(o for o in sent["objects"] if o["type"] == "report")
        assert report["report_types"] == ["open-source-reporting"]


class TestReportLookup:
    def test_no_name_fallback(self, connector):
        """
        A Report with the same title but another STIX id is never used.
        Input: an OpenCTI that only matches by name.
        Process: resolve the Report id.
        Output: None, and only standard_id lookups were made.
        """
        def _read(filters=None, **kw):
            """
            Input: the report.read filters.
            Process: answer lookups for the Reports the test treats as present.
            Output: a Report dict or None.
            """
            if filters["filters"][0]["key"] == "name":
                return {"id": "older-report-same-title"}
            return None
        connector.cti_helper.api.report.read.side_effect = _read
        with patch.object(conn.time, "sleep"):
            assert connector._resolve_report_id("report--x", "Same Title", retries=3) is None
        keys = {c.kwargs["filters"]["filters"][0]["key"]
                for c in connector.cti_helper.api.report.read.call_args_list}
        assert keys == {"standard_id"}

    def test_resolved_by_standard_id_after_retry(self, connector):
        """
        Input: an OpenCTI that finds the Report on the second try.
        Process: resolve the Report id.
        Output: the internal id after one sleep.
        """
        connector.cti_helper.api.report.read.side_effect = [None, {"id": "internal-1"}]
        with patch.object(conn.time, "sleep") as sleep:
            assert connector._resolve_report_id("report--x", "T", retries=3) == "internal-1"
        assert sleep.call_count == 1

    def test_not_found_means_no_upload(self, connector):
        """
        Input: a Report that never appears.
        Process: run _attach_pdfs.
        Output: no upload.
        """
        connector.cti_helper.api.report.read.return_value = None
        with patch.object(connector, "_render_pdf", return_value=b"%PDF"), \
                patch.object(conn.time, "sleep"):
            connector._attach_pdfs([{"stix_id": "report--x", "article_url": "https://a/b", "name": "T"}])
        connector.cti_helper.api.stix_domain_object.add_file.assert_not_called()


class TestPdfMarking:
    def test_pdf_uploaded_with_file_marking(self, connector):
        """
        Input: one new Report.
        Process: run fetch_and_publish.
        Output: the PDF upload carries the marking's internal id as file marking.
        """
        with _serve(connector, _bundle(_report(1))), \
                patch.object(conn, "classify_report", return_value=["open-source-reporting"]), \
                patch.object(connector, "_render_pdf", return_value=b"%PDF"):
            connector.fetch_and_publish("stream/1", None)
        upload = connector.cti_helper.api.stix_domain_object.add_file.call_args.kwargs
        assert upload["fileMarkings"] == ["internal-marking-id"]
        assert upload["mime_type"] == "application/pdf"
        assert upload["file_name"] == "Story 1.pdf"
        connector.cti_helper.api.marking_definition.read.assert_called_once_with(id=CLEAR)

    def test_marking_resolved_once(self, connector):
        """
        Input: three new Reports.
        Process: run _attach_pdfs.
        Output: three uploads and one marking lookup.
        """
        meta = [{"stix_id": f"report--{i}", "article_url": f"https://a/{i}", "name": f"T{i}"}
                for i in range(3)]
        connector.cti_helper.api.report.read.return_value = {"id": "internal"}
        with patch.object(connector, "_render_pdf", return_value=b"%PDF"):
            connector._attach_pdfs(meta)
        assert connector.cti_helper.api.stix_domain_object.add_file.call_count == 3
        assert connector.cti_helper.api.marking_definition.read.call_count == 1

    def test_unknown_marking_in_platform_skips_upload(self, connector):
        """
        Input: a marking missing in OpenCTI.
        Process: run _attach_pdfs.
        Output: no unmarked upload, an error is logged.
        """
        connector.cti_helper.api.marking_definition.read.return_value = None
        connector.cti_helper.api.report.read.return_value = {"id": "internal"}
        with patch.object(connector, "_render_pdf", return_value=b"%PDF"):
            connector._attach_pdfs([{"stix_id": "report--x", "article_url": "https://a/b", "name": "T"}])
        connector.cti_helper.api.stix_domain_object.add_file.assert_not_called()
        connector.cti_helper.log_error.assert_called()

    def test_oversized_pdf_not_uploaded(self, helper):
        """
        Input: a PDF over pdf_max_mb.
        Process: run _attach_pdfs.
        Output: no upload.
        """
        c = conn.FeedlyConnector("key", helper, pdf_max_mb=1)
        helper.api.report.read.return_value = {"id": "internal"}
        with patch.object(c, "_render_pdf", return_value=b"x" * (1024 * 1024 + 1)):
            c._attach_pdfs([{"stix_id": "report--x", "article_url": "https://a/b", "name": "T"}])
        helper.api.stix_domain_object.add_file.assert_not_called()


class TestBundleShape:
    def test_reshaped_bundle(self, connector):
        """
        Input: a raw Feedly bundle.
        Process: run fetch_bundle.
        Output: only Report and author identity remain, reshaped and marked.
        """
        with _serve(connector, _bundle(_report(1))):
            bundle = connector.fetch_bundle("stream/1", None)
        types_ = [o["type"] for o in bundle["objects"]]
        assert "indicator" not in types_ and types_.count("identity") == 1
        report = next(o for o in bundle["objects"] if o["type"] == "report")
        assert "labels" not in report
        assert report["object_refs"] == []
        assert report["description"] == "Story 1"
        assert CLEAR in report["object_marking_refs"]
        assert report["created_by_ref"].startswith("identity--")

    def test_article_url_skips_feedly_links(self):
        """
        Input: a Report with a Feedly link first.
        Process: extract the Report metadata.
        Output: the article link is chosen.
        """
        meta = conn._extract_report_meta(_bundle(_report(1)))
        assert meta[0]["article_url"] == "https://news.example/story-1"


class TestMicroservicesPath:
    def test_path_resolves_next_to_connector_folder(self):
        """
        In the repository the package is found in connectors/microservices.
        Input: the repository layout.
        Process: check where the classifier was imported from.
        Output: it is connectors/microservices.
        """
        assert (HERE.parent / "microservices" / "classify_report.py").is_file()
        assert conn.classify_report.__module__ == "microservices.classify_report"

    def test_compose_mounts_microservices_at_root(self):
        """
        The image runs from /app, so the code looks in /microservices.
        Input: the compose file and Dockerfile.
        Process: read the mount and work dir, resolve the import path in the image.
        Output: the package is mounted where the code looks for it.
        """
        compose = yaml.safe_load((HERE / "docker-compose.yml").read_text(encoding="utf-8"))
        service = compose["services"]["feedly"]
        assert "../microservices:/microservices:ro" in service["volumes"]
        assert service["build"] == "."
        dockerfile = (HERE / "Dockerfile").read_text(encoding="utf-8")
        assert "WORKDIR /app\n" in dockerfile
        image_file = "/app/feedly/opencti_connector/connector.py"
        assert os.path.normpath(os.path.join(os.path.dirname(image_file), "..", "..", "..")) \
            in ("/", "\\")


class TestConfigLayering:
    """Environment variables override config.yml; config.yml fills the rest."""

    @pytest.fixture
    def loader(self, tmp_path, monkeypatch):
        """
        Input: pytest tmp_path and monkeypatch.
        Process: clear the connector env vars and point the loader at a temporary connector folder.
        Output: the config_loader module and that folder.
        """
        from models.configs import config_loader

        for key in list(os.environ):
            if key.startswith(("OPENCTI_", "CONNECTOR_", "FEEDLY_")):
                monkeypatch.delenv(key, raising=False)
        root = tmp_path / "feedly"
        (root / "models" / "configs").mkdir(parents=True)
        fake_file = root / "models" / "configs" / "config_loader.py"
        monkeypatch.setattr(config_loader, "__file__", str(fake_file))
        return config_loader, root

    def _write_yaml(self, root):
        """
        Input: the temporary connector folder.
        Process: write a config.yml with all required values.
        Output: None.
        """
        (root / "config.yml").write_text(yaml.safe_dump({
            "opencti": {"url": "http://from-yaml:8080", "token": "yaml-token"},
            "connector": {"id": "yaml-id", "name": "Feedly"},
            "feedly": {"api_key": "yaml-key", "interval": 60},
        }), encoding="utf-8")

    def test_env_overrides_yaml(self, loader, monkeypatch):
        """
        Input: config.yml plus two env vars.
        Process: load the config.
        Output: env values win, the rest comes from config.yml.
        """
        config_loader, root = loader
        self._write_yaml(root)
        monkeypatch.setenv("OPENCTI_URL", "http://from-env:8080")
        monkeypatch.setenv("FEEDLY_INTERVAL", "15")
        config = config_loader.ConfigLoader()
        assert str(config.opencti.url).startswith("http://from-env:8080")
        assert config.feedly.interval == 15
        # Values not in the environment still come from config.yml.
        assert config.opencti.token == "yaml-token"
        assert config.feedly.api_key.get_secret_value() == "yaml-key"

    def test_yaml_used_when_env_empty(self, loader, monkeypatch):
        """
        Input: config.yml plus an empty OPENCTI_URL.
        Process: load the config.
        Output: the empty env var is ignored.
        """
        config_loader, root = loader
        self._write_yaml(root)
        monkeypatch.setenv("OPENCTI_URL", "")
        config = config_loader.ConfigLoader()
        assert str(config.opencti.url).startswith("http://from-yaml:8080")

    def test_env_over_dotenv_over_yaml(self, loader, monkeypatch):
        """
        Input: config.yml, .env and one env var.
        Process: load the config.
        Output: env beats .env, .env beats config.yml.
        """
        config_loader, root = loader
        self._write_yaml(root)
        (root / ".env").write_text(
            "OPENCTI_URL=http://from-dotenv:8080\nOPENCTI_TOKEN=dotenv-token\n"
            "FEEDLY_INTERVAL=30\n", encoding="utf-8")
        monkeypatch.setenv("FEEDLY_INTERVAL", "5")
        config = config_loader.ConfigLoader()
        assert config.feedly.interval == 5
        assert config.opencti.token == "dotenv-token"
        assert str(config.opencti.url).startswith("http://from-dotenv:8080")
        assert config.feedly.api_key.get_secret_value() == "yaml-key"

    @pytest.mark.skipif(
        tuple(int(p) for p in __import__("pydantic_settings").__version__.split(".")[:2]) < (2, 8),
        reason="FEEDLY_API_KEY needs env_nested_max_split (pydantic-settings 2.8+, pinned 2.9.1)",
    )
    def test_env_only(self, loader, monkeypatch):
        """
        Input: env vars only.
        Process: load the config.
        Output: the values and defaults are used.
        """
        config_loader, _root = loader
        monkeypatch.setenv("OPENCTI_URL", "http://from-env:8080")
        monkeypatch.setenv("OPENCTI_TOKEN", "env-token")
        monkeypatch.setenv("FEEDLY_API_KEY", "env-key")
        config = config_loader.ConfigLoader()
        assert config.opencti.token == "env-token"
        assert config.feedly.interval == 60
