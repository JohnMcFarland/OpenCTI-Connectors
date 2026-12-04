"""Test setup for the Anthropic connector (offline; no OpenCTI, no network).

Synthetic fixtures reproduce the markup seen on the live sites on 2026-12-03
(meta tags, the Team dt/dd pair, call-to-action links); they are not copies
of Anthropic's pages. pycti is stubbed when it is not installed. ASCII only.
"""

import os
import sys
import types
from collections import namedtuple

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

# pycti stub: report.write_report only needs File.
if "pycti.api.opencti_api_client" not in sys.modules:
    try:
        import pycti.api.opencti_api_client  # noqa: F401
    except ImportError:
        mod = types.ModuleType("pycti.api.opencti_api_client")
        mod.File = namedtuple("File", "name data mime")
        sys.modules.setdefault("pycti", types.ModuleType("pycti"))
        sys.modules.setdefault("pycti.api", types.ModuleType("pycti.api"))
        sys.modules["pycti.api.opencti_api_client"] = mod

from anthropic_conn.http import FetchError, TooLarge  # noqa: E402

PDF = b"%PDF-1.4 fake pdf body"


def article(title, published=None, og_type="article", team_href=None, team=None,
            links=(), description="Summary text.", body="Body text."):
    """Build a synthetic anthropic.com article page."""
    metas = [f'<meta property="og:title" content="{title}"/>',
             f'<meta property="og:description" content="{description}"/>']
    if og_type:
        metas.append(f'<meta property="og:type" content="{og_type}"/>')
    if published:
        metas.append(f'<meta property="article:published_time" content="{published}"/>')
    team_html = ""
    if team:
        team_html = (f'<dl><div><dt class="x_label">Team</dt><dd class="x_value">'
                     f'<a class="x_link" href="{team_href}">{team}</a></dd></div></dl>')
    link_html = "".join(f'<a href="{h}">{t}</a> ' for h, t in links)
    return (f"<html><head><title>{title} \\ Anthropic</title>{''.join(metas)}</head>"
            f"<body><main id=\"main-content\"><article><h1>{title}</h1>{team_html}"
            f"<p>{body}</p>{link_html}</article></main></body></html>")


class FakeFetcher:
    """Serves canned responses: url -> (final_url, content_type, bytes)."""

    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def get(self, url, max_bytes=5 * 1024 * 1024):
        self.calls.append(url)
        if url not in self.pages:
            raise FetchError(f"HTTP 404 for {url}")
        final, ctype, body = self.pages[url]
        if isinstance(body, str):
            body = body.encode("utf-8")
        if len(body) > max_bytes:
            raise TooLarge(f"{url} too large")
        return final, ctype, body

    def get_text(self, url, max_bytes=5 * 1024 * 1024):
        final, _c, body = self.get(url, max_bytes)
        return final, body.decode("utf-8")


class FakeApi:
    """Records OpenCTI calls; report.read finds ids listed in `existing`."""

    def __init__(self, existing=()):
        api = self
        self.existing = set(existing)
        self.reports, self.refs, self.queued = [], [], []

        class _Report:
            def read(self, id=None):
                return {"id": id} if id in api.existing else None

            def create(self, **kw):
                api.reports.append(kw)
                return {"id": kw["stix_id"]}

        class _Ref:
            def create(self, **kw):
                api.refs.append(kw)
                return {"id": "ref-%d" % len(api.refs)}

        self.report = _Report()
        self.external_reference = _Ref()


@pytest.fixture
def logs():
    """Collects (level, message) pairs."""
    return []


@pytest.fixture
def log(logs):
    """Logger callable writing into logs."""
    return lambda level, msg: logs.append((level, msg))
