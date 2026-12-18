"""Unit tests for make_pdf.render_html_pdf (the pdf-renderer /render/html client)."""

from unittest.mock import patch

import make_pdf


def test_render_html_pdf_posts_html_payload():
    with patch.object(make_pdf, "_post_render", return_value=b"%PDF-1.7") as post:
        out = make_pdf.render_html_pdf("<p>Body</p>", "Title", "https://example.org/a",
                                       "Demo", byline={"publisher": "Pub"}, timeout=90)
    assert out == b"%PDF-1.7"
    path, payload, timeout = post.call_args[0]
    assert path == "/render/html" and timeout == 90
    assert payload == {"html": "<p>Body</p>", "title": "Title", "source_url": "https://example.org/a",
                       "connector": "Demo", "byline": {"publisher": "Pub"}, "min_chars": 0, "timeout": 90}


def test_render_html_pdf_defaults():
    with patch.object(make_pdf, "_post_render", return_value=b"%PDF") as post:
        make_pdf.render_html_pdf("<p>x</p>", "T", "u", "C")
    _path, payload, timeout = post.call_args[0]
    assert payload["byline"] == {} and payload["min_chars"] == 0 and timeout == 120


def _post_with_status(monkeypatch, code):
    """Input: an HTTP status. Process: make urlopen raise it. Output: the exception _post_render raised."""
    import io
    import urllib.error
    import urllib.request

    def fail(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, code, "x", {}, io.BytesIO(b"detail"))

    monkeypatch.setattr(urllib.request, "urlopen", fail)
    try:
        make_pdf._post_render("/render/html", {"html": "x"}, 10)
    except Exception as exc:  # noqa: BLE001 - returned for the assertions
        return exc
    return None


def test_413_is_a_content_failure(monkeypatch):
    assert isinstance(_post_with_status(monkeypatch, 413), make_pdf.ContentUnavailable)


def test_403_and_422_are_content_failures(monkeypatch):
    assert isinstance(_post_with_status(monkeypatch, 403), make_pdf.ContentUnavailable)
    assert isinstance(_post_with_status(monkeypatch, 422), make_pdf.ContentUnavailable)


def test_5xx_is_a_renderer_outage(monkeypatch):
    assert isinstance(_post_with_status(monkeypatch, 503), make_pdf.RendererUnavailable)
