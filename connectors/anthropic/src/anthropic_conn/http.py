"""Polite HTTP fetching for the Anthropic connector.

One requests.Session, a fixed User-Agent with no personal details, a delay
between requests to the same host, and a byte cap per response. ASCII only.
"""

import time
from urllib.parse import urlparse

import requests


class FetchError(Exception):
    """A request failed (network, HTTP status >= 400, or over the size cap)."""


class TooLarge(FetchError):
    """The response body is larger than the caller's cap."""


class Fetcher:
    """HTTP client with per-host politeness and size caps."""

    def __init__(self, user_agent, request_delay=3.0, timeout=60, session=None):
        """
        Input:  user_agent string; request_delay seconds between two requests
                to the same host; timeout seconds per request; optional session
                (tests pass a fake).
        Process: keep a session and a last-request time per host.
        Output: Fetcher.
        """
        self.session = session or requests.Session()
        self.session.headers["User-Agent"] = user_agent
        self.delay = float(request_delay)
        self.timeout = timeout
        self._last = {}

    def _wait(self, url):
        """
        Input:  url about to be requested.
        Process: sleep until request_delay has passed since the last request to
                 the same host.
        Output: None.
        """
        host = urlparse(url).netloc.lower()
        last = self._last.get(host)
        if last is not None:
            gap = self.delay - (time.monotonic() - last)
            if gap > 0:
                time.sleep(gap)
        self._last[host] = time.monotonic()

    def get(self, url, max_bytes=5 * 1024 * 1024):
        """
        Input:  url; max_bytes cap on the body.
        Process: GET with redirects followed, streamed, stopped at the cap.
        Output: (final_url, content_type, body_bytes).
        Raises: TooLarge over the cap; FetchError on any other failure.
        """
        self._wait(url)
        try:
            resp = self.session.get(url, timeout=self.timeout, stream=True, allow_redirects=True)
        except requests.RequestException as exc:
            raise FetchError(f"{type(exc).__name__}: {exc}") from exc
        try:
            if resp.status_code >= 400:
                raise FetchError(f"HTTP {resp.status_code} for {url}")
            length = resp.headers.get("Content-Length")
            if length and length.isdigit() and int(length) > max_bytes:
                raise TooLarge(f"{url} is {int(length)} bytes (cap {max_bytes})")
            chunks, total = [], 0
            for chunk in resp.iter_content(chunk_size=65536):
                total += len(chunk)
                if total > max_bytes:
                    raise TooLarge(f"{url} exceeds {max_bytes} bytes")
                chunks.append(chunk)
            ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            return resp.url, ctype, b"".join(chunks)
        finally:
            resp.close()

    def get_text(self, url, max_bytes=5 * 1024 * 1024):
        """
        Input:  url; max_bytes cap.
        Process: get() and decode as UTF-8 (replacing bad bytes).
        Output: (final_url, text).
        """
        final, _ctype, body = self.get(url, max_bytes)
        return final, body.decode("utf-8", errors="replace")
