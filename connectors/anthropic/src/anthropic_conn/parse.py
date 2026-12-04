"""HTML helpers for the Anthropic connector: links, meta tags, team, URLs.

BeautifulSoup with the stdlib html.parser (no lxml needed). Anthropic's CSS
class names are hashed and change on redeploy, so nothing here depends on
them: only tags, ids, meta properties and visible text. ASCII only.
"""

import html as html_mod
import json
import re
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup


def soup_of(page_html):
    """
    Input:  page HTML (str).
    Process: parse with the stdlib parser.
    Output: BeautifulSoup.
    """
    return BeautifulSoup(page_html, "html.parser")


def canonical_url(url):
    """
    Input:  an absolute URL.
    Process: lower-case scheme and host, force https for anthropic hosts,
             drop the fragment and any utm_* query parameters, drop a trailing
             "index.html" (alignment.anthropic.com links use both forms).
    Output: the canonical URL string used for the Report id and dedup.
    """
    p = urlparse(url.strip())
    scheme = (p.scheme or "https").lower()
    host = p.netloc.lower()
    if host.endswith("anthropic.com") or host.endswith("claude.com") or host == "transformer-circuits.pub":
        scheme = "https"
    path = p.path or "/"
    if path.endswith("/index.html"):
        path = path[: -len("index.html")]
    query = urlencode([(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
                       if not k.lower().startswith("utm_")])
    return urlunparse((scheme, host, path, "", query, ""))


def links(page_html, base_url):
    """
    Input:  page HTML; the page's own URL (for relative links).
    Process: every <a href>, made absolute, with its visible text.
    Output: list of (absolute_url, text) in page order (duplicates kept).
    """
    out = []
    for a in soup_of(page_html).find_all("a", href=True):
        href = a["href"].strip()
        if not href or href.startswith(("mailto:", "javascript:", "tel:")):
            continue
        text = " ".join(a.get_text(" ", strip=True).split())
        out.append((urljoin(base_url, href), text))
    return out


def meta(page_html):
    """
    Input:  page HTML.
    Process: read the meta tags and JSON-LD the connector uses.
    Output: dict with keys title, og_title, og_type, description, published_time,
            modified_time, ld_date_published (missing keys are None).
    """
    soup = soup_of(page_html)

    def prop(*names):
        for name in names:
            tag = soup.find("meta", attrs={"property": name}) or soup.find("meta", attrs={"name": name})
            if tag and tag.get("content"):
                return html_mod.unescape(tag["content"]).strip()
        return None

    ld_date = None
    for block in soup.find_all("script", attrs={"type": "application/ld+json"}):
        try:
            data = json.loads(block.string or "")
        except (TypeError, ValueError):
            continue
        for node in (data if isinstance(data, list) else [data]):
            if isinstance(node, dict) and node.get("datePublished"):
                ld_date = str(node["datePublished"])
                break
        if ld_date:
            break
    if ld_date is None:  # Next.js pages sometimes inline it outside a ld+json tag
        m = re.search(r'"datePublished"\s*:\s*"([^"]+)"', page_html)
        ld_date = m.group(1) if m else None

    title_tag = soup.find("title")
    h1 = soup.find("h1")
    return {
        "title": " ".join(h1.get_text(" ", strip=True).split()) if h1 else (
            title_tag.get_text(strip=True) if title_tag else None),
        "og_title": prop("og:title"),
        "og_type": prop("og:type"),
        "description": prop("og:description", "description"),
        "published_time": prop("article:published_time"),
        "modified_time": prop("article:modified_time"),
        "ld_date_published": ld_date,
        "data_published": _data_published(page_html),
    }


def _data_published(page_html):
    """
    Input:  page HTML.
    Process: the Alignment blog's author block. Older posts carry
             data-published="April 23, 2025" on it; others put the date as the
             text of an element inside it (<span>, <div>, a floated <div>).
             Only that block is read, never the rest of the body.
    Output: the date text or None.
    """
    m = re.search(r'data-published="([^"]+)"', page_html)
    if m and m.group(1).strip():
        return html_mod.unescape(m.group(1)).strip()
    m = re.search(r'class="section-authors"', page_html)
    if not m:
        return None
    block = page_html[m.end(): m.end() + 1500]
    # Any element's text inside the block: <span>, <div> or <div style="float:
    # right;"> have all been seen.
    d = re.search(r">\s*((?:January|February|March|April|May|June|July|August|September|"
                  r"October|November|December)\s+\d{1,2},\s+\d{4})\s*<", block)
    return d.group(1) if d else None


def team(page_html):
    """
    Input:  research article HTML.
    Process: find the "Team" term in the article's details list and read the
             linked team name (href /research/team/<slug>).
    Output: team name (e.g. "Societal Impacts") or None.
    """
    m = re.search(
        r'>\s*Team\s*</dt>\s*<dd[^>]*>\s*<a[^>]*href="/(?:research/team/[^"]+|science|engineering)"[^>]*>([^<]+)</a>',
        page_html)
    return html_mod.unescape(m.group(1)).strip() if m else None


def visible_text(page_html, limit=20000):
    """
    Input:  page HTML; limit on characters returned.
    Process: drop script/style/nav/footer, collapse whitespace.
    Output: the page's visible text (first `limit` characters).
    """
    soup = soup_of(page_html)
    for tag in soup(["script", "style", "noscript", "nav", "footer", "header"]):
        tag.decompose()
    text = " ".join(soup.get_text(" ", strip=True).split())
    return text[:limit]


def plain_description(text, limit=2000):
    """
    Input:  any text (may contain markup or URLs).
    Process: strip tags, remove http(s) URLs (no live links), collapse
             whitespace, cut at `limit` characters on a word boundary.
    Output: plain text.
    """
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = html_mod.unescape(text)
    text = re.sub(r"https?://\S+", "", text)
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0]
    return cut.rstrip(" ,;:") + "..."
