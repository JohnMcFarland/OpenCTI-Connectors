"""
The Local OpenCTI connector.

External-import connector that ingests crime and immigration articles from
The Local's English-language European editions (thelocal.se, .de, .fr, .dk,
.it, .es, .at, .ch, .no) as OpenCTI Reports, one per article, each with a
PDF of the article attached.

Built on the shared connector kit (microservices/report_connector.py), which
does the writing, the PDF, the report type, the freshness gate, the cap, the
run loop and the dry run. This file holds only the source-specific parts:

- Discovery: the publisher's per-edition tag RSS feeds,
  {feed_base}/{edition}/{tag} (default feed_base https://feeds.thelocal.com/rss).
  THE_LOCAL_EDITIONS (default se,de,fr,dk,it,es,at,ch,no) x THE_LOCAL_TAGS
  (default crime,immigration). Each feed lists the latest 20 items of that
  tag; an article listed under several tags is read once. The tag feeds are
  the scope rule: only crime and immigration coverage is listed.
- Per article: only items whose feed date is inside the freshness window are
  loaded (request_delay apart), so a poll stays bounded. One GET of the
  article page gives the title (og:title), the dek (og:description), the
  published time (article:published_time), the author and the body
  (.article-single__content with the newsletter form and ad slots removed).
- Membership articles: the site marks them article:content_tier "locked".
  Their body is normally served in full; one whose page has under 200
  characters of body text is skipped ("members-only, no usable body") and
  counted in the cycle log.
- Promotion: the publisher's newsletters ("Inside Sweden" etc.), word-of-the-day
  and puzzle posts, podcasts, membership and partner content are skipped by
  THE_LOCAL_PROMO_EXCLUDE on the title and URL slug.

Targets pycti==6.9.13. ASCII only.
"""

import html as html_mod
import os
import re
import sys
import time
from datetime import datetime, timezone

import feedparser
import requests
from bs4 import BeautifulSoup
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.freshness import is_fresh  # noqa: E402
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    MIN_BODY_CHARS,
    Article,
    ReportConnector,
)

# Browser User-Agent for feed and page requests (the origin is CDN-fronted).
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

DEFAULT_EDITIONS = "se,de,fr,dk,it,es,at,ch,no"
DEFAULT_TAGS = "crime,immigration"

# Article body container, then blocks removed from it before rendering.
BODY_SELECTOR = ".article-single__content"
STRIP_SELECTORS = [
    "script", "style", "iframe", "noscript", "form",
    ".tl-newsletter-form", ".tl-ad-container", ".thelocal-ad-slot", ".member-container",
]

# Default promotion rule: the publisher's newsletters, language and puzzle
# posts, podcasts, membership and partner content. Matched
# case-insensitively against the title and the slug (hyphens as spaces).
DEFAULT_PROMO_EXCLUDE = (
    r"word of the day|crossword|word search|"
    r"\binside (sweden|germany|france|denmark|italy|spain|austria|switzerland|norway)\b|"
    r"behind the scenes at the local|newsletter|\bpodcast\b|\bquiz\b|\bwebinar\b|"
    r"\bmembership\b|\bmembers'? (event|offer)|partner content|\bsponsored\b"
)


def _strip_html(value):
    """
    Input:  a string that may contain tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html_mod.unescape(no_tags)).strip()


def _slug(url):
    """
    Input:  an article URL.
    Process: last path segment.
    Output: slug string ("" when none).
    """
    return (url or "").rstrip("/").rsplit("/", 1)[-1]


def _split(value):
    """
    Input:  a comma-separated setting.
    Process: split, trim, lower-case, drop empties, keep order, de-duplicate.
    Output: list of strings.
    """
    out = []
    for part in str(value or "").split(","):
        part = part.strip().lower()
        if part and part not in out:
            out.append(part)
    return out


def _iso(value):
    """
    Input:  an ISO 8601 string with an offset (or None).
    Process: parse; convert to UTC; a year before 2000 counts as no date.
    Output: ISO 8601 string with +00:00, or None.
    """
    try:
        dt = datetime.fromisoformat((value or "").strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    if dt.year < 2000:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _feed_published(entry):
    """
    Input:  a feedparser entry.
    Process: the parsed published date (UTC).
    Output: ISO 8601 string with +00:00, or None.
    """
    parsed = entry.get("published_parsed") or entry.get("updated_parsed")
    if not parsed:
        return None
    try:
        dt = datetime(*parsed[:6], tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00") if dt.year >= 2000 else None


def compile_rule(raw, name, default=""):
    """
    Input:  a raw regex setting, the setting name, its default.
    Process: empty = default; "off" = no rule; else compile case-insensitively.
    Output: compiled regex or None.
    Raises: RuntimeError on an invalid regex (fail-closed at start).
    """
    raw = str(raw or "").strip() or default.strip()
    if raw.lower() == "off" or not raw:
        return None
    try:
        return re.compile(raw, re.IGNORECASE)
    except re.error as exc:
        raise RuntimeError(f"{name} is not a valid regex ({exc}): {raw!r}. Refusing to start.")


def _meta(soup, key):
    """
    Input:  a parsed page and a meta property/name.
    Process: first <meta property=key> or <meta name=key>.
    Output: its content, stripped ("" when absent).
    """
    tag = soup.find("meta", attrs={"property": key}) or soup.find("meta", attrs={"name": key})
    return (tag.get("content") or "").strip() if tag else ""


def parse_page(page_html):
    """
    Input:  the article page HTML.
    Process: read title, dek, published time, author, content tier and the
             cleaned body HTML of BODY_SELECTOR.
    Output: dict(title, description, published, author, tier, html).
    """
    soup = BeautifulSoup(page_html or "", "lxml")
    title = _meta(soup, "og:title")
    if not title:
        h1 = soup.find("h1")
        title = h1.get_text(" ", strip=True) if h1 else ""
    body_html = ""
    node = soup.select_one(BODY_SELECTOR)
    if node is not None:
        for sel in STRIP_SELECTORS:
            for el in node.select(sel):
                el.decompose()
        body_html = node.decode_contents().strip()
    return {
        "title": _strip_html(title),
        "description": _strip_html(_meta(soup, "og:description") or _meta(soup, "description")),
        "published": _iso(_meta(soup, "article:published_time")),
        "author": _meta(soup, "og:article:author") or _meta(soup, "twitter:data1"),
        "tier": _meta(soup, "article:content_tier").lower(),
        "html": body_html,
    }


class TheLocalConnector(ReportConnector):
    """Mirrors The Local crime and immigration articles into Reports (source parts only)."""

    NAME = "The Local"
    AUTHOR_DESCRIPTION = ("The Local: English-language news from European countries (Sweden, Germany, "
                          "France, Denmark, Italy, Spain, Austria, Switzerland, Norway). Source "
                          "organization for ingested reports.")
    FILE_PREFIX = "the-local"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source article on The Local"
    MAIN_FILE = __file__

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the source settings (fail-closed on a bad regex or an
                 empty edition/tag list); prepare the HTTP session.
        Output: None.
        """
        self.feed_base = get_config_variable(
            "THE_LOCAL_FEED_BASE", ["the_local", "feed_base"], config,
            default="https://feeds.thelocal.com/rss").rstrip("/")
        self.editions = _split(get_config_variable(
            "THE_LOCAL_EDITIONS", ["the_local", "editions"], config, default="")) or _split(DEFAULT_EDITIONS)
        self.tags = _split(get_config_variable(
            "THE_LOCAL_TAGS", ["the_local", "tags"], config, default="")) or _split(DEFAULT_TAGS)
        self.promo_re = compile_rule(get_config_variable(
            "THE_LOCAL_PROMO_EXCLUDE", ["the_local", "promo_exclude"], config, default=""),
            "THE_LOCAL_PROMO_EXCLUDE", DEFAULT_PROMO_EXCLUDE)
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": BROWSER_UA})
        self.feeds_failed = 0

    def feed_url(self, edition, tag):
        """Input: an edition code and a tag. Output: that tag feed's URL."""
        return f"{self.feed_base}/{edition}/{tag}"

    def read_feed(self, url):
        """
        Input:  a feed URL.
        Process: GET and parse it.
        Output: list of entries, or None on a fetch, HTTP or parse error.
        """
        try:
            resp = self.session.get(url, timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001
            self.log("warning", f"Failed to fetch feed {url}: {exc}")
            return None
        feed = feedparser.parse(resp.content)
        if feed.bozo and not feed.entries:
            self.log("warning", f"Feed {url} parse error with no entries: {feed.bozo_exception}")
            return None
        return list(feed.entries)

    def list_feeds(self):
        """
        Input:  none.
        Process: read every edition x tag feed (request_delay apart); merge by
                 article URL, keeping the edition and every tag it was listed
                 under.
        Output: list of item dicts (url, title, feed_published, summary,
                edition, tags), or None when every feed failed.
        """
        merged, ok, self.feeds_failed = {}, 0, 0
        first = True
        for edition in self.editions:
            for tag in self.tags:
                if not first:
                    time.sleep(self.request_delay)
                first = False
                entries = self.read_feed(self.feed_url(edition, tag))
                if entries is None:
                    self.feeds_failed += 1
                    continue
                ok += 1
                for e in entries:
                    url = (e.get("link") or "").strip()
                    if not url:
                        continue
                    if url in merged:
                        if tag not in merged[url]["tags"]:
                            merged[url]["tags"].append(tag)
                        continue
                    merged[url] = {"url": url, "title": _strip_html(e.get("title", "")),
                                   "feed_published": _feed_published(e),
                                   "summary": _strip_html(e.get("summary", "")),
                                   "edition": edition, "tags": [tag]}
        if ok == 0:
            return None
        return list(merged.values())

    def load_page(self, item):
        """
        Input:  an item dict.
        Process: GET the article page and parse it.
        Output: the item with a "page" dict, or with an "error" string.
        """
        try:
            resp = self.session.get(item["url"], timeout=60)
            resp.raise_for_status()
        except Exception as exc:  # noqa: BLE001
            return dict(item, error=str(exc)[:200])
        return dict(item, page=parse_page(resp.text))

    def fetch_items(self):
        """
        Input:  none.
        Process: list the tag feeds; load the page of each item that is fresh
                 by its feed date and not a promotion (request_delay apart);
                 other items are returned as listed (the kit skips them).
        Output: list of item dicts, or None when every feed failed.
        """
        listed = self.list_feeds()
        if listed is None:
            self.log("error", "All tag feeds failed; skipping this cycle.")
            return None
        items = []
        for item in listed:
            if self.is_promotion(item) or not is_fresh(item["feed_published"])[0]:
                items.append(item)
                continue
            time.sleep(self.request_delay)
            items.append(self.load_page(item))
        return items

    def item_url(self, item):
        """Input: an item dict. Output: its article URL ("" when missing)."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: an item dict. Output: the page's published time, else the feed date."""
        return (item.get("page") or {}).get("published") or item.get("feed_published")

    def is_promotion(self, item):
        """
        Input:  an item dict.
        Process: the promotion regex on the title and the slug (hyphens as spaces).
        Output: True for a publisher promotion post.
        """
        if self.promo_re is None:
            return False
        title = (item.get("page") or {}).get("title") or item.get("title") or ""
        slug = _slug(item.get("url")).replace("-", " ")
        return bool(self.promo_re.search(title) or self.promo_re.search(slug))

    def body_text(self, item):
        """Input: an item dict. Output: plain text of its page body ("" when none)."""
        return _strip_html((item.get("page") or {}).get("html") or "")

    def skip_reason(self, item):
        """
        Input:  an item dict.
        Process: promotion, then the kit's checks (no URL, freshness), then a
                 failed page load, then a page with no usable body (members-
                 only when the page says "locked").
        Output: a reason string, or None when the item may be written.
        """
        if self.is_promotion(item):
            return "publisher promotion"
        why = super().skip_reason(item)
        if why:
            return why
        if item.get("error"):
            return f"article page unavailable ({item['error']})"
        page = item.get("page") or {}
        if len(self.body_text(item)) < MIN_BODY_CHARS:
            return "members-only, no usable body" if page.get("tier") == "locked" else "no usable body"
        return None

    def build_article(self, item):
        """
        Input:  an item dict (with its page loaded).
        Process: title, body, description "Edition: <code>. Tags: <tags>." +
                 the dek, author for the byline.
        Output: Article.
        """
        page = item.get("page") or {}
        url = item["url"]
        text = self.body_text(item)
        author = (page.get("author") or "").strip()
        dek = page.get("description") or item.get("summary") or text[:500]
        summary = (f"The Local ({item.get('edition', '')}). Tags: {', '.join(item.get('tags') or [])}. "
                   + (f"By {author}. " if author else "") + dek)
        return Article(
            url=url,
            title=page.get("title") or item.get("title") or url,
            published=self.item_published(item),
            summary=summary.strip()[:MAX_DESCRIPTION_CHARS],
            html=page.get("html") or "",
            text=text,
            byline={"author": author} if author else None,
        )

    def describe_cycle(self, items):
        """Input: the items. Output: feed and skip counts, for the log."""
        loaded = sum(1 for i in items if "page" in i)
        locked = sum(1 for i in items if (i.get("page") or {}).get("tier") == "locked")
        thin = sum(1 for i in items if "page" in i and len(self.body_text(i)) < MIN_BODY_CHARS)
        return (f"{len(self.editions)} editions x {len(self.tags)} tags ({self.feeds_failed} feeds failed), "
                f"{loaded} pages loaded, {locked} members articles, {thin} without usable body")

    def startup_check(self):
        """Input: none. Process: probe the first edition's first tag feed (non-fatal). Output: None."""
        url = self.feed_url(self.editions[0], self.tags[0])
        entries = self.read_feed(url)
        if entries is None:
            self.log("error", f"Feed {url} unreachable at startup; retrying next cycle.")
        else:
            self.log("info", f"Feed reachable at {url}: {len(entries)} items.")


if __name__ == "__main__":
    try:
        sys.exit(TheLocalConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
