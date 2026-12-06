"""
Gridwatch source profiles and parsers (no network, no OpenCTI).

Everything here works on bytes or text that the connector already fetched, so
it can be tested offline with small saved fixtures:

- load_profiles(): read and validate sources.yml (one profile per publisher);
  an invalid profile is reported and left out, the others still load.
- matches_filter(): include/exclude keyword filter on folded text (accents
  removed, lower case), so ASCII terms in sources.yml match German, Swedish,
  Danish, French and Dutch titles.
- parse_date_text() / find_dates(): dates in ISO, numeric European and
  month-name forms (en, de, fr, nl, da, sv).
- parse_feed(), parse_listing(), parse_sitemap(), parse_pdf_links(),
  parse_watched_page(), parse_datagouv(): one parser per discovery kind; each
  returns item dicts.
- extract_page(): title, date, summary, body HTML/text and the main PDF link
  of a publication page.

ASCII only: non-ASCII characters appear as \\u escapes.
"""

import gzip
import html as html_mod
import json
import re
import unicodedata
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
from xml.etree import ElementTree

import feedparser
import yaml
from bs4 import BeautifulSoup

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

KINDS = ("feed", "listing", "sitemap", "pdf_on_page", "watched_page", "datagouv")

PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{1,40}$")

# Keys every profile may carry; anything else is reported as unknown.
PROFILE_KEYS = {
    "name", "description", "kind", "urls", "language", "enabled", "allowed_hosts",
    "include", "exclude", "max_items", "date_from_page", "content_selectors",
    "strip_selectors", "body_json_key", "pdf_link_selector",
    # listing
    "item_selector", "link_selector", "link_re", "date_selector", "date_attr",
    "summary_selector",
    # sitemap
    "url_date_re",
    # pdf_on_page
    "pdf_link_re",
    # watched_page
    "update_date_re", "title",
}

DEFAULT_CONTENT_SELECTORS = ["article", "main", "#content", "body"]
# "form" is not stripped: some sites (ASP.NET) wrap the whole page in one form.
DEFAULT_STRIP_SELECTORS = ["script", "style", "noscript", "nav", "header", "footer",
                           "iframe", "aside", "button"]

# Folded month names (accents removed, lower case) -> month number.
MONTHS = {}
for _num, _names in enumerate([
        "january jan januar janvier januari janv jan.",
        "february feb februar fevrier februari fevr feb.",
        "march mar maerz marz mars maart marts mrt",
        "april apr avril",
        "may mai mei maj",
        "june jun juni juin",
        "july jul juli juillet juil",
        "august aug aout augustus augusti",
        "september sep sept septembre",
        "october oct oktober octobre okt",
        "november nov novembre",
        "december dec dezember decembre dez",
], start=1):
    for _name in _names.split():
        MONTHS[_name.rstrip(".")] = _num

_MONTH_RE = "|".join(sorted(MONTHS, key=len, reverse=True))
DATE_PATTERNS = [
    # 2026-11-30, 2026-11-30T08:00:00+01:00
    ("iso", re.compile(r"\b(\d{4})-(\d{2})-(\d{2})(?:[t ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?"
                       r"(z|[+-]\d{2}:?\d{2})?)?")),
    # 30.11.2026, 5.10.2026, 30/11/2026, 26-11-2026 08:00 (a time is taken as UTC)
    ("dmy", re.compile(r"\b(\d{1,2})[./-](\d{1,2})[./-](\d{4})\b(?:,?\s+(\d{1,2}):(\d{2}))?")),
    # 30 November 2026, 4. Dezember 2026, 1er decembre 2026
    ("d_month_y", re.compile(r"\b(\d{1,2})(?:\.|er)?\s+(" + _MONTH_RE + r")\.?,?\s+(\d{4})\b")),
    # November 30, 2026; November 30 , 2026; Dec 04 2026
    ("month_d_y", re.compile(r"\b(" + _MONTH_RE + r")\.?\s+(\d{1,2})\s*,?\s+(\d{4})\b")),
]

# Characters NFKD does not decompose to ASCII.
FOLD_EXTRA = {"\u00df": "ss", "\u00f8": "o", "\u00d8": "o", "\u00e6": "ae",
              "\u00c6": "ae", "\u0153": "oe", "\u2013": "-", "\u2014": "-"}

# Link texts that do not describe the document.
GENERIC_LINK_TEXT = ("download", "herunterladen", "pdf", "hent", "ladda ned", "telecharger",
                     "file", "datei")


class ProfileError(ValueError):
    """Input: a message. Process: raised for an invalid profile. Output: exception."""


class Profile(dict):
    """
    One validated source profile (a dict with attribute access for the keys
    used most). Keys: id, name, description, kind, urls, language, enabled,
    allowed_hosts, include, exclude, max_items, date_from_page and the
    kind-specific options listed in PROFILE_KEYS.
    """

    @property
    def id(self):
        """Input: none. Output: the profile id."""
        return self["id"]

    @property
    def name(self):
        """Input: none. Output: the publisher name (Report author)."""
        return self["name"]

    @property
    def kind(self):
        """Input: none. Output: the discovery kind."""
        return self["kind"]


# --------------------------------------------------------------------------- #
# Text helpers
# --------------------------------------------------------------------------- #

def fold(text):
    """
    Input:  any text (or None).
    Process: replace characters NFKD keeps (sharp s, o-slash, ae), drop
             combining accents, lower-case, collapse whitespace.
    Output: folded ASCII-ish text for keyword and month matching.
    """
    value = "".join(FOLD_EXTRA.get(ch, ch) for ch in (text or ""))
    value = unicodedata.normalize("NFKD", value)
    value = "".join(ch for ch in value if not unicodedata.combining(ch))
    return re.sub(r"\s+", " ", value.lower()).strip()


def clean_text(value):
    """
    Input:  a string that may hold tags and entities (or None).
    Process: remove tags, decode entities, collapse whitespace.
    Output: plain text.
    """
    if not value:
        return ""
    no_tags = re.sub(r"<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", html_mod.unescape(no_tags)).strip()


def decode_html(raw, declared=None):
    """
    Input:  response bytes and the declared charset (or None).
    Process: decode as the declared charset or UTF-8; when that fails (some
             pages declare UTF-8 but send Windows-1252), fall back to cp1252.
    Output: text.
    """
    for enc in [declared, "utf-8"]:
        if not enc:
            continue
        try:
            return raw.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("cp1252", errors="replace")


def matches_filter(profile, *texts):
    """
    Input:  a profile and the texts to test (title, summary, URL ...).
    Process: fold the joined texts; keep when no include term is set or at
             least one include term occurs, and no exclude term occurs.
    Output: True when the item is kept.
    """
    hay = fold(" ".join(t for t in texts if t))
    include = [fold(t) for t in profile.get("include") or []]
    exclude = [fold(t) for t in profile.get("exclude") or []]
    if include and not any(term in hay for term in include):
        return False
    return not any(term in hay for term in exclude)


def host_allowed(url, allowed_hosts):
    """
    Input:  a URL and the profile's allowed hosts.
    Process: http(s) only; the host must equal one listed host (case-insensitive).
    Output: True when the URL may be downloaded.
    """
    parsed = urlparse(url or "")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    return parsed.hostname.lower() in {h.lower() for h in allowed_hosts or []}


# --------------------------------------------------------------------------- #
# Dates
# --------------------------------------------------------------------------- #

def _iso(year, month, day, hour=0, minute=0, second=0):
    """
    Input:  date parts (ints).
    Process: build a UTC datetime; invalid parts give None.
    Output: ISO 8601 string with +00:00, or None.
    """
    try:
        dt = datetime(int(year), int(month), int(day), int(hour or 0), int(minute or 0),
                      int(second or 0), tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    if not 1990 <= dt.year <= 2100:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def parse_iso(value):
    """
    Input:  an ISO 8601 string (Z or offset allowed) or None.
    Process: datetime.fromisoformat; naive values are UTC; converted to UTC.
    Output: ISO 8601 string with +00:00, or None.
    """
    raw = (value or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def find_dates(text):
    """
    Input:  any text.
    Process: fold it and collect every date in the forms of DATE_PATTERNS,
             in order of appearance.
    Output: list of ISO 8601 strings.
    """
    folded = fold(text)
    found = []
    for kind, pattern in DATE_PATTERNS:
        for m in pattern.finditer(folded):
            if kind == "iso":
                full = parse_iso(m.group(0).upper()) if m.group(4) else None
                value = full or _iso(m.group(1), m.group(2), m.group(3))
            elif kind == "dmy":
                value = _iso(m.group(3), m.group(2), m.group(1), m.group(4), m.group(5))
            elif kind == "d_month_y":
                value = _iso(m.group(3), MONTHS.get(m.group(2)), m.group(1))
            else:
                value = _iso(m.group(3), MONTHS.get(m.group(1)), m.group(2))
            if value:
                found.append((m.start(), value))
    return [v for _, v in sorted(found)]


def parse_date_text(text):
    """
    Input:  a text holding a date (or None).
    Process: the first date find_dates() finds.
    Output: ISO 8601 string, or None.
    """
    dates = find_dates(text or "")
    return dates[0] if dates else None


def http_date(value):
    """
    Input:  an HTTP date header ("Mon, 04 May 2026 17:14:38 GMT") or None.
    Process: email.utils parsing.
    Output: ISO 8601 string, or None.
    """
    from email.utils import parsedate_to_datetime
    try:
        dt = parsedate_to_datetime(value) if value else None
    except (TypeError, ValueError, IndexError):
        dt = None
    if dt is None:
        return None
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


# --------------------------------------------------------------------------- #
# Profiles
# --------------------------------------------------------------------------- #

def _as_list(value, key):
    """
    Input:  a YAML value and its key.
    Process: None -> []; a string -> [string]; a list of strings is kept.
    Output: list of strings.
    Raises: ProfileError for any other shape.
    """
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    raise ProfileError(f"{key} must be a string or a list of strings")


def validate_profile(pid, raw):
    """
    Input:  a profile id and its raw mapping from sources.yml.
    Process: check the id, required keys, the kind, URLs, hosts, regexes and
             kind-specific options; fill defaults.
    Output: Profile.
    Raises: ProfileError naming the first problem.
    """
    if not isinstance(pid, str) or not PROFILE_ID_RE.match(pid):
        raise ProfileError("id must be lower case letters, digits and '_'")
    if not isinstance(raw, dict):
        raise ProfileError("profile must be a mapping")
    unknown = sorted(set(raw) - PROFILE_KEYS)
    if unknown:
        raise ProfileError(f"unknown keys: {', '.join(unknown)}")
    for key in ("name", "kind", "urls", "allowed_hosts"):
        if not raw.get(key):
            raise ProfileError(f"{key} is required")
    if raw["kind"] not in KINDS:
        raise ProfileError(f"kind must be one of {', '.join(KINDS)}")
    p = Profile(raw)
    p["id"] = pid
    p["urls"] = _as_list(raw["urls"], "urls")
    p["allowed_hosts"] = [h.lower() for h in _as_list(raw["allowed_hosts"], "allowed_hosts")]
    for url in p["urls"]:
        if not host_allowed(url, p["allowed_hosts"]):
            raise ProfileError(f"url {url} is not http(s) on an allowed host")
    for key in ("include", "exclude", "content_selectors", "strip_selectors"):
        p[key] = _as_list(raw.get(key), key)
    p["description"] = str(raw.get("description") or raw["name"])
    p["language"] = str(raw.get("language") or "en")
    p["enabled"] = raw.get("enabled", True) is True
    p["date_from_page"] = raw.get("date_from_page", False) is True
    try:
        p["max_items"] = int(raw.get("max_items", 20))
    except (TypeError, ValueError):
        raise ProfileError("max_items must be a number") from None
    if p["max_items"] < 1:
        raise ProfileError("max_items must be at least 1")
    for key in ("link_re", "url_date_re", "pdf_link_re", "update_date_re"):
        if raw.get(key):
            try:
                re.compile(raw[key])
            except re.error as exc:
                raise ProfileError(f"{key} is not a valid regex ({exc})") from None
    if p.kind == "pdf_on_page" and not raw.get("pdf_link_re"):
        raise ProfileError("pdf_on_page needs pdf_link_re")
    if p.kind == "watched_page":
        if not raw.get("update_date_re"):
            raise ProfileError("watched_page needs update_date_re")
        if re.compile(raw["update_date_re"]).groups < 1:
            raise ProfileError("update_date_re needs one capture group (the date)")
    if p.kind == "listing" and not (raw.get("item_selector") or raw.get("link_re")):
        raise ProfileError("listing needs item_selector or link_re")
    if p.kind == "sitemap" and not raw.get("link_re"):
        raise ProfileError("sitemap needs link_re")
    if p.kind == "datagouv":
        for url in p["urls"]:
            if not datagouv_api_url(url):
                raise ProfileError(f"datagouv url {url} is not a data.gouv.fr dataset page")
    return p


def load_profiles(text, only=None):
    """
    Input:  sources.yml text and an optional set of profile ids to keep.
    Process: YAML load (a mapping id -> profile under "profiles"); validate
             each; skip disabled ones and ids outside `only`.
    Output: (list of enabled Profiles in file order, list of "id: problem").
    Raises: ProfileError when the file itself is not a valid registry.
    """
    data = yaml.safe_load(text) or {}
    entries = data.get("profiles") if isinstance(data, dict) else None
    if not isinstance(entries, dict):
        raise ProfileError("sources file needs a 'profiles' mapping")
    profiles, errors = [], []
    for pid, raw in entries.items():
        if only and pid not in only:
            continue
        try:
            p = validate_profile(pid, raw)
        except ProfileError as exc:
            errors.append(f"{pid}: {exc}")
            continue
        if p["enabled"]:
            profiles.append(p)
    return profiles, errors


# --------------------------------------------------------------------------- #
# Items
# --------------------------------------------------------------------------- #

def make_item(profile, url, title="", published=None, summary="", **extra):
    """
    Input:  a profile, the publication URL and its known fields.
    Process: build the raw item dict the connector passes to the kit.
    Output: dict {profile, url, title, published, summary, ...extra}.
    """
    item = {"profile": profile.id, "url": url, "title": (title or "").strip(),
            "published": published, "summary": (summary or "").strip()}
    item.update(extra)
    return item


def is_pdf_url(url):
    """Input: a URL. Output: True when its path ends with .pdf (any case)."""
    return urlparse(url or "").path.lower().endswith(".pdf")


def _soup(page):
    """Input: HTML text or bytes. Output: BeautifulSoup (lxml)."""
    return BeautifulSoup(page, "lxml")


def parse_feed(profile, raw):
    """
    Input:  a profile and RSS/Atom bytes.
    Process: feedparser; per entry link, title, summary and the published or
             updated date (undated entries keep published=None).
    Output: list of items.
    """
    items = []
    for e in feedparser.parse(raw).entries:
        link = (e.get("link") or "").strip()
        if not link:
            continue
        stamp = e.get("published_parsed") or e.get("updated_parsed")
        published = _iso(*stamp[:6]) if stamp else None
        items.append(make_item(profile, link, clean_text(e.get("title")), published,
                               clean_text(e.get("summary"))))
    return items


def _node_date(node, date_attr=None):
    """
    Input:  a BeautifulSoup node and an optional attribute name.
    Process: the attribute value when set, else the node's text.
    Output: ISO 8601 string, or None.
    """
    if node is None:
        return None
    if date_attr and node.get(date_attr):
        return parse_iso(node.get(date_attr)) or parse_date_text(node.get(date_attr))
    return parse_date_text(node.get_text(" ", strip=True))


def parse_listing(profile, page, base_url):
    """
    Input:  a profile, listing page HTML and the page URL.
    Process: with item_selector: one item per container (link_selector,
             date_selector/date_attr, summary_selector inside it). Without it:
             every link matching link_re, dated from the nearest enclosing
             element (up to three levels) that holds a date. Links are made
             absolute; duplicates are dropped.
    Output: list of items (published may be None).
    """
    soup = _soup(page)
    link_re = re.compile(profile["link_re"]) if profile.get("link_re") else None
    items, seen = [], set()

    def add(anchor, container):
        href = urljoin(base_url, anchor.get("href", "").strip())
        if not href or href in seen or (link_re and not link_re.search(href)):
            return
        seen.add(href)
        date_node = container.select_one(profile["date_selector"]) if (
            container is not None and profile.get("date_selector")) else container
        published = _node_date(date_node, profile.get("date_attr"))
        summary_node = container.select_one(profile["summary_selector"]) if (
            container is not None and profile.get("summary_selector")) else None
        items.append(make_item(profile, href, anchor.get_text(" ", strip=True), published,
                               summary_node.get_text(" ", strip=True) if summary_node else ""))

    if profile.get("item_selector"):
        for box in soup.select(profile["item_selector"]):
            anchor = box.select_one(profile.get("link_selector") or "a[href]")
            if anchor is not None and anchor.get("href"):
                add(anchor, box)
    else:
        for anchor in soup.find_all("a", href=True):
            container = anchor
            for _ in range(3):
                if container.parent is None or parse_date_text(container.get_text(" ", strip=True)):
                    break
                container = container.parent
            add(anchor, container)
    return items


def _xml_root(raw):
    """
    Input:  sitemap bytes, gzip-compressed or plain.
    Process: gunzip when the gzip magic is present, then parse.
    Output: ElementTree root element.
    """
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return ElementTree.fromstring(raw)


def parse_sitemap(profile, raw):
    """
    Input:  a profile and sitemap bytes (urlset or sitemapindex, maybe gzip).
    Process: for a sitemapindex, return the child sitemap URLs; for a urlset,
             keep <loc> values matching link_re, dated from url_date_re
             (group 1, a date text) or else <lastmod>.
    Output: (items, child sitemap URLs).
    """
    root = _xml_root(raw)
    tag = root.tag.rsplit("}", 1)[-1]
    locs = [(el.findtext("{*}loc") or "").strip() for el in root.findall("{*}sitemap")]
    if tag == "sitemapindex":
        return [], [u for u in locs if u]
    link_re = re.compile(profile["link_re"])
    date_re = re.compile(profile["url_date_re"]) if profile.get("url_date_re") else None
    items = []
    for el in root.findall("{*}url"):
        loc = (el.findtext("{*}loc") or "").strip()
        if not loc or not link_re.search(loc):
            continue
        published = None
        m = date_re.search(loc) if date_re else None
        if m:
            published = parse_date_text(m.group(1))
        if not published:
            published = parse_iso(el.findtext("{*}lastmod"))
        slug = urlparse(loc).path.rstrip("/").rsplit("/", 1)[-1]
        title = re.sub(r"^\d{4}-\d{2}-\d{2}-", "", slug).replace("-", " ").strip()
        items.append(make_item(profile, loc, title, published))
    return items, []


def page_title(soup):
    """
    Input:  a parsed page.
    Process: og:title, then the first h1, then <title>.
    Output: title text ("" when none).
    """
    meta = soup.find("meta", attrs={"property": "og:title"})
    if meta and (meta.get("content") or "").strip():
        return meta["content"].strip()
    h1 = soup.find("h1")
    if h1 and h1.get_text(strip=True):
        return h1.get_text(" ", strip=True)
    return soup.title.get_text(" ", strip=True) if soup.title else ""


def pdf_link_title(base_title, file_name):
    """
    Input:  the page title and a PDF file name (e.g. "Illegal_Reentry_FY25.pdf").
    Process: drop the .pdf ending and turn _ into spaces; when the page title
             is known, add only the period found in the name (FY25, 2025),
             since the rest of the name repeats the page title.
    Output: a readable title, e.g. "Illegal Reentry (FY25)".
    """
    stem = re.sub(r"(?i)\.pdf$", "", file_name or "").replace("_", " ").strip()
    if not base_title:
        return stem or file_name
    period = re.search(r"(?i)\b(FY ?\d{2,4}|(?:19|20)\d{2})\b", stem)
    return f"{base_title} ({period.group(1)})" if period else f"{base_title} - {stem}"


def parse_pdf_links(profile, page, base_url):
    """
    Input:  a profile, page HTML and the page URL.
    Process: every link whose absolute URL matches pdf_link_re; the title is
             the link text, or the page title plus the file name when the
             link text is generic ("Download the PDF"). Dates are filled
             later (the connector reads Last-Modified).
    Output: list of items (published None), at most max_items, page order.
    """
    soup = _soup(page)
    pattern = re.compile(profile["pdf_link_re"])
    base_title = page_title(soup)
    items, seen = [], set()
    for anchor in soup.find_all("a", href=True):
        href = urljoin(base_url, anchor["href"].strip())
        if href in seen or not pattern.search(href):
            continue
        seen.add(href)
        text = anchor.get_text(" ", strip=True)
        if len(text) < 8 or any(g in fold(text) for g in GENERIC_LINK_TEXT):
            text = pdf_link_title(base_title, urlparse(href).path.rsplit("/", 1)[-1])
        items.append(make_item(profile, href, text, None, "", pdf_url=href, page_url=base_url))
        if len(items) >= profile["max_items"]:
            break
    return items


def parse_watched_page(profile, page, url):
    """
    Input:  a profile, the watched page HTML and its URL.
    Process: find every update_date_re match in the page text (group 1 is a
             date text); the latest date is the update date. The item URL is
             URL + "#" + YYYY-MM-DD, so each update gets its own Report id.
    Output: list with one item, or [] when no date is found.
    """
    soup = _soup(page)
    text = soup.get_text(" ", strip=True)
    dates = []
    for m in re.finditer(profile["update_date_re"], text, re.I):
        value = parse_date_text(m.group(1))
        if value:
            dates.append(value)
    if not dates:
        return []
    latest = max(dates)
    day = latest[:10]
    base = profile.get("title") or page_title(soup) or url
    return [make_item(profile, f"{url}#{day}", f"{base} (data as of {day})", latest, "",
                      page_url=url, page_html=page if isinstance(page, str) else None)]


DATAGOUV_PAGE_RE = re.compile(
    r"^https://www\.data\.gouv\.fr/(?:[a-z]{2}/)?datasets/([A-Za-z0-9][A-Za-z0-9_-]*)/?$")


def datagouv_api_url(url):
    """
    Input:  a data.gouv.fr dataset page URL (https://www.data.gouv.fr/datasets/<slug>).
    Process: read the slug.
    Output: the public dataset API URL, or None when the URL is not a dataset page.
    """
    m = DATAGOUV_PAGE_RE.match(url or "")
    return f"https://www.data.gouv.fr/api/1/datasets/{m.group(1)}/" if m else None


def _md_text(value):
    """Input: Markdown text. Output: plain text (links, emphasis and headings removed)."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", value or "")
    text = re.sub(r"[*_`#>]+", "", text)
    return clean_text(text)


def parse_datagouv(profile, raw, url):
    """
    Input:  a profile, the dataset API response (bytes or text) and the
            dataset page URL.
    Process: one item per dataset release. The release date is the dataset's
             last_update (else last_modified); the item URL is the page URL +
             "#" + YYYY-MM-DD, so each release gets its own Report id. The
             item carries a generated HTML page (description and the list of
             files with format, size and date) that the kit renders as the
             Report PDF.
    Output: list with one item, or [] when the response has no title or date.
    """
    data = json.loads(raw if isinstance(raw, str) else raw.decode("utf-8"))
    title = clean_text(data.get("title"))
    published = parse_iso(data.get("last_update") or data.get("last_modified") or "")
    if not title or not published:
        return []
    day = published[:10]
    page_url = url.rstrip("/") + "/"
    org = clean_text((data.get("organization") or {}).get("name"))
    desc = _md_text(data.get("description"))
    rows = []
    for res in data.get("resources") or []:
        size = res.get("filesize")
        size_txt = f"{size / 1048576:.1f} MB" if isinstance(size, (int, float)) and size else ""
        rows.append("<li><a href=\"%s\">%s</a> (%s%s, updated %s)</li>" % (
            html_mod.escape(res.get("url") or "", quote=True),
            html_mod.escape(clean_text(res.get("title")) or "file"),
            html_mod.escape(str(res.get("format") or "").upper()),
            ", " + size_txt if size_txt else "",
            html_mod.escape(str(res.get("last_modified") or "")[:10])))
    full_title = f"{title} (data as of {day})"
    page = ("<html><head><title>%s</title></head><body><article><h1>%s</h1>"
            "<p>Publisher: %s. Release date: %s. Frequency: %s.</p><p>%s</p>"
            "<h2>Files in this release</h2><ul>%s</ul><p>Dataset page: %s</p></article></body></html>") % (
        html_mod.escape(full_title), html_mod.escape(full_title), html_mod.escape(org or profile.name),
        day, html_mod.escape(str(data.get("frequency") or "unknown")), html_mod.escape(desc),
        "".join(rows), html_mod.escape(page_url))
    return [make_item(profile, f"{page_url}#{day}", full_title, published, desc[:1000],
                      page_url=page_url, page_html=page)]


# --------------------------------------------------------------------------- #
# Publication pages
# --------------------------------------------------------------------------- #

def _ld_dates(soup):
    """
    Input:  a parsed page.
    Process: datePublished from every JSON-LD block (lists and @graph unwrapped).
    Output: list of date strings.
    """
    out = []
    for script in soup.select('script[type="application/ld+json"]'):
        try:
            data = json.loads(script.string or "")
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(data, dict) and isinstance(data.get("@graph"), list):
            data = data["@graph"]
        for d in data if isinstance(data, list) else [data]:
            if isinstance(d, dict) and isinstance(d.get("datePublished"), str):
                out.append(d["datePublished"])
    return out


def page_date(soup):
    """
    Input:  a parsed publication page.
    Process: the first parseable of: article:published_time, DC/citation
             date meta tags, the DST release meta tag, JSON-LD datePublished,
             the first <time datetime>.
    Output: ISO 8601 string, or None.
    """
    candidates = []
    for attr, key in (("property", "article:published_time"), ("name", "dcterms.date"),
                      ("name", "DC.date"), ("name", "citation_publication_date"),
                      ("property", "cludo:DstPubReleaseDateTime"), ("name", "date")):
        tag = soup.find("meta", attrs={attr: key})
        if tag and tag.get("content"):
            candidates.append(tag["content"])
    candidates.extend(_ld_dates(soup))
    time_tag = soup.find("time", attrs={"datetime": True})
    if time_tag:
        candidates.append(time_tag["datetime"])
    for raw in candidates:
        value = parse_iso(raw) or parse_date_text(raw)
        if value:
            return value
    return None


def _json_body(page, key):
    """
    Input:  page HTML text and a JSON key (e.g. "body").
    Process: find the first "key":"..." string in embedded script data and
             decode it as a JSON string.
    Output: HTML string ("" when absent).
    """
    m = re.search(r'"' + re.escape(key) + r'"\s*:\s*"((?:\\.|[^"\\])*)"', page)
    if not m:
        return ""
    try:
        return json.loads('"' + m.group(1) + '"')
    except json.JSONDecodeError:
        return ""


def extract_page(profile, page, url):
    """
    Input:  a profile, publication page HTML (text) and its URL.
    Process: title, date and description from the page metadata; the body
             from the first content selector holding the most text (strip
             selectors removed), or from embedded JSON (body_json_key) when
             that is longer; the main PDF from pdf_link_selector, made absolute.
    Output: dict {title, published, summary, html, text, pdf_url}.
    """
    soup = _soup(page)
    desc = soup.find("meta", attrs={"property": "og:description"}) or \
        soup.find("meta", attrs={"name": "description"})
    out = {"title": page_title(soup), "published": page_date(soup),
           "summary": (desc.get("content") or "").strip() if desc else "",
           "html": "", "text": "", "pdf_url": None}
    if profile.get("pdf_link_selector"):
        anchor = soup.select_one(profile["pdf_link_selector"])
        if anchor is not None and anchor.get("href"):
            out["pdf_url"] = urljoin(url, anchor["href"].strip())
    for sel in profile.get("strip_selectors") or DEFAULT_STRIP_SELECTORS:
        for el in soup.select(sel):
            el.decompose()
    for sel in profile.get("content_selectors") or DEFAULT_CONTENT_SELECTORS:
        matches = [el for el in soup.select(sel) if el.get_text(" ", strip=True)]
        if matches:
            best = max(matches, key=lambda el: len(el.get_text(" ", strip=True)))
            out["html"] = str(best)
            out["text"] = " ".join(best.get_text(" ", strip=True).split())
            break
    if profile.get("body_json_key"):
        body = _json_body(page, profile["body_json_key"])
        if len(clean_text(body)) > len(out["text"]):
            out["html"], out["text"] = body, clean_text(body)
    return out
