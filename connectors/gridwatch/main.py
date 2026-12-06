"""
Gridwatch OpenCTI connector.

External-import connector that collects official statistics publications on
crime connected to migration in the US and Europe (statistical reports,
releases, monthly updates, press releases) as OpenCTI Reports, one per new
publication, each with a PDF attached.

Built on the shared connector kit (microservices/report_connector.py), which
owns the freshness gate, the deterministic Report id, the PDF renderer, the
marking, the classify queue, the cap, the run loop and the dry run. This file
holds the multi-source parts:

- Sources are profiles in sources.yml (one per publisher), parsed and
  validated by sources.py. Five discovery kinds: feed (RSS/Atom), listing
  (HTML list with link and date), sitemap, pdf_on_page (PDF links on a page,
  dated by Last-Modified) and watched_page (a page whose stated data date
  changes; one Report per change, id from URL + "#" + date).
- A failing profile is logged and skipped; the others still run.
- Author per item: each Report is authored by its publisher Organization
  (the profile name), resolved once per profile and cached. create_report()
  is the kit's, with that author, the publisher as External Reference source
  and a safe file name.
- Publisher PDFs: when the publication is a PDF, or its page links the main
  PDF (pdf_link_selector), on a host in the profile's allowed_hosts, that PDF
  is downloaded (http(s) only, size cap, timeout, redirects only to allowed
  hosts) and attached instead of a rendered one; otherwise the kit renders the
  page body (or the summary fallback).

Targets pycti==6.9.13. ASCII only.
"""

import os
import re
import sys
import time
from urllib.parse import urljoin, urlparse

import requests
from pycti import get_config_variable

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from microservices.make_pdf import attach_pdf  # noqa: E402
from microservices.report_connector import (  # noqa: E402
    MAX_DESCRIPTION_CHARS,
    Article,
    ReportConnector,
    report_id,
)

from sources import (  # noqa: E402
    ProfileError,
    decode_html,
    extract_page,
    host_allowed,
    http_date,
    is_pdf_url,
    load_profiles,
    matches_filter,
    parse_feed,
    parse_listing,
    parse_pdf_links,
    parse_sitemap,
    parse_datagouv,
    parse_watched_page,
    datagouv_api_url,
)

# Browser-like User-Agent; several publishers refuse default library agents.
BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
MAX_REDIRECTS = 5
MAX_CHILD_SITEMAPS = 5
CHUNK = 64 * 1024


class PdfRejected(Exception):
    """Input: a reason. Process: raised when a publisher PDF may not be used. Output: exception."""


def safe_slug(url):
    """
    Input:  a publication URL (may carry a query or a "#date" fragment).
    Process: last path segment without .pdf, plus the fragment; every run of
             characters outside [A-Za-z0-9._-] becomes "-"; at most 80 chars.
    Output: a file-name-safe slug ("report" when empty).
    """
    parsed = urlparse(url)
    last = parsed.path.rstrip("/").rsplit("/", 1)[-1]
    last = re.sub(r"\.pdf$", "", last, flags=re.I)
    if parsed.fragment:
        last = f"{last}-{parsed.fragment}"
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", last).strip("-.")[:80]
    return slug or "report"


class GridwatchConnector(ReportConnector):
    """Mirrors official migration-crime statistics publications into Reports."""

    NAME = "Gridwatch"
    AUTHOR_DESCRIPTION = "Official statistics publisher."
    FILE_PREFIX = "gridwatch"
    RENDER_MODE = "html"
    REFERENCE_DESCRIPTION = "Source publication"
    MAIN_FILE = __file__

    # ------------------------------------------------------------------ #
    # Settings and profiles
    # ------------------------------------------------------------------ #

    def setup(self, config):
        """
        Input:  config dict.
        Process: read the GRIDWATCH_* settings, load and validate the
                 profiles, prepare the HTTP session and the author cache.
        Output: None.
        """
        here = os.path.dirname(os.path.abspath(__file__))
        path = get_config_variable(
            "GRIDWATCH_SOURCES_FILE", ["gridwatch", "sources_file"], config,
            default="sources.yml") or "sources.yml"
        self.sources_file = path if os.path.isabs(path) else os.path.join(here, path)
        only = get_config_variable("GRIDWATCH_ONLY", ["gridwatch", "only"], config, default="") or ""
        self.only = {p.strip() for p in str(only).split(",") if p.strip()}
        try:
            max_mb = float(get_config_variable(
                "GRIDWATCH_PDF_MAX_MB", ["gridwatch", "pdf_max_mb"], config, default=50))
        except (TypeError, ValueError):
            max_mb = 50.0
        self.pdf_max_bytes = int((max_mb if max_mb > 0 else 50.0) * 1024 * 1024)
        self.http_timeout = get_config_variable(
            "GRIDWATCH_HTTP_TIMEOUT", ["gridwatch", "http_timeout"], config,
            isNumber=True, default=60)
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": BROWSER_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en,de;q=0.8,fr;q=0.6,nl;q=0.5,sv;q=0.5,da;q=0.5",
        })
        self.author_cache = {}
        self.cycle_stats = {}
        self.profile_errors = []
        self.profiles = {}
        try:
            with open(self.sources_file, encoding="utf-8") as fh:
                loaded, self.profile_errors = load_profiles(fh.read(), self.only or None)
        except (OSError, ProfileError, ValueError) as exc:
            loaded, self.profile_errors = [], [f"{self.sources_file}: {exc}"]
        self.profiles = {p.id: p for p in loaded}
        for err in self.profile_errors:
            self.log("error", f"Profile disabled: {err}")

    # ------------------------------------------------------------------ #
    # HTTP
    # ------------------------------------------------------------------ #

    def get(self, url):
        """
        Input:  a URL.
        Process: GET with the session and timeout; raise on HTTP errors.
        Output: requests.Response.
        """
        resp = self.session.get(url, timeout=self.http_timeout)
        resp.raise_for_status()
        return resp

    def get_text(self, url):
        """
        Input:  a URL.
        Process: GET it and decode the body (declared charset, UTF-8, cp1252).
        Output: page text.
        """
        resp = self.get(url)
        declared = requests.utils.get_encoding_from_headers(resp.headers)
        return decode_html(resp.content, declared if declared and declared != "ISO-8859-1" else None)

    def last_modified(self, url):
        """
        Input:  a URL (usually a PDF).
        Process: HEAD with redirects; read Last-Modified.
        Output: ISO 8601 string, or None.
        """
        try:
            resp = self.session.head(url, timeout=self.http_timeout, allow_redirects=True)
        except requests.RequestException:
            return None
        return http_date(resp.headers.get("Last-Modified")) if resp.ok else None

    def download_pdf(self, url, allowed_hosts):
        """
        Input:  a PDF URL and the profile's allowed hosts.
        Process: http(s) only and allow-listed hosts only, also for every
                 redirect (followed by hand, at most MAX_REDIRECTS); refuse a
                 declared or streamed size above GRIDWATCH_PDF_MAX_MB; the
                 body must start with %PDF.
        Output: PDF bytes.
        Raises: PdfRejected with the reason.
        """
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            if not host_allowed(current, allowed_hosts):
                raise PdfRejected(f"host not allowed: {current}")
            try:
                resp = self.session.get(current, timeout=self.http_timeout, stream=True,
                                        allow_redirects=False)
            except requests.RequestException as exc:
                raise PdfRejected(f"download failed: {type(exc).__name__}") from None
            with resp:
                if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                    current = urljoin(current, resp.headers.get("Location", ""))
                    continue
                if resp.status_code != 200:
                    raise PdfRejected(f"HTTP {resp.status_code}")
                declared = resp.headers.get("Content-Length")
                if declared and declared.isdigit() and int(declared) > self.pdf_max_bytes:
                    raise PdfRejected(f"too large ({declared} bytes)")
                data = bytearray()
                for chunk in resp.iter_content(CHUNK):
                    data.extend(chunk)
                    if len(data) > self.pdf_max_bytes:
                        raise PdfRejected(f"too large (over {self.pdf_max_bytes} bytes)")
                if not bytes(data[:1024]).lstrip().startswith(b"%PDF"):
                    raise PdfRejected("not a PDF")
                return bytes(data)
        raise PdfRejected("too many redirects")

    # ------------------------------------------------------------------ #
    # Discovery
    # ------------------------------------------------------------------ #

    def discover(self, profile):
        """
        Input:  a profile.
        Process: run its discovery kind over every profile URL; keep items
                 passing the keyword filter; date undated ones from the page
                 (date_from_page) or from Last-Modified (pdf_on_page); newest
                 first, at most max_items.
        Output: (kept items, number found before the filter).
        """
        raw = []
        for url in profile["urls"]:
            raw.extend(self.discover_url(profile, url))
        seen, found = set(), []
        for item in raw:
            if item["url"] not in seen:
                seen.add(item["url"])
                found.append(item)
        kept = [i for i in found if matches_filter(profile, i["title"], i["summary"], i["url"])]
        for item in kept[:profile["max_items"]]:
            if item["published"]:
                continue
            if profile.kind == "pdf_on_page" or is_pdf_url(item["url"]):
                item["published"] = self.last_modified(item["url"])
            elif profile["date_from_page"]:
                try:
                    page = self.get_text(item["url"])
                    info = extract_page(profile, page, item["url"])
                    item["published"] = info["published"]
                    item["page_html"] = page
                except requests.RequestException as exc:
                    self.log("warning", f"{profile.id}: no date for {item['url']} ({exc})")
                time.sleep(self.request_delay)
        kept.sort(key=lambda i: i["published"] or "", reverse=True)
        return kept[:profile["max_items"]], len(found)

    def discover_url(self, profile, url):
        """
        Input:  a profile and one of its URLs.
        Process: fetch and parse with the profile's discovery kind (sitemap
                 indexes are followed, at most MAX_CHILD_SITEMAPS children).
        Output: list of items.
        """
        kind = profile.kind
        if kind == "feed":
            return parse_feed(profile, self.get(url).content)
        if kind == "listing":
            return parse_listing(profile, self.get_text(url), url)
        if kind == "pdf_on_page":
            return parse_pdf_links(profile, self.get_text(url), url)
        if kind == "watched_page":
            return parse_watched_page(profile, self.get_text(url), url)
        if kind == "datagouv":
            return parse_datagouv(profile, self.get(datagouv_api_url(url)).content, url)
        items, children = parse_sitemap(profile, self.get(url).content)
        for child in children[:MAX_CHILD_SITEMAPS]:
            if host_allowed(child, profile["allowed_hosts"]):
                items.extend(parse_sitemap(profile, self.get(child).content)[0])
        return items

    def fetch_items(self):
        """
        Input:  none.
        Process: discover every enabled profile; a failing profile is logged
                 and skipped (per-profile failures never stop the others).
        Output: list of items, or None when every profile failed.
        """
        items, failed = [], 0
        self.cycle_stats = {}
        for profile in self.profiles.values():
            try:
                kept, found = self.discover(profile)
            except Exception as exc:  # noqa: BLE001 - isolate the profile
                failed += 1
                self.cycle_stats[profile.id] = f"error ({type(exc).__name__})"
                self.log("error", f"{profile.id}: discovery failed: {type(exc).__name__}: {exc}")
                continue
            self.cycle_stats[profile.id] = f"{len(kept)}/{found}"
            items.extend(kept)
        if self.profiles and failed == len(self.profiles):
            return None
        return items

    def describe_cycle(self, items):
        """Input: the items. Output: per-profile "kept/found" counts for the log line."""
        return "profiles: " + ", ".join(f"{k}={v}" for k, v in self.cycle_stats.items())

    def startup_check(self):
        """Input: none. Process: log the enabled profiles and any invalid ones. Output: None."""
        self.log("info", f"{len(self.profiles)} profile(s) enabled from {self.sources_file}: "
                         f"{', '.join(self.profiles) or 'none'}")
        if self.profile_errors:
            self.log("warning", f"{len(self.profile_errors)} profile(s) invalid; see errors above")

    # ------------------------------------------------------------------ #
    # Items
    # ------------------------------------------------------------------ #

    def item_url(self, item):
        """Input: an item. Output: its publication URL (the Report id source)."""
        return item.get("url") or ""

    def item_published(self, item):
        """Input: an item. Output: its ISO 8601 date, or None."""
        return item.get("published")

    def build_article(self, item):
        """
        Input:  an item.
        Process: a PDF publication keeps its discovery fields and is attached
                 as is; any other publication page is loaded (or reused from
                 discovery) for title, summary, body and main PDF link. A page
                 that cannot be loaded leaves the summary fallback.
        Output: Article (extra keys: profile, pdf_url).
        """
        profile = self.profiles[item["profile"]]
        title, summary = item["title"], item["summary"]
        body_html = body_text = ""
        pdf_url = item.get("pdf_url") or (item["url"] if is_pdf_url(item["url"]) else None)
        if not pdf_url:
            page_url = item.get("page_url") or item["url"]
            try:
                page = item.get("page_html") or self.get_text(page_url)
                info = extract_page(profile, page, page_url)
                if info["title"] and (profile.kind == "sitemap" or not title):
                    title = info["title"]
                summary = summary or info["summary"]
                body_html, body_text = info["html"], info["text"]
                pdf_url = info["pdf_url"]
            except requests.RequestException as exc:
                self.log("warning", f"{profile.id}: page not loaded {page_url} ({exc}); summary only")
        return Article(
            url=item["url"],
            title=title or item["url"],
            published=item["published"],
            summary=summary or title or "",
            html=body_html,
            text=body_text,
            byline={"publisher": profile.name},
            profile=profile.id,
            pdf_url=pdf_url if pdf_url and host_allowed(pdf_url, profile["allowed_hosts"]) else None,
        )

    def render(self, article):
        """
        Input:  an Article.
        Process: with a publisher PDF URL, download and use that PDF; when it
                 is refused (host, size, type, HTTP), fall back to the kit's
                 rendering of the page body or summary.
        Output: (PDF bytes, short).
        Raises: RendererUnavailable, ContentUnavailable (from the kit render).
        """
        if article.get("pdf_url"):
            profile = self.profiles[article["profile"]]
            try:
                return self.download_pdf(article["pdf_url"], profile["allowed_hosts"]), False
            except PdfRejected as exc:
                self.log("warning", f"{profile.id}: publisher PDF not used {article['pdf_url']} ({exc}); rendering")
        return super().render(article)

    # ------------------------------------------------------------------ #
    # Authors and writing
    # ------------------------------------------------------------------ #

    def author_for(self, profile):
        """
        Input:  a profile.
        Process: upsert the publisher Organization (profile name and
                 description) once; cache its id by profile id.
        Output: the Organization id.
        """
        if profile.id not in self.author_cache:
            org = self.helper.api.identity.create(
                type="Organization", name=profile.name, description=profile["description"])
            self.author_cache[profile.id] = org["id"]
            self.log("info", f"Resolved author '{profile.name}': {org['id']}")
        return self.author_cache[profile.id]

    def resolve_graph_references(self):
        """
        Input:  none.
        Process: the kit resolves the marking and the report type and upserts
                 one author Organization; it is pointed at the first profile's
                 publisher (so no Organization named after the connector is
                 created) and that id is cached for the profile.
        Output: None; sets marking_id and the first author_cache entry.
        """
        first = next(iter(self.profiles.values()), None)
        if first is not None:
            self.author_name = first.name
            self.AUTHOR_DESCRIPTION = first["description"]
        super().resolve_graph_references()
        if first is not None:
            self.author_cache[first.id] = self.author_id

    def create_report(self, article, pdf_bytes):
        """
        Input:  an Article and its PDF.
        Process: the kit's create_report with three per-publisher changes:
                 createdBy is the profile's Organization, the External
                 Reference source is the publisher, and the file name is safe
                 (no query or fragment characters). Same id, update=False,
                 marking, attach and classify queue as the kit.
        Output: the created Report.
        """
        profile = self.profiles[article["profile"]]
        url = article["url"]
        refs = [self.helper.api.external_reference.create(
            source_name=profile.name, url=url, description=self.REFERENCE_DESCRIPTION)["id"]]
        if article.get("pdf_url") and article["pdf_url"] != url:
            refs.append(self.helper.api.external_reference.create(
                source_name=profile.name, url=article["pdf_url"], description="Publisher PDF")["id"])
        report = self.helper.api.report.create(
            stix_id=report_id(url),
            name=article["title"],
            description=(article.get("summary") or "")[:MAX_DESCRIPTION_CHARS],
            published=article["published"],
            report_types=[self.report_type],
            confidence=self.confidence,
            createdBy=self.author_for(profile),
            objectMarking=[self.marking_id],
            externalReferences=refs,
            update=False,
        )
        file_name = f"{self.FILE_PREFIX}-{profile.id}-{safe_slug(url)}.pdf"
        attach_pdf(self.helper, report["id"], file_name, pdf_bytes, self.marking_id)
        self.enqueue(article)
        return report


if __name__ == "__main__":
    try:
        sys.exit(GridwatchConnector.main())
    except Exception as exc:  # noqa: BLE001
        print(f"Fatal: {exc}", file=sys.stderr)
        time.sleep(10)
        sys.exit(1)
