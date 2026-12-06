"""The paper rule: which link on a page is its paper, and what to store.

Only the document's own call-to-action counts; citations, system cards and
appendix anchors do not. Checked on 7 articles (2023-2026). ASCII only.
"""

import re
from urllib.parse import urlparse

# Link texts that mean "this document's paper", matched as the whole text.
CTA_RE = re.compile(
    r"^(read (the )?(paper|technical report|report|full report|full paper)"
    r"|full paper|full post and appendices|read in pdf|see the pdf|pdf"
    r"|download (the )?(report|paper|pdf|full report))$",
    re.I)

ASSET_HOSTS = ("assets.claude.com", "assets.anthropic.com")
HTML_PAPER_HOSTS = ("transformer-circuits.pub", "alignment.anthropic.com")
ARXIV_ABS_RE = re.compile(r"^/(abs|pdf)/([0-9]{4}\.[0-9]{4,5})(v\d+)?(\.pdf)?$")


def find_paper(link_list):
    """
    Input:  list of (absolute_url, text) from parse.links(), in page order.
    Process: the first link whose whole text matches CTA_RE; the URL's
             fragment (e.g. #page=21) is dropped.
    Output: the paper URL, or None.
    """
    for url, text in link_list:
        if CTA_RE.match((text or "").strip()):
            return url.split("#", 1)[0]
    return None


def classify_paper(url):
    """
    Input:  a paper URL from find_paper().
    Process: decide how it is stored.
    Output: (kind, fetch_url) where kind is
            "pdf"   - fetch fetch_url as a PDF (Anthropic asset hosts),
            "arxiv" - fetch the arXiv PDF at fetch_url,
            "html"  - render fetch_url to PDF (transformer-circuits, alignment),
            "other" - a host the rule does not cover (logged, not stored).
    """
    p = urlparse(url)
    host = p.netloc.lower()
    if host in ASSET_HOSTS and p.path.lower().endswith(".pdf"):
        return "pdf", url
    if host in ("arxiv.org", "www.arxiv.org"):
        m = ARXIV_ABS_RE.match(p.path)
        if m:
            return "arxiv", f"https://arxiv.org/pdf/{m.group(2)}{m.group(3) or ''}"
        return "other", url
    if host in HTML_PAPER_HOSTS:
        return "html", url
    return "other", url
