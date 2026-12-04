"""Publication dates for the Anthropic connector.

Rules:
  - a date always comes from the source, never from the ingestion time;
  - page order: article:published_time, JSON-LD datePublished, the
    data-published attribute of the Alignment blog's author block ("April 23,
    2025"), then a month date in the title ("September 2026" -> 2026-09-01,
    precision "month"). Dates elsewhere in the body are NOT used: the live run
    showed they are often update notes or citations ("Update (July 2026)");
  - PDF documents: the announcing page's date (caller), else the first date in
    the title block of the PDF's first page (first 800 characters).
Every function returns (datetime_utc, precision) with precision "day" or
"month", or (None, None). ASCII only.
"""

import io
import re
from datetime import datetime, timezone

MONTHS = ("january february march april may june july august september "
          "october november december").split()
_MONTH_RE = "|".join(MONTHS)
DAY_DATE_RE = re.compile(r"\b(" + _MONTH_RE + r")\s+(\d{1,2}),?\s+(20\d\d|19\d\d)\b", re.I)
MONTH_DATE_RE = re.compile(r"\b(" + _MONTH_RE + r")\s+(20\d\d|19\d\d)\b", re.I)
ISO_DATE_RE = re.compile(r"\b(20\d\d)-(\d\d)-(\d\d)\b")


def parse_iso(value):
    """
    Input:  an ISO-8601 string ("2026-12-02T00:00:00.000Z") or None.
    Process: parse; naive values are taken as UTC.
    Output: aware datetime in UTC, or None.
    """
    if not value:
        return None
    v = str(value).strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        m = ISO_DATE_RE.search(v)
        if not m:
            return None
        dt = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def text_date(text):
    """
    Input:  free text.
    Process: the first "Month D, YYYY" date, else the first "Month YYYY".
    Output: (datetime, "day" | "month") or (None, None).
    """
    if not text:
        return None, None
    m = DAY_DATE_RE.search(text)
    if m:
        try:
            month = MONTHS.index(m.group(1).lower()) + 1
            return datetime(int(m.group(3)), month, int(m.group(2)), tzinfo=timezone.utc), "day"
        except ValueError:
            pass
    m = MONTH_DATE_RE.search(text)
    if m:
        month = MONTHS.index(m.group(1).lower()) + 1
        return datetime(int(m.group(2)), month, 1, tzinfo=timezone.utc), "month"
    return None, None


def page_date(meta_dict, title):
    """
    Input:  meta_dict from parse.meta(); the page title.
    Process: article:published_time, then JSON-LD datePublished, then the
             data-published attribute (Alignment blog), then a month date in
             the title.
    Output: (datetime, "day" | "month") or (None, None).
    """
    for key in ("published_time", "ld_date_published"):
        dt = parse_iso(meta_dict.get(key))
        if dt:
            return dt, "day"
    dt, prec = text_date(meta_dict.get("data_published") or "")
    if dt and prec == "day":
        return dt, prec
    return text_date(title or "")


def pdf_text(pdf_bytes, pages=2):
    """
    Input:  PDF bytes; number of leading pages to read.
    Process: extract text with pypdf; any parse error gives "".
    Output: text of the first `pages` pages.
    """
    try:
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(pdf_bytes))
        return " ".join((reader.pages[i].extract_text() or "")
                        for i in range(min(pages, len(reader.pages))))
    except Exception:  # pypdf raises many types on odd files
        return ""


def pdf_date(pdf_bytes):
    """
    Input:  PDF bytes.
    Process: the first date in the title block: the first 800 characters of
             the first page (later dates are usually citations).
    Output: (datetime, "day" | "month") or (None, None).
    """
    return text_date(" ".join(pdf_text(pdf_bytes, pages=1).split())[:800])


def pdf_heading(pdf_bytes):
    """
    Input:  PDF bytes.
    Process: the first page's opening lines up to the "Anthropic" byline
             line (older system cards have no metadata title), at most 3
             lines and 150 characters.
    Output: heading string or None.
    """
    lines = [ln.strip() for ln in pdf_text(pdf_bytes, pages=1).splitlines() if ln.strip()]
    head = []
    for ln in lines[:3]:
        if ln.lower() == "anthropic":
            break
        head.append(ln)
    text = " ".join(head)[:150].strip()
    return text or None
