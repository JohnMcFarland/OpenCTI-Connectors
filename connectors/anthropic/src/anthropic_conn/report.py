"""Report identity, description and the OpenCTI write.

One Report per document, holding no objects: deterministic id from the
canonical URL, author Anthropic, TLP on the Report and on every file, up to
two External References (document, paper) and up to two PDFs. ASCII only.
"""

import re
import uuid
from urllib.parse import urlparse

from .parse import plain_description


def report_id(canonical):
    """
    Input:  the document's canonical URL.
    Process: uuid5 over the URL namespace (same scheme as every article connector).
    Output: "report--<uuid>".
    """
    return "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, canonical))


def file_slug(url):
    """
    Input:  a URL.
    Process: the last meaningful path segment, made filesystem-safe; for an
             asset PDF (a hash name) the first 12 hash characters.
    Output: slug string.
    """
    segs = [s for s in urlparse(url).path.split("/") if s and s != "index.html"]
    seg = segs[-1] if segs else "document"
    seg = re.sub(r"\.pdf$", "", seg, flags=re.I)
    if re.fullmatch(r"[0-9a-f]{20,}", seg):
        seg = seg[:12]
    return re.sub(r"[^A-Za-z0-9._-]", "_", seg)[:100] or "document"


def build_description(summary, team=None, precision=None, published=None, paper_note=None):
    """
    Input:  summary text (og:description / feed summary); team name;
            date precision; published datetime; optional paper note.
    Process: "Team: X." first when known; a month-only date is stated;
             then the summary; plain text, no live links, <= 2,000.
    Output: description string.
    """
    parts = []
    if team:
        parts.append(f"Team: {team}.")
    if precision == "month" and published is not None:
        parts.append(f"Date: month only ({published.strftime('%B %Y')}), taken from the document.")
    if summary:
        parts.append(summary)
    if paper_note:
        parts.append(paper_note)
    return plain_description(" ".join(parts), 2000)


def report_exists(api, stix_id):
    """
    Input:  pycti client; deterministic Report id.
    Process: read the Report by its standard id (never by External Reference
             URL: a paper URL can legitimately be a reference on another
             Report).
    Output: True when it already exists.
    """
    return bool(api.report.read(id=stix_id))


def write_report(api, doc, author_id, marking_id, settings, log):
    """
    Input:  pycti client; doc dict with keys url, name, description,
            published (datetime), report_types, refs [(url, description)],
            files [(file_name, bytes)]; author and marking ids; settings; log.
    Process: create each External Reference, then one report.create with the
             files inline and every file marked (filesMarkings), update=False.
    Output: None. Raises whatever pycti raises (the caller logs at ERROR).
    """
    from pycti.api.opencti_api_client import File

    ref_ids = []
    for url, desc in doc["refs"]:
        ref = api.external_reference.create(source_name=settings.author_name, url=url, description=desc)
        ref_ids.append(ref["id"])
    file_kwargs = {}
    if doc["files"]:
        file_kwargs = {
            "files": [File(name, data, "application/pdf") for name, data in doc["files"]],
            "filesMarkings": [[marking_id] for _ in doc["files"]],
        }
    api.report.create(
        stix_id=report_id(doc["url"]),
        name=doc["name"],
        description=doc["description"],
        published=doc["published"].strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        report_types=doc["report_types"],
        confidence=settings.confidence,
        createdBy=author_id,
        objectMarking=[marking_id],
        externalReferences=ref_ids,
        update=False,
        **file_kwargs,
    )
    log("info", f"Created Report {doc['url']} ({doc['name'][:80]}) "
                f"report_types={doc['report_types']} files={len(doc['files'])} refs={len(ref_ids)}")
