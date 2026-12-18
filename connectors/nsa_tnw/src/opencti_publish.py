import os
import re
import sys
import uuid
from datetime import datetime, timezone
from typing import Dict, Optional

from pycti import OpenCTIConnectorHelper

# The shared microservices/ package is volume-mounted read-only at
# /opt/microservices, two levels above this file (/opt/connector/src).
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from microservices.classify_report import classify_report  # noqa: E402

from tnw_util import _utc_now_iso  # noqa: E402

# govinfo package ids end in the issue year, e.g. GPO-TNW-24-1-2023.
_PKG_YEAR_RE = re.compile(r"-((?:19|20)\d{2})$")


def report_stix_id(item: Dict) -> str:
    """Return the deterministic STIX id of the Report for a listing item.

    Input:  item -- dict with pdf_url and/or external_id.
    Process: uuid5 over the PDF URL (the external id when there is no URL).
    Output: "report--<uuid>" string; the same item always gives the same id.
    """
    key = item.get("pdf_url") or item.get("external_id") or ""
    return "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, key))


def issue_date_iso(item: Dict) -> Optional[str]:
    """Return the issue date of a listing item, when it can be read.

    Input:  item -- dict with external_id (govinfo package id).
    Process: takes the trailing four-digit year of the package id; govinfo
        package ids carry no month or day, so the date is January 1 of that
        year. Years after the current one are rejected.
    Output: ISO-8601 UTC string, or None when no year is found.
    """
    match = _PKG_YEAR_RE.search((item.get("external_id") or "").strip())
    if not match:
        return None
    year = int(match.group(1))
    if year > datetime.now(timezone.utc).year:
        return None
    return datetime(year, 1, 1, tzinfo=timezone.utc).isoformat()


def existing_report_id(helper: OpenCTIConnectorHelper, item: Dict) -> Optional[str]:
    """Return the OpenCTI id of the item's Report if it already exists.

    Input:  helper -- OpenCTI connector helper; item -- listing item.
    Process: reads the Report by its deterministic STIX id.
    Output: internal id string, or None when no such Report exists.
    """
    report = helper.api.report.read(id=report_stix_id(item))
    return report["id"] if report else None


def create_report_from_item(helper: OpenCTIConnectorHelper, item: Dict, now_iso: Optional[str] = None) -> str:
    """Create the Report for one listing item.

    Input:
        helper: OpenCTI connector helper.
        item: dict with external_id, title and pdf_url.
        now_iso: import time (ISO-8601); defaults to now.
    Process: minimal, safe publish. Creates a Report under the deterministic
        id from report_stix_id (update=True, so a repeat merges), with the
        govinfo PDF URL as External Reference. Published is the issue date
        from issue_date_iso, or the import time when none can be read. The
        PDF is not downloaded; no observables or relationships are created.
    Output: the Report's internal id.
    """
    now_iso = now_iso or _utc_now_iso()
    published = issue_date_iso(item) or now_iso

    title = item.get("title") or item.get("external_id") or "NSA The Next Wave"
    external_id = item.get("external_id") or item.get("pdf_url") or title
    pdf_url = item.get("pdf_url")

    report_prefix = os.getenv("TNW_REPORT_PREFIX", "NSA TNW").strip()
    report_type = os.getenv("TNW_REPORT_TYPE", "technical-report").strip()
    author = os.getenv("TNW_REPORT_AUTHOR", "NSA/CSS").strip()
    confidence = int(os.getenv("TNW_CONFIDENCE_LEVEL", "15"))
    marking_name = os.getenv("TNW_REPORT_MARKING_DEFINITION_NAME", "TLP:CLEAR").strip()

    # Marking definition
    marking = helper.api.marking_definition.read(filters={"mode": "and", "filters": [
        {"key": "definition_type", "values": ["TLP"]},
        {"key": "definition", "values": [marking_name]},
    ]})
    if not marking:
        # fallback: allow name match if definition match fails
        marking = helper.api.marking_definition.read(filters={"mode": "and", "filters": [
            {"key": "definition", "values": [marking_name]},
        ]})

    marking_ids = [marking["id"]] if marking and "id" in marking else []

    # External references (govinfo is stable)
    external_references = []
    if pdf_url:
        external_references.append({
            "source_name": "govinfo.gov",
            "url": pdf_url,
            "external_id": external_id,
        })

    report_name = f"{report_prefix} | {title}"
    description = f"Ingested by NSA Published Reports connector. Source PDF: {pdf_url}" if pdf_url else "Ingested by NSA Published Reports connector."

    _report_types = classify_report(
        title=title, description=description or "",
        content="", source="NSA", source_url=pdf_url or "",
        default_types=[report_type],
    )

    report_id = helper.api.report.create(
        stix_id=report_stix_id(item),
        name=report_name,
        description=description,
        report_types=_report_types,
        confidence=confidence,
        published=published,
        created=now_iso,
        modified=now_iso,
        createdBy=helper.api.identity.create(type="Organization", name=author)["id"] if author else None,
        objectMarking=marking_ids,
        externalReferences=external_references if external_references else None,
        update=True,
    )

    return report_id["id"]
