import io
import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Optional, Set, List
from uuid import NAMESPACE_DNS, uuid5

import requests
from feedly.api_client.enterprise.indicators_of_compromise import StixIoCDownloader
from feedly.api_client.session import FeedlySession
from markdown import markdown
from pycti import OpenCTIConnectorHelper

# The shared microservices/ package sits next to the connector folder: in the
# repository that is connectors/, and in the image (connector at /app, package
# mounted at /microservices) that is /.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
from microservices.classify_report import classify_report  # noqa: E402
from microservices.make_pdf import render_html_to_pdf  # noqa: E402

DEFAULT_REPORT_TYPE = "open-source-reporting"

# Well-known STIX 2.1 TLP marking definition IDs (stable, spec-defined)
TLP_MARKING_IDS = {
    "TLP:CLEAR":        "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "TLP:WHITE":        "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "TLP:GREEN":        "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "TLP:AMBER":        "marking-definition--f88d31f6-1f95-4d47-99f6-d7b1d6e95a5b",
    "TLP:AMBER+STRICT": "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37",
    "TLP:RED":          "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c2",
}

class FeedlyConnector:
    def __init__(
        self,
        feedly_api_key: str,
        cti_helper: OpenCTIConnectorHelper,
        marking: str = "TLP:CLEAR",
        confidence: int = 50,
        attach_pdf: bool = True,
        pdf_timeout: int = 30,
        pdf_render_timeout: int = 120,
        pdf_max_mb: int = 12,
        pdf_user_agent: str = "Mozilla/5.0 (compatible; Feedly-OpenCTI/1.0)",
    ):
        self.feedly_session = FeedlySession(
            feedly_api_key, client_name="feedly.opencti.client"
        )
        self.cti_helper = cti_helper
        self.marking_id = TLP_MARKING_IDS.get(marking.upper())
        if not self.marking_id:
            raise ValueError(
                f"Unknown marking definition '{marking}'. "
                f"Valid values: {list(TLP_MARKING_IDS.keys())}"
            )
        self.confidence = confidence
        self.attach_pdf = attach_pdf
        self.pdf_timeout = pdf_timeout
        self.pdf_render_timeout = pdf_render_timeout
        self.pdf_max_mb = pdf_max_mb
        self.pdf_user_agent = pdf_user_agent
        # Internal OpenCTI id of the marking, resolved on the first PDF upload.
        self._file_marking_internal_id: Optional[str] = None

    def fetch_and_publish(self, stream_id: str, newer_than: datetime) -> Optional[str]:
        """
        Input: a Feedly stream id and the date after which articles are fetched.
        Process: download and reshape the stream's bundle, check which Reports
            already exist in OpenCTI, ask the classifier for the type of the new
            Reports only, send the bundle, then attach PDFs to the new Reports.
        Output: the newest article published date in the bundle, or None when the
            bundle is empty.
        """
        bundle = self.fetch_bundle(stream_id, newer_than)
        if not bundle.get("objects"):
            return None

        report_meta = _extract_report_meta(bundle)

        # Graph-dedup: check which reports already exist before the expensive
        # PDF render.  The bundle push is idempotent (OpenCTI merges by STIX
        # ID), so we always send it - but skip PDF work for pre-existing reports.
        new_meta = []
        for meta in report_meta:
            if self._report_exists(meta["stix_id"]):
                self.cti_helper.log_info(
                    f"Report '{meta.get('name', meta['stix_id'])}' already "
                    f"in graph, skipping PDF"
                )
            else:
                new_meta.append(meta)
        if report_meta and len(new_meta) < len(report_meta):
            self.cti_helper.log_info(
                f"Graph-dedup: {len(report_meta) - len(new_meta)} existing, "
                f"{len(new_meta)} new"
            )

        # Classify only the Reports that are not in the graph yet.
        _set_report_types(bundle, {meta["stix_id"] for meta in new_meta})

        self.cti_helper.send_stix2_bundle(json.dumps(bundle))

        if self.attach_pdf and new_meta:
            self._attach_pdfs(new_meta)

        return _get_last_article_published_date(bundle)

    def fetch_bundle(self, stream_id: str, newer_than: datetime) -> dict:
        """
        Input: a Feedly stream id and the date after which articles are fetched.
        Process: download the stream as a STIX bundle and reshape it: summary
            to content, publisher as author, labels removed, every object but
            Reports, identities and definitions dropped, marking and confidence
            applied. The report type is set later, after the duplicate check.
        Output: the reshaped bundle.
        """
        bundle = StixIoCDownloader(
            session=self.feedly_session,
            newer_than=newer_than,
            older_than=None,
            stream_id=stream_id,
        ).download_all()

        # --- presentation tweaks
        _make_reports_content_instead_of_descriptions(bundle)

        # --- report author as organization (from external_references source_name)
        _add_source_name_as_author_to_all_reports(bundle)

        # --- remove auto labels
        _strip_labels(bundle)

        # --- strip all SDOs and SCOs except report and identity
        _keep_reports_and_identities_only(bundle)

        # --- apply marking definitions and confidence to all objects
        _apply_marking_and_confidence(bundle, self.marking_id, self.confidence)

        self.cti_helper.log_info(f"Found {_count_reports(bundle)} new reports")
        return bundle

    def _attach_pdfs(self, report_meta: List[dict]) -> None:
        """
        Input: metadata (stix_id, article_url, name) of the Reports new in this run.
        Process: for each Report, fetch the article URL, render it to PDF, find
            the Report by its STIX id and upload the PDF with the configured
            marking on the file itself.
        Output: None; failures are logged and that Report keeps no PDF.
        """
        pdf_max_bytes = self.pdf_max_mb * 1024 * 1024
        for meta in report_meta:
            stix_id = meta["stix_id"]
            article_url = meta.get("article_url")
            report_name = meta.get("name", stix_id)

            if not article_url:
                self.cti_helper.log_info(
                    f"No article URL for report '{report_name}', skipping PDF"
                )
                continue

            try:
                pdf_bytes = self._render_pdf(article_url)
            except Exception as e:
                self.cti_helper.log_error(
                    f"PDF render failed for '{report_name}' ({article_url}): {e}"
                )
                continue

            if len(pdf_bytes) > pdf_max_bytes:
                self.cti_helper.log_info(
                    f"PDF for '{report_name}' exceeds {self.pdf_max_mb}MB limit, skipping upload"
                )
                continue

            # Resolve internal OpenCTI ID from STIX ID with retry (bundle processing is async)
            internal_id = self._resolve_report_id(stix_id, report_name)
            if not internal_id:
                self.cti_helper.log_info(
                    f"Report '{report_name}' ({stix_id}) not resolved after retries - likely pre-existing, skipping PDF"
                )
                continue

            file_marking_id = self._resolve_file_marking_id()
            if not file_marking_id:
                self.cti_helper.log_error(
                    f"Marking {self.marking_id} not found in OpenCTI; "
                    f"PDF for '{report_name}' not uploaded"
                )
                continue

            try:
                file_name = _safe_filename(report_name) + ".pdf"
                self.cti_helper.api.stix_domain_object.add_file(
                    id=internal_id,
                    file_name=file_name,
                    data=io.BytesIO(pdf_bytes),
                    mime_type="application/pdf",
                    fileMarkings=[file_marking_id],
                )
                self.cti_helper.log_info(
                    f"Attached PDF '{file_name}' to report '{report_name}'"
                )
            except Exception as e:
                self.cti_helper.log_error(
                    f"PDF upload failed for '{report_name}': {e}"
                )

    def _resolve_file_marking_id(self) -> Optional[str]:
        """
        Input: none; uses the configured marking's STIX id.
        Process: read the marking definition from OpenCTI once and keep its
            internal id; a failed read is tried again on the next call.
        Output: the internal id to pass as the file marking, or None when the
            marking cannot be read.
        """
        if self._file_marking_internal_id:
            return self._file_marking_internal_id
        try:
            marking = self.cti_helper.api.marking_definition.read(id=self.marking_id)
        except Exception as e:
            self.cti_helper.log_error(f"Marking lookup failed: {e}")
            return None
        if marking and marking.get("id"):
            self._file_marking_internal_id = marking["id"]
        return self._file_marking_internal_id

    def _render_pdf(self, url: str) -> bytes:
        """Fetch article HTML and render to PDF via the shared microservice."""
        headers = {"User-Agent": self.pdf_user_agent}
        response = requests.get(url, headers=headers, timeout=self.pdf_timeout)
        response.raise_for_status()
        title = ""
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(response.text, "html.parser")
        if soup.title and soup.title.string:
            title = soup.title.string.strip()
        pdf_bytes = render_html_to_pdf(
            title, response.text, url, timeout=self.pdf_render_timeout,
        )
        return pdf_bytes
    def _report_exists(self, stix_id: str) -> bool:
        """Single-shot check whether a report already exists in OpenCTI."""
        try:
            result = self.cti_helper.api.report.read(
                filters={
                    "mode": "and",
                    "filters": [{"key": "standard_id", "values": [stix_id]}],
                    "filterGroups": [],
                }
            )
            return bool(result and result.get("id"))
        except Exception:
            return False

    def _resolve_report_id(self, stix_id: str, report_name: str, retries: int = 12, delay: float = 5.0) -> Optional[str]:
        """
        Input: the Report's STIX id, its name (for log lines only), the number
            of tries and the delay between them in seconds.
        Process: look the Report up by standard_id, retrying while the bundle
            is still being processed. There is no lookup by name, so a PDF is
            never attached to another Report that has the same title.
        Output: the Report's internal OpenCTI id, or None when it is not found
            after all tries.
        """
        for attempt in range(retries):
            try:
                result = self.cti_helper.api.report.read(
                    filters={
                        "mode": "and",
                        "filters": [{"key": "standard_id", "values": [stix_id]}],
                        "filterGroups": [],
                    }
                )
                if result and result.get("id"):
                    return result["id"]
            except Exception as e:
                self.cti_helper.log_info(
                    f"standard_id lookup attempt {attempt + 1}/{retries} failed: {e}"
                )

            if attempt < retries - 1:
                self.cti_helper.log_info(
                    f"Report not yet visible (attempt {attempt + 1}/{retries}), "
                    f"retrying in {delay}s"
                )
                time.sleep(delay)
        return None


# ---------------------------------------------------------------------------
# Bundle transformation helpers
# ---------------------------------------------------------------------------

def _extract_report_meta(bundle: dict) -> List[dict]:
    """Extract stix_id, article_url, and name from each report in the bundle."""
    meta = []
    for o in bundle.get("objects", []):
        if o.get("type") != "report":
            continue
        ext_refs = o.get("external_references") or []
        # Prefer the canonical article URL (non-Feedly) over the Feedly reader URL.
        # ext_refs[0] is the Feedly reader link; the original article URL may be
        # at a different index. Select the first URL that is not a feedly.com link.
        article_url = None
        for ref in ext_refs:
            url = (ref or {}).get("url", "")
            if url and "feedly.com" not in url:
                article_url = url
                break
        # Fall back to ext_refs[0] if no non-Feedly URL found
        if not article_url and ext_refs:
            article_url = (ext_refs[0] or {}).get("url")
        meta.append({
            "stix_id": o["id"],
            "article_url": article_url,
            "name": o.get("name", ""),
        })
    return meta


def _safe_filename(name: str) -> str:
    """Sanitise a report name for use as a filename."""
    keepchars = frozenset(" .-_")
    cleaned = "".join(c if (c.isalnum() or c in keepchars) else "_" for c in name)
    return cleaned[:120].strip()


def _count_reports(bundle: dict) -> int:
    return sum(1 for o in bundle.get("objects", []) if o.get("type") == "report")


def _apply_marking_and_confidence(bundle: dict, marking_id: str, confidence: int) -> None:
    """Apply marking definition ref and confidence score to every object in the bundle."""
    SCO_TYPES = {
        "artifact", "autonomous-system", "directory", "domain-name",
        "email-addr", "email-message", "file", "ipv4-addr", "ipv6-addr",
        "mac-addr", "mutex", "network-traffic", "process", "software",
        "url", "user-account", "windows-registry-key", "x509-certificate",
    }
    for o in bundle.get("objects", []):
        obj_type = o.get("type", "")
        if obj_type in ("bundle", "marking-definition", "extension-definition"):
            continue
        existing = o.get("object_marking_refs", [])
        if marking_id not in existing:
            o["object_marking_refs"] = existing + [marking_id]
        if obj_type not in SCO_TYPES and "confidence" not in o:
            o["confidence"] = confidence


def _make_reports_content_instead_of_descriptions(bundle: dict) -> None:
    for o in bundle.get("objects", []):
        if o.get("type") == "report":
            o["content"], o["description"] = (
                markdown(o.get("description", "")),
                o.get("name", ""),
            )


def _add_source_name_as_author_to_all_reports(bundle: dict) -> None:
    source_identity_objects: List[dict] = []
    for o in bundle.get("objects", []):
        if o.get("type") == "report":
            source_identity_object = _add_source_name_as_author_to_report(o)
            if source_identity_object:
                source_identity_objects.append(source_identity_object)
    bundle["objects"].extend(source_identity_objects)


def _add_source_name_as_author_to_report(report: dict) -> Optional[dict]:
    ext_refs = report.get("external_references") or []
    source_name = None
    for ref in ext_refs:
        if ref and ref.get("source_name"):
            source_name = ref["source_name"]
            break
    if not source_name:
        return None
    report["created_by_ref"] = _make_source_id(source_name)
    return _make_source_identity_object(source_name)


def _make_source_identity_object(source_name: str) -> dict:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {
        "type": "identity",
        "spec_version": "2.1",
        "name": source_name,
        "identity_class": "organization",
        "id": _make_source_id(source_name),
        "created": now,
        "modified": now,
    }


def _make_source_id(source_name: str) -> str:
    return f"identity--{uuid5(NAMESPACE_DNS, 'feedly:source:' + source_name)}"


def _keep_reports_and_identities_only(bundle: dict) -> None:
    """
    Strip all objects from the bundle except:
      - report
      - identity  (publisher entities created by _add_source_name_as_author)
      - marking-definition
      - extension-definition

    object_refs on report objects are pruned to remove references to
    any dropped objects, keeping the report container clean.
    """
    KEEP_TYPES = {"report", "identity", "marking-definition", "extension-definition"}
    dropped_ids: Set[str] = set()
    new_objects: List[dict] = []
    for o in bundle.get("objects", []):
        if o.get("type") in KEEP_TYPES:
            new_objects.append(o)
        else:
            if isinstance(o.get("id"), str):
                dropped_ids.add(o["id"])
    if dropped_ids:
        for o in new_objects:
            if o.get("type") == "report" and isinstance(o.get("object_refs"), list):
                o["object_refs"] = [
                    r for r in o["object_refs"] if r not in dropped_ids
                ]
    bundle["objects"] = new_objects


def _set_report_types(bundle: dict, new_report_ids: Set[str]) -> None:
    """
    Input: the reshaped bundle and the STIX ids of the Reports that are not in
        OpenCTI yet.
    Process: for each new Report, ask the classifier for the report type
        (default open-source-reporting). Reports already in OpenCTI are not
        classified again, and their report_types is left out of the bundle so
        the type set when they were created is kept.
    Output: None; the bundle is changed in place.
    """
    for o in bundle.get("objects", []):
        if o.get("type") == "report":
            if o.get("id") not in new_report_ids:
                o.pop("report_types", None)
                continue
            _ext_url = ""
            for _ref in (o.get("external_references") or []):
                if _ref and _ref.get("url"):
                    _ext_url = _ref["url"]
                    break
            o["report_types"] = classify_report(
                title=o.get("name", ""),
                description=o.get("description", ""),
                content=o.get("content", ""),
                source="Feedly",
                source_url=_ext_url,
                default_types=[DEFAULT_REPORT_TYPE],
            )


def _strip_labels(bundle: dict) -> None:
    for o in bundle.get("objects", []):
        if "labels" in o:
            del o["labels"]


def _get_last_article_published_date(bundle: dict) -> Optional[str]:
    return max(
        (
            o.get("published")
            for o in bundle.get("objects", [])
            if o.get("type") == "report" and o.get("published")
        ),
        default=None,
    )
