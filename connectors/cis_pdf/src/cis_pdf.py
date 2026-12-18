"""
cis_pdf.py

Final scope implementation for CIA CSI "Studies in Intelligence" PDF ingestion connector.

Behavior:
1) Seed (first run):
   - Read a local seed URL list (CIS_SEED_FILE; default /opt/connector/seeds_urls.txt)
   - For each URL not already in OpenCTI (dedupe by External Reference URL):
     - Download PDF
     - Create External Reference (dedupe by URL)
     - Create Report (published required) with createdBy=Author identity
     - Attach PDF to Report
   - Persist progress in /opt/connector/state/state.json and mark seed_complete=true when done.

2) Monthly check:
   - Once per CIS_MONTHLY_CHECK_DAYS (default 30), fetch CIA listing page
   - Extract all PDF URLs; every listing or seed URL not yet in OpenCTI is
     queued (state "pending") and ingested in later loops, at most
     CIS_MAX_INGEST_PER_CYCLE per loop. A seed item that fails is queued too.

An item counts as ingested when a Report carries an External Reference with
its URL; a reference alone (left by a failed Report write) does not count.
The Report's published date is the issue date read from the file name (month
and year, or volume and number), else the PDF's creation date; its title is
built from the volume, number and issue date.
"""

import hashlib
import json
import os
import re
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.error import URLError, HTTPError

from pycti import OpenCTIConnectorHelper


CIA_LISTING_URL_DEFAULT = "https://www.cia.gov/resources/csi/studies-in-intelligence/?page=1&pageSize=-1"

# Seed file shipped in the image (the Dockerfile copies it here).
SEED_FILE_DEFAULT = "/opt/connector/seeds_urls.txt"

# Report type default: the journal is open-source professional literature,
# not threat reporting.
REPORT_TYPE_DEFAULT = "open-source-reporting"

# Attempts for one queued URL before it is dropped from the queue; the next
# monthly check queues it again while it is still missing.
PENDING_MAX_ATTEMPTS = 3

# Month tokens as they appear in the journal's file names.
_MONTHS = {
    "jan": 1, "january": 1, "feb": 2, "february": 2, "mar": 3, "march": 3,
    "apr": 4, "april": 4, "may": 5, "jun": 6, "june": 6, "jul": 7, "july": 7,
    "aug": 8, "august": 8, "sep": 9, "sept": 9, "september": 9,
    "oct": 10, "october": 10, "nov": 11, "november": 11,
    "dec": 12, "december": 12,
}
_MONTH_NAMES = [
    "", "January", "February", "March", "April", "May", "June", "July",
    "August", "September", "October", "November", "December",
]
# Quarterly issues: number 1 to 4 appear in March, June, September, December.
_ISSUE_MONTH = {1: 3, 2: 6, 3: 9, 4: 12}
# Volume 1 of the journal is 1957, so volume N is year 1956 + N.
_VOLUME_YEAR_OFFSET = 1956

_VOL_NO_RE = re.compile(r"(\d{2})[-_ ]?(?:no)?[-_ ]?(\d{1,2})(?!\d)")
_YEAR_RE = re.compile(r"(?<!\d)(19[5-9]\d|20\d\d)(?!\d)")
_MONTH_YY_RE = re.compile(
    r"(?<![a-z])(jan|feb|mar|apr|may|jun|jul|aug|sept|sep|oct|nov|dec)(\d{2})(?!\d)"
)
_PDF_CREATION_RE = re.compile(rb"/CreationDate\s*\(D:(\d{4})(\d{2})?(\d{2})?")


def volume_number_from_name(name: str) -> Optional[Tuple[int, int]]:
    """
    Input:   name -- PDF file name, without or with ".pdf".
    Process: finds the first "<volume><sep><number>" pair, e.g. "59-2",
             "Vol66No2", "v51no4", "studies49_04", with a plausible volume
             (45 to 80) and number (1 to 5).
    Output:  (volume, number), or None.
    """
    for m in _VOL_NO_RE.finditer(name.lower()):
        vol, num = int(m.group(1)), int(m.group(2))
        if 45 <= vol <= 80 and 1 <= num <= 5:
            return vol, num
    return None


def issue_date_from_name(name: str) -> Optional[datetime]:
    """
    Input:   name -- PDF file name.
    Process: in order: a month word and a year in the name ("June2015",
             "Sep-2022", "5Dec2024", "Sep08", "2007-5Jun"); else volume and
             number (year = 1956 + volume, month March/June/September/
             December for numbers 1 to 4); else a year alone (1 January).
             The day is always the 1st.
    Output:  UTC datetime, or None when the name carries no date.
    """
    low = name.lower()
    tokens = re.findall(r"[a-z]+", low)
    month = next((_MONTHS[t] for t in tokens if t in _MONTHS), None)
    year_m = _YEAR_RE.search(low)
    year = int(year_m.group(1)) if year_m else None
    if month and not year:
        yy = _MONTH_YY_RE.search(low)
        if yy:
            year = 2000 + int(yy.group(2))
    if month and year:
        return datetime(year, month, 1, tzinfo=timezone.utc)

    vol_no = volume_number_from_name(low)
    if vol_no:
        vol, num = vol_no
        vol_year = _VOLUME_YEAR_OFFSET + vol
        return datetime(vol_year, month or _ISSUE_MONTH.get(num, 12), 1, tzinfo=timezone.utc)

    if year:
        return datetime(year, month or 1, 1, tzinfo=timezone.utc)
    return None


def pdf_creation_date(data: bytes) -> Optional[datetime]:
    """
    Input:   data -- the PDF bytes.
    Process: reads the document information CreationDate (D:YYYYMMDD...).
    Output:  UTC datetime (day precision), or None when absent or invalid.
    """
    m = _PDF_CREATION_RE.search(data or b"")
    if not m:
        return None
    try:
        return datetime(
            int(m.group(1)), int(m.group(2) or 1), int(m.group(3) or 1),
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None


def readable_title(name: str, issue_date: Optional[datetime]) -> str:
    """
    Input:   name -- PDF file name; issue_date -- resolved issue date or None.
    Process: with a volume and number: "Studies in Intelligence Vol. V,
             No. N (Month YYYY)", plus ", Unclassified Extracts" when the
             name says extracts. Otherwise the file name with separators
             turned into spaces, prefixed "Studies in Intelligence: " when
             it does not name the journal.
    Output:  the title string.
    """
    base = name[:-4] if name.lower().endswith(".pdf") else name
    low = base.lower()
    vol_no = volume_number_from_name(low)
    if vol_no:
        title = f"Studies in Intelligence Vol. {vol_no[0]}, No. {vol_no[1]}"
        if issue_date:
            title += f" ({_MONTH_NAMES[issue_date.month]} {issue_date.year})"
        if "extract" in low:
            title += ", Unclassified Extracts"
        return title
    cleaned = " ".join(re.sub(r"[-_]+", " ", base).split())
    if not cleaned:
        return "CIA CSI Study"
    if "studies" not in low:
        cleaned = "Studies in Intelligence: " + cleaned
    return cleaned


# -----------------------
# Config + State
# -----------------------

@dataclass(frozen=True)
class Config:
    connector_name: str
    interval_seconds: int

    seed_file_path: str
    state_dir: str

    download_dir: str
    download_timeout_seconds: int

    author_name: str
    report_type: str

    listing_url: str
    monthly_check_days: int

    # Throughput controls (safety)
    max_ingest_per_cycle: int  # 0 means "no cap"

    @staticmethod
    def from_env() -> "Config":
        name = os.getenv("CONNECTOR_NAME", "cis_pdf_connector")

        interval = int(os.getenv("CONNECTOR_RUN_INTERVAL", "60"))
        if interval < 5:
            interval = 5

        seed_file = os.getenv("CIS_SEED_FILE", SEED_FILE_DEFAULT).strip() or SEED_FILE_DEFAULT
        state_dir = os.getenv("CIS_STATE_DIR", "/opt/connector/state").strip() or "/opt/connector/state"

        download_dir = os.getenv("CIS_DOWNLOAD_DIR", "/opt/connector/downloads").strip() or "/opt/connector/downloads"
        timeout = int(os.getenv("CIS_DOWNLOAD_TIMEOUT_SECONDS", "60"))
        if timeout < 10:
            timeout = 10

        author_name = os.getenv("CIS_AUTHOR_NAME", "CIA Center for Intelligence Studies").strip() or "CIA Center for Intelligence Studies"
        report_type = os.getenv("CIS_REPORT_TYPE", REPORT_TYPE_DEFAULT).strip() or REPORT_TYPE_DEFAULT

        listing_url = os.getenv("CIS_LISTING_URL", CIA_LISTING_URL_DEFAULT).strip() or CIA_LISTING_URL_DEFAULT
        monthly_days = int(os.getenv("CIS_MONTHLY_CHECK_DAYS", "30"))
        if monthly_days < 1:
            monthly_days = 30

        max_ingest = int(os.getenv("CIS_MAX_INGEST_PER_CYCLE", "10"))
        if max_ingest < 0:
            max_ingest = 0

        return Config(
            connector_name=name,
            interval_seconds=interval,
            seed_file_path=seed_file,
            state_dir=state_dir,
            download_dir=download_dir,
            download_timeout_seconds=timeout,
            author_name=author_name,
            report_type=report_type,
            listing_url=listing_url,
            monthly_check_days=monthly_days,
            max_ingest_per_cycle=max_ingest,
        )


class StateStore:
    """
    Minimal durable state to avoid re-processing the seed list forever.
    Platform dedupe is still the primary guard (External Reference URL lookup).
    """
    def __init__(self, state_dir: Path, logger) -> None:
        self.state_dir = state_dir
        self.path = state_dir / "state.json"
        self.log = logger
        self.state_dir.mkdir(parents=True, exist_ok=True)

        self.data = {
            "seed_complete": False,
            "seed_cursor": 0,
            "last_monthly_check_ts": 0,
            # URLs waiting for ingestion: {url: failed attempts so far}
            "pending": {},
        }
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self.data.update(raw)
        except Exception as e:
            self.log.warning("Failed to load state.json; continuing with defaults.", {"error": str(e)})

    def save(self) -> None:
        try:
            self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        except Exception as e:
            self.log.error("Failed to write state.json.", {"error": str(e)})

    @property
    def seed_complete(self) -> bool:
        return bool(self.data.get("seed_complete", False))

    @seed_complete.setter
    def seed_complete(self, val: bool) -> None:
        self.data["seed_complete"] = bool(val)

    @property
    def seed_cursor(self) -> int:
        try:
            return int(self.data.get("seed_cursor", 0))
        except Exception:
            return 0

    @seed_cursor.setter
    def seed_cursor(self, val: int) -> None:
        self.data["seed_cursor"] = int(val)

    @property
    def last_monthly_check_ts(self) -> int:
        try:
            return int(self.data.get("last_monthly_check_ts", 0))
        except Exception:
            return 0

    @last_monthly_check_ts.setter
    def last_monthly_check_ts(self, val: int) -> None:
        self.data["last_monthly_check_ts"] = int(val)

    @property
    def pending(self) -> Dict[str, int]:
        """
        Input:   none.
        Process: returns the pending queue held in the state, replacing a
                 malformed value with an empty queue.
        Output:  dict {url: failed attempts}, ordered by insertion.
        """
        val = self.data.get("pending")
        if not isinstance(val, dict):
            val = {}
            self.data["pending"] = val
        return val


# -----------------------
# Connector
# -----------------------

class CISPdfConnector:
    def __init__(self) -> None:
        self.cfg = Config.from_env()
        self.helper = OpenCTIConnectorHelper({})
        self.log = self.helper.connector_logger

        self.seed_file = Path(self.cfg.seed_file_path)
        self.download_path = Path(self.cfg.download_dir)
        self.state = StateStore(Path(self.cfg.state_dir), self.log)

        self.log.info(
            "cis_pdf_connector initialized (full scope)",
            {
                "seed_file": str(self.seed_file),
                "state_file": str(Path(self.cfg.state_dir) / "state.json"),
                "download_dir": str(self.download_path),
                "listing_url": self.cfg.listing_url,
                "monthly_check_days": self.cfg.monthly_check_days,
                "max_ingest_per_cycle": self.cfg.max_ingest_per_cycle,
                "author_name": self.cfg.author_name,
                "report_type": self.cfg.report_type,
            },
        )

    # -----------------------
    # Utilities
    # -----------------------

    @staticmethod
    def _utc_now_iso() -> str:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    @staticmethod
    def _safe_filename_from_url(url: str) -> str:
        base = url.split("?")[0].rstrip("/").split("/")[-1].strip()
        if base.lower().endswith(".pdf") and len(base) >= 5:
            return base
        h = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
        return f"cis_seed_{h}.pdf"

    @staticmethod
    def _sha256_file(path: Path) -> str:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    @staticmethod
    def _report_title_from_pdf_path(pdf_path: Path) -> str:
        name = pdf_path.name
        if name.lower().endswith(".pdf"):
            name = name[:-4]
        return name.strip() or "CIA CSI Study"

    @staticmethod
    def _normalize_seed_line(line: str) -> Optional[str]:
        s = line.strip()
        if not s or s.startswith("#"):
            return None
        return s

    def load_seed_urls(self) -> List[str]:
        if not self.seed_file.exists() or not self.seed_file.is_file():
            self.log.error("Seed file missing or not a file.", {"seed_file": str(self.seed_file)})
            return []

        raw_lines = self.seed_file.read_text(encoding="utf-8", errors="replace").splitlines()
        urls: List[str] = []
        bad: List[str] = []

        for line in raw_lines:
            val = self._normalize_seed_line(line)
            if not val:
                continue
            if not (val.startswith("http://") or val.startswith("https://")):
                bad.append(val)
                continue
            urls.append(val)

        self.log.info(
            "Loaded seed URLs",
            {"seed_file": str(self.seed_file), "total_lines": len(raw_lines), "parsed_urls": len(urls), "invalid_lines": len(bad)},
        )
        if bad:
            self.log.warning("Some seed lines were invalid and ignored", {"invalid": bad[:10]})
        return urls

    # -----------------------
    # Download
    # -----------------------

    def download_pdf(self, url: str) -> Optional[Path]:
        self.download_path.mkdir(parents=True, exist_ok=True)
        fname = self._safe_filename_from_url(url)
        out_path = self.download_path / fname

        if out_path.exists() and out_path.is_file() and out_path.stat().st_size > 0:
            sha = self._sha256_file(out_path)
            self.log.info(
                "PDF already downloaded; using cached file",
                {"url": url, "path": str(out_path), "bytes": out_path.stat().st_size, "sha256": sha},
            )
            return out_path

        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; OpenCTI-CIS-Connector/1.0)",
                "Accept": "application/pdf,*/*;q=0.8",
            },
            method="GET",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.cfg.download_timeout_seconds) as resp:
                data = resp.read()
            out_path.write_bytes(data)
            sha = self._sha256_file(out_path)
            self.log.info("Downloaded PDF", {"url": url, "path": str(out_path), "bytes": out_path.stat().st_size, "sha256": sha})
            return out_path
        except HTTPError as e:
            self.log.error("HTTP error downloading PDF", {"url": url, "status": getattr(e, "code", None), "reason": str(e)})
        except URLError as e:
            self.log.error("URL error downloading PDF", {"url": url, "reason": str(e)})
        except Exception as e:
            self.log.error(f"Unexpected error downloading PDF: {e}", {"url": url, "exc_info": True})
        return None

    # -----------------------
    # GraphQL helpers (schema-safe)
    # -----------------------

    @staticmethod
    def _filter_group_url_equals(url: str) -> dict:
        return {"mode": "and", "filters": [{"key": "url", "values": [url]}], "filterGroups": []}

    @staticmethod
    def _filter_group_name_equals(name: str) -> dict:
        return {"mode": "and", "filters": [{"key": "name", "values": [name]}], "filterGroups": []}

    def ensure_author_identity(self) -> Optional[str]:
        """
        Ensure the Author identity exists. Return its ID.
        Uses identity.list(...) with FilterGroup, then falls back to GraphQL organizationAdd.
        """
        try:
            if hasattr(self.helper.api, "identity") and hasattr(self.helper.api.identity, "list"):
                fg = self._filter_group_name_equals(self.cfg.author_name)
                results = self.helper.api.identity.list(filters=fg)
                if results and isinstance(results, dict):
                    edges = results.get("edges") or []
                    if edges and edges[0].get("node", {}).get("id"):
                        return edges[0]["node"]["id"]

            # Create via GraphQL
            mutation = """
            mutation OrganizationAdd($input: OrganizationAddInput!) {
              organizationAdd(input: $input) { id name }
            }
            """
            variables = {"input": {"name": self.cfg.author_name, "description": "Author identity for CIA Center for Intelligence Studies (connector-managed)."}}
            result = self.helper.api.query(mutation, variables)
            org = result.get("data", {}).get("organizationAdd")
            if org and org.get("id"):
                self.log.info("Created Author identity via GraphQL organizationAdd.", {"id": org["id"], "name": org.get("name")})
                return org["id"]

            self.log.error("Unable to ensure author identity.", {"result": result})
            return None
        except Exception as e:
            self.log.error(f"Failed to ensure author identity: {e}", {"exc_info": True})
            return None

    def ensure_marking_id(self, marking_definition: str = "TLP:CLEAR") -> Optional[str]:
        """
        Resolve the internal OpenCTI ID for a marking definition by definition name.
        Fetches all markings and matches client-side (server-side filter unreliable).
        """
        try:
            all_markings = self.helper.api.marking_definition.list()
            if isinstance(all_markings, list):
                for m in all_markings:
                    if (m.get("definition") or "").strip().lower() == marking_definition.strip().lower():
                        self.log.info(
                            "Resolved marking definition",
                            {"name": marking_definition, "id": m.get("id")}
                        )
                        return m.get("id")
            self.log.error("Marking definition not found", {"name": marking_definition})
        except Exception as e:
            self.log.error(f"Failed to resolve marking definition: {e}", {"exc_info": True})
        return None

    def get_external_reference_id_by_url(self, url: str) -> Optional[str]:
        """
        Dedupe primitive: if an External Reference with this URL exists, return its ID.
        """
        try:
            query = """
            query ExternalReferences($filters: FilterGroup) {
              externalReferences(filters: $filters) {
                edges { node { id url } }
              }
            }
            """
            variables = {"filters": self._filter_group_url_equals(url)}
            result = self.helper.api.query(query, variables)
            edges = result.get("data", {}).get("externalReferences", {}).get("edges") or []
            for e in edges:
                node = (e or {}).get("node") or {}
                if node.get("id") and (node.get("url") == url):
                    return node["id"]
            return None
        except Exception as e:
            self.log.error(f"External reference lookup failed: {e}", {"exc_info": True, "url": url})
            return None

    def create_external_reference(self, source_name: str, url: str, description: str) -> Optional[str]:
        """
        Create External Reference and return its ID.
        If already exists (by URL), returns existing ID.
        """
        existing = self.get_external_reference_id_by_url(url)
        if existing:
            return existing

        try:
            mutation = """
            mutation ExternalReferenceAdd($input: ExternalReferenceAddInput!) {
              externalReferenceAdd(input: $input) { id source_name url }
            }
            """
            variables = {"input": {"source_name": source_name, "url": url, "description": description}}
            result = self.helper.api.query(mutation, variables)
            ref = result.get("data", {}).get("externalReferenceAdd")
            if ref and ref.get("id"):
                return ref["id"]
            self.log.error("externalReferenceAdd did not return an id.", {"result": result})
            return None
        except Exception as e:
            self.log.error(f"externalReferenceAdd failed: {e}", {"exc_info": True, "url": url})
            return None

    def create_report(self, author_id: str, title: str, description: str, published_iso: str, external_reference_ids: List[str], marking_id: Optional[str] = None) -> Optional[str]:
        """
        Create Report via GraphQL. 'published' is required. externalReferences expects IDs.
        """
        try:
            mutation = """
            mutation ReportAdd($input: ReportAddInput!) {
              reportAdd(input: $input) { id name }
            }
            """
            report_input: Dict = {
                "name": title,
                "description": description,
                "report_types": [self.cfg.report_type],
                "createdBy": author_id,
                "published": published_iso,
                "externalReferences": external_reference_ids,
            }
            if marking_id:
                report_input["objectMarking"] = [marking_id]
            variables = {"input": report_input}
            result = self.helper.api.query(mutation, variables)
            rep = result.get("data", {}).get("reportAdd")
            if rep and rep.get("id"):
                return rep["id"]
            self.log.error("reportAdd did not return an id.", {"result": result})
            return None
        except Exception as e:
            self.log.error(f"reportAdd failed: {e}", {"exc_info": True})
            return None

    def attach_pdf_to_report(self, report_id: str, pdf_path: Path) -> bool:
        """
        Attach PDF to report. Your environment confirmed stix_domain_object.add_file works.
        """
        filename = pdf_path.name
        mime = "application/pdf"
        try:
            data = pdf_path.read_bytes()

            if hasattr(self.helper.api, "stix_domain_object") and hasattr(self.helper.api.stix_domain_object, "add_file"):
                self.helper.api.stix_domain_object.add_file(id=report_id, file_name=filename, data=data, mime_type=mime)
                self.log.info("Attached PDF to report.", {"report_id": report_id, "file": filename})
                return True

            # Fallbacks
            if hasattr(self.helper.api, "report") and hasattr(self.helper.api.report, "add_file"):
                self.helper.api.report.add_file(id=report_id, file_name=filename, data=data, mime_type=mime)
                self.log.info("Attached PDF to report (report.add_file).", {"report_id": report_id, "file": filename})
                return True

            self.log.error("No supported file-attachment method found.", {"report_id": report_id, "file": filename})
            return False
        except Exception as e:
            self.log.error(f"Failed attaching PDF to report: {e}", {"exc_info": True})
            return False

    # -----------------------
    # Ingest (dedupe by URL)
    # -----------------------

    def url_already_ingested(self, url: str) -> bool:
        """
        Input:   url -- the PDF URL.
        Process: finds the External Reference with this URL, then checks that
                 a Report carries it. A reference with no Report (left when
                 the Report step failed) does not count, so the URL is
                 retried. When the Report lookup itself fails the reference
                 counts, so a platform error cannot create duplicates.
        Output:  True when a Report with this URL as External Reference exists.
        """
        ref_id = self.get_external_reference_id_by_url(url)
        if ref_id is None:
            return False
        try:
            report = self.helper.api.report.read(
                filters={
                    "mode": "and",
                    "filters": [{"key": "externalReferences", "values": [ref_id]}],
                    "filterGroups": [],
                }
            )
        except Exception as e:
            self.log.warning(
                "Report lookup failed; URL treated as ingested.", {"url": url, "error": str(e)}
            )
            return True
        return report is not None

    def resolve_published(self, pdf_path: Path) -> Tuple[str, Optional[datetime]]:
        """
        Input:   pdf_path -- the downloaded PDF.
        Process: issue date from the file name (issue_date_from_name), else
                 the PDF's CreationDate, else the import time (logged).
        Output:  (published ISO string ending in "Z", issue date or None).
        """
        issue = issue_date_from_name(pdf_path.name)
        if issue is None:
            try:
                issue = pdf_creation_date(pdf_path.read_bytes())
            except Exception:
                issue = None
        if issue is None:
            self.log.warning("No issue date found; using the import time.", {"file": pdf_path.name})
            return self._utc_now_iso(), None
        return issue.strftime("%Y-%m-%dT%H:%M:%SZ"), issue

    def ingest_one_url(self, url: str, author_id: str, marking_id: Optional[str] = None) -> Tuple[bool, str]:
        """
        Input:   url, author_id, marking_id.
        Process: skips a URL already carried by a Report; downloads the PDF,
                 reuses or creates the External Reference, creates the Report
                 (published = issue date, readable title) and attaches the PDF.
        Output:  (success, reason).
        """
        if self.url_already_ingested(url):
            return (True, "already_ingested")

        pdf_path = self.download_pdf(url)
        if pdf_path is None:
            return (False, "download_failed")

        ref_id = self.create_external_reference(
            source_name="CIA CSI Studies in Intelligence",
            url=url,
            description="Original CIA CSI source URL ingested by connector.",
        )
        if not ref_id:
            return (False, "external_reference_failed")

        published, issue_date = self.resolve_published(pdf_path)
        title = readable_title(pdf_path.name, issue_date)
        description = f"Imported from CIA CSI Studies in Intelligence. Source URL: {url}"

        report_id = self.create_report(
            author_id=author_id,
            title=title,
            description=description,
            published_iso=published,
            external_reference_ids=[ref_id],
            marking_id=marking_id,
        )
        if not report_id:
            return (False, "report_add_failed")

        if not self.attach_pdf_to_report(report_id, pdf_path):
            return (False, "attach_failed")

        self.log.info(
            "Ingested CIA CSI PDF",
            {
                "report_id": report_id,
                "title": title,
                "author_id": author_id,
                "url": url,
                "external_reference_id": ref_id,
                "pdf": str(pdf_path),
            },
        )
        return (True, "ingested")

    # -----------------------
    # Monthly check (listing scrape)
    # -----------------------

    def should_run_monthly_check(self) -> bool:
        now = int(time.time())
        interval = self.cfg.monthly_check_days * 24 * 3600
        return (now - self.state.last_monthly_check_ts) >= interval

    def fetch_listing_pdf_urls(self) -> List[str]:
        """
        Scrape CIA listing page for PDF URLs.

        Input:   none (CIS_LISTING_URL).
        Process: collects every href ending in .pdf, made absolute, de-duplicated
                 in page order.
        Output:  list of PDF URLs; empty on error.
        """
        req = urllib.request.Request(
            self.cfg.listing_url,
            headers={"User-Agent": "Mozilla/5.0 (compatible; OpenCTI-CIS-Connector/1.0)"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.cfg.download_timeout_seconds) as resp:
                html = resp.read().decode("utf-8", errors="replace")

            # Collect absolute PDF URLs from href/src attributes
            # This captures both absolute and root-relative paths.
            pdf_links = re.findall(r'href="([^"]+\.pdf)"', html, flags=re.IGNORECASE)
            pdf_links += re.findall(r"href='([^']+\.pdf)'", html, flags=re.IGNORECASE)

            urls: List[str] = []
            for link in pdf_links:
                link = link.strip()
                if not link:
                    continue
                if link.startswith("http://") or link.startswith("https://"):
                    urls.append(link)
                elif link.startswith("/"):
                    urls.append("https://www.cia.gov" + link)

            # De-dupe preserving order
            seen = set()
            out: List[str] = []
            for u in urls:
                if u not in seen:
                    seen.add(u)
                    out.append(u)

            self.log.info("Listing scrape complete", {"pdf_urls_found": len(out)})
            return out
        except Exception as e:
            self.log.error(f"Failed to fetch/parse listing page: {e}", {"exc_info": True})
            return []

    def run_monthly_check(self, author_id: str, marking_id: Optional[str] = None) -> None:
        """
        Input:   author_id, marking_id (unused here; kept for the call sites).
        Process: fetches the listing and queues every listing PDF URL and
                 every seed URL that no Report carries yet (state "pending",
                 attempts reset), so new issues and earlier failures are
                 ingested by drain_pending in this and later loops. The check
                 time is saved even when the listing is unreachable.
        Output:  None.
        """
        self.log.info("Running monthly check", {"listing_url": self.cfg.listing_url})
        pdf_urls = self.fetch_listing_pdf_urls()
        self.state.last_monthly_check_ts = int(time.time())
        self.state.save()

        if not pdf_urls:
            self.log.warning("Monthly check: no PDF URLs found.")

        candidates: List[str] = []
        for u in pdf_urls + (self.load_seed_urls() if self.state.seed_complete else []):
            if u not in candidates:
                candidates.append(u)

        queued = 0
        for u in candidates:
            if self.url_already_ingested(u):
                continue
            self.state.pending[u] = 0
            queued += 1
        self.state.save()
        self.log.info(
            "Monthly check: URLs queued.",
            {"checked": len(candidates), "queued": queued, "pending_total": len(self.state.pending)},
        )

    def drain_pending(self, author_id: str, marking_id: Optional[str] = None) -> None:
        """
        Input:   author_id, marking_id.
        Process: ingests queued URLs in queue order, at most
                 CIS_MAX_INGEST_PER_CYCLE per call (0 = all). A URL leaves the
                 queue on success, or after PENDING_MAX_ATTEMPTS failures (the
                 next monthly check queues it again while it is missing).
        Output:  None; the state is saved after each URL.
        """
        pending = self.state.pending
        if not pending:
            return
        urls = list(pending.keys())
        if self.cfg.max_ingest_per_cycle:
            urls = urls[: self.cfg.max_ingest_per_cycle]
        for u in urls:
            ok, reason = self.ingest_one_url(u, author_id, marking_id=marking_id)
            if ok:
                pending.pop(u, None)
                if reason != "already_ingested":
                    self.log.info("Queued item ingested", {"url": u, "reason": reason})
            else:
                attempts = int(pending.get(u, 0)) + 1
                if attempts >= PENDING_MAX_ATTEMPTS:
                    pending.pop(u, None)
                    self.log.error("Queued item failed; dropped until the next monthly check",
                                   {"url": u, "reason": reason, "attempts": attempts})
                else:
                    # Move to the back of the queue with its new attempt count.
                    pending.pop(u, None)
                    pending[u] = attempts
                    self.log.error("Queued item failed; will retry",
                                   {"url": u, "reason": reason, "attempts": attempts})
            self.state.save()

    # -----------------------
    # Seed ingestion
    # -----------------------

    def run_seed_ingestion(self, author_id: str, marking_id: Optional[str] = None) -> None:
        """
        Input:   author_id, marking_id.
        Process: ingests the next CIS_MAX_INGEST_PER_CYCLE seed URLs after the
                 saved cursor and moves the cursor on. A failed item is put in
                 the pending queue, so later loops retry it (drain_pending).
        Output:  None; marks the seed complete when the cursor reaches the end.
        """
        if self.state.seed_complete:
            return

        urls = self.load_seed_urls()
        if not urls:
            self.log.warning("Seed ingestion: no URLs to process.")
            return

        cursor = self.state.seed_cursor
        if cursor < 0:
            cursor = 0
        if cursor >= len(urls):
            self.state.seed_complete = True
            self.state.save()
            self.log.info("Seed ingestion already complete (cursor at end).")
            return

        remaining = urls[cursor:]
        if self.cfg.max_ingest_per_cycle == 0:
            batch = remaining
        else:
            batch = remaining[: self.cfg.max_ingest_per_cycle]

        self.log.info(
            "Seed ingestion batch starting",
            {"seed_cursor": cursor, "batch_size": len(batch), "remaining_total": len(remaining), "max_ingest_per_cycle": self.cfg.max_ingest_per_cycle},
        )

        processed = 0
        for u in batch:
            ok, reason = self.ingest_one_url(u, author_id, marking_id=marking_id)
            processed += 1
            cursor += 1
            self.state.seed_cursor = cursor
            self.state.save()

            # If a single ingest fails, continue; seed list is large and we want progress.
            if not ok:
                self.state.pending.setdefault(u, 1)
                self.state.save()
                self.log.error("Seed ingest item failed; queued for retry", {"url": u, "reason": reason})
            else:
                # reduce log spam for "already_ingested"
                if reason != "already_ingested":
                    self.log.info("Seed ingest item ok", {"url": u, "reason": reason})

        if cursor >= len(urls):
            self.state.seed_complete = True
            self.state.save()
            self.log.info("Seed ingestion complete.", {"total_urls": len(urls)})

        self.log.info("Seed ingestion batch finished", {"processed_this_cycle": processed, "new_seed_cursor": cursor})

    # -----------------------
    # Main loop
    # -----------------------

    def run(self) -> None:
        """
        Input:   none.
        Process: resolves the author and marking, then every
                 CONNECTOR_RUN_INTERVAL seconds: one seed batch (until the seed
                 is complete), the monthly check when due, and one batch of
                 the pending queue.
        Output:  None; runs until stopped.
        """
        self.log.info("cis_pdf_connector started (full scope).")

        author_id = self.ensure_author_identity()
        if not author_id:
            self.log.error("Cannot proceed without author identity ID.")
            while True:
                self.log.info("Heartbeat", {"iteration": 0})
                time.sleep(self.cfg.interval_seconds)

        # Resolve marking definition (TLP:CLEAR for all CIA CSI public documents)
        marking_id = self.ensure_marking_id("TLP:CLEAR")
        if not marking_id:
            self.log.warning("TLP:CLEAR marking not resolved — reports will have no marking definition")

        # Perform seed ingestion until complete (batched)
        self.run_seed_ingestion(author_id, marking_id=marking_id)

        # Perform monthly check if due
        if self.should_run_monthly_check():
            self.run_monthly_check(author_id, marking_id=marking_id)
        self.drain_pending(author_id, marking_id=marking_id)

        # Standard heartbeat loop
        n = 0
        while True:
            n += 1
            # Continue seed ingestion on subsequent cycles until done
            if not self.state.seed_complete:
                self.run_seed_ingestion(author_id, marking_id=marking_id)
            if self.should_run_monthly_check():
                self.run_monthly_check(author_id, marking_id=marking_id)
            self.drain_pending(author_id, marking_id=marking_id)

            self.log.info("Heartbeat", {"iteration": n, "seed_complete": self.state.seed_complete, "seed_cursor": self.state.seed_cursor})
            time.sleep(self.cfg.interval_seconds)
