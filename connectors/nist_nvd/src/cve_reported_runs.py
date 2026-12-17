import os
import time
import uuid
import requests
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple, Iterable, Set
from threading import Lock

from pycti import OpenCTIConnectorHelper
from pycti import Report as OctiReport
from stix2 import (
    Bundle,
    Report,
    Vulnerability,
    Software,
    Relationship,
    ExternalReference,
)


# -------------------------
# Time / helpers
# -------------------------

def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def to_rfc3339(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc).replace(microsecond=0)
    return dt.isoformat().replace("+00:00", "Z")


def safe_int(val: str, default: int) -> int:
    try:
        return int(val)
    except Exception:
        return default


def safe_bool(val: Optional[str], default: bool = False) -> bool:
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "y", "on")


def filter_group(filters: List[Dict[str, Any]], mode: str = "and") -> Dict[str, Any]:
    """
    Build an OpenCTI 6.x-compatible filter group.
    Each filter requires 'operator' and 'mode' fields or the GraphQL query
    will return empty results without error.
    """
    normalized = []
    for f in filters:
        normalized.append({
            "key": f["key"],
            "values": f["values"],
            "operator": f.get("operator", "eq"),
            "mode": f.get("mode", "or"),
        })
    return {"mode": mode, "filters": normalized, "filterGroups": []}


# Stable namespaces for deterministic UUIDv5 IDs (do not change once in use)
NAMESPACE_DNS = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


def deterministic_vuln_stix_id(cve_id: str) -> str:
    u = uuid.uuid5(NAMESPACE_DNS, f"opencti:cve:{cve_id}")
    return f"vulnerability--{u}"


def deterministic_software_stix_id(cpe_criteria: str) -> str:
    u = uuid.uuid5(NAMESPACE_DNS, f"opencti:cpe:{cpe_criteria}")
    return f"software--{u}"


# -------------------------
# CVSS extraction
# -------------------------

def _pick_metric(metrics: Dict[str, Any]) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    order = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"]
    for key in order:
        lst = metrics.get(key)
        if isinstance(lst, list) and len(lst) > 0:
            for m in lst:
                if isinstance(m, dict) and (m.get("type") == "Primary" or m.get("sourceType") == "Primary"):
                    return key, m
            return key, lst[0]
    return None, None


def _primary(metrics: Dict[str, Any], key: str) -> Optional[Dict[str, Any]]:
    """Input: NVD metrics and one metric key. Output: its Primary entry, else the first, else None."""
    lst = metrics.get(key)
    if not isinstance(lst, list) or not lst:
        return None
    for m in lst:
        if isinstance(m, dict) and (m.get("type") == "Primary" or m.get("sourceType") == "Primary"):
            return m
    return lst[0] if isinstance(lst[0], dict) else None


def _text(val: Any) -> Optional[str]:
    """Input: a value. Output: the stripped string, or None when empty or not a string."""
    return val.strip() if isinstance(val, str) and val.strip() else None


def _score(val: Any) -> Optional[float]:
    """Input: a value. Output: it as a float, or None."""
    try:
        return float(val) if val is not None else None
    except (TypeError, ValueError):
        return None


def needs_refill(nvd_item: Dict[str, Any]) -> bool:
    """Input: an NVD item. Output: True when it has a CVSS 4.0 or 2.0 score but no CVSS 3 score
    (the CVEs that OpenCTI rejected before CVSS-FIELDS-V1)."""
    metrics = ((nvd_item or {}).get("cve") or {}).get("metrics") or {}
    has3 = bool(metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30"))
    return not has3 and bool(metrics.get("cvssMetricV40") or metrics.get("cvssMetricV2"))


def extract_cvss_custom_properties(cve_obj: Dict[str, Any]) -> Dict[str, Any]:
    """
    Input:  an NVD 2.0 "cve" object.
    Process: CVSS-FIELDS-V1: each CVSS version goes to its own OpenCTI fields:
             v3.1/v3.0 -> x_opencti_cvss_*, v4.0 -> x_opencti_cvss_v4_*,
             v2 -> x_opencti_cvss_v2_*. (Before, a CVE without a v3 score had
             its v4.0 or v2 vector put in the v3 field, and OpenCTI rejected
             the whole Vulnerability: "This is not a valid CVSS3 vector".)
    Output: dict of custom properties (empty when NVD has no score).
    """
    metrics = (cve_obj or {}).get("metrics") or {}
    if not isinstance(metrics, dict):
        return {}
    out: Dict[str, Any] = {}

    key, _m = _pick_metric(metrics)
    if key:
        out["x_opencti_cvss_version"] = key.replace("cvssMetric", "").lower()

    v3 = _primary(metrics, "cvssMetricV31") or _primary(metrics, "cvssMetricV30")
    if v3:
        d = v3.get("cvssData") or {}
        fields = {
            "x_opencti_cvss_base_score": _score(d.get("baseScore")),
            "x_opencti_cvss_base_severity": _text(d.get("baseSeverity") or v3.get("baseSeverity")),
            "x_opencti_cvss_attack_vector": _text(d.get("attackVector")),
            "x_opencti_cvss_confidentiality_impact": _text(d.get("confidentialityImpact")),
            "x_opencti_cvss_integrity_impact": _text(d.get("integrityImpact")),
            "x_opencti_cvss_availability_impact": _text(d.get("availabilityImpact")),
        }
        vec = _text(d.get("vectorString"))
        if vec and vec.startswith("CVSS:3."):
            fields["x_opencti_cvss_vector_string"] = vec
        out.update({k: v for k, v in fields.items() if v is not None})

    v4 = _primary(metrics, "cvssMetricV40")
    if v4:
        d = v4.get("cvssData") or {}
        fields = {
            "x_opencti_cvss_v4_base_score": _score(d.get("baseScore")),
            "x_opencti_cvss_v4_base_severity": _text(d.get("baseSeverity")),
        }
        vec = _text(d.get("vectorString"))
        if vec and vec.startswith("CVSS:4."):
            fields["x_opencti_cvss_v4_vector_string"] = vec
        out.update({k: v for k, v in fields.items() if v is not None})

    v2 = _primary(metrics, "cvssMetricV2")
    if v2:
        d = v2.get("cvssData") or {}
        fields = {"x_opencti_cvss_v2_base_score": _score(d.get("baseScore"))}
        vec = _text(d.get("vectorString"))
        if vec and vec.startswith("AV:"):
            fields["x_opencti_cvss_v2_vector_string"] = vec
        out.update({k: v for k, v in fields.items() if v is not None})

    return out


# -------------------------
# CPE / Software extraction
# -------------------------

def parse_cpe23(criteria: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    if not isinstance(criteria, str):
        return None, None, None
    if not criteria.startswith("cpe:2.3:"):
        return None, None, None
    parts = criteria.split(":")
    if len(parts) < 6:
        return None, None, None
    vendor = parts[3] if parts[3] not in ("*", "-", "") else None
    product = parts[4] if parts[4] not in ("*", "-", "") else None
    version = parts[5] if parts[5] not in ("*", "-", "") else None
    return vendor, product, version


def iter_cpe_matches(configurations: Any) -> Iterable[Dict[str, Any]]:
    if configurations is None:
        return
    if isinstance(configurations, dict):
        nodes = configurations.get("nodes")
        if isinstance(nodes, list):
            for n in nodes:
                yield from iter_cpe_matches(n)
        cpe_match = configurations.get("cpeMatch")
        if isinstance(cpe_match, list):
            for cm in cpe_match:
                if isinstance(cm, dict):
                    yield cm
        children = configurations.get("children")
        if isinstance(children, list):
            for ch in children:
                yield from iter_cpe_matches(ch)
    elif isinstance(configurations, list):
        for item in configurations:
            yield from iter_cpe_matches(item)


def extract_cpe_criteria(cve_obj: Dict[str, Any]) -> List[str]:
    cfg = (cve_obj or {}).get("configurations") or {}
    criteria: List[str] = []
    for cm in iter_cpe_matches(cfg):
        if cm.get("vulnerable") is False:
            continue
        crit = cm.get("criteria") or cm.get("cpe23Uri") or cm.get("cpe")
        if isinstance(crit, str) and crit.startswith("cpe:2.3:"):
            criteria.append(crit)

    seen: Set[str] = set()
    out: List[str] = []
    for c in criteria:
        if c not in seen:
            out.append(c)
            seen.add(c)
    return out


# -------------------------
# NVD client
# -------------------------

class NvdClient:
    def __init__(
        self,
        base_url: str,
        api_key: Optional[str],
        timeout_seconds: int,
        max_retries: int,
        backoff_seconds: int,
        min_seconds_between_requests: int,
        log_info=None,
    ):
        self.base_url = base_url.rstrip("/") + "/"
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds
        self.min_seconds_between_requests = max(1, int(min_seconds_between_requests))
        self.log_info = log_info

        self._lock = Lock()
        self._last_request_monotonic = 0.0

    def _headers(self) -> Dict[str, str]:
        headers = {"User-Agent": "opencti-connector-cve-custom"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def _pace(self) -> None:
        with self._lock:
            now_m = time.monotonic()
            elapsed = now_m - self._last_request_monotonic
            wait = self.min_seconds_between_requests - elapsed
            if wait > 0:
                time.sleep(wait)
            self._last_request_monotonic = time.monotonic()

    @staticmethod
    def _parse_retry_after_seconds(resp: requests.Response) -> Optional[int]:
        ra = resp.headers.get("Retry-After")
        if not ra:
            return None
        try:
            return int(ra)
        except Exception:
            return None

    def _get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        last_err = None
        for attempt in range(1, self.max_retries + 1):
            self._pace()
            try:
                r = requests.get(
                    self.base_url,
                    headers=self._headers(),
                    params=params,
                    timeout=self.timeout_seconds,
                )

                if r.status_code == 429:
                    retry_after = self._parse_retry_after_seconds(r)
                    sleep_for = retry_after if retry_after is not None else (self.backoff_seconds * attempt)
                    if self.log_info:
                        self.log_info(f"[NVD] 429 rate limited. Sleeping {sleep_for}s (attempt {attempt}/{self.max_retries})")
                    time.sleep(max(1, sleep_for))
                    continue

                r.raise_for_status()
                return r.json()

            except Exception as e:
                last_err = e
                if self.log_info:
                    self.log_info(f"[NVD] Request error (attempt {attempt}/{self.max_retries}): {e}. Sleeping {self.backoff_seconds * attempt}s")
                time.sleep(self.backoff_seconds * attempt)

        raise RuntimeError(f"NVD request failed after {self.max_retries} retries: {last_err}")

    def fetch_cves_last_modified_paged(self, start: datetime, end: datetime, results_per_page: int = 2000):
        start_index = 0
        while True:
            params = {
                "lastModStartDate": to_rfc3339(start),
                "lastModEndDate": to_rfc3339(end),
                "resultsPerPage": results_per_page,
                "startIndex": start_index,
            }
            if self.log_info:
                self.log_info(f"[NVD] Requesting page startIndex={start_index} resultsPerPage={results_per_page}")
            data = self._get(params)

            items = data.get("vulnerabilities") or []
            total = data.get("totalResults")

            if self.log_info:
                self.log_info(f"[NVD] Received page startIndex={start_index} count={len(items)} totalResults={total}")

            yield items, start_index, total

            if not items:
                break

            start_index += len(items)
            if total is not None and start_index >= int(total):
                break


# -------------------------
# Connector
# -------------------------

class CVEReportedRunsConnector:
    def __init__(self, helper: OpenCTIConnectorHelper):
        self.helper = helper

        self.nvd_base_url = os.getenv("CVE_NVD_BASE_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
        self.nvd_api_key = os.getenv("CVE_NVD_API_KEY") or os.getenv("NVD_API_KEY")
        self.nvd_timeout_seconds = safe_int(os.getenv("CVE_NVD_TIMEOUT_SECONDS", "60"), 60)
        self.nvd_max_retries = safe_int(os.getenv("CVE_NVD_MAX_RETRIES", "5"), 5)
        self.nvd_backoff_seconds = safe_int(os.getenv("CVE_NVD_RETRY_BACKOFF_SECONDS", "10"), 10)
        self.nvd_min_seconds_between_requests = safe_int(os.getenv("CVE_NVD_MIN_SECONDS_BETWEEN_REQUESTS", "10"), 10)
        self.nvd_page_size = safe_int(os.getenv("CVE_NVD_PAGE_SIZE", "2000"), 2000)
        self.nvd_max_days_per_request = safe_int(os.getenv("CVE_NVD_MAX_DAYS_PER_REQUEST", "120"), 120)

        self.create_software_from_cpe = safe_bool(os.getenv("CVE_CREATE_SOFTWARE_FROM_CPE", "true"), True)
        self.max_cpes_per_cve = safe_int(os.getenv("CVE_MAX_CPES_PER_CVE", "50"), 50)
        self.software_relationship_type = os.getenv("CVE_SOFTWARE_RELATIONSHIP_TYPE", "related-to").strip() or "related-to"

        self.confidence_level = safe_int(os.getenv("CVE_CONFIDENCE_LEVEL", "15"), 15)

        self.report_prefix = os.getenv("CVE_REPORT_PREFIX", "NVD CVEs")
        self.report_type = os.getenv("CVE_REPORT_TYPE", "technical-report")
        self.report_author_name = os.getenv("CVE_REPORT_AUTHOR", "NIST NVD")

        self.report_marking_id = os.getenv("CVE_REPORT_MARKING_DEFINITION_ID")
        self.report_marking_name = os.getenv("CVE_REPORT_MARKING_DEFINITION_NAME")

        self.initial_lookback_days = safe_int(os.getenv("CVE_INITIAL_LOOKBACK_DAYS", "1825"), 1825)

        # NVD-SCHEDULE-V1: hours between runs (NVD asks for at most one poll every 2 hours).
        try:
            self.interval_hours = max(2.0, float(os.getenv("CVE_INTERVAL", "4")))
        except ValueError:
            self.interval_hours = 4.0

        # CVSS-FIELDS-V1 refill: once per value, resend CVEs that earlier runs
        # lost (no CVSS 3 score; see extract_cvss_custom_properties), from this
        # date (YYYY-MM-DD) to the last successful run. Empty = no refill.
        self.refill_from = (os.getenv("CVE_REFILL_FROM") or "").strip()

        self.client = NvdClient(
            base_url=self.nvd_base_url,
            api_key=self.nvd_api_key,
            timeout_seconds=self.nvd_timeout_seconds,
            max_retries=self.nvd_max_retries,
            backoff_seconds=self.nvd_backoff_seconds,
            min_seconds_between_requests=self.nvd_min_seconds_between_requests,
            log_info=self.helper.log_info,
        )

        self.author_identity_stix_id = self._get_author_identity_stix_id(self.report_author_name)
        self.marking_definition_stix_id = self._resolve_marking_definition_stix_id(
            self.report_marking_id,
            self.report_marking_name,
        )

        if self.author_identity_stix_id is None:
            self.helper.log_info(f"[author] Identity '{self.report_author_name}' not found. Proceeding without created_by_ref.")
        if self.marking_definition_stix_id is None:
            self.helper.log_error(f"[marking] Marking '{self.report_marking_name or self.report_marking_id}' not resolved. Proceeding without object_marking_refs.")
        else:
            self.helper.log_info(f"[marking] Resolved marking '{self.report_marking_name or self.report_marking_id}' -> {self.marking_definition_stix_id}")

        self.helper.log_info(f"[NVD] Using base URL: {self.nvd_base_url}")

    def start(self, sleep=time.sleep, forever=True):
        """
        Input:  sleep function and whether to loop forever (both for tests).
        Process: NVD-SCHEDULE-V1: run, then wait interval_hours, again and
                 again. A failed run is logged and retried at the next run; it
                 never stops the loop. (The old helper.listen() only waited for
                 a manual trigger, so runs happened only at container restarts.)
        Output: never returns when forever is True.
        """
        self.helper.log_info(f"[schedule] Running every {self.interval_hours:g} hours.")
        while True:
            try:
                self.process({})
            except Exception as e:  # noqa: BLE001 - keep the schedule alive
                self.helper.log_error(f"[schedule] Run failed; retrying in {self.interval_hours:g} hours: {e}")
            if not forever:
                return
            sleep(self.interval_hours * 3600)

    # -------------------------
    # State
    # -------------------------

    def _load_state(self) -> Dict[str, Any]:
        state = self.helper.get_state() or {}
        return state if isinstance(state, dict) else {}

    def _save_state(self, state: Dict[str, Any]) -> None:
        self.helper.set_state(state)

    def _compute_window(self, state: Dict[str, Any]) -> Tuple[datetime, datetime]:
        now = utc_now().replace(microsecond=0)
        last_ts = state.get("last_successful_ts")
        if last_ts is None:
            return now - timedelta(days=self.initial_lookback_days), now
        try:
            return datetime.fromtimestamp(int(last_ts), tz=timezone.utc).replace(microsecond=0), now
        except Exception:
            return now - timedelta(days=self.initial_lookback_days), now

    def _chunk_ranges(self, start: datetime, end: datetime) -> List[Tuple[datetime, datetime]]:
        ranges: List[Tuple[datetime, datetime]] = []
        max_days = max(1, int(self.nvd_max_days_per_request))
        cur = start
        while cur < end:
            nxt = min(cur + timedelta(days=max_days), end)
            ranges.append((cur, nxt))
            cur = nxt
        return ranges

    # -------------------------
    # OpenCTI lookups
    # -------------------------

    def _get_author_identity_stix_id(self, name: str) -> Optional[str]:
        try:
            fg = filter_group([{"key": "name", "values": [name]}])
            res = self.helper.api.identity.list(filters=fg, first=1)
            if isinstance(res, list) and len(res) > 0:
                return res[0].get("standard_id") or res[0].get("id")
        except Exception as e:
            self.helper.log_error(f"[author] Failed to lookup author identity '{name}': {e}")
        return None

    def _resolve_marking_definition_stix_id(self, md_id: Optional[str], md_name: Optional[str]) -> Optional[str]:
        try:
            if md_id:
                md = self.helper.api.marking_definition.read(id=md_id)
                if md:
                    return md.get("standard_id") or md.get("id")

            if md_name:
                # marking_definition.list() does not reliably filter server-side.
                # Fetch all markings and match by definition field client-side.
                all_markings = self.helper.api.marking_definition.list()
                if isinstance(all_markings, list):
                    for m in all_markings:
                        if (m.get("definition") or "").strip().lower() == md_name.strip().lower():
                            return m.get("standard_id") or m.get("id")
                self.helper.log_error(f"[marking] Marking '{md_name}' not found in platform markings list.")
        except Exception as e:
            self.helper.log_error(f"[marking] Failed to resolve marking definition: {e}")
        return None

    # -------------------------
    # STIX object builders
    # -------------------------

    def _extract_nvd_description(self, cve: Dict[str, Any]) -> str:
        descriptions = cve.get("descriptions") or []
        if isinstance(descriptions, list):
            for d in descriptions:
                if (d or {}).get("lang") == "en" and (d or {}).get("value"):
                    return d["value"].strip()
            for d in descriptions:
                if (d or {}).get("value"):
                    return d["value"].strip()
        status = cve.get("vulnStatus")
        if status:
            return f"NVD record present but no description provided. vulnStatus={status}"
        return "NVD record present but no description provided."

    def _common_stix_kwargs(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "confidence": int(self.confidence_level),
            "allow_custom": True,
        }
        if self.author_identity_stix_id:
            out["created_by_ref"] = self.author_identity_stix_id
        if self.marking_definition_stix_id:
            out["object_marking_refs"] = [self.marking_definition_stix_id]
        return out

    def _to_vulnerability(self, nvd_item: Dict[str, Any]) -> Vulnerability:
        cve = (nvd_item or {}).get("cve", {}) or {}
        cve_id = cve.get("id") or "UNKNOWN"

        description = self._extract_nvd_description(cve)
        ext_refs: List[ExternalReference] = [ExternalReference(source_name="cve", external_id=cve_id)]
        for r in (cve.get("references") or []):
            url = (r or {}).get("url")
            if url:
                ext_refs.append(ExternalReference(source_name="url", url=url))

        cvss_custom = extract_cvss_custom_properties(cve)

        kwargs: Dict[str, Any] = {
            "id": deterministic_vuln_stix_id(cve_id),
            "name": cve_id,
            "description": description[:20000],
            "external_references": ext_refs,
            "custom_properties": cvss_custom,
        }
        kwargs.update(self._common_stix_kwargs())
        return Vulnerability(**kwargs)

    def _to_software(self, cpe_criteria: str) -> Optional[Software]:
        vendor, product, version = parse_cpe23(cpe_criteria)
        if not vendor or not product:
            return None

        name = f"{vendor} {product}"
        if version:
            name = f"{name} {version}"

        ext_refs = [ExternalReference(source_name="cpe", external_id=cpe_criteria)]
        custom_props: Dict[str, Any] = {
            "x_opencti_cpe": cpe_criteria,
            "x_opencti_vendor": vendor,
            "x_opencti_product": product,
        }
        if version:
            custom_props["x_opencti_version"] = version

        kwargs: Dict[str, Any] = {
            "id": deterministic_software_stix_id(cpe_criteria),
            "name": name,
            "external_references": ext_refs,
            "custom_properties": custom_props,
        }
        kwargs.update(self._common_stix_kwargs())
        return Software(**kwargs)

    def _relationship(self, source_ref: str, target_ref: str) -> Relationship:
        kwargs: Dict[str, Any] = {
            "relationship_type": self.software_relationship_type,
            "source_ref": source_ref,
            "target_ref": target_ref,
        }
        kwargs.update(self._common_stix_kwargs())
        return Relationship(**kwargs)

    def _build_report(self, start: datetime, end: datetime, start_index: int, page_count: int, vuln_ids: List[str]) -> Report:
        start_s = start.strftime("%Y-%m-%d %H:%MZ")
        end_s = end.strftime("%Y-%m-%d %H:%MZ")
        name = f"{self.report_prefix} - {start_s} to {end_s} (page startIndex={start_index}, count={page_count})"

        # NVD source URL scoped to the modification date window
        nvd_search_url = (
            f"https://nvd.nist.gov/vuln/search/results"
            f"?form_type=Advanced&results_type=overview&search_type=all"
            f"&pub_start_date={start.strftime('%m/%d/%Y')}"
            f"&pub_end_date={end.strftime('%m/%d/%Y')}"
        )
        ext_refs = [ExternalReference(
            source_name="NIST NVD",
            url=nvd_search_url,
            description=f"NVD vulnerability search for window {start_s} to {end_s}",
        )]

        kwargs: Dict[str, Any] = {
            "name": name,
            "report_types": [self.report_type],
            "published": end,
            "object_refs": vuln_ids,
            "description": f"Automated ingestion from {self.report_author_name}. Window: {start_s} to {end_s}. Page startIndex={start_index}.",
            "external_references": ext_refs,
            "allow_custom": True,
        }
        if self.author_identity_stix_id:
            kwargs["created_by_ref"] = self.author_identity_stix_id
        if self.marking_definition_stix_id:
            kwargs["object_marking_refs"] = [self.marking_definition_stix_id]
        # Deterministic id: a re-run of the same window and page updates the
        # same Report instead of adding a copy.
        return Report(id=OctiReport.generate_id(name, end), **kwargs)

    # -------------------------
    # Bundle send with fallback
    # -------------------------

    def _send_bundle_with_fallback(self, objects: List[Any], work_id: Optional[str] = None) -> None:
        bundle = Bundle(objects=objects, allow_custom=True)
        try:
            self.helper.send_stix2_bundle(bundle.serialize(), work_id=work_id)
            return
        except Exception as e:
            msg = str(e)
            rels = [o for o in objects if isinstance(o, Relationship)]
            if not rels:
                raise

            self.helper.log_error(f"[stix] Bundle send failed (retrying with relationship_type='related-to'): {msg}")

            fixed: List[Any] = [o for o in objects if not isinstance(o, Relationship)]
            for r in rels:
                # Use stix2 dict-like .get() - getattr raises AttributeError on unset optional fields
                rel_kwargs: Dict[str, Any] = {
                    "relationship_type": "related-to",
                    "source_ref": r.get("source_ref"),
                    "target_ref": r.get("target_ref"),
                    "allow_custom": True,
                }
                confidence = r.get("confidence")
                if confidence is not None:
                    rel_kwargs["confidence"] = confidence
                created_by = r.get("created_by_ref")
                if created_by:
                    rel_kwargs["created_by_ref"] = created_by
                markings = r.get("object_marking_refs")
                if markings:
                    rel_kwargs["object_marking_refs"] = markings
                fixed.append(Relationship(**rel_kwargs))

            bundle2 = Bundle(objects=fixed, allow_custom=True)
            self.helper.send_stix2_bundle(bundle2.serialize(), work_id=work_id)

    # -------------------------
    # Main processing
    # -------------------------

    def process(self, data: Dict[str, Any]) -> None:
        """
        Input:  unused (kept for the old callback signature).
        Process: NVD-SCHEDULE-V1: one run inside an OpenCTI work item, so runs
                 and their errors show in OpenCTI; the work item is closed with
                 the totals, or in error when the run fails.
        Output: None. Raises the run's error after closing the work item.
        """
        state = self._load_state()
        self._refill_if_pending(state)
        start, end = self._compute_window(state)
        work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id, f"NIST NVD {to_rfc3339(start)} -> {to_rfc3339(end)}")
        try:
            message = self._run(state, start, end, work_id)
        except Exception as e:
            self.helper.api.work.to_processed(work_id, f"Run failed: {type(e).__name__}: {e}", in_error=True)
            raise
        self.helper.api.work.to_processed(work_id, message)

    def _refill_if_pending(self, state: Dict[str, Any]) -> None:
        """
        Input:  the saved state.
        Process: when CVE_REFILL_FROM is set and not yet done, one pass from
                 that date to the last successful run that sends only the
                 CVEs needs_refill() selects, in its own work item. Success
                 records refill_done; a failure is logged and retried next run.
                 The normal window is never moved by a refill.
        Output: None.
        """
        if not self.refill_from or state.get("refill_done") == self.refill_from:
            return
        try:
            start = datetime.strptime(self.refill_from, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            self.helper.log_error(f"[refill] CVE_REFILL_FROM={self.refill_from!r} is not YYYY-MM-DD; no refill.")
            return
        end, _now = self._compute_window(state)   # up to the last successful run
        if start >= end:
            return
        work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id, f"NIST NVD refill {to_rfc3339(start)} -> {to_rfc3339(end)}")
        try:
            message = self._run(state, start, end, work_id, only=needs_refill, advance=False)
        except Exception as e:  # noqa: BLE001 - the normal run still goes ahead
            self.helper.api.work.to_processed(work_id, f"Refill failed: {type(e).__name__}: {e}", in_error=True)
            self.helper.log_error(f"[refill] failed; retried next run: {e}")
            return
        state["refill_done"] = self.refill_from
        self._save_state(state)
        self.helper.api.work.to_processed(work_id, "Refill " + message)

    def _run(self, state: Dict[str, Any], start: datetime, end: datetime, work_id: str,
             only=None, advance: bool = True) -> str:
        """
        Input:  state, the NVD window, the work id; only = optional item
                filter (refill); advance = move the saved window end.
        Process: fetch, convert and send every page of the window (only the
                 items the filter keeps); advance the state to the window end.
        Output: the run summary.
        """

        self.helper.log_info(f"[CVE] NVD window: {to_rfc3339(start)} -> {to_rfc3339(end)}")

        chunks = self._chunk_ranges(start, end)
        self.helper.log_info(f"[CVE] Splitting into <= {self.nvd_max_days_per_request} day chunks. Total chunks={len(chunks)}")

        total_vulns = 0
        total_sw = 0
        total_rels = 0

        for chunk_i, (chunk_start, chunk_end) in enumerate(chunks, start=1):
            self.helper.log_info(f"[CVE] Chunk {chunk_i}/{len(chunks)}: {to_rfc3339(chunk_start)} -> {to_rfc3339(chunk_end)}")

            for items, start_index, total in self.client.fetch_cves_last_modified_paged(
                start=chunk_start,
                end=chunk_end,
                results_per_page=self.nvd_page_size,
            ):
                if not items:
                    break
                if only is not None:
                    items = [i for i in items if only(i)]
                    if not items:
                        continue

                vulnerabilities: List[Vulnerability] = []
                softwares_by_id: Dict[str, Software] = {}
                relationships: List[Relationship] = []

                for nvd_item in items:
                    v = self._to_vulnerability(nvd_item)
                    vulnerabilities.append(v)

                    if self.create_software_from_cpe:
                        cve_obj = (nvd_item or {}).get("cve", {}) or {}
                        cpes = extract_cpe_criteria(cve_obj)
                        if self.max_cpes_per_cve > 0:
                            cpes = cpes[: self.max_cpes_per_cve]

                        for cpe in cpes:
                            sw = self._to_software(cpe)
                            if sw is None:
                                continue
                            softwares_by_id[sw.id] = sw
                            relationships.append(self._relationship(source_ref=sw.id, target_ref=v.id))

                vuln_ids = [v.id for v in vulnerabilities]
                report = self._build_report(chunk_start, chunk_end, start_index, len(vulnerabilities), vuln_ids)

                all_objects: List[Any] = [report, *vulnerabilities, *softwares_by_id.values(), *relationships]
                self._send_bundle_with_fallback(all_objects, work_id)

                total_vulns += len(vulnerabilities)
                total_sw += len(softwares_by_id)
                total_rels += len(relationships)

                self.helper.log_info(
                    f"[CVE] Sent bundle chunk {chunk_i}/{len(chunks)} startIndex={start_index}. "
                    f"Totals this run: vulns={total_vulns}, software={total_sw}, rels={total_rels}"
                )

        if advance:
            state["last_successful_ts"] = int(end.timestamp())
            self._save_state(state)
        message = (f"Run complete. Total: vulns={total_vulns}, software={total_sw}, rels={total_rels}. "
                   + ("State advanced." if advance else "Window unchanged."))
        self.helper.log_info(f"[CVE] {message}")
        return message
