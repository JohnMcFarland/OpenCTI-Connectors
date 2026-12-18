import json
import os
import time
from typing import Any, Dict, List

import yaml
from pycti import OpenCTIConnectorHelper

from tnw_fetch import fetch_listing, extract_govinfo_pdfs
from tnw_util import _utc_now_iso
from opencti_publish import create_report_from_item, existing_report_id

# config.yml sits next to src/ (/opt/connector/config.yml in the image).
CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yml"
)


def _helper_config(opencti_url: str, opencti_token: str, connector_id: str) -> Dict[str, Any]:
    """Build the OpenCTI helper configuration.

    Input:
        opencti_url, opencti_token, connector_id: values read from the
            environment (may be empty).
    Process: loads config.yml when present, else the built-in defaults, and
        fills the platform address, token and connector id from the
        environment when they are set. The helper itself still lets
        environment variables override every key.
    Output: dict with "opencti" and "connector" sections.
    """
    config: Dict[str, Any] = {}
    if os.path.isfile(CONFIG_PATH):
        with open(CONFIG_PATH, encoding="utf-8") as fh:
            config = yaml.safe_load(fh) or {}
    opencti = config.setdefault("opencti", {})
    connector = config.setdefault("connector", {})
    connector.setdefault("type", "EXTERNAL_IMPORT")
    connector.setdefault("name", "NSA Published Reports")
    connector.setdefault("scope", "report")
    if opencti_url:
        opencti["url"] = opencti_url
    if opencti_token:
        opencti["token"] = opencti_token
    if connector_id:
        connector["id"] = connector_id
    return config


def _read_state(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {"known_external_ids": [], "last_run": None, "heartbeat_count": 0}
    except Exception:
        return {"known_external_ids": [], "last_run": None, "heartbeat_count": 0}


def _write_state(path: str, state: Dict[str, Any]) -> None:
    """Write the state file atomically.

    Input:  path -- state file path; state -- JSON-serialisable dict.
    Process: creates the parent folder if missing, writes a .tmp file and
        renames it over the state file.
    Output: None. Raises OSError when the folder or file cannot be written.
    """
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def _log(msg: str, level: str = "INFO") -> None:
    print(f"[{_utc_now_iso()}] [{level}] {msg}", flush=True)


def _save_state(path: str, state: Dict[str, Any]) -> bool:
    """Write the state file, logging instead of raising on failure.

    Input:  path -- state file path; state -- dict to persist.
    Process: calls _write_state; an OSError is logged as an error. Reports
        are still not duplicated after a failed write, because each one has a
        deterministic id that is checked in OpenCTI before creating it.
    Output: True when written, False on failure.
    """
    try:
        _write_state(path, state)
        return True
    except OSError as e:
        _log(f"Could not write state file {path}: {e}", level="ERROR")
        return False


def run_once() -> None:
    """Run one collection cycle.

    Input:  none (settings come from environment variables).
    Process: reads the state file, builds the OpenCTI helper, fetches the
        listing page, keeps govinfo PDFs not in the state file (at most
        TNW_MAX_INGEST_PER_CYCLE), and for each one either records it as
        already present (its deterministic Report id exists in OpenCTI) or
        creates the Report. The state is saved after every item and at the
        end of the cycle.
    Output: None.
    """
    _log("NSA Published Reports starting")

    opencti_url = os.getenv("OPENCTI_URL", "").strip()
    opencti_token = os.getenv("OPENCTI_TOKEN", "").strip()
    connector_id = os.getenv("CONNECTOR_ID", "").strip()
    interval_min = int(os.getenv("CONNECTOR_RUN_INTERVAL", "60"))

    state_path = os.getenv("NSA_STATE_PATH", "/opt/connector/state/state.json")
    listing_url = os.getenv("TNW_LISTING_URL", "").strip()

    timeout_s = int(os.getenv("TNW_PDF_TIMEOUT", "30"))
    user_agent = os.getenv("TNW_USER_AGENT", "Mozilla/5.0 (compatible; OpenCTI-NSA-TNW/1.0)")
    min_between = int(os.getenv("TNW_MIN_SECONDS_BETWEEN_REQUESTS", "10"))
    jitter = int(os.getenv("TNW_JITTER_SECONDS", "5"))

    max_ingest = int(os.getenv("TNW_MAX_INGEST_PER_CYCLE", "30"))

    _log(f"CONNECTOR_ID={connector_id}")
    _log(f"CONNECTOR_RUN_INTERVAL(min)={interval_min}")
    _log(f"NSA_STATE_PATH={state_path}")
    _log(f"TNW_LISTING_URL={listing_url}")
    _log(f"OPENCTI_URL set? {'yes' if opencti_url else 'no'}")
    _log(f"OPENCTI_TOKEN present? {'yes' if opencti_token else 'no'}")

    state = _read_state(state_path)
    known = set(state.get("known_external_ids", []))

    helper = OpenCTIConnectorHelper(_helper_config(opencti_url, opencti_token, connector_id))

    html = fetch_listing(
        listing_url=listing_url,
        timeout_s=timeout_s,
        user_agent=user_agent,
        min_seconds_between_requests=min_between,
        jitter_seconds=jitter,
    )
    items = extract_govinfo_pdfs(html)

    new_items: List[Dict[str, str]] = []
    for it in items:
        ext = it.get("external_id") or it.get("pdf_url")
        if not ext:
            continue
        if ext in known:
            continue
        new_items.append(it)

    new_items = new_items[:max_ingest]

    _log(f"TNW discovered={len(items)} new={len(new_items)}")

    now_iso = _utc_now_iso()
    for it in new_items:
        ext = it.get("external_id") or it.get("pdf_url")
        pdf = it.get("pdf_url")
        try:
            report_id = existing_report_id(helper, it)
            if report_id:
                _log(f"Report already in OpenCTI external_id={ext} id={report_id}")
            else:
                _log(f"Creating Report external_id={ext} pdf={pdf}")
                report_id = create_report_from_item(helper, it, now_iso=now_iso)
                _log(f"Created Report id={report_id}")
        except Exception as e:
            _log(f"Failed to process item {ext}: {e}", level="ERROR")
            continue
        known.add(ext)
        # Persist dedup state after each item to avoid re-processing on crash
        state["known_external_ids"] = sorted(list(known))
        _save_state(state_path, state)

    state["known_external_ids"] = sorted(list(known))
    state["last_run"] = now_iso
    state["heartbeat_count"] = int(state.get("heartbeat_count", 0)) + 1
    _save_state(state_path, state)

    _log(f"Cycle complete. Sleeping {interval_min} minute(s)...")


def main() -> None:
    """Run cycles forever.

    Input:  none.
    Process: calls run_once, logs any unhandled error, then sleeps
        CONNECTOR_RUN_INTERVAL minutes.
    Output: never returns.
    """
    while True:
        try:
            run_once()
        except Exception as e:
            _log(f"Unhandled error: {e}", level="ERROR")
            interval_min = int(os.getenv("CONNECTOR_RUN_INTERVAL", "60"))
            _log(f"Sleeping {interval_min} minute(s)...")
        time.sleep(int(os.getenv("CONNECTOR_RUN_INTERVAL", "60")) * 60)


if __name__ == "__main__":
    main()
