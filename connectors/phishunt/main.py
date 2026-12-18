"""phishunt.io phishing feed connector.

Input:  the public phishunt.io JSON feed (active suspected phishing sites, CC0).
Process: each poll, turn every listed site not yet sent today into a Url
         observable and its host observable, linked by related-to.
Output: one "observable-feed" Report per day that holds everything the feed
        listed that day. No Indicators, no Sightings.

Listings are suspicions, not verdicts: the score reflects the feed's own
verdict, and the Report says so. ASCII only. Targets pycti 6.9.x.
"""

import ipaddress
import json
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
import yaml
from pycti import Identity, OpenCTIConnectorHelper, Report, StixCoreRelationship, get_config_variable

NAME = "phishunt.io"
USER_AGENT = "opencti-connector-phishunt/1.0"
TLP_CLEAR_ID = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
CHUNK_SITES = 300               # sites per bundle (about 3 objects each)
LOOKUP_VALUES = 50              # observable values per OpenCTI lookup
VERDICT_SCORES = {"critical": 90, "high": 80, "medium": 60, "low": 40, "noise": 20}
DEFAULT_SCORE = 50              # entry without a known verdict
FLAGS = {"malicious_google": "Google Safe Browsing", "malicious_openphish": "OpenPhish",
         "malicious_phishtank": "PhishTank", "malicious_tweetfeed": "TweetFeed",
         "malicious_urlscan": "urlscan.io"}
# Whole platforms: a phishing page on one of these says nothing about the
# host itself, so only the Url is written. Their customer subdomains
# (name.pages.dev, name.blogspot.com) are written normally.
DEFAULT_SHARED_HOSTS = (
    "docs.google.com,drive.google.com,sites.google.com,forms.gle,storage.googleapis.com,"
    "github.com,raw.githubusercontent.com,gitlab.com,dropbox.com,www.dropbox.com,"
    "onedrive.live.com,1drv.ms,forms.office.com,s3.amazonaws.com,ipfs.io,dweb.link,"
    "t.me,telegra.ph,bit.ly,tinyurl.com,t.co,linktr.ee,notion.so,www.notion.so,"
    "canva.com,www.canva.com,facebook.com,www.facebook.com,medium.com,pages.dev,"
    "workers.dev,vercel.app,netlify.app,github.io,web.app,firebaseapp.com,"
    "blogspot.com,weebly.com,weeblysite.com,wixsite.com,webflow.io")
DESCRIPTION = (
    "Sites listed on the phishunt.io feed of active suspected phishing sites on {day} (UTC). "
    "A listing is a suspicion, not a confirmed finding: the feed favours coverage over "
    "precision, and each observable's score follows the feed's own verdict. Data: phishunt.io, CC0 1.0.")


def sco_id(stix_type, value):
    """Input: SCO type and value. Process: STIX 2.1 deterministic id. Output: id string."""
    key = json.dumps({"value": value}, separators=(",", ":"), ensure_ascii=False)
    return f"{stix_type}--{uuid.uuid5(STIX_NAMESPACE, key)}"


def author():
    """Input: none. Process: build the phishunt.io Organization. Output: identity dict."""
    return {"type": "identity", "spec_version": "2.1", "name": NAME,
            "id": Identity.generate_id(NAME, "organization"), "identity_class": "organization",
            "description": "Free feed of active suspected phishing sites.",
            "object_marking_refs": [TLP_CLEAR_ID]}


def normal_host(host):
    """
    Input:  a host name or IP string.
    Process: lower case, IDN to punycode, validate.
    Output: (stix_type, value), or None when it is not a usable host.
    """
    host = (host or "").strip().strip(".").lower()
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return ("ipv4-addr" if ip.version == 4 else "ipv6-addr"), str(ip)
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return ("domain-name", host) if "." in host and " " not in host else None


def parse_feed(data):
    """
    Input:  decoded feed JSON.
    Process: keep entries with an http(s) URL and a usable host; one per URL.
    Output: list of site dicts (url, host_type, host, brand, score, note).
    Raises: ValueError when the data is not a list.
    """
    if not isinstance(data, list):
        raise ValueError("feed is not a JSON list")
    sites, seen = [], set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "").strip()
        try:
            parts = urlsplit(url)
            host = normal_host(parts.hostname)
        except ValueError:
            continue
        if parts.scheme not in ("http", "https") or not host or url in seen:
            continue
        seen.add(url)
        brand = str(entry.get("company") or "").strip()
        verdict = str(entry.get("verdict") or "").strip().lower()
        flagged = [label for key, label in FLAGS.items() if entry.get(key) is True]
        note = "Suspected phishing site listed by phishunt.io."
        if brand:
            note += f" Imitated brand: {brand}."
        if verdict:
            note += f" Feed verdict: {verdict}."
        if flagged:
            note += f" Also flagged by: {', '.join(flagged)}."
        if entry.get("first_seen"):
            note += f" First seen: {str(entry['first_seen'])[:10]}."
        sites.append({"url": url, "host_type": host[0], "host": host[1], "brand": brand,
                      "score": VERDICT_SCORES.get(verdict, DEFAULT_SCORE), "note": note})
    return sites


def build_bundles(sites, day, shared_hosts=frozenset(), chunk=CHUNK_SITES, held=None):
    """
    Input:  sites, the day (YYYY-MM-DD), hosts to leave out, sites per bundle,
            and held: value -> score of observables another source wrote.
    Process: build observables and links; every bundle carries its own copy of
             the day's Report with that bundle's refs (refs merge on upsert).
             An observable another source wrote keeps its author and
             description, and its score is never lowered.
    Output: list of STIX bundle dicts.
    """
    org = author()
    published = f"{day}T00:00:00.000Z"
    name = f"phishunt.io Phishing Feed {day}"
    best = {}                   # host -> highest-scored site on it
    for site in sites:
        if site["host"] not in best or site["score"] > best[site["host"]]["score"]:
            best[site["host"]] = site
    common = {"spec_version": "2.1", "created_by_ref": org["id"], "object_marking_refs": [TLP_CLEAR_ID]}
    held = held or {}

    def observable(kind, oid, value, score, note):
        """Input: type, id, value, score, note. Process: build it, deferring to held. Output: dict."""
        obj = {**common, "type": kind, "id": oid, "value": value, "x_opencti_score": score}
        if value in held:
            obj.pop("created_by_ref")
            obj["x_opencti_score"] = max(score, held[value])
        else:
            obj["x_opencti_description"] = note
        return obj

    bundles = []
    for start in range(0, len(sites), chunk):
        objs = {}
        for site in sites[start:start + chunk]:
            url_id = sco_id("url", site["url"])
            objs[url_id] = observable("url", url_id, site["url"], site["score"], site["note"])
            if site["host"] in shared_hosts:
                continue
            top = best[site["host"]]
            host_id = sco_id(site["host_type"], site["host"])
            objs[host_id] = observable(site["host_type"], host_id, site["host"], top["score"], top["note"])
            rel_id = StixCoreRelationship.generate_id("related-to", url_id, host_id)
            objs[rel_id] = {**common, "type": "relationship", "id": rel_id,
                            "relationship_type": "related-to", "source_ref": url_id, "target_ref": host_id}
        report = {**common, "type": "report", "id": Report.generate_id(name, published),
                  "name": name, "description": DESCRIPTION.format(day=day), "published": published,
                  "report_types": ["observable-feed"], "object_refs": sorted(objs),
                  "external_references": [{"source_name": NAME, "url": "https://phishunt.io/feed/",
                                           "description": "Feed page"}]}
        bundles.append({"type": "bundle", "id": f"bundle--{uuid.uuid4()}",
                        "objects": [org, *objs.values(), report]})
    return bundles


def load_config():
    """Input: none. Process: read config.yml next to this file. Output: dict."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.yml")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}
    return {}


class PhishuntConnector:
    """
    Input:  config.yml and environment.
    Process: poll the feed and send what is new today.
    Output: run() polls forever; dry_run() prints totals and writes nothing.
    """

    def __init__(self, dry_run=False):
        """Input: dry_run flag. Process: read settings; build the helper unless dry. Output: connector."""
        config = load_config()
        self.helper = None if dry_run else OpenCTIConnectorHelper(config)
        self.feed_url = get_config_variable("PHISHUNT_FEED_URL", ["phishunt", "feed_url"], config,
                                            default="https://phishunt.io/feed.json")
        self.poll_interval = get_config_variable("CONNECTOR_POLL_INTERVAL", ["phishunt", "poll_interval"],
                                                 config, isNumber=True, default=21600)
        self.max_sites = get_config_variable("PHISHUNT_MAX_SITES", ["phishunt", "max_sites"], config,
                                             isNumber=True, default=0)
        self.min_score = get_config_variable("PHISHUNT_MIN_SCORE", ["phishunt", "min_score"], config,
                                             isNumber=True, default=0)
        hosts = get_config_variable("PHISHUNT_SHARED_HOSTS", ["phishunt", "shared_hosts"], config,
                                    default="") or DEFAULT_SHARED_HOSTS
        self.shared_hosts = frozenset(h.strip().lower() for h in hosts.split(",") if h.strip())
        self.state_file = get_config_variable("PHISHUNT_STATE_FILE", ["phishunt", "state_file"], config,
                                              default="/state/sent.json")

    def log(self, level, msg):
        """Input: level and message. Process: helper logger, or print in a dry run. Output: none."""
        if self.helper is None:
            print(f"[{level}] {msg}")
        else:
            getattr(self.helper, f"log_{level}")(msg)

    def fetch(self):
        """
        Input:  none.
        Process: download and parse the feed. An empty result is treated as a
                 failure: the feed always lists hundreds of sites.
        Output: list of sites.
        Raises: requests.RequestException, ValueError.
        """
        resp = requests.get(self.feed_url, headers={"User-Agent": USER_AGENT}, timeout=60)
        resp.raise_for_status()
        sites = parse_feed(resp.json())
        if not sites:
            raise ValueError("feed holds no usable entries")
        return [s for s in sites if s["score"] >= self.min_score]

    def load_sent(self, day):
        """Input: the day. Process: read the state file. Output: set of URLs already sent that day."""
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                state = json.load(fh)
            return set(state["urls"]) if state.get("day") == day else set()
        except (OSError, ValueError, KeyError, AttributeError):
            return set()

    def save_sent(self, day, urls):
        """Input: the day and URLs sent. Process: write the state file atomically. Output: none."""
        tmp = self.state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"day": day, "urls": sorted(urls)}, fh)
        os.replace(tmp, self.state_file)

    def held_by_others(self, sites):
        """
        Input:  sites about to be sent.
        Process: look their values up in OpenCTI, LOOKUP_VALUES at a time.
        Output: value -> score, for observables this feed did not author.
        Raises: on an API error, so nothing is sent without the check.
        """
        values = sorted({s["url"] for s in sites} | {s["host"] for s in sites})
        held = {}
        for start in range(0, len(values), LOOKUP_VALUES):
            rows = self.helper.api.stix_cyber_observable.list(
                first=LOOKUP_VALUES * 2,
                filters={"mode": "and", "filterGroups": [], "filters": [
                    {"key": "value", "values": values[start:start + LOOKUP_VALUES],
                     "operator": "eq", "mode": "or"}]})
            for row in rows or []:
                if ((row.get("createdBy") or {}).get("name")) != NAME:
                    held[row["observable_value"]] = row.get("x_opencti_score") or 0
        return held

    def process(self, now=None):
        """
        Input:  optional current time.
        Process: fetch; send the sites not yet sent today; remember them.
        Output: number of sites sent.
        """
        day = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
        sites = self.fetch()
        sent = self.load_sent(day)
        new = [s for s in sites if s["url"] not in sent]
        if self.max_sites:
            new = new[:max(0, self.max_sites - len(sent))]
        if not new:
            self.log("info", f"{len(sites)} sites listed; nothing new for {day}")
            return 0
        work_id = self.helper.api.work.initiate_work(self.helper.connect_id, f"{NAME} {day}")
        try:
            for bundle in build_bundles(new, day, self.shared_hosts, held=self.held_by_others(new)):
                self.helper.send_stix2_bundle(json.dumps(bundle), work_id=work_id, update=True)
            self.save_sent(day, sent | {s["url"] for s in new})
        except Exception as exc:
            self.helper.api.work.to_processed(work_id, f"{type(exc).__name__}: {exc}", in_error=True)
            raise
        message = f"{len(sites)} sites listed; {len(new)} sent for {day}, {len(sites) - len(new)} held or already sent"
        self.helper.api.work.to_processed(work_id, message)
        self.log("info", message)
        return len(new)

    def dry_run(self):
        """Input: none. Process: fetch and build, send nothing. Output: dict of object counts."""
        sites = self.fetch()
        if self.max_sites:
            sites = sites[:self.max_sites]
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        bundles = build_bundles(sites, day, self.shared_hosts)
        ids = {o["id"]: o["type"] for b in bundles for o in b["objects"]}
        totals = {}
        for kind in ids.values():
            totals[kind] = totals.get(kind, 0) + 1
        scores = {}
        for site in sites:
            scores[site["score"]] = scores.get(site["score"], 0) + 1
        print(f"dry run: {len(sites)} sites, {len(bundles)} bundle(s), objects {totals}")
        print(f"sites by score: {dict(sorted(scores.items()))}")
        print(f"hosts left out (shared platforms): {sum(s['host'] in self.shared_hosts for s in sites)}")
        return totals

    def run(self):
        """Input: none. Process: poll forever; an error is logged and the next poll retries. Output: never."""
        self.log("info", f"{NAME} connector started.")
        while True:
            try:
                self.process()
            except Exception as exc:  # noqa: BLE001 - keep the connector alive
                self.log("error", f"Run failed: {type(exc).__name__}: {exc}")
            time.sleep(self.poll_interval)


def main():
    """Input: argv and CONNECTOR_DRY_RUN. Process: dry run or run. Output: exit code."""
    if "--dry-run" in sys.argv[1:]:
        PhishuntConnector(dry_run=True).dry_run()
        return 0
    if os.environ.get("CONNECTOR_DRY_RUN", "").strip().lower() in ("1", "true", "yes", "on"):
        conn = PhishuntConnector(dry_run=True)
        while True:
            conn.dry_run()
            time.sleep(conn.poll_interval)
    PhishuntConnector().run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
