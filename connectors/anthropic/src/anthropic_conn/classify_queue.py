"""Asynchronous report-type classification.

A Report is written at once with the default type. Its classification job is
queued here, and one background worker asks the classifier service (/classify)
for the real type and patches report_types when the answer arrives. The poll
never waits on the classifier. A file queue on a volume survives restarts;
calls have no short read deadline, only a 2-hour guard; when the classifier
itself falls back, a job is tried again 30 minutes later, up to three times.

Queue layout: one JSON file per job in the queue folder, named after the
Report's UUID. A job file is written atomically (temp file + os.replace) and
removed only after its result is applied, so a restart can repeat a job but
never lose one. Repeating is harmless: the same type is applied again.

ASCII only.
"""

import json
import os
import threading
import time
from datetime import datetime, timezone

CONNECT_TIMEOUT = 10            # seconds to reach the Collector
READ_GUARD = 7200               # a stuck call gives up after 2 hours
UNREACHABLE_BACKOFF = 300       # Collector down or HTTP error: retry in 5 minutes
FALLBACK_BACKOFF = 1800         # classifier fell back: retry in 30 minutes
IDLE_SLEEP = 30                 # nothing due: look again after 30 seconds
CONTENT_CHARS = 4000            # the Collector reads 1000 (prompt) and 2000 (CR match)


def _now():
    """Input: none. Output: current UTC time as epoch seconds (float)."""
    return time.time()


class ClassifyQueue:
    """
    Input:  queue folder; default report type; max tries.
    Process: stores, lists, updates and removes job files.
    Output: a queue object used by the poll (enqueue) and the worker.
    """

    def __init__(self, folder, default_type, retries=3):
        """
        Input:  folder path (created if missing); default type; retries.
        Process: create the folder.
        Output: ClassifyQueue.
        """
        self.folder = folder
        self.default_type = default_type
        self.retries = retries
        self.lock = threading.Lock()
        self.wake = threading.Event()
        os.makedirs(folder, exist_ok=True)

    def _path(self, stix_id):
        """Input: report stix id. Output: the job file path (UUID part as name)."""
        return os.path.join(self.folder, stix_id.split("--", 1)[-1] + ".json")

    def _write(self, job):
        """
        Input:  job dict.
        Process: write to a temp file in the same folder, then os.replace,
                 so a crash never leaves a half-written job.
        Output: None.
        """
        path = self._path(job["stix_id"])
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(job, fh, ensure_ascii=True)
        os.replace(tmp, path)

    def enqueue(self, stix_id, url, title, description, content):
        """
        Input:  the Report's stix id, URL, title, description and text.
        Process: add one job, unless one for this Report is already queued.
        Output: True when a job was added.
        """
        with self.lock:
            if os.path.exists(self._path(stix_id)):
                return False
            self._write({
                "stix_id": stix_id, "url": url, "title": title or "",
                "description": (description or "")[:CONTENT_CHARS],
                "content": (content or "")[:CONTENT_CHARS],
                "enqueued": datetime.now(timezone.utc).isoformat(),
                "not_before": 0, "fallback_attempts": 0,
            })
        self.wake.set()
        return True

    def jobs(self):
        """
        Input:  none.
        Process: read every job file; unreadable files are skipped (and
                 left in place for a look by hand).
        Output: list of job dicts, oldest first.
        """
        out = []
        with self.lock:
            names = [n for n in os.listdir(self.folder) if n.endswith(".json")]
            for name in names:
                try:
                    with open(os.path.join(self.folder, name), encoding="utf-8") as fh:
                        out.append(json.load(fh))
                except (OSError, ValueError):
                    continue
        out.sort(key=lambda j: j.get("enqueued", ""))
        return out

    def next_due(self, now=None):
        """Input: time (epoch). Output: the oldest job whose not_before has passed, or None."""
        now = _now() if now is None else now
        for job in self.jobs():
            if job.get("not_before", 0) <= now:
                return job
        return None

    def postpone(self, job, seconds, count_fallback=False):
        """
        Input:  job; delay in seconds; whether this counts as a fallback try.
        Process: set not_before (and the attempt count) and save.
        Output: the updated job.
        """
        job["not_before"] = _now() + seconds
        if count_fallback:
            job["fallback_attempts"] = job.get("fallback_attempts", 0) + 1
        with self.lock:
            if os.path.exists(self._path(job["stix_id"])):
                self._write(job)
        return job

    def done(self, job):
        """Input: job. Process: remove its file. Output: None."""
        with self.lock:
            try:
                os.remove(self._path(job["stix_id"]))
            except FileNotFoundError:
                pass


class Unreachable(Exception):
    """The Collector could not be reached, timed out, or answered with an error."""


def collector_call(collector_url, job, source="Anthropic", post=None):
    """
    Input:  Collector base URL; job; source name; post (requests.post, injectable).
    Process: POST {url}/classify with a 10 s connect timeout and the 2-hour
             read guard. No shorter read deadline: the worker waits for
             the shared model however long it takes.
    Output: (report_type, method, confidence). Raises Unreachable on network
            errors, the guard, HTTP errors or an answer with no type.
    """
    if post is None:
        import requests
        post = requests.post
    try:
        resp = post(f"{collector_url.rstrip('/')}/classify",
                    json={"title": job["title"], "description": job["description"],
                          "content": job["content"], "source": source,
                          "source_url": job["url"]},
                    timeout=(CONNECT_TIMEOUT, READ_GUARD))
    except Exception as exc:  # connection refused, guard, DNS ...
        raise Unreachable(f"{type(exc).__name__}: {exc}")
    if not resp.ok:
        raise Unreachable(f"HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError:
        raise Unreachable("answer is not JSON")
    rtype = body.get("report_type")
    if not isinstance(rtype, str) or not rtype.strip():
        raise Unreachable("answer has no report_type")
    return rtype.strip(), str(body.get("method") or "unknown"), float(body.get("confidence") or 0.0)


class ClassifyWorker:
    """
    Input:  queue; pycti client; Collector URL; log callable(level, msg);
            post (injectable for tests).
    Process: one job at a time: classify, then patch report_types.
    Output: a worker; start() runs it on a daemon thread.
    """

    def __init__(self, queue, api, collector_url, log, post=None):
        self.q = queue
        self.api = api
        self.url = collector_url
        self.log = log
        self.post = post
        self.done_count = 0
        self.thread = None

    def step(self, now=None):
        """
        Input:  time (epoch, for tests).
        Process: take the oldest due job and handle it:
                 - Collector unreachable / error / guard: back off 5 min.
                 - Collector fell back (method "fallback"): retry 30 min later,
                   up to queue.retries times, then keep the default type.
                 - real type: replace report_types when it differs; drop job.
                 - patch refused by OpenCTI: back off 5 min (logged as error).
        Output: "idle", "unreachable", "fallback-retry", "fallback-final",
                "same", "applied" or "patch-failed".
        """
        job = self.q.next_due(now)
        if job is None:
            return "idle"
        title = job["title"][:80]
        try:
            rtype, method, conf = collector_call(self.url, job, post=self.post)
        except Unreachable as exc:
            self.log("warning", f"classify: Collector unreachable for '{title}' ({exc}); retry in 5 min")
            self.q.postpone(job, UNREACHABLE_BACKOFF)
            return "unreachable"
        if method == "fallback":
            if job.get("fallback_attempts", 0) + 1 < self.q.retries:
                self.q.postpone(job, FALLBACK_BACKOFF, count_fallback=True)
                self.log("info", f"classify: Collector fell back for '{title}'; "
                                 f"try {job['fallback_attempts'] + 1} of {self.q.retries} in 30 min")
                return "fallback-retry"
            self.log("info", f"classify: Collector fell back {self.q.retries} times for '{title}'; "
                             f"keeping {self.q.default_type}")
            self.q.done(job)
            self.done_count += 1
            return "fallback-final"
        if rtype == self.q.default_type:
            self.log("info", f"classify: {job['url']} stays {rtype} ({method}, {conf:.2f})")
            self.q.done(job)
            self.done_count += 1
            return "same"
        try:
            self.api.stix_domain_object.update_field(
                id=job["stix_id"],
                input=[{"key": "report_types", "value": [rtype], "operation": "replace"}])
        except Exception as exc:
            self.log("error", f"classify: could not set report_types on {job['url']}: "
                              f"{type(exc).__name__}: {exc}; retry in 5 min")
            self.q.postpone(job, UNREACHABLE_BACKOFF)
            return "patch-failed"
        self.log("info", f"classified {job['url']}: {self.q.default_type} -> {rtype} ({method}, {conf:.2f})")
        self.q.done(job)
        self.done_count += 1
        return "applied"

    def run_forever(self):
        """
        Input:  none.
        Process: loop over step(); sleep (or wake on a new job) when idle or
                 after a back-off; never let an exception end the thread.
        Output: never returns.
        """
        while True:
            try:
                outcome = self.step()
            except Exception as exc:
                self.log("error", f"classify worker: {type(exc).__name__}: {exc}")
                outcome = "idle"
            if outcome in ("idle", "unreachable", "patch-failed"):
                self.q.wake.wait(IDLE_SLEEP)
                self.q.wake.clear()

    def start(self):
        """Input: none. Process: run run_forever on a daemon thread. Output: the thread."""
        self.thread = threading.Thread(target=self.run_forever, name="classify-worker", daemon=True)
        self.thread.start()
        return self.thread


def can_update(api):
    """
    Input:  pycti client (the connector's own token).
    Process: read this account's capabilities (me query).
    Output: (True/False, capability names) - True with KNOWLEDGE_KNUPDATE or BYPASS.
    """
    data = api.query("query { me { capabilities { name } } }")
    names = [c["name"] for c in (((data or {}).get("data") or {}).get("me") or {}).get("capabilities") or []]
    ok = any(n == "BYPASS" or n.startswith("KNOWLEDGE_KNUPDATE") for n in names)
    return ok, names


def seed_from_opencti(queue, api, author_id, log):
    """
    Input:  queue; pycti client; author id; log.
    Process: one time (the caller records it in the connector state): queue
             every Report by this author whose report_types is exactly the
             default type. Title and description come from OpenCTI.
    Output: number of jobs added.
    """
    reports = api.report.list(
        filters={"mode": "and", "filterGroups": [],
                 "filters": [{"key": "createdBy", "values": [author_id]}]},
        getAll=True) or []
    added = 0
    for r in reports:
        if (r.get("report_types") or []) != [queue.default_type]:
            continue
        urls = [ref.get("url") for ref in r.get("externalReferences") or [] if ref.get("url")]
        page = [u for u in urls if "anthropic.com/" in u and not u.endswith(".pdf")]
        url = (page or urls or [""])[0]
        if queue.enqueue(r["standard_id"], url, r.get("name", ""),
                         r.get("description", ""), r.get("description", "")):
            added += 1
    log("info", f"classify: seeded {added} existing Report(s) for classification")
    return added
