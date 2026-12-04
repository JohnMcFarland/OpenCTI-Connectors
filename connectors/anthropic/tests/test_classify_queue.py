"""Async classify queue and worker (offline: fake Collector, fake OpenCTI)."""

import os

from anthropic_conn import classify_queue as cq
from anthropic_conn.classify_queue import ClassifyQueue, ClassifyWorker, can_update, seed_from_opencti

DEFAULT = "open-source-reporting"
SID = "report--11111111-2222-5333-8444-555555555555"
SID2 = "report--66666666-7777-5888-8999-000000000000"


class Resp:
    """Minimal requests.Response stand-in."""

    def __init__(self, status=200, body=None):
        self.status_code, self.body = status, body

    @property
    def ok(self):
        return 200 <= self.status_code < 300

    def json(self):
        if self.body is None:
            raise ValueError("no json")
        return self.body


class FakeCollector:
    """Returns queued answers in order; an Exception instance is raised."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, url, json=None, timeout=None):
        self.calls.append((url, json, timeout))
        a = self.answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a


class FakeSDO:
    def __init__(self, fail=None):
        self.updates, self.fail = [], fail

    def update_field(self, **kw):
        if self.fail:
            raise self.fail
        self.updates.append(kw)
        return {"id": kw["id"]}


class FakeApi:
    def __init__(self, fail=None, reports=(), caps=("KNOWLEDGE", "KNOWLEDGE_KNUPDATE")):
        self.stix_domain_object = FakeSDO(fail)
        self._reports, self._caps = list(reports), caps
        api = self

        class _R:
            def list(self, **kw):
                api.list_kw = kw
                return api._reports
        self.report = _R()

    def query(self, q):
        return {"data": {"me": {"capabilities": [{"name": n} for n in self._caps]}}}


def answer(rtype, method="llm", conf=0.8):
    return Resp(200, {"report_type": rtype, "method": method, "confidence": conf,
                      "collection_requirements": []})


def setup(tmp_path, *answers, api=None, retries=3):
    q = ClassifyQueue(str(tmp_path / "queue"), DEFAULT, retries)
    q.enqueue(SID, "https://www.anthropic.com/research/x", "Title X", "desc", "body " * 2000)
    col = FakeCollector(*answers)
    logs = []
    w = ClassifyWorker(q, api or FakeApi(), "http://collector:8004/", lambda l, m: logs.append((l, m)), post=col)
    return q, w, col, logs


def test_enqueue_is_deduped_and_trimmed(tmp_path):
    q = ClassifyQueue(str(tmp_path / "queue"), DEFAULT)
    assert q.enqueue(SID, "u", "t", "d", "x" * 50000) is True
    assert q.enqueue(SID, "u", "t", "d", "y") is False
    jobs = q.jobs()
    assert len(jobs) == 1 and len(jobs[0]["content"]) == cq.CONTENT_CHARS
    assert os.listdir(str(tmp_path / "queue")) == [SID.split("--", 1)[1] + ".json"]


def test_real_type_is_applied_and_job_removed(tmp_path):
    q, w, col, logs = setup(tmp_path, answer("threat-report"))
    assert w.step() == "applied"
    url, body, timeout = col.calls[0]
    assert url == "http://collector:8004/classify"
    assert body["source"] == "Anthropic" and body["title"] == "Title X"
    assert timeout == (cq.CONNECT_TIMEOUT, cq.READ_GUARD)      # no short read deadline
    upd = w.api.stix_domain_object.updates
    assert upd == [{"id": SID, "input": [{"key": "report_types", "value": ["threat-report"],
                                          "operation": "replace"}]}]
    assert q.jobs() == [] and w.done_count == 1
    assert any("open-source-reporting -> threat-report" in m for _l, m in logs)


def test_same_type_is_not_patched(tmp_path):
    q, w, _c, _l = setup(tmp_path, answer(DEFAULT))
    assert w.step() == "same"
    assert w.api.stix_domain_object.updates == [] and q.jobs() == []


def test_unreachable_keeps_job_and_backs_off(tmp_path):
    q, w, _c, _l = setup(tmp_path, ConnectionError("refused"), Resp(502), Resp(200, {"nope": 1}))
    t0 = cq._now()
    assert w.step() == "unreachable"
    job = q.jobs()[0]
    assert job["not_before"] >= t0 + cq.UNREACHABLE_BACKOFF - 1 and job["fallback_attempts"] == 0
    assert w.step() == "idle"                                   # not due yet
    assert w.step(now=job["not_before"] + 1) == "unreachable"   # HTTP 502
    assert w.step(now=q.jobs()[0]["not_before"] + 1) == "unreachable"   # no report_type
    assert len(q.jobs()) == 1


def test_collector_fallback_retries_then_keeps_default(tmp_path):
    q, w, _c, logs = setup(tmp_path, answer(DEFAULT, "fallback"), answer(DEFAULT, "fallback"),
                           answer(DEFAULT, "fallback"))
    assert w.step() == "fallback-retry"
    job = q.jobs()[0]
    assert job["fallback_attempts"] == 1 and job["not_before"] >= cq._now() + cq.FALLBACK_BACKOFF - 5
    assert w.step(now=job["not_before"] + 1) == "fallback-retry"
    assert w.step(now=q.jobs()[0]["not_before"] + 1) == "fallback-final"
    assert q.jobs() == [] and w.api.stix_domain_object.updates == []


def test_fallback_then_success(tmp_path):
    q, w, _c, _l = setup(tmp_path, answer(DEFAULT, "fallback"), answer("threat-analysis"))
    w.step()
    assert w.step(now=q.jobs()[0]["not_before"] + 1) == "applied"


def test_patch_refused_keeps_job(tmp_path):
    q, w, _c, logs = setup(tmp_path, answer("threat-report"), api=FakeApi(fail=ValueError("FORBIDDEN_ACCESS")))
    assert w.step() == "patch-failed"
    assert len(q.jobs()) == 1 and any(l == "error" for l, _m in logs)


def test_restart_resumes_from_files(tmp_path):
    q, w, _c, _l = setup(tmp_path, ConnectionError("down"))
    w.step()
    q2 = ClassifyQueue(str(tmp_path / "queue"), DEFAULT)      # new process, same folder
    w2 = ClassifyWorker(q2, FakeApi(), "http://c", lambda *a: None, post=FakeCollector(answer("threat-report")))
    assert w2.step(now=q2.jobs()[0]["not_before"] + 1) == "applied"
    assert q2.jobs() == []


def test_oldest_job_first(tmp_path):
    q = ClassifyQueue(str(tmp_path / "queue"), DEFAULT)
    q.enqueue(SID2, "u2", "second", "", "")
    q.enqueue(SID, "u1", "first?", "", "")
    for j in q.jobs():
        j["enqueued"] = "2026-12-04T09:00:00" if j["stix_id"] == SID else "2026-12-04T10:00:00"
        q._write(j)
    assert q.next_due()["stix_id"] == SID


def test_can_update(tmp_path):
    assert can_update(FakeApi())[0] is True
    assert can_update(FakeApi(caps=("BYPASS",)))[0] is True
    assert can_update(FakeApi(caps=("KNOWLEDGE",)))[0] is False


def test_seed_queues_only_default_typed_reports(tmp_path):
    reports = [
        {"standard_id": SID, "name": "A", "description": "da", "report_types": [DEFAULT],
         "externalReferences": [{"url": "https://assets.anthropic.com/p.pdf"},
                                 {"url": "https://www.anthropic.com/research/a"}]},
        {"standard_id": SID2, "name": "B", "description": "db", "report_types": ["threat-report"],
         "externalReferences": []},
    ]
    q = ClassifyQueue(str(tmp_path / "queue"), DEFAULT)
    api = FakeApi(reports=reports)
    assert seed_from_opencti(q, api, "author-1", lambda *a: None) == 1
    job = q.jobs()[0]
    assert job["stix_id"] == SID and job["url"] == "https://www.anthropic.com/research/a"
    assert api.list_kw["filters"]["filters"][0] == {"key": "createdBy", "values": ["author-1"]}
