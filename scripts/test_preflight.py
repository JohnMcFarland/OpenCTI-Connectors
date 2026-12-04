"""Tests for preflight.py against small synthetic connector folders."""

import io
import textwrap

import pytest

import preflight

COMPOSE = """\
services:
  demo:
    build: .
    environment:
      - OPENCTI_URL=
      - OPENCTI_TOKEN=
      - CONNECTOR_ID=
      - CONNECTOR_TYPE=EXTERNAL_IMPORT
      - CONNECTOR_NAME=Demo
      - CONNECTOR_SCOPE=demo
      - DEMO_POLL_INTERVAL=3600
"""

CONFIG = """\
opencti:
  url: ''
  token: ''
connector:
  id: ''
  type: 'EXTERNAL_IMPORT'
  name: 'Demo'
  scope: 'demo'
"""

MAIN = '''\
"""Demo connector."""
import uuid

import requests
from microservices.freshness import is_fresh
from pycti import OpenCTIConnectorHelper, get_config_variable


def report_id(url):
    """Deterministic id."""
    return "report--" + str(uuid.uuid5(uuid.NAMESPACE_URL, url))


class Demo:
    def __init__(self, config):
        self.helper = OpenCTIConnectorHelper(config)
        self.poll = get_config_variable("DEMO_POLL_INTERVAL", ["demo", "poll"], config, default=3600)

    def write(self, url, title, published):
        ok, _ = is_fresh(published)
        if not ok:
            return
        rid = report_id(url)
        requests.get(url)
        self.helper.api.report.create(stix_id=rid, name=title, published=published)
'''


def make_connector(tmp_path, name="demo", main=MAIN, compose=COMPOSE, config=CONFIG,
                   dockerfile="FROM python:3.11-slim\nRUN pip install -r requirements.txt\n",
                   requirements="pycti==6.9.13\nrequests\n", extra=None):
    """Input: tmp folder and file bodies. Process: writes a connector folder. Output: its path."""
    d = tmp_path / name
    d.mkdir()
    (d / "main.py").write_text(main)
    (d / "docker-compose.yml").write_text(compose)
    (d / "config.yml").write_text(config)
    (d / "Dockerfile").write_text(dockerfile)
    (d / "requirements.txt").write_text(requirements)
    (d / "README.md").write_text("# Demo\n")
    (d / "CONNECTOR_SCOPE.md").write_text("Scope.\n")
    for rel, body in (extra or {}).items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return d


@pytest.fixture(autouse=True)
def no_exemptions(tmp_path, monkeypatch):
    """Each test starts with an empty exemptions file."""
    f = tmp_path / "exemptions.txt"
    f.write_text("")
    monkeypatch.setattr(preflight, "EXEMPTIONS", str(f))
    return f


def run(d):
    """Input: connector path. Output: (exit status, output text)."""
    buf = io.StringIO()
    rc = preflight.run(str(d), out=buf, limit=0)
    return rc, buf.getvalue()


def status_of(out, num):
    """Input: output, check number. Output: that check's status word."""
    for line in out.splitlines():
        if line[5:9] == "[%2d]" % num:
            return line[:4].strip()
    raise AssertionError("check %d not in output:\n%s" % (num, out))


def test_clean_connector_passes(tmp_path):
    rc, out = run(make_connector(tmp_path))
    assert rc == 0, out
    for n in (1, 2, 3, 4, 5, 6, 8, 10, 11, 12):
        assert status_of(out, n) == "PASS", out
    assert status_of(out, 9) == "WARN"           # no DEMO_DRY_RUN


def test_report_without_id_fails(tmp_path):
    main = MAIN.replace("stix_id=rid, ", "")
    rc, out = run(make_connector(tmp_path, main=main))
    assert rc == 1 and status_of(out, 5) == "FAIL"


def test_env_read_not_declared_fails_and_dead_config_warns(tmp_path):
    main = MAIN.replace('"DEMO_POLL_INTERVAL"', '"DEMO_OTHER"')
    _, out = run(make_connector(tmp_path, main=main))
    assert status_of(out, 4) == "FAIL"
    assert "DEMO_OTHER is read but not declared" in out
    assert "DEMO_POLL_INTERVAL is declared but never read" in out


def test_env_wrapper_function_counts_as_read(tmp_path):
    main = MAIN + textwrap.dedent('''
        import os
        def _lookup(env_name, default):
            return os.environ.get(env_name) or default
        X = _lookup("DEMO_POLL_INTERVAL", 1)
        ''')
    main = main.replace('get_config_variable("DEMO_POLL_INTERVAL"', 'get_config_variable("DEMO_UNUSED_NAME"')
    compose = COMPOSE + "      - DEMO_UNUSED_NAME=1\n"
    _, out = run(make_connector(tmp_path, main=main, compose=compose))
    assert status_of(out, 4) == "PASS", out


def test_compose_map_form_and_same_indent_list(tmp_path):
    keys, items = preflight.parse_simple_yaml("services:\n  a:\n    environment:\n    - X=1\n    - Y=2\n")
    assert [i[1] for i in items] == ["X=1", "Y=2"]
    env = preflight.compose_env("services:\n  a:\n    environment:\n      X: 1\n      Y: ''\n")
    assert set(env) == {"X", "Y"}


def test_playwright_traps(tmp_path):
    main = MAIN + textwrap.dedent('''
        import threading
        def render(page):
            threading.Thread(target=print).start()
            return page.pdf(timeout=5, display_header_footer=True)
        ''')
    d = make_connector(tmp_path, main=main, requirements="pycti==6.9.13\nplaywright==1.49.0\n",
                       dockerfile="FROM python:3.11\nRUN playwright install\nRUN pip install -r r.txt\n")
    _, out = run(d)
    assert status_of(out, 6) == "FAIL"
    for msg in ("timeout kwarg", "threading.Thread used", "display_header_footer", "base image", "before pip install"):
        assert msg in out, msg


def test_relationship_allowlist(tmp_path):
    main = MAIN + textwrap.dedent('''
        import stix2
        def rels():
            m = stix2.Malware(name="x", is_family=True)
            a = stix2.AttackPattern(name="y")
            good = stix2.Relationship(source_ref=m.id, relationship_type="uses", target_ref=a.id)
            bad = stix2.Relationship(source_ref=m.id, relationship_type="located-at", target_ref=a.id)
            unknown = stix2.Relationship(source_ref=thing, relationship_type="uses", target_ref=a.id)
        ''')
    _, out = run(make_connector(tmp_path, main=main))
    assert status_of(out, 10) == "FAIL"
    assert "(malware, uses, attack-pattern) allowed" in out
    assert "(malware, located-at, attack-pattern) not in the allowlist" in out
    assert "cannot resolve (?, uses, attack-pattern)" in out


def test_hygiene_findings(tmp_path):
    word = "Clau" + "de"
    ip = "192.168." + "1.20"          # built at runtime: no private-IP literal in the repo
    extra = {"notes.md": "host %s mail ops@example.org\napi_token = 'abcdef0123456789abcdef'\n"
                         "by %s\nmarking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9\n" % (ip, word)}
    _, out = run(make_connector(tmp_path, extra=extra))
    assert status_of(out, 11) == "FAIL"
    assert "private IP %s" % ip in out and "email address" in out
    assert "literal value assigned to api_token" in out
    assert "attribution string '%s'" % word in out
    assert "bare UUID" not in out                    # STIX ids are not tokens


def test_env_var_names_and_doc_mentions_are_not_findings(tmp_path):
    compose = COMPOSE + "      # Local override key: DEMO_OPENCTI_TOKEN\n"
    d = make_connector(tmp_path, compose=compose,
                       extra={"NOTES.md": "OPENCTI_URL vs OPENCTI_BASE_URL naming is open\n"})
    _, out = run(d)
    assert status_of(out, 11) == "PASS" and status_of(out, 3) == "PASS", out


def test_python_names_are_not_literals(tmp_path):
    main = MAIN + "\nsearch_key = get_config_variable_with_long_name()\n"
    _, out = run(make_connector(tmp_path, main=main))
    assert "search_key" not in out


def test_freshness_gate_and_exemption(tmp_path, no_exemptions):
    main = MAIN.replace("from microservices.freshness import is_fresh\n", "") \
               .replace("ok, _ = is_fresh(published)", "ok = True")
    d = make_connector(tmp_path, main=main)
    _, out = run(d)
    assert status_of(out, 8) == "FAIL"
    no_exemptions.write_text("demo 8\n")                      # no reason: ignored
    _, out = run(d)
    assert status_of(out, 8) == "FAIL" and "no '# reason'" in out
    no_exemptions.write_text("demo   # archive source, full history wanted\n")
    _, out = run(d)
    assert status_of(out, 8) == "WARN" and "exempt" in out


def test_word_exemption_only_covers_named_words(tmp_path, no_exemptions):
    w1, w2 = "Anthro" + "pic", "Clau" + "de"
    no_exemptions.write_text("demo 11:%s  # source name\n" % w1)
    d = make_connector(tmp_path, extra={"README.md": "%s research\n" % w1})
    _, out = run(d)
    assert status_of(out, 11) == "PASS", out
    (d / "README.md").write_text("%s and %s\n" % (w1, w2))
    _, out = run(d)
    assert status_of(out, 11) == "FAIL" and w2 in out


def test_preflight_source_has_no_whole_attribution_words():
    src = open(preflight.__file__, encoding="utf-8").read()
    for w in preflight.ATTRIBUTION_WORDS:
        assert w not in src
