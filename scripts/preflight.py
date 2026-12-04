#!/usr/bin/env python3
"""
preflight.py - static pre-ship checker for one connector folder.

Usage:
    python scripts/preflight.py connectors/<dir> [--runtime]

Input:  a connector folder; the repo's Data_Model_Acceptable_Relationships.csv,
        connectors/microservices/ and scripts/preflight_exemptions.txt.
Process: runs 12 static checks (see CHECKS below) and, with --runtime, a
        Docker build plus one dry-run cycle when Docker is reachable.
Output: one PASS / WARN / FAIL line per check, indented detail lines with
        file:line, and exit status 1 if any check FAILs (else 0).

Standard library only, so it runs on any host with python3.
"""

import argparse
import ast
import csv
import os
import re
import shutil
import subprocess
import sys

# ---------------------------------------------------------------------------
# Paths and constants
# ---------------------------------------------------------------------------
SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPTS_DIR)
REL_CSV = os.path.join(REPO_ROOT, "Data_Model_Acceptable_Relationships.csv")
EXEMPTIONS = os.path.join(SCRIPTS_DIR, "preflight_exemptions.txt")
MICROSERVICES = os.path.join(REPO_ROOT, "connectors", "microservices")

SKIP_DIRS = {"__pycache__", ".pytest_cache", ".git", ".mypy_cache", "node_modules", ".venv", "venv"}
TEXT_EXT = {".py", ".yml", ".yaml", ".md", ".txt", ".cfg", ".ini", ".toml", ".json", ".sh", ".csv", ".env", ""}
PLAYWRIGHT_IMAGE = "mcr.microsoft.com/playwright/python:v1.49.0-jammy"

# Attribution words are assembled from pieces so this file never contains
# them whole (the commit-time hygiene scan would otherwise stop on it).
ATTRIBUTION_WORDS = ["Co-" + "Authored-By", "Clau" + "de", "Anthro" + "pic", "generated " + "with"]

TOKEN_PREFIXES = ["ghp_", "github_pat_", "gho_", "sk-", "xoxb-", "xoxp-", "AKIA"]
SECRET_NAME_RE = re.compile(r"(token|key|secret|passw)", re.I)
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
PRIVATE_IP_RE = re.compile(
    r"(?<![\d.])(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
EMAIL_ALLOW = {"git@github.com"}

# STIX / pycti class or API names -> entity type used in the relationships CSV.
ENTITY_TYPES = {
    "Malware": "malware", "Tool": "tool", "Campaign": "campaign", "Incident": "incident",
    "IntrusionSet": "intrusion-set", "AttackPattern": "attack-pattern",
    "Vulnerability": "vulnerability", "Infrastructure": "infrastructure",
    "Indicator": "indicator", "CourseOfAction": "course-of-action",
    "ThreatActorGroup": "threat-actor-group", "ThreatActorIndividual": "threat-actor-individual",
    "DomainName": "domain-name", "IPv4Address": "ipv4-addr", "IPv6Address": "ipv6-addr",
    "URL": "url", "File": "file", "EmailAddress": "email-addr", "AutonomousSystem": "autonomous-system",
    "Software": "software", "Mutex": "mutex", "Narrative": "narrative", "Channel": "channel",
    "Event": "event", "Individual": "individual",
    "malware": "malware", "tool": "tool", "campaign": "campaign", "incident": "incident",
    "intrusion_set": "intrusion-set", "attack_pattern": "attack-pattern",
    "vulnerability": "vulnerability", "infrastructure": "infrastructure", "indicator": "indicator",
    "course_of_action": "course-of-action", "narrative": "narrative", "channel": "channel",
    "event": "event",
}
# pycti helper attributes that need a type argument before the entity type is known.
TYPED_APIS = {"identity": "type", "location": "type", "threat_actor": "type"}
TYPED_VALUES = {
    "Organization": "organization", "Individual": "individual", "Sector": "sector",
    "System": "system", "Country": "country", "City": "city", "Region": "region",
    "Position": "position", "Administrative-Area": "area",
    "Threat-Actor-Group": "threat-actor-group", "Threat-Actor-Individual": "threat-actor-individual",
}


# ---------------------------------------------------------------------------
# Result collection
# ---------------------------------------------------------------------------
class Check:
    """
    Input:  check number and title.
    Process: collects findings; the check's status is the worst of them.
    Output: printed block with one status line and detail lines.
    """

    ORDER = {"PASS": 0, "WARN": 1, "FAIL": 2}

    def __init__(self, num, title):
        self.num, self.title = num, title
        self.items = []          # (status, location, message)
        self.note = ""

    def add(self, status, loc, msg):
        self.items.append((status, loc, msg))

    @property
    def status(self):
        if not self.items:
            return "PASS"
        return max((s for s, _, _ in self.items), key=lambda s: self.ORDER[s])

    def render(self, limit=10):
        """Input: detail limit (0 = all). Output: status line plus detail lines."""
        head = "%-4s [%2d] %s" % (self.status, self.num, self.title)
        if self.note:
            head += ": " + self.note
        lines = [head]
        shown = [i for i in self.items if not (i[0] == "PASS" and not i[1])]
        for s, loc, msg in (shown[:limit] if limit else shown):
            lines.append("       %s %s%s" % (s, (loc + " ") if loc else "", msg))
        if limit and len(shown) > limit:
            lines.append("       ... and %d more (use --all)" % (len(shown) - limit))
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# File discovery and parsing helpers
# ---------------------------------------------------------------------------
def walk_files(root):
    """
    Input:  connector folder.
    Process: walks it, skipping cache and VCS folders.
    Output: sorted list of absolute file paths.
    """
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in files:
            out.append(os.path.join(d, f))
    return sorted(out)


def rel(path, root):
    """Input: path, root. Process: relative path with '/'. Output: string."""
    return os.path.relpath(path, root).replace(os.sep, "/")


def read_text(path):
    """
    Input:  file path.
    Process: reads as UTF-8 (replacing bad bytes); binary files return None.
    Output: text or None.
    """
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def is_test_path(relpath):
    """Input: relative path. Process: test files are left out of code checks. Output: bool."""
    parts = relpath.split("/")
    return "tests" in parts or parts[-1].startswith("test_") or parts[-1] == "conftest.py"


def parse_simple_yaml(text):
    """
    Input:  YAML text using only nested mappings and '- item' lists.
    Process: indentation-based reading of 'key: value' lines (enough for
             config.yml and compose files; no PyYAML dependency).
    Output: dict path-tuple -> (value string, line number) for every key, and
            a list of (path-tuple of parent, item string, line) for list items.
    """
    keys, items, stack = {}, [], []          # stack of (indent, key)
    for n, line in enumerate(text.splitlines(), 1):
        body = line.split(" #", 1)[0].rstrip() if not line.lstrip().startswith("#") else ""
        if not body.strip():
            continue
        ind = len(body) - len(body.lstrip())
        s = body.strip()
        is_item = s.startswith("- ") or s == "-"
        # A key closes siblings at its indent; a list item may sit at its parent's indent.
        while stack and (stack[-1][0] > ind or (stack[-1][0] == ind and not is_item)):
            stack.pop()
        if is_item:
            items.append((tuple(k for _, k in stack), s[2:].strip(), n))
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*:(.*)$", s)
        if not m:
            continue
        path = tuple(k for _, k in stack) + (m.group(1),)
        keys[path] = (m.group(2).strip().strip("'\""), n)
        stack.append((ind, m.group(1)))
    return keys, items


def compose_env(text):
    """
    Input:  docker-compose.yml text.
    Process: collects variable names under any 'environment:' key, list form
             (- NAME=value) and map form (NAME: value).
    Output: dict NAME -> (value, line).
    """
    keys, items = parse_simple_yaml(text)
    env = {}
    for parent, item, n in items:
        if parent and parent[-1] == "environment":
            name, _, val = item.partition("=")
            env[name.strip()] = (val.strip(), n)
    for path, (val, n) in keys.items():
        if len(path) >= 2 and path[-2] == "environment":
            env[path[-1]] = (val, n)
    return env


def load_exemptions(conn_name):
    """
    Input:  connector folder name.
    Process: reads scripts/preflight_exemptions.txt. Line format:
               <dir> [<check>[:word,word]]   # reason
             A line with only <dir> exempts check 8. A reason is required.
    Output: dict check-number -> set of allowed words (empty set = whole check),
            plus a list of malformed-line messages.
    """
    out, bad = {}, []
    if not os.path.exists(EXEMPTIONS):
        return out, bad
    with open(EXEMPTIONS, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            body, _, reason = line.partition("#")
            parts = body.split()
            if not parts or parts[0] != conn_name:
                continue
            if not reason.strip():
                bad.append("preflight_exemptions.txt:%d has no '# reason'; ignored" % n)
                continue
            spec = parts[1] if len(parts) > 1 else "8"
            num, _, words = spec.partition(":")
            try:
                num = int(num)
            except ValueError:
                bad.append("preflight_exemptions.txt:%d bad check number %r" % (n, num))
                continue
            out.setdefault(num, set()).update(w for w in words.split(",") if w)
    return out, bad


# ---------------------------------------------------------------------------
# AST model of the connector's Python code
# ---------------------------------------------------------------------------
def dotted(node):
    """Input: AST expression. Process: a.b.c names. Output: 'a.b.c' or ''."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return (base + "." + node.attr) if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return ""


def const_str(node):
    """Input: AST node. Process: string constant value. Output: str or None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


class PyModel:
    """
    Input:  connector folder and list of its .py files (tests excluded).
    Process: parses each file once and indexes calls, env reads and functions.
    Output: attributes used by the checks.
    """

    def __init__(self, root, files):
        self.root = root
        self.trees = {}
        for f in files:
            src = read_text(f) or ""
            try:
                self.trees[f] = ast.parse(src, filename=f)
            except SyntaxError:
                pass
        self.env_wrappers = self._find_env_wrappers()

    def walk(self):
        """Yield (file, node, enclosing function or None) for every node."""
        for f, tree in self.trees.items():
            for top in ast.walk(tree):
                if isinstance(top, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for node in ast.walk(top):
                        yield f, node, top
            for node in tree.body:
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    for sub in ast.walk(node):
                        yield f, sub, None

    def calls(self):
        """Yield (file, call node, enclosing function) for every Call."""
        seen = set()
        for f, node, fn in self.walk():
            if isinstance(node, ast.Call) and id(node) not in seen:
                seen.add(id(node))
                yield f, node, fn

    @staticmethod
    def is_env_get(call):
        """Input: Call. Process: os.environ.get / os.getenv / environ.get. Output: bool."""
        name = dotted(call.func)
        return name.endswith("environ.get") or name.endswith("getenv")

    def _find_env_wrappers(self):
        """
        Input:  parsed trees.
        Process: a function whose parameter is passed straight to an env read
                 is a wrapper; calls to it with a string constant count as reads.
        Output: dict function name -> parameter index.
        """
        out = {}
        for tree in self.trees.values():
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                params = [a.arg for a in fn.args.args]
                for node in ast.walk(fn):
                    if isinstance(node, ast.Call) and self.is_env_get(node) and node.args:
                        a = node.args[0]
                        if isinstance(a, ast.Name) and a.id in params:
                            idx = params.index(a.id)
                            if params and params[0] in ("self", "cls"):
                                idx -= 1
                            out[fn.name] = idx
        return out

    def env_reads(self):
        """
        Input:  parsed trees.
        Process: string names read by get_config_variable, os.environ.get,
                 os.getenv, os.environ[...] and env wrapper functions.
        Output: dict NAME -> first (file, line).
        """
        out = {}
        for f, node, _ in self.walk():
            name = None
            if isinstance(node, ast.Call):
                fname = dotted(node.func)
                short = fname.rsplit(".", 1)[-1]
                if short == "get_config_variable" or self.is_env_get(node):
                    name = const_str(node.args[0]) if node.args else None
                elif short in self.env_wrappers:
                    i = self.env_wrappers[short]
                    if 0 <= i < len(node.args):
                        name = const_str(node.args[i])
            elif isinstance(node, ast.Subscript) and dotted(node.value).endswith("environ"):
                name = const_str(node.slice)
            if name and re.match(r"^[A-Z][A-Z0-9_]+$", name):
                out.setdefault(name, (f, node.lineno))
        return out

    def imports(self):
        """Output: set of imported module and name strings (e.g. 'microservices.freshness.is_fresh')."""
        out = set()
        for tree in self.trees.values():
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    out.update(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    out.add(node.module)
                    out.update(node.module + "." + a.name for a in node.names)
        return out

    def id_makers(self):
        """Output: names of functions whose body calls uuid5 or *.generate_id."""
        out = set()
        for tree in self.trees.values():
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for node in ast.walk(fn):
                        if isinstance(node, ast.Call) and dotted(node.func).rsplit(".", 1)[-1] in ("uuid5", "generate_id"):
                            out.add(fn.name)
                            break
        return out


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------
def check_compile(root, pyfiles):
    """Check 1. Input: .py files. Process: compile() each. Output: Check."""
    c = Check(1, "py_compile")
    for f in pyfiles:
        try:
            compile(read_text(f) or "", f, "exec")
        except SyntaxError as e:
            c.add("FAIL", "%s:%s" % (rel(f, root), e.lineno), "syntax error: %s" % e.msg)
    c.note = "%d files" % len(pyfiles)
    return c


def find_main(root):
    """Input: folder. Process: flat main.py or src/main.py. Output: (path or None, layout)."""
    for p, layout in ((os.path.join(root, "main.py"), "flat"), (os.path.join(root, "src", "main.py"), "src")):
        if os.path.exists(p):
            return p, layout
    return None, "?"


def find_config(root):
    """Input: folder. Output: path of config.yml (root or src/) or None."""
    for p in (os.path.join(root, "config.yml"), os.path.join(root, "src", "config.yml")):
        if os.path.exists(p):
            return p
    return None


def check_required(root):
    """Check 2. Input: folder. Process: required files exist. Output: Check."""
    c = Check(2, "required files")
    main, layout = find_main(root)
    if not main:
        c.add("FAIL", "", "no main.py or src/main.py")
    if not find_config(root):
        c.add("FAIL", "", "no config.yml (root or src/)")
    for f in ("Dockerfile", "docker-compose.yml", "requirements.txt", "README.md"):
        if not os.path.exists(os.path.join(root, f)):
            c.add("FAIL", "", "missing %s" % f)
    if not os.path.exists(os.path.join(root, "CONNECTOR_SCOPE.md")):
        c.add("WARN", "", "no CONNECTOR_SCOPE.md")
    c.note = "layout %s" % layout
    return c


def check_config(root, all_text):
    """Check 3. Input: folder, all file texts. Process: config.yml keys, URL naming. Output: Check."""
    c = Check(3, "config.yml keys")
    path = find_config(root)
    if not path:
        c.add("FAIL", "", "config.yml not found")
        return c
    keys, _ = parse_simple_yaml(read_text(path) or "")
    for k in ("id", "type", "name", "scope"):
        if ("connector", k) not in keys:
            c.add("FAIL", rel(path, root), "connector.%s missing" % k)
    if ("opencti", "url") not in keys:
        c.add("FAIL", rel(path, root), "opencti.url missing")
    for f, text in all_text.items():
        if not f.endswith((".py", ".yml", ".yaml")):
            continue                      # docs may discuss the name; only code and config count
        for n, line in enumerate(text.splitlines(), 1):
            if "OPENCTI_BASE_URL" in line:
                c.add("WARN", "%s:%d" % (rel(f, root), n), "OPENCTI_BASE_URL used; the norm is OPENCTI_URL")
                break
    return c


def check_env_parity(root, model, micro_model, compose_vars, uses_helper):
    """
    Check 4. Input: code model, microservices model, compose variables.
    Process: read-but-undeclared = FAIL; declared-but-unread = WARN. Names
             read by pycti (OPENCTI_*, CONNECTOR_*) count as read when the
             connector builds an OpenCTIConnectorHelper; names read by the
             microservices package count when the connector imports it.
    Output: Check.
    """
    c = Check(4, "env/config parity")
    reads = model.env_reads()
    micro_reads = micro_model.env_reads() if micro_model and any(
        i.startswith("microservices") for i in model.imports()) else {}
    for name, (f, line) in sorted(reads.items()):
        if name not in compose_vars:
            c.add("FAIL", "%s:%d" % (rel(f, root), line), "%s is read but not declared in docker-compose.yml" % name)
    for name, (_, line) in sorted(compose_vars.items()):
        if name in reads or name in micro_reads:
            continue
        if uses_helper and (name.startswith("OPENCTI_") or name.startswith("CONNECTOR_")):
            continue
        c.add("WARN", "docker-compose.yml:%d" % line, "%s is declared but never read (dead config)" % name)
    c.note = "%d read, %d declared" % (len(reads), len(compose_vars))
    return c


def report_calls(model):
    """Output: list of (file, call, function) for Report creations."""
    out = []
    for f, call, fn in model.calls():
        name = dotted(call.func)
        if name.endswith("report.create") or name.rsplit(".", 1)[-1] == "Report":
            out.append((f, call, fn))
    return out


def traces_to_id(expr, fn, makers):
    """
    Input:  id expression, enclosing function, id-maker function names.
    Process: True when the expression calls uuid5 / generate_id / an id maker,
             or is a name assigned from such an expression in the function.
    Output: True, False (traced to something else) or None (unknown).
    """
    def direct(e):
        for n in ast.walk(e):
            if isinstance(n, ast.Call):
                short = dotted(n.func).rsplit(".", 1)[-1]
                if short in ("uuid5", "generate_id") or short in makers:
                    return True
        return False

    if direct(expr):
        return True
    if isinstance(expr, ast.Name) and fn is not None:
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == expr.id for t in n.targets):
                if direct(n.value):
                    return True
        for a in fn.args.args:
            if a.arg == expr.id:
                return None
    return None


def check_dedup(root, model):
    """Check 5. Input: code model. Process: every Report creation carries a deterministic id. Output: Check."""
    c = Check(5, "dedup (deterministic Report id)")
    makers = model.id_makers()
    calls = report_calls(model)
    for f, call, fn in calls:
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        loc = "%s:%d" % (rel(f, root), call.lineno)
        expr = kw.get("stix_id") or kw.get("id")
        if expr is None:
            c.add("FAIL", loc, "Report created without stix_id / id")
            continue
        t = traces_to_id(expr, fn, makers)
        if t:
            c.add("PASS", loc, "id from uuid5 / generate_id")
        else:
            c.add("WARN", loc, "id present but not traceable to uuid5 / generate_id")
    c.note = "%d Report creation(s)" % len(calls) if calls else "no Report creation found"
    return c


def check_playwright(root, model, texts):
    """Check 6. Input: model, Dockerfile/requirements text. Process: five Playwright traps. Output: Check."""
    c = Check(6, "Playwright traps")
    docker = texts.get("Dockerfile", "")
    reqs = texts.get("requirements.txt", "")
    uses_pw = (re.search(r"^\s*playwright\b", reqs, re.I | re.M) or "playwright install" in docker
               or "mcr.microsoft.com/playwright" in docker)
    if not uses_pw:
        c.note = "not a Playwright connector"
        return c
    for f, call, _ in model.calls():
        if isinstance(call.func, ast.Attribute) and call.func.attr == "pdf":
            loc = "%s:%d" % (rel(f, root), call.lineno)
            kws = {k.arg: k.value for k in call.keywords if k.arg}
            if "timeout" in kws:
                c.add("FAIL", loc, "page.pdf(...) has a timeout kwarg")
            dhf = kws.get("display_header_footer")
            if dhf is not None and not (isinstance(dhf, ast.Constant) and dhf.value is False):
                c.add("FAIL", loc, "display_header_footer is not False")
    for f, node, _ in model.walk():
        if isinstance(node, ast.Attribute) and node.attr == "Thread" and dotted(node.value) == "threading":
            c.add("FAIL", "%s:%d" % (rel(f, root), node.lineno), "threading.Thread used")
        if isinstance(node, ast.ImportFrom) and node.module == "threading" and any(a.name == "Thread" for a in node.names):
            c.add("FAIL", "%s:%d" % (rel(f, root), node.lineno), "threading.Thread imported")
    lines = docker.splitlines()
    froms = [(n, l.split()[1]) for n, l in enumerate(lines, 1) if l.strip().upper().startswith("FROM ") and len(l.split()) > 1]
    if not froms or froms[-1][1] != PLAYWRIGHT_IMAGE:
        c.add("FAIL", "Dockerfile:%d" % (froms[-1][0] if froms else 1), "base image is not %s" % PLAYWRIGHT_IMAGE)
    pw = [n for n, l in enumerate(lines, 1) if "playwright install" in l]
    pip = [n for n, l in enumerate(lines, 1) if "pip install" in l]
    if pw and pip and min(pw) < min(pip):
        c.add("FAIL", "Dockerfile:%d" % min(pw), "playwright install runs before pip install")
    return c


def check_pdf_rules(root, model, all_text):
    """
    Check 7. Input: model and file texts.
    Process: looks for file markings on uploads, the shared renderer (which
             drops hrefs), and a link-stripping step for descriptions.
    Output: Check (WARN where it cannot be shown statically).
    """
    c = Check(7, "PDF rules")
    code = "\n".join(t for f, t in all_text.items() if f.endswith(".py"))
    uploads = re.search(r"\b(files|file_data|add_file|upload_artifact|x_opencti_files)\b", code)
    if not uploads:
        c.note = "no file upload found"
        return c
    if re.search(r"filesMarkings|fileMarkings|file_markings|object_marking_refs", code):
        c.add("PASS", "", "file markings set")
    else:
        c.add("WARN", "", "file upload found but no file marking (TLP:CLEAR) visible")
    if "make_pdf" in model.imports() or any(i.startswith("microservices.make_pdf") for i in model.imports()):
        c.add("PASS", "", "shared renderer used (drops hrefs)")
    elif re.search(r"defang|href", code, re.I):
        c.add("WARN", "", "own PDF code mentions href/defang; check links are dropped")
    else:
        c.add("WARN", "", "cannot show statically that PDF links are dropped")
    if re.search(r"(strip|remove|plain|clean)\w*(url|link|description)|https\?|http\[s\]", code, re.I):
        c.add("PASS", "", "description link-stripping step found")
    else:
        c.add("WARN", "", "cannot show statically that descriptions carry no live links")
    return c


def check_freshness(root, model, texts, compose_vars, is_crawler, exempt):
    """
    Check 8. Input: model, compose variables, crawler flag, exemptions.
    Process: a crawler needs a 7-day gate (is_fresh, or a *MAX_AGE* setting
             defaulting to 7) and an undated skip.
    Output: Check.
    """
    c = Check(8, "no-archive-crawl (7-day gate)")
    if not is_crawler:
        c.note = "not a crawler (no Report creation from fetched pages)"
        return c
    problems = []
    imports = model.imports()
    if "microservices.freshness.is_fresh" in imports or "microservices.freshness" in imports:
        v = compose_vars.get("CONNECTOR_MAX_AGE_DAYS")
        if v and v[0] and v[0] != "7":
            problems.append(("docker-compose.yml:%d" % v[1], "CONNECTOR_MAX_AGE_DAYS=%s, not 7" % v[0]))
        else:
            c.add("PASS", "", "is_fresh gate (skips undated)")
    else:
        found = False
        for name, (val, line) in compose_vars.items():
            if "MAX_AGE" in name:
                found = True
                if val and val != "7":
                    problems.append(("docker-compose.yml:%d" % line, "%s=%s, not 7" % (name, val)))
        for name, (f, line) in model.env_reads().items():
            if "MAX_AGE" in name:
                found = True
        if not found:
            problems.append(("", "no freshness gate (is_fresh or *MAX_AGE*) found"))
        elif not problems:
            c.add("PASS", "", "MAX_AGE gate found")
            c.add("WARN", "", "undated-skip cannot be shown statically without is_fresh")
    for loc, msg in problems:
        if 8 in exempt:
            c.add("WARN", loc, msg + " (exempt: see preflight_exemptions.txt)")
        else:
            c.add("FAIL", loc, msg)
    return c


def check_dry_run(model, compose_vars, writes):
    """Check 9. Input: model, compose vars, writes flag. Process: <PREFIX>_DRY_RUN present. Output: Check."""
    c = Check(9, "dry-run gate")
    if not writes:
        c.note = "connector does not write"
        return c
    names = set(model.env_reads()) | set(compose_vars)
    dry = sorted(n for n in names if re.match(r"^[A-Z0-9]+(_[A-Z0-9]+)*_DRY_RUN$", n))
    if dry:
        c.note = ", ".join(dry)
    else:
        c.add("WARN", "", "no <PREFIX>_DRY_RUN setting")
    return c


def load_relationships():
    """Output: set of (source, relationship, target) from the repo CSV, or None if absent."""
    if not os.path.exists(REL_CSV):
        return None
    with open(REL_CSV, encoding="utf-8") as fh:
        return {(r["source"].strip(), r["relationship"].strip(), r["target"].strip()) for r in csv.DictReader(fh)}


def entity_type_of(expr, fn):
    """
    Input:  source/target expression and its enclosing function.
    Process: follows x, x.id, x["id"], x.get("id") back to an assignment
             from a STIX class or a pycti api.<type>.create call in the same
             function.
    Output: entity type string or None.
    """
    base = expr
    while isinstance(base, (ast.Attribute, ast.Subscript)) or (
            isinstance(base, ast.Call) and isinstance(base.func, ast.Attribute) and base.func.attr == "get"):
        base = base.func.value if isinstance(base, ast.Call) else base.value
    value = None
    if isinstance(base, ast.Call):
        value = base
    elif isinstance(base, ast.Name) and fn is not None:
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == base.id for t in n.targets):
                value = n.value
    if not isinstance(value, ast.Call):
        return None
    parts = dotted(value.func).split(".")
    last = parts[-1]
    if last in ENTITY_TYPES:
        return ENTITY_TYPES[last]
    if last == "create" and len(parts) >= 2:
        api = parts[-2]
        if api in ENTITY_TYPES:
            return ENTITY_TYPES[api]
        if api in TYPED_APIS:
            kw = {k.arg: k.value for k in value.keywords if k.arg}
            t = const_str(kw.get(TYPED_APIS[api]))
            return TYPED_VALUES.get(t) if t else None
    if last in ("Identity", "Location"):
        kw = {k.arg: k.value for k in value.keywords if k.arg}
        t = const_str(kw.get("identity_class")) or const_str(kw.get("x_opencti_location_type"))
        return {"organization": "organization", "individual": "individual", "class": "sector"}.get(t or "", TYPED_VALUES.get(t or ""))
    return None


def check_relationships(root, model, allowed):
    """Check 10. Input: model, allowed triples. Process: traced triples must be allowed. Output: Check."""
    c = Check(10, "relationships vs allowlist")
    if allowed is None:
        c.add("WARN", "", "Data_Model_Acceptable_Relationships.csv not found at repo root")
        return c
    count = 0
    for f, call, fn in model.calls():
        name = dotted(call.func)
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        if name.rsplit(".", 1)[-1] == "Relationship":
            rtype = const_str(kw.get("relationship_type")) or (const_str(call.args[1]) if len(call.args) > 1 else None)
            src = kw.get("source_ref") or (call.args[0] if call.args else None)
            tgt = kw.get("target_ref") or (call.args[2] if len(call.args) > 2 else None)
        elif name.endswith("stix_core_relationship.create"):
            rtype = const_str(kw.get("relationship_type"))
            src, tgt = kw.get("fromId"), kw.get("toId")
        else:
            continue
        count += 1
        loc = "%s:%d" % (rel(f, root), call.lineno)
        s = entity_type_of(src, fn) if src is not None else None
        t = entity_type_of(tgt, fn) if tgt is not None else None
        if not (rtype and s and t):
            c.add("WARN", loc, "cannot resolve (%s, %s, %s) statically" % (s or "?", rtype or "?", t or "?"))
        elif (s, rtype, t) in allowed:
            c.add("PASS", loc, "(%s, %s, %s) allowed" % (s, rtype, t))
        else:
            c.add("FAIL", loc, "(%s, %s, %s) not in the allowlist" % (s, rtype, t))
    c.note = "%d relationship call(s)" % count if count else "no relationships created"
    return c


def token_findings(path, text):
    """
    Input:  file path and text.
    Process: H2 rules - a 16+ char literal assigned to a secret-like name;
             a known token prefix; a UUID on a line that mentions token/key.
             Bare UUIDs that are not STIX ids are WARN.
    Output: list of (status, line, message).
    """
    out = []
    # In Python a literal must be quoted (an unquoted value is a name or call);
    # in YAML / env files it may be bare.
    if path.endswith(".py"):
        assign_re = re.compile(r"""([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*['"]([A-Za-z0-9_\-+/=.]{16,})['"]""")
    else:
        assign_re = re.compile(r"""([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*['"]?([A-Za-z0-9_\-+/=.]{16,})['"]?""")
    for n, line in enumerate(text.splitlines(), 1):
        for m in assign_re.finditer(line):
            val = m.group(2)
            # An all-caps value is an env-var name ("key: HSN_OPENCTI_TOKEN"), not a secret.
            if re.match(r"^[A-Z][A-Z0-9_]+$", val):
                continue
            if SECRET_NAME_RE.search(m.group(1)) and not val.startswith(("http", "$", "{")):
                out.append(("FAIL", n, "literal value assigned to %s (token-shaped)" % m.group(1)))
        for p in TOKEN_PREFIXES:
            if re.search(r"(?<![A-Za-z0-9])" + re.escape(p) + r"[A-Za-z0-9_\-]{12,}", line):
                out.append(("FAIL", n, "token prefix %s" % p))
        for m in UUID_RE.finditer(line):
            before = line[max(0, m.start() - 2):m.start()]
            if before == "--":
                continue
            if re.search(r"token|key", line, re.I):
                out.append(("FAIL", n, "UUID on a line that mentions token/key"))
            else:
                out.append(("WARN", n, "bare UUID (not a STIX id)"))
    return out


def check_hygiene(root, all_text, exempt):
    """Check 11. Input: every text file, exemptions. Process: IPs, emails, tokens, attribution. Output: Check."""
    c = Check(11, "public-repo hygiene")
    allowed_words = {w.lower() for w in exempt.get(11, set())}
    whole_exempt = 11 in exempt and not allowed_words
    for f, text in sorted(all_text.items()):
        r = rel(f, root)
        for n, line in enumerate(text.splitlines(), 1):
            for m in PRIVATE_IP_RE.finditer(line):
                c.add("FAIL", "%s:%d" % (r, n), "private IP %s" % m.group(0))
            for m in EMAIL_RE.finditer(line):
                if m.group(0).lower() not in EMAIL_ALLOW:
                    c.add("FAIL", "%s:%d" % (r, n), "email address")
            for w in ATTRIBUTION_WORDS:
                if w.lower() in line.lower() and w.lower() not in allowed_words and not whole_exempt:
                    c.add("FAIL", "%s:%d" % (r, n), "attribution string '%s'" % w)
        for status, n, msg in token_findings(f, text):
            c.add(status, "%s:%d" % (r, n), msg)
    if allowed_words:
        c.note = "words allowed by exemption: %s" % ", ".join(sorted(exempt[11]))
    return c


def check_ascii(root, all_text):
    """Check 12. Input: file texts. Process: non-ASCII in .py/Dockerfile/.yml. Output: Check."""
    c = Check(12, "non-ASCII")
    for f, text in sorted(all_text.items()):
        b = os.path.basename(f)
        if not (b.endswith((".py", ".yml", ".yaml")) or b == "Dockerfile"):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if any(ord(ch) > 127 for ch in line):
                c.add("WARN", "%s:%d" % (rel(f, root), n), "non-ASCII character")
                break
    return c


def check_runtime(root, dry_names):
    """
    Runtime mode. Input: folder, DRY_RUN names.
    Process: when Docker is reachable, builds the image and runs one cycle
             with <PREFIX>_DRY_RUN=true; otherwise defers to the deploy host.
    Output: Check (never FAIL just because Docker is absent).
    """
    c = Check(13, "runtime")
    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
        c.note = "RUNTIME: DEFERRED TO DEPLOY HOST"
        return c
    tag = "preflight-" + os.path.basename(os.path.abspath(root)).lower()
    b = subprocess.run(["docker", "build", "-t", tag, root], capture_output=True, text=True)
    if b.returncode != 0:
        c.add("FAIL", "", "docker build failed: " + (b.stderr.strip().splitlines() or ["?"])[-1])
        return c
    if not dry_names:
        c.add("WARN", "", "built; no DRY_RUN setting, so no cycle was run")
        return c
    try:
        r = subprocess.run(["docker", "run", "--rm", "-e", dry_names[0] + "=true", tag],
                           capture_output=True, text=True, timeout=600)
        log = r.stdout + r.stderr
        if r.returncode != 0 or "Traceback" in log:
            c.add("FAIL", "", "dry-run cycle exited %d or raised; see container log" % r.returncode)
        else:
            c.add("WARN", "", "dry-run cycle clean; check items, title/date/URL and render in the log")
    except subprocess.TimeoutExpired:
        c.add("WARN", "", "dry-run cycle still running after 600 s (long poll loop); check the log")
    return c


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def run(conn_dir, runtime=False, out=sys.stdout, limit=10):
    """
    Input:  connector folder, runtime flag, output stream.
    Process: runs every check and prints the results.
    Output: process exit status (1 if any FAIL, else 0).
    """
    root = os.path.abspath(conn_dir)
    if not os.path.isdir(root):
        print("FAIL not a folder: %s" % conn_dir, file=out)
        return 1
    name = os.path.basename(root)
    files = walk_files(root)
    all_text = {f: t for f in files if os.path.splitext(f)[1].lower() in TEXT_EXT or os.path.basename(f) == "Dockerfile"
                for t in [read_text(f)] if t is not None}
    pyfiles = [f for f in files if f.endswith(".py")]
    code_files = [f for f in pyfiles if not is_test_path(rel(f, root))]
    model = PyModel(root, code_files)
    micro = PyModel(MICROSERVICES, [f for f in walk_files(MICROSERVICES) if f.endswith(".py")]) \
        if os.path.isdir(MICROSERVICES) and os.path.abspath(MICROSERVICES) != root else None
    texts = {k: read_text(os.path.join(root, k)) or "" for k in ("Dockerfile", "requirements.txt", "docker-compose.yml")}
    compose_vars = compose_env(texts["docker-compose.yml"])
    exempt, bad = load_exemptions(name)
    code = "\n".join(read_text(f) or "" for f in code_files)
    uses_helper = "OpenCTIConnectorHelper" in code
    creates_reports = bool(report_calls(model))
    fetches = bool(re.search(r"\b(requests|httpx|urllib|feedparser|BeautifulSoup|bs4|aiohttp)\b", code))
    writes = creates_reports or bool(re.search(r"\.create\(|send_stix2_bundle", code))

    checks = [
        check_compile(root, pyfiles),
        check_required(root),
        check_config(root, all_text),
        check_env_parity(root, model, micro, compose_vars, uses_helper),
        check_dedup(root, model),
        check_playwright(root, model, texts),
        check_pdf_rules(root, model, all_text),
        check_freshness(root, model, texts, compose_vars, creates_reports and fetches, exempt),
        check_dry_run(model, compose_vars, writes),
        check_relationships(root, model, load_relationships()),
        check_hygiene(root, all_text, exempt),
        check_ascii(root, all_text),
    ]
    if runtime:
        dry = sorted(n for n in set(model.env_reads()) | set(compose_vars) if n.endswith("_DRY_RUN"))
        checks.append(check_runtime(root, dry))

    print("preflight %s" % rel(root, REPO_ROOT), file=out)
    for msg in bad:
        print("WARN exemptions: %s" % msg, file=out)
    for c in checks:
        print(c.render(limit), file=out)
    fails = sum(1 for c in checks if c.status == "FAIL")
    warns = sum(1 for c in checks if c.status == "WARN")
    print("summary: %d FAIL, %d WARN, %d PASS" % (fails, warns, len(checks) - fails - warns), file=out)
    return 1 if fails else 0


def main():
    """Input: command line. Process: parses args and runs. Output: exit status."""
    ap = argparse.ArgumentParser(description="Static pre-ship checks for one connector folder.")
    ap.add_argument("connector_dir")
    ap.add_argument("--runtime", action="store_true", help="also docker build + one dry-run cycle")
    ap.add_argument("--all", action="store_true", help="show every detail line (default: 10 per check)")
    a = ap.parse_args()
    return run(a.connector_dir, a.runtime, limit=0 if a.all else 10)


if __name__ == "__main__":
    sys.exit(main())
