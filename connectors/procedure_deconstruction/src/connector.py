from __future__ import annotations

import os
import re
import shlex
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from pycti import OpenCTIConnectorHelper

APP_NAME = "Procedure_Deconstruction"
APP_VERSION = "0.3.0"

_RE_WIN_FILEPATH  = re.compile(r'^[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]+\.[A-Za-z0-9]+$')
_RE_WIN_DIRPATH   = re.compile(r'^[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\?)*$')
_RE_UNC_PATH      = re.compile(r'^\\\\[^\\]+\\[^\\]+')
_RE_UNIX_PATH     = re.compile(r'^/[^\s]+')
_RE_IPV4          = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')
_RE_DOMAIN        = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')
_RE_FLAG          = re.compile(r'^-')
_RE_STRIP_QUOTES  = re.compile(r'^(["\'])(.*)\1$')
_WHITESPACE       = re.compile(r'\s+')
# A Windows-style switch: "/" then one word with no further "/", optionally
# followed by ":" or "=" and a value (/c, /s, /create, /user:admin).
_RE_WIN_SWITCH    = re.compile(r'^/[A-Za-z0-9?][A-Za-z0-9?_\-]*(?:[:=].*)?$')
# An executable token that marks the command line as a Windows one: a drive
# letter, a backslash, or a Windows executable or script extension.
_RE_WIN_EXECUTABLE = re.compile(
    r'(?:^[A-Za-z]:|\\|\.(?:exe|com|bat|cmd|ps1|msc|cpl|scr|vbs|hta)$)', re.IGNORECASE
)

# Extensions that make a bare "name.ext" token a file name rather than a domain.
# Extensions that are also common top-level domains (com, pl, md, rs, ...)
# are left out, so such tokens stay Domain-Name.
_FILE_EXTENSIONS = frozenset({
    "exe", "dll", "sys", "drv", "ocx", "cpl", "scr", "msc", "bat", "cmd",
    "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
    "msi", "msp", "lnk", "inf", "reg", "ini", "cfg", "conf", "log", "txt",
    "csv", "tsv", "json", "xml", "yml", "yaml", "dat", "db", "sqlite", "bin",
    "tmp", "bak", "dmp", "iso", "img", "vhd", "vhdx", "zip", "rar", "7z",
    "gz", "tgz", "tar", "bz2", "xz", "cab", "jar", "war", "apk", "elf", "so",
    "py", "rb", "sh", "php", "asp", "aspx", "jsp", "doc", "docx", "docm",
    "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf", "odt", "html", "htm",
    "eml", "msg", "png", "jpg", "jpeg", "gif", "bmp", "ico", "pfx", "p12",
    "pem", "crt", "cer", "kdbx", "evtx", "etl", "pf",
})

_ROLE_BADGE: Dict[str, str] = {
    "Command/Executable":   "⚙️",
    "Subcommand":           "▶️",
    "Flag/InteractionMode": "🔘",
    "Flag/IncludeSet":      "📎",
    "Variable":             "📄",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_str(x: Any) -> str:
    return "" if x is None else str(x)


def _is_bare_file_name(token: str) -> bool:
    """
    Input:  one command-line token.
    Process: check for a "name.ext" token with no path separator whose last
             extension is a known file extension.
    Output: True for tokens such as payload.dll or notes.txt.
    """
    t = token.strip()
    if "/" in t or "\\" in t or "." not in t:
        return False
    stem, _, ext = t.rpartition(".")
    return bool(stem) and ext.lower() in _FILE_EXTENSIONS


def _is_windows_command(executable: str) -> bool:
    """
    Input:  the first token of a command line.
    Process: look for a drive letter, a backslash or a Windows executable or
             script extension.
    Output: True when the command line is a Windows one.
    """
    return bool(_RE_WIN_EXECUTABLE.search(executable or ""))


def _is_windows_switch(token: str, windows_command: bool) -> bool:
    """
    Input:  one command-line token; whether the command line is a Windows one.
    Process: a token shaped like "/word" (one segment, optional ":" or "="
             value) is a switch when the command is a Windows one, or when it
             carries a ":"/"=" value, or when the word is one or two characters.
             Anything else (for example /etc/passwd, or /tmp after a Unix
             executable) stays a path.
    Output: True when the token is a Windows switch.
    """
    if not _RE_WIN_SWITCH.match(token):
        return False
    if windows_command:
        return True
    word = re.split(r"[:=]", token[1:], maxsplit=1)[0]
    return ":" in token or "=" in token or len(word) <= 2


def _classify_variable(token: str) -> str:
    """
    Input:  one argument token.
    Process: type it by shape: IPv4, bare file name, domain, Windows file or
             directory path, UNC path, Unix path.
    Output: the observable type name ("Text" when no shape matches).
    """
    t = token.strip()
    if _RE_IPV4.match(t):
        return "IPv4-Addr"
    if _is_bare_file_name(t):
        return "StixFile"
    if _RE_DOMAIN.match(t) and "." in t and not t.startswith("-"):
        return "Domain-Name"
    if _RE_WIN_FILEPATH.match(t):
        return "StixFile"
    if _RE_WIN_DIRPATH.match(t) or _RE_UNC_PATH.match(t):
        return "Directory"
    if _RE_UNIX_PATH.match(t):
        return "Directory" if t.endswith("/") else "StixFile"
    return "Text"


class ComponentType:
    __slots__ = ("token", "entity_type", "component_role", "index")

    def __init__(self, token: str, entity_type: str, component_role: str, index: int) -> None:
        self.token = token
        self.entity_type = entity_type
        self.component_role = component_role
        self.index = index


class ProcedureDeconstructionConnector:
    def __init__(self) -> None:
        """
        Input:  environment variables.
        Process: register with the platform (the helper reads CONNECTOR_AUTO,
                 default false, straight from the environment), resolve the
                 optional CONNECTOR_TLP override marking and the connector's
                 author identity.
        Output: a ready connector. Raises ValueError when CONNECTOR_TLP is set
                to a marking that is not found on the platform.
        """
        self.helper = OpenCTIConnectorHelper(
            {
                "opencti_url": os.environ.get("OPENCTI_URL"),
                "opencti_token": os.environ.get("OPENCTI_TOKEN"),
                "connector_id": os.environ.get("CONNECTOR_ID"),
                "connector_type": os.environ.get("CONNECTOR_TYPE", "INTERNAL_ENRICHMENT"),
                "connector_name": os.environ.get("CONNECTOR_NAME", APP_NAME),
                "connector_scope": os.environ.get("CONNECTOR_SCOPE", "Report"),
                "connector_confidence_level": int(os.environ.get("CONNECTOR_CONFIDENCE_LEVEL", "0")),
                "connector_log_level": os.environ.get("CONNECTOR_LOG_LEVEL", "info"),
            }
        )
        self.api = self.helper.api
        self.max_first = int(os.environ.get("MAX_FIRST", "500"))
        # Optional override. Empty: every run copies the source Report's own
        # markings, so derived objects never carry a lower handling level.
        self.tlp = (os.environ.get("CONNECTOR_TLP") or "").strip()
        self.override_marking_id: Optional[str] = (
            self._resolve_marking(self.tlp) if self.tlp else None
        )
        # Markings applied to the objects of the current run.
        self.marking_ids: List[str] = []
        self.author_id = self._resolve_author(
            os.environ.get("CONNECTOR_NAME") or APP_NAME
        )
        self.helper.connector_logger.info(f"Starting {APP_NAME} v{APP_VERSION}")

    def _resolve_marking(self, definition: str) -> str:
        """
        Input:  a marking definition such as "TLP:CLEAR".
        Process: read it from the platform.
        Output: its internal id. Raises ValueError when it does not exist.
        """
        marking = self.api.marking_definition.read(
            filters={
                "mode": "and",
                "filters": [{"key": "definition", "values": [definition]}],
                "filterGroups": [],
            }
        )
        if not marking:
            raise ValueError(f"Marking '{definition}' not found; check CONNECTOR_TLP")
        return marking["id"]

    def _resolve_author(self, name: str) -> str:
        """
        Input:  the connector's name.
        Process: find or create the Organization identity of that name (the
                 create call upserts on the name).
        Output: its internal id, set as author on every object created.
        """
        identity = self.api.identity.create(
            type="Organization",
            name=name,
            description=(
                "Author of the command-line breakdowns written by the "
                f"{APP_NAME} connector."
            ),
        )
        return identity["id"]

    def _graphql(self, query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self.api.query(query, variables or {})

    def _run_markings(self, report_markings: List[str]) -> List[str]:
        """
        Input:  the marking ids of the source Report.
        Process: use the CONNECTOR_TLP override when set, otherwise the
                 Report's own markings.
        Output: the marking ids for this run's objects (empty when the Report
                is unmarked and no override is set).
        """
        if self.override_marking_id:
            return [self.override_marking_id]
        return list(report_markings)

    def _list_processes_in_report(
        self, report_id: str
    ) -> Tuple[str, List[Dict[str, Any]], List[str]]:
        """
        Input:  the Report id.
        Process: read the Report's name, markings and up to MAX_FIRST objects,
                 and keep the Process observables.
        Output: (report name, Process nodes, Report marking ids).
        """
        q = """
        query ProcDecon_ReportObjects($id: String!, $first: Int!) {
          report(id: $id) {
            id
            name
            objectMarking { id }
            objects(first: $first) {
              edges {
                node {
                  ... on BasicObject { id entity_type }
                  ... on Process {
                    id
                    entity_type
                    pid
                    command_line
                    observable_value
                  }
                }
              }
            }
          }
        }
        """
        res = self._graphql(q, {"id": report_id, "first": self.max_first})
        r = ((res or {}).get("data") or {}).get("report") or {}
        report_name = _safe_str(r.get("name")) or "(untitled report)"
        edges = ((r.get("objects") or {}).get("edges")) or []
        procs: List[Dict[str, Any]] = []
        for e in edges:
            n = (e or {}).get("node") or {}
            etype = _safe_str(n.get("entity_type")).lower()
            if etype == "process" or ("command_line" in n and n.get("id")):
                procs.append(n)
        markings = [
            _safe_str(m.get("id"))
            for m in (r.get("objectMarking") or [])
            if isinstance(m, dict) and m.get("id")
        ]
        return report_name, procs, markings

    def _tokenize(self, command_line: str) -> List[str]:
        s = (command_line or "").strip()
        if not s:
            return []
        try:
            tokens = shlex.split(s, posix=False)
        except Exception:
            tokens = _WHITESPACE.split(s)
        out: List[str] = []
        for t in tokens:
            t = t.strip()
            if not t:
                continue
            m = _RE_STRIP_QUOTES.match(t)
            if m:
                t = m.group(2)
            out.append(t)
        return out

    def _classify_tokens(self, tokens: List[str]) -> List[ComponentType]:
        """
        Input:  the tokens of one command line.
        Process: the first token is the executable; "-" tokens, and "/" switches
                 (see _is_windows_switch), are flags; path, IP, domain and bare
                 file name shapes are arguments; the rest are subcommands.
        Output: one ComponentType per token.
        """
        components: List[ComponentType] = []
        windows_command = bool(tokens) and _is_windows_command(tokens[0])
        for i, token in enumerate(tokens):
            if i == 0:
                role = "Command/Executable"
                etype = "Software"
            elif _RE_FLAG.match(token) or _is_windows_switch(token, windows_command):
                role = "Flag/IncludeSet" if (":" in token or "=" in token) else "Flag/InteractionMode"
                etype = "Text"
            elif (
                _RE_WIN_FILEPATH.match(token)
                or _RE_WIN_DIRPATH.match(token)
                or _RE_UNC_PATH.match(token)
                or _RE_UNIX_PATH.match(token)
                or _RE_IPV4.match(token)
                or _RE_DOMAIN.match(token)
                or _is_bare_file_name(token)
            ):
                role = "Variable"
                etype = _classify_variable(token)
            else:
                role = "Subcommand"
                etype = "Text"
            components.append(ComponentType(token=token, entity_type=etype, component_role=role, index=i))
        return components

    _SCO_TYPE_MAP: Dict[str, Tuple[str, str]] = {
        "Software":    ("software",    "name"),
        "Text":        ("text",        "value"),
        "Directory":   ("directory",   "path"),
        "StixFile":    ("file",        "name"),
        "IPv4-Addr":   ("ipv4-addr",   "value"),
        "Domain-Name": ("domain-name", "value"),
    }

    def _create_observable(self, comp: ComponentType, report_id: str, process_id: str) -> Optional[str]:
        """
        Input:  one component; the Report id; the Process id.
        Process: create the observable with the connector's author and the run's markings,
                 add it to the Report, link it related-to the Process and add
                 the link to the Report.
        Output: the observable id, or None on failure.
        """
        mapping = self._SCO_TYPE_MAP.get(comp.entity_type)
        if not mapping:
            self.helper.connector_logger.error(
                "Unknown entity_type in SCO_TYPE_MAP",
                {"entity_type": comp.entity_type, "token": comp.token},
            )
            return None
        stix_type, value_field = mapping
        try:
            obj = self.api.stix_cyber_observable.create(
                observableData={"type": stix_type, value_field: comp.token},
                createdBy=self.author_id,
                objectMarking=list(self.marking_ids),
            )
            oid = (obj or {}).get("id")
            if not oid:
                raise RuntimeError(f"stix_cyber_observable.create returned no id for type={stix_type!r}")
            self._add_to_report(report_id, oid)
            rid = self._create_related_to(oid, process_id)
            if rid:
                self._add_to_report(report_id, rid)
            return oid
        except Exception as e:
            self.helper.connector_logger.error(
                "Failed to create observable component",
                {"entity_type": comp.entity_type, "stix_type": stix_type, "token": comp.token, "error": str(e)},
            )
            return None

    def _create_component(self, comp: ComponentType, report_id: str, process_id: str) -> Optional[str]:
        return self._create_observable(comp, report_id, process_id)

    def _add_to_report(self, report_id: str, object_id: str) -> None:
        try:
            self.api.report.add_stix_object_or_stix_relationship(
                id=report_id,
                stixObjectOrStixRelationshipId=object_id,
            )
        except Exception as e:
            self.helper.connector_logger.warning(
                "Could not add object to report (may already be a member)",
                {"report_id": report_id, "object_id": object_id, "error": str(e)},
            )

    def _create_related_to(self, from_id: str, to_id: str) -> Optional[str]:
        """
        Input:  source and target ids.
        Process: create a related-to relationship with the connector's author
                 and the run's markings.
        Output: the relationship id, or None on failure.
        """
        try:
            rel = self.api.stix_core_relationship.create(
                fromId=from_id,
                toId=to_id,
                relationship_type="related-to",
                createdBy=self.author_id,
                objectMarking=list(self.marking_ids),
            )
            rid = (rel or {}).get("id")
            if not rid:
                raise RuntimeError("stix_core_relationship.create returned no id")
            return rid
        except Exception as e:
            self.helper.connector_logger.error(
                "Failed to create related-to relationship",
                {"from_id": from_id, "to_id": to_id, "error": str(e)},
            )
            return None

    def _find_run_note(self, report_id: str) -> Optional[str]:
        """
        Input:  the Report id.
        Process: list the Notes attached to the Report and pick the newest one
                 whose note type is this connector's.
        Output: that Note's id, or None when the Report has none.
        """
        q = """
        query ProcDecon_ReportNotes($id: String!) {
          report(id: $id) {
            notes(first: 100) {
              edges { node { id note_types created_at } }
            }
          }
        }
        """
        res = self._graphql(q, {"id": report_id})
        r = ((res or {}).get("data") or {}).get("report") or {}
        edges = ((r.get("notes") or {}).get("edges")) or []
        mine = [
            (e or {}).get("node") or {}
            for e in edges
            if APP_NAME in (((e or {}).get("node") or {}).get("note_types") or [])
        ]
        mine = [n for n in mine if n.get("id")]
        if not mine:
            return None
        mine.sort(key=lambda n: _safe_str(n.get("created_at")), reverse=True)
        return mine[0]["id"]

    def _write_note(self, title: str, content: str, report_id: str) -> str:
        """
        Input:  the Note title and content; the Report id.
        Process: update this connector's existing Note on the Report in place
                 (title, content, author; the run's markings are added); create one when there
                 is none, or when the existing Notes cannot be listed.
        Output: the Note id.
        """
        try:
            note_id = self._find_run_note(report_id)
        except Exception as e:
            self.helper.connector_logger.warning(
                "Could not list the report's notes; creating a new run note",
                {"report_id": report_id, "error": str(e)},
            )
            note_id = None
        if not note_id:
            return self._create_note(title, content, [report_id])
        self.api.stix_domain_object.update_field(
            id=note_id,
            input=[
                {"key": "attribute_abstract", "value": [title]},
                {"key": "content", "value": [content]},
                {"key": "createdBy", "value": [self.author_id]},
            ],
        )
        for marking_id in self.marking_ids:
            self.api.stix_domain_object.add_marking_definition(
                id=note_id, marking_definition_id=marking_id
            )
        self.helper.connector_logger.info("Updated existing run note", {"note_id": note_id})
        return note_id

    def _create_note(self, title: str, content: str, object_ids: List[str]) -> str:
        """
        Input:  the Note title and content; the ids it is attached to.
        Process: create the Note with the connector's author and the run's markings.
        Output: the Note id. Raises RuntimeError when no id is returned.
        """
        q = """
        mutation ProcDecon_NoteAdd($input: NoteAddInput!) {
          noteAdd(input: $input) { id }
        }
        """
        res = self._graphql(q, {"input": {
            "attribute_abstract": title,
            "content": content,
            "objects": object_ids,
            "note_types": [APP_NAME],
            "createdBy": self.author_id,
            "objectMarking": list(self.marking_ids),
        }})
        nid = ((res or {}).get("data") or {}).get("noteAdd", {}).get("id")
        if not nid:
            raise RuntimeError(f"noteAdd returned no id: {res}")
        return nid

    def _process_message(self, data: Dict[str, Any]) -> str:
        """
        Input:  the enrichment job payload.
        Process: take the markings for this run (the Report's own, or the
                 CONNECTOR_TLP override); break down every Process command line in the Report into
                 component observables, then write the run Note, updating this
                 connector's earlier Note on the Report rather than adding one.
        Output: "OK", or "SKIP" for a job that is not on a Report.
        """
        entity_id   = _safe_str(data.get("entity_id") or data.get("entity") or data.get("id"))
        entity_type = _safe_str(data.get("entity_type") or data.get("type"))

        if not entity_id or not entity_type:
            self.helper.connector_logger.error("Skip: message missing entity_id/entity_type", {"data_keys": list((data or {}).keys())})
            return "SKIP"

        if entity_type.lower() != "report":
            self.helper.connector_logger.info("Skip: unsupported entity_type", {"entity_type": entity_type, "entity_id": entity_id})
            return "SKIP"

        try:
            report_name, procs, report_markings = self._list_processes_in_report(entity_id)
        except Exception as e:
            self.helper.connector_logger.error("Enumeration failed", {"entity_id": entity_id, "error": str(e)})
            raise
        self.marking_ids = self._run_markings(report_markings)

        self.helper.connector_logger.info(f"Found {len(procs)} Process object(s) in report", {"report_id": entity_id, "report_name": report_name})

        if not procs:
            note_id = self._write_note(
                title=f"{APP_NAME}: {report_name}",
                content=(
                    f"## {APP_NAME} — Run Report\n\n"
                    f"| Field | Value |\n"
                    f"|---|---|\n"
                    f"| Version | {APP_VERSION} |\n"
                    f"| Generated | {utc_now_iso()} |\n"
                    f"| Report | {report_name} |\n\n"
                    f"> No Process objects found in this report. Nothing to deconstruct.\n"
                ),
                report_id=entity_id,
            )
            self.helper.connector_logger.info("No processes found; attached informational note", {"note_id": note_id})
            return "OK"

        note_lines: List[str] = [
            f"## {APP_NAME} — Run Report",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| Version | {APP_VERSION} |",
            f"| Generated | {utc_now_iso()} |",
            f"| Report | {report_name} |",
            f"| Processes found | {len(procs)} |",
            "",
        ]

        total_components = 0

        for proc_num, proc in enumerate(procs, 1):
            proc_id = _safe_str(proc.get("id"))
            pid     = _safe_str(proc.get("pid")) or "—"
            cmd     = _safe_str(proc.get("command_line") or proc.get("observable_value"))

            note_lines += [
                "---",
                "",
                f"### Process {proc_num}",
                "",
                "| Field | Value |",
                "|---|---|",
                f"| PID | `{pid}` |",
                f"| Object ID | `{proc_id}` |",
                f"| Command Line | `{cmd or '(empty)'}` |",
                "",
            ]

            if not cmd:
                note_lines.append("> ⚠️ Skipped: no command_line value present.")
                note_lines.append("")
                continue

            tokens     = self._tokenize(cmd)
            components = self._classify_tokens(tokens)

            note_lines += [
                f"#### Components ({len(components)})",
                "",
                "| # | Role | Type | Value | Status |",
                "|---|---|---|---|---|",
            ]

            for comp in components:
                oid    = self._create_component(comp, entity_id, proc_id)
                badge  = _ROLE_BADGE.get(comp.component_role, "🔹")
                status = f"✅ `{oid}`" if oid else "❌ FAILED"
                note_lines.append(
                    f"| {comp.index} | {badge} {comp.component_role} "
                    f"| `{comp.entity_type}` | `{comp.token}` | {status} |"
                )
                if oid:
                    total_components += 1
                    self.helper.connector_logger.info(
                        "Created component",
                        {
                            "index": comp.index,
                            "role": comp.component_role,
                            "entity_type": comp.entity_type,
                            "token": comp.token,
                            "component_id": oid,
                            "process_id": proc_id,
                            "report_id": entity_id,
                        },
                    )

            note_lines.append("")

        note_lines += [
            "---",
            "",
            f"**Total components created: {total_components}**",
        ]

        try:
            note_id = self._write_note(
                title=f"{APP_NAME}: {report_name}",
                content="\n".join(note_lines).rstrip() + "\n",
                report_id=entity_id,
            )
            self.helper.connector_logger.info("Attached run note", {"note_id": note_id, "total_components": total_components})
        except Exception as e:
            self.helper.connector_logger.error("Failed to create run note", {"error": str(e)})
            raise

        return "OK"

    def run(self) -> None:
        self.helper.listen(self._process_message)


if __name__ == "__main__":
    ProcedureDeconstructionConnector().run()
