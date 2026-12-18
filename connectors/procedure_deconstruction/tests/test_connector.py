"""Offline tests for the Procedure Deconstruction connector (no network, no OpenCTI)."""

import itertools
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import connector as mod  # noqa: E402


REPORT_MARKINGS = [{"id": "mark-amber"}, {"id": "mark-pap"}]


def make(env=None, notes=None, report_markings=None):
    """Input: env overrides; note nodes; Report markings. Process: build on a mocked helper. Output: connector."""
    helper = MagicMock()
    api = helper.api
    api.marking_definition.read.return_value = {"id": "mark-override"}
    api.identity.create.return_value = {"id": "author-1"}
    counter = itertools.count()
    api.stix_cyber_observable.create.side_effect = lambda **kw: {"id": f"obs-{next(counter)}"}
    api.stix_core_relationship.create.side_effect = lambda **kw: {"id": f"rel-{next(counter)}"}

    def query(q, variables):
        """Input: a GraphQL query. Output: a canned response."""
        if "ProcDecon_ReportObjects" in q:
            markings = REPORT_MARKINGS if report_markings is None else report_markings
            return {"data": {"report": {"name": "R", "objectMarking": markings, "objects": {"edges": [
                {"node": {"id": "p1", "entity_type": "Process", "pid": 1,
                          "command_line": "cmd.exe /c copy payload.dll C:\\x\\a.dll"}},
            ]}}}}
        if "ProcDecon_ReportNotes" in q:
            return {"data": {"report": {"notes": {"edges": [{"node": n} for n in (notes or [])]}}}}
        if "ProcDecon_NoteAdd" in q:
            return {"data": {"noteAdd": {"id": "note-new"}}}
        return {}

    api.query.side_effect = query
    env = dict(env or {})
    env.setdefault("CONNECTOR_TLP", "")
    with patch.dict(os.environ, env, clear=False), \
            patch.object(mod, "OpenCTIConnectorHelper", return_value=helper):
        c = mod.ProcedureDeconstructionConnector()
    return c


def roles(cmd):
    """Input: a command line. Output: (token, role, type) per component."""
    c = make()
    return [(x.token, x.component_role, x.entity_type)
            for x in c._classify_tokens(c._tokenize(cmd))]


def test_bare_file_name_not_domain():
    """payload.dll and notes.txt are files, not domains."""
    out = roles("rundll32.exe payload.dll notes.txt")
    assert out[1] == ("payload.dll", "Variable", "StixFile")
    assert out[2] == ("notes.txt", "Variable", "StixFile")


def test_real_domain_still_domain():
    """A real domain stays Domain-Name, including TLDs that are not file extensions."""
    out = roles("curl evil.example.com host.pl")
    assert out[1][2] == "Domain-Name"
    assert out[2][2] == "Domain-Name"


def test_windows_switches_are_flags():
    """cmd /c and schtasks /create /tn are flags, not File observables."""
    out = roles("cmd.exe /c whoami")
    assert out[1] == ("/c", "Flag/InteractionMode", "Text")
    out = roles("C:\\Windows\\System32\\schtasks.exe /create /tn x /sc daily")
    assert [o[1] for o in out[1:]] == [
        "Flag/InteractionMode", "Flag/InteractionMode", "Subcommand",
        "Flag/InteractionMode", "Subcommand"]
    out = roles("net.exe use /user:admin")
    assert out[2] == ("/user:admin", "Flag/IncludeSet", "Text")


def test_unix_paths_still_paths():
    """Unix paths stay File/Directory, including one-segment ones after a Unix executable."""
    out = roles("cat /etc/passwd /tmp/ /tmp")
    assert out[1] == ("/etc/passwd", "Variable", "StixFile")
    assert out[2] == ("/tmp/", "Variable", "Directory")
    assert out[3] == ("/tmp", "Variable", "StixFile")


def run_and_collect(c):
    """Input: a connector. Process: run on Report r1. Output: markings per created object kind."""
    c._process_message({"entity_id": "r1", "entity_type": "Report"})
    obs = [k.kwargs for k in c.api.stix_cyber_observable.create.call_args_list]
    rels = [k.kwargs for k in c.api.stix_core_relationship.create.call_args_list]
    add = [a.args[1]["input"] for a in c.api.query.call_args_list if "ProcDecon_NoteAdd" in a.args[0]]
    assert obs and rels and len(add) == 1
    return obs, rels, add[0]


def test_default_copies_report_markings():
    """With no override, every created object carries the Report's own markings and the author."""
    c = make()
    c.api.marking_definition.read.assert_not_called()
    obs, rels, note_input = run_and_collect(c)
    for kw in obs + rels + [note_input]:
        assert kw["createdBy"] == "author-1"
        assert kw["objectMarking"] == ["mark-amber", "mark-pap"]


def test_unmarked_report_applies_no_marking():
    """An unmarked Report with no override gives unmarked objects, never a default TLP."""
    c = make(report_markings=[])
    obs, rels, note_input = run_and_collect(c)
    for kw in obs + rels + [note_input]:
        assert kw["objectMarking"] == []


def test_override_replaces_report_markings():
    """CONNECTOR_TLP, when set, is applied instead of the Report's markings."""
    c = make({"CONNECTOR_TLP": "TLP:GREEN"})
    flt = c.api.marking_definition.read.call_args.kwargs["filters"]
    assert flt["filters"][0]["values"] == ["TLP:GREEN"]
    obs, rels, note_input = run_and_collect(c)
    for kw in obs + rels + [note_input]:
        assert kw["objectMarking"] == ["mark-override"]


def test_missing_marking_refuses_start():
    """An unknown CONNECTOR_TLP override stops the connector at start."""
    helper = MagicMock()
    helper.api.marking_definition.read.return_value = None
    with patch.dict(os.environ, {"CONNECTOR_TLP": "TLP:NOPE"}), \
            patch.object(mod, "OpenCTIConnectorHelper", return_value=helper):
        with pytest.raises(ValueError):
            mod.ProcedureDeconstructionConnector()


def test_rerun_updates_existing_note():
    """A second run updates the connector's newest Note instead of adding one."""
    notes = [
        {"id": "note-old", "note_types": [mod.APP_NAME], "created_at": "2026-01-01T00:00:00Z"},
        {"id": "note-newest", "note_types": [mod.APP_NAME], "created_at": "2026-02-01T00:00:00Z"},
        {"id": "analyst-note", "note_types": ["analysis"], "created_at": "2026-03-01T00:00:00Z"},
    ]
    c = make(notes=notes)
    c._process_message({"entity_id": "r1", "entity_type": "Report"})
    assert not [a for a in c.api.query.call_args_list if "ProcDecon_NoteAdd" in a.args[0]]
    upd = c.api.stix_domain_object.update_field.call_args.kwargs
    assert upd["id"] == "note-newest"
    keys = {i["key"] for i in upd["input"]}
    assert keys == {"attribute_abstract", "content", "createdBy"}
    added = [k.kwargs for k in c.api.stix_domain_object.add_marking_definition.call_args_list]
    assert added == [{"id": "note-newest", "marking_definition_id": "mark-amber"},
                     {"id": "note-newest", "marking_definition_id": "mark-pap"}]


def test_note_listing_failure_falls_back_to_create():
    """If the Report's notes cannot be listed, a Note is still written."""
    c = make()
    original = c.api.query.side_effect

    def query(q, variables):
        """Input: a query. Output: canned data; raises for the notes query."""
        if "ProcDecon_ReportNotes" in q:
            raise RuntimeError("boom")
        return original(q, variables)

    c.api.query.side_effect = query
    assert c._write_note("t", "c", "r1") == "note-new"


def test_connector_auto_read_by_helper_from_env():
    """pycti reads CONNECTOR_AUTO from the environment even with this connector's flat config."""
    from pycti import get_config_variable

    flat = {"connector_id": "x"}
    with patch.dict(os.environ, {"CONNECTOR_AUTO": "true"}):
        assert get_config_variable("CONNECTOR_AUTO", ["connector", "auto"], flat, default=False) is True
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("CONNECTOR_AUTO", None)
        assert get_config_variable("CONNECTOR_AUTO", ["connector", "auto"], flat, default=False) is False
