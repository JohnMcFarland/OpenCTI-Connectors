"""Offline unit tests for the Synthient Feed connector.

The OpenCTI helper and every HTTP call are mocked; no network is used.
Run: PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider test_connector.py
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

ENV = {
    "OPENCTI_URL": "http://opencti.test",
    "OPENCTI_TOKEN": "test-token",
    "CONNECTOR_ID": "00000000-0000-0000-0000-000000000000",
    "SYNTHIENT_API_KEY": "test-key",
}

import connector  # noqa: E402


def make_connector(extra_env=None):
    """
    Input:  extra_env -- optional dict of environment overrides.
    Process: builds a SynthientFeedConnector with a mocked OpenCTI helper and
             resolved author/marking ids.
    Output: the connector instance.
    """
    env = dict(ENV)
    env.update(extra_env or {})
    with mock.patch.dict(os.environ, env, clear=False), \
            mock.patch.object(connector, "OpenCTIConnectorHelper"):
        c = connector.SynthientFeedConnector()
    c.helper = mock.MagicMock()
    c.helper.connect_id = ENV["CONNECTOR_ID"]
    c.author_id = "author-internal"
    c.author_stix_id = "identity--11111111-1111-4111-8111-111111111111"
    c.tlp_id = "tlp-internal"
    c.tlp_stix_id = "marking-definition--22222222-2222-4222-8222-222222222222"
    return c


class ReportTypeTests(unittest.TestCase):
    def test_default_is_feed_type(self):
        c = make_connector()
        self.assertEqual(c.report_type, "observable-feed")

    def test_configurable(self):
        c = make_connector({"SYNTHIENT_REPORT_TYPE": "external-report"})
        self.assertEqual(c.report_type, "external-report")

    def test_create_report_uses_report_type(self):
        c = make_connector()
        c.helper.api.report.read.return_value = None
        c.helper.api.report.create.return_value = {
            "id": "rep-1",
            "standard_id": "report--33333333-3333-4333-8333-333333333333",
        }
        stats = {"ip_count": 0, "filtered_count": 0, "provider_count": 0,
                 "cap_reached": False}
        with mock.patch.dict(os.environ, {"CRUCIBLE_COLLECTOR_URL": ""}):
            rid = c._create_report("2026-12-18", "2026-12-18T01:00:00Z", [], stats)
        self.assertEqual(rid, "rep-1")
        kwargs = c.helper.api.report.create.call_args.kwargs
        self.assertEqual(kwargs["report_types"], ["observable-feed"])


class NoteTests(unittest.TestCase):
    def test_existing_note_is_updated_not_duplicated(self):
        c = make_connector()
        c.helper.api.note.read.return_value = {"id": "note-1"}
        nid = c._upsert_cidr_note("ACME", "text")
        self.assertEqual(nid, "note-1")
        c.helper.api.note.create.assert_not_called()
        c.helper.api.stix_domain_object.update_field.assert_called_once_with(
            id="note-1", input={"key": "content", "value": "text"}
        )

    def test_missing_note_is_created(self):
        c = make_connector()
        c.helper.api.note.read.return_value = None
        c.helper.api.note.create.return_value = {"id": "note-2"}
        self.assertEqual(c._upsert_cidr_note("ACME", "text"), "note-2")
        kwargs = c.helper.api.note.create.call_args.kwargs
        self.assertEqual(kwargs["attribute_abstract"], "Synthient Blacklist CIDRs -- ACME")
        filters = c.helper.api.note.read.call_args.kwargs["filters"]["filters"]
        self.assertIn({"key": "createdBy", "values": ["author-internal"]}, filters)

    def test_blacklist_adds_note_to_infra_and_report(self):
        c = make_connector()
        infra = c._make_infrastructure("ACME", "RESIDENTIAL_PROXY")
        resp = mock.MagicMock()
        resp.text = "cidr,provider,category,last_observed\n198.51.100.0/24,acme,RESIDENTIAL_PROXY,x\n"
        c.helper.api.stix_domain_object.read.return_value = {"id": "infra-1"}
        c.helper.api.note.read.return_value = {"id": "note-1"}
        with mock.patch.object(connector.requests, "get", return_value=resp):
            c._run_blacklist({"ACME": infra}, "2026-12-18", "rep-1")
        c.helper.api.note.add_stix_object_or_stix_relationship.assert_called_once_with(
            id="note-1", stixObjectOrStixRelationshipId="infra-1"
        )
        c.helper.api.report.add_stix_object_or_stix_relationship.assert_called_once_with(
            id="rep-1", stixObjectOrStixRelationshipId="note-1"
        )
        c.helper.api.note.create.assert_not_called()


class WorkTests(unittest.TestCase):
    def test_success_closes_work(self):
        c = make_connector()
        c.helper.api.work.initiate_work.return_value = "work-1"
        seen = {}
        with mock.patch.object(c, "_process", side_effect=lambda: seen.update(w=c.work_id)):
            c._run_with_work()
        self.assertEqual(seen["w"], "work-1")
        c.helper.api.work.to_processed.assert_called_once_with(
            "work-1", "Synthient Feed run complete"
        )
        self.assertIsNone(c.work_id)

    def test_failure_closes_work_in_error(self):
        c = make_connector()
        c.helper.api.work.initiate_work.return_value = "work-1"
        with mock.patch.object(c, "_process", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                c._run_with_work()
        args, kwargs = c.helper.api.work.to_processed.call_args
        self.assertEqual(args[0], "work-1")
        self.assertTrue(kwargs["in_error"])

    def test_bundles_carry_work_id(self):
        c = make_connector()
        c.work_id = "work-9"
        infra = c._make_infrastructure("ACME", "VPN")
        c._send_chunks([infra])
        self.assertEqual(
            c.helper.send_stix2_bundle.call_args.kwargs["work_id"], "work-9"
        )


class StateTests(unittest.TestCase):
    def test_no_state_file_write(self):
        c = make_connector()
        self.assertFalse(hasattr(c, "_save_state"))
        self.assertFalse(hasattr(c, "state_file"))


if __name__ == "__main__":
    unittest.main()
