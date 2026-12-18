"""Offline unit tests for the Synthient Enrichment connector.

The OpenCTI helper and every HTTP call are mocked; no network is used.
Run: PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider test_connector.py
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import connector  # noqa: E402

ENV = {
    "OPENCTI_URL": "http://opencti.test",
    "OPENCTI_TOKEN": "test-token",
    "CONNECTOR_ID": "00000000-0000-0000-0000-000000000000",
    "SYNTHIENT_API_KEY": "test-key",
}


def make_connector(extra_env=None):
    """
    Input:  extra_env -- optional dict of environment overrides.
    Process: builds a SynthientEnrichConnector with a mocked OpenCTI helper
             and resolved author/marking ids.
    Output: the connector instance.
    """
    env = dict(ENV)
    env.update(extra_env or {})
    with mock.patch.dict(os.environ, env, clear=False), \
            mock.patch.object(connector, "OpenCTIConnectorHelper"):
        c = connector.SynthientEnrichConnector()
    c.helper = mock.MagicMock()
    c.author_id = "author-internal"
    c.author_stix_id = "identity--11111111-1111-4111-8111-111111111111"
    c.tlp_id = "tlp-internal"
    c.tlp_stix_id = "marking-definition--22222222-2222-4222-8222-222222222222"
    return c


def score_writes(c):
    """
    Input:  c -- connector with a mocked helper.
    Process: collects the x_opencti_score values written through update_field.
    Output: list of written score strings.
    """
    out = []
    for call in c.helper.api.stix_cyber_observable.update_field.call_args_list:
        inp = call.kwargs["input"]
        if inp["key"] == "x_opencti_score":
            out.append(inp["value"])
    return out


class ScoreTests(unittest.TestCase):
    def test_default_mode_is_raise(self):
        self.assertEqual(make_connector().score_mode, "raise")

    def test_raise_does_not_lower(self):
        c = make_connector()
        c.helper.api.stix_cyber_observable.read.return_value = {"x_opencti_score": 80}
        self.assertFalse(c._update_score("obs-1", "192.0.2.1", 30))
        self.assertEqual(score_writes(c), [])

    def test_raise_keeps_equal(self):
        c = make_connector()
        c.helper.api.stix_cyber_observable.read.return_value = {"x_opencti_score": 30}
        self.assertFalse(c._update_score("obs-1", "192.0.2.1", 30))

    def test_raise_raises_higher(self):
        c = make_connector()
        c.helper.api.stix_cyber_observable.read.return_value = {"x_opencti_score": 20}
        self.assertTrue(c._update_score("obs-1", "192.0.2.1", 75))
        self.assertEqual(score_writes(c), ["75"])

    def test_raise_writes_when_no_score(self):
        c = make_connector()
        c.helper.api.stix_cyber_observable.read.return_value = {"x_opencti_score": None}
        self.assertTrue(c._update_score("obs-1", "192.0.2.1", 10))

    def test_overwrite_mode_lowers(self):
        c = make_connector({"SYNTHIENT_SCORE_MODE": "overwrite"})
        c.helper.api.stix_cyber_observable.read.return_value = {"x_opencti_score": 90}
        self.assertTrue(c._update_score("obs-1", "192.0.2.1", 10))
        self.assertEqual(score_writes(c), ["10"])
        c.helper.api.stix_cyber_observable.read.assert_not_called()

    def test_unknown_mode_falls_back_to_raise(self):
        self.assertEqual(make_connector({"SYNTHIENT_SCORE_MODE": "x"}).score_mode, "raise")

    def test_non_numeric_risk_not_written(self):
        c = make_connector()
        self.assertFalse(c._update_score("obs-1", "192.0.2.1", "N/A"))
        self.assertEqual(score_writes(c), [])


class NoteTests(unittest.TestCase):
    def test_existing_note_updated(self):
        c = make_connector()
        c.helper.api.note.read.return_value = {"id": "note-1"}
        self.assertEqual(c._upsert_note("192.0.2.1", "body"), "note-1")
        c.helper.api.note.create.assert_not_called()
        c.helper.api.stix_domain_object.update_field.assert_called_once_with(
            id="note-1", input={"key": "content", "value": "body"}
        )

    def test_missing_note_created(self):
        c = make_connector()
        c.helper.api.note.read.return_value = None
        c.helper.api.note.create.return_value = {"id": "note-2"}
        self.assertEqual(c._upsert_note("192.0.2.1", "body"), "note-2")
        self.assertEqual(
            c.helper.api.note.create.call_args.kwargs["attribute_abstract"],
            "Synthient Enrichment -- 192.0.2.1",
        )

    def test_enrich_twice_one_note(self):
        c = make_connector()
        notes = {}

        def read(**kwargs):
            abstract = kwargs["filters"]["filters"][0]["values"][0]
            return notes.get(abstract)

        def create(**kwargs):
            notes[kwargs["attribute_abstract"]] = {"id": "note-%d" % (len(notes) + 1)}
            return notes[kwargs["attribute_abstract"]]

        c.helper.api.note.read.side_effect = read
        c.helper.api.note.create.side_effect = create
        c.helper.api.stix_cyber_observable.read.return_value = {"x_opencti_score": 0}
        data = {"ip_data": {"ip_risk": 40}, "network": {}, "location": {}}
        for _ in range(2):
            refs = []
            c._enrich_observable("obs-1", "192.0.2.1",
                                 "ipv4-addr--33333333-3333-4333-8333-333333333333",
                                 data, refs)
            self.assertIn("note-1", refs)
        self.assertEqual(c.helper.api.note.create.call_count, 1)


if __name__ == "__main__":
    unittest.main()
