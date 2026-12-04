"""Tests for provision_service_account.py with a fake GraphQL client."""

import json

import pytest

import provision_service_account as prov

ENV = {"OPENCTI_URL": "http://opencti:8080", "OPENCTI_ADMIN_TOKEN": "test-admin-token"}


class FakeGQL:
    """
    Input:  groups and users lists.
    Process: answers the three queries the script sends; records mutations.
    Output: GraphQL-shaped data dicts.
    """

    def __init__(self, groups, users):
        self.groups, self.users, self.sent = groups, users, []

    def factory(self, url, token):
        self.url, self.token = url, token
        return self

    def __call__(self, query, variables=None):
        v = variables or {}
        if "userAdd" in query:
            self.sent.append(v["i"])
            u = {"id": "user-new", "name": v["i"]["name"], "user_service_account": True,
                 "account_status": "Active",
                 "groups": {"edges": [{"node": g} for g in self.groups if g["id"] in v["i"]["groups"]]}}
            self.users.append(u)
            return {"userAdd": u}
        if "groups(" in query:
            s = (v.get("s") or "").lower()
            return {"groups": {"edges": [{"node": g} for g in self.groups if s in g["name"].lower()]}}
        if "users(" in query:
            s = (v.get("s") or "").lower()
            return {"users": {"edges": [{"node": u} for u in self.users if s in u["name"].lower()]}}
        raise AssertionError(query)


GROUPS = [{"id": "g1", "name": "Connectors", "default_assignation": False},
          {"id": "g0", "name": "Default", "default_assignation": True}]


def user(name, groups, sa=True):
    return {"id": "u-" + name, "name": name, "user_service_account": sa, "account_status": "Active",
            "groups": {"edges": [{"node": g} for g in groups]}}


def call(args, fake, tmp_path, env=ENV):
    return prov.run(args + ["--log-file", str(tmp_path / "p.log")], env=env, gql_factory=fake.factory)


def test_refuses_bad_name(tmp_path):
    fake = FakeGQL(GROUPS, [])
    assert call(["--name", "[C]Demo"], fake, tmp_path) == 1
    assert call(["--name", "Demo"], fake, tmp_path) == 1


def test_refuses_missing_env(tmp_path):
    fake = FakeGQL(GROUPS, [])
    assert call(["--name", "[C] Demo"], fake, tmp_path, env={"OPENCTI_URL": "x"}) == 1


def test_refuses_apply_without_checkpoint(tmp_path):
    fake = FakeGQL(GROUPS, [])
    assert call(["--name", "[C] Demo", "--apply"], fake, tmp_path) == 1
    assert fake.sent == []


def test_dry_run_prints_input_and_sends_nothing(tmp_path, capsys):
    fake = FakeGQL(GROUPS, [])
    assert call(["--name", "[C] Demo"], fake, tmp_path) == 0
    out = capsys.readouterr().out
    assert fake.sent == []
    payload = json.loads(out[out.index("{"):])["input"]
    assert payload == {"name": "[C] Demo", "user_service_account": True,
                       "prevent_default_groups": True, "groups": ["g1"]}


def test_apply_creates_without_email_password_or_status(tmp_path):
    fake = FakeGQL(GROUPS, [])
    assert call(["--name", "[C] Demo", "--apply", "--checkpoint-taken"], fake, tmp_path) == 0
    assert len(fake.sent) == 1
    sent = fake.sent[0]
    for forbidden in ("user_email", "password", "account_status"):
        assert forbidden not in sent


def test_existing_user_is_reported_not_changed(tmp_path, capsys):
    fake = FakeGQL(GROUPS, [user("[C] Demo", [GROUPS[0]])])
    assert call(["--name", "[C] Demo", "--apply", "--checkpoint-taken"], fake, tmp_path) == 0
    assert fake.sent == []
    assert "already present" in capsys.readouterr().out


def test_existing_user_anomalies_flagged(tmp_path, capsys):
    fake = FakeGQL(GROUPS, [user("[C] Demo", [GROUPS[1]], sa=False)])
    assert call(["--name", "[C] Demo"], fake, tmp_path) == 2
    out = capsys.readouterr().out
    assert "not flagged as a service account" in out
    assert "default-assignation group attached: Default" in out
    assert "not in group 'Connectors'" in out


def test_near_match_spelling_not_duplicated(tmp_path, capsys):
    fake = FakeGQL(GROUPS, [user("[C]Demo", [GROUPS[0]])])
    assert call(["--name", "[C] Demo", "--apply", "--checkpoint-taken"], fake, tmp_path) == 0
    assert fake.sent == []
    assert "near match" in capsys.readouterr().out


def test_missing_or_ambiguous_group_refused(tmp_path):
    assert call(["--name", "[C] Demo", "--group-name", "Nope"], FakeGQL(GROUPS, []), tmp_path) == 1
    dup = GROUPS + [{"id": "g2", "name": "Connectors", "default_assignation": False}]
    assert call(["--name", "[C] Demo"], FakeGQL(dup, []), tmp_path) == 1


def test_token_never_logged(tmp_path):
    fake = FakeGQL(GROUPS, [])
    call(["--name", "[C] Demo", "--apply", "--checkpoint-taken"], fake, tmp_path)
    assert ENV["OPENCTI_ADMIN_TOKEN"] not in (tmp_path / "p.log").read_text()
