#!/usr/bin/env python3
"""
provision_service_account.py - create a connector's OpenCTI service account.

Usage:
    OPENCTI_URL=... OPENCTI_ADMIN_TOKEN=... \\
    python3 scripts/provision_service_account.py --name "[C] Source" \\
        [--group-name Connectors] [--apply --checkpoint-taken] [--log-file PATH]

Input:  --name (must start with "[C] "), the group name, and the environment
        variables OPENCTI_URL and OPENCTI_ADMIN_TOKEN.
Process:
    - Resolves the group by exact name at runtime (no hard-coded ids).
    - Looks the user up by exact name, and also by the same name without the
      space after "[C]", so a hand-made account is found, not duplicated.
    - Existing user: reports its service-account flag, groups and any
      default-assignation group, and changes nothing.
    - Missing user, dry run (default): prints the exact userAdd input.
    - Missing user, --apply --checkpoint-taken: sends userAdd with
      user_service_account true, prevent_default_groups true and the one
      group. No email, no password, never account_status.
    - Never requests or prints the account's API token.
Output: a report on stdout, a timestamped log file, and exit status
        0 (ok), 1 (refused or error) or 2 (anomaly flagged on an existing user).

Standard library only.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

NAME_PREFIX = "[C] "


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
class Log:
    """
    Input:  log file path.
    Process: prints each message and appends it with a UTC timestamp.
    Output: stdout lines and log lines (never secrets).
    """

    def __init__(self, path):
        self.path = path

    def __call__(self, msg):
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(msg)
        try:
            with open(self.path, "a", encoding="utf-8") as fh:
                for line in str(msg).splitlines() or [""]:
                    fh.write("%s %s\n" % (stamp, line))
        except OSError as e:
            print("warning: cannot write log %s: %s" % (self.path, e))


# ---------------------------------------------------------------------------
# GraphQL
# ---------------------------------------------------------------------------
class GraphQL:
    """
    Input:  OpenCTI base URL and admin token.
    Process: POSTs queries to <url>/graphql with a bearer token.
    Output: the 'data' dict; raises RuntimeError on HTTP or GraphQL errors.
    """

    def __init__(self, url, token, timeout=30):
        self.endpoint = url.rstrip("/") + "/graphql"
        self._token = token
        self.timeout = timeout

    def __call__(self, query, variables=None):
        body = json.dumps({"query": query, "variables": variables or {}}).encode("utf-8")
        req = urllib.request.Request(self.endpoint, data=body, method="POST", headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + self._token,
        })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise RuntimeError("HTTP %d from %s" % (e.code, self.endpoint))
        except urllib.error.URLError as e:
            raise RuntimeError("cannot reach %s: %s" % (self.endpoint, e.reason))
        if payload.get("errors"):
            raise RuntimeError("GraphQL error: %s" % "; ".join(
                str(err.get("message")) for err in payload["errors"]))
        return payload.get("data") or {}


Q_GROUPS = """query($s:String){groups(first:100,search:$s){edges{node{id name default_assignation}}}}"""
Q_USERS = """query($s:String){users(first:100,search:$s){edges{node{
  id name user_service_account account_status
  groups{edges{node{id name default_assignation}}}}}}}"""
M_USER_ADD = """mutation($i:UserAddInput!){userAdd(input:$i){id name user_service_account}}"""


def nodes(data, key):
    """Input: GraphQL data, connection key. Output: list of node dicts."""
    return [e["node"] for e in ((data.get(key) or {}).get("edges") or [])]


def find_group(gql, name):
    """
    Input:  GraphQL client, group name.
    Process: search, then exact name match.
    Output: (group dict or None, error message or None).
    """
    hits = [g for g in nodes(gql(Q_GROUPS, {"s": name}), "groups") if g["name"] == name]
    if len(hits) == 1:
        return hits[0], None
    if not hits:
        return None, "group %r not found" % name
    return None, "group name %r matches %d groups; refusing" % (name, len(hits))


def find_users(gql, name):
    """
    Input:  GraphQL client, display name "[C] X".
    Process: exact match on the name, plus the no-space spelling "[C]X".
    Output: (exact matches, near matches).
    """
    tight = name.replace(NAME_PREFIX, "[C]", 1)
    found = {}
    for s in (name, tight, name[len(NAME_PREFIX):]):
        for u in nodes(gql(Q_USERS, {"s": s}), "users"):
            found[u["id"]] = u
    exact = [u for u in found.values() if u["name"] == name]
    near = [u for u in found.values() if u["name"] != name and u["name"].lower() == tight.lower()]
    return exact, near


def describe_user(u, log, expected_group):
    """
    Input:  user node, logger, the group it should be in.
    Process: reports flag, groups, default groups; flags anomalies.
    Output: number of anomalies.
    """
    groups = nodes(u, "groups")
    gnames = [g["name"] for g in groups]
    defaults = [g["name"] for g in groups if g.get("default_assignation")]
    log("  user      %s (id %s)" % (u["name"], u["id"]))
    log("  service   user_service_account=%s account_status=%s" % (u.get("user_service_account"), u.get("account_status")))
    log("  groups    %s" % (", ".join(gnames) or "(none)"))
    log("  defaults  %s" % (", ".join(defaults) or "(none attached)"))
    anomalies = []
    if not u.get("user_service_account"):
        anomalies.append("not flagged as a service account")
    if defaults:
        anomalies.append("default-assignation group attached: %s" % ", ".join(defaults))
    if expected_group not in gnames:
        anomalies.append("not in group %r" % expected_group)
    if u.get("account_status") not in (None, "Active"):
        anomalies.append("account_status is %r" % u.get("account_status"))
    for a in anomalies:
        log("  ANOMALY   %s" % a)
    return len(anomalies)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def run(argv=None, env=None, gql_factory=GraphQL):
    """
    Input:  argument list, environment mapping, GraphQL client factory
            (replaceable in tests).
    Process: validates inputs, resolves group and user, then reports,
             dry-runs or creates.
    Output: exit status 0 / 1 / 2.
    """
    env = os.environ if env is None else env
    ap = argparse.ArgumentParser(description="Create a connector's OpenCTI service account.")
    ap.add_argument("--name", required=True, help='display name, must start with "[C] "')
    ap.add_argument("--group-name", default="Connectors")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--checkpoint-taken", action="store_true",
                    help="you confirm a trusted OpenCTI restore point exists")
    ap.add_argument("--log-file", default="./provision_service_account.log")
    a = ap.parse_args(argv)
    log = Log(a.log_file)

    # --- Refusals --------------------------------------------------------
    if not a.name.startswith(NAME_PREFIX) or len(a.name) <= len(NAME_PREFIX):
        log('REFUSED: --name must start with "[C] " (got %r)' % a.name)
        return 1
    url, token = env.get("OPENCTI_URL", ""), env.get("OPENCTI_ADMIN_TOKEN", "")
    if not url or not token:
        log("REFUSED: OPENCTI_URL and OPENCTI_ADMIN_TOKEN must both be set in the environment")
        return 1
    if a.apply and not a.checkpoint_taken:
        log("REFUSED: --apply needs --checkpoint-taken (take a restore point first)")
        return 1
    mode = "APPLY" if a.apply else "DRY RUN"
    log("provision %r group %r mode %s url %s" % (a.name, a.group_name, mode, url))
    gql = gql_factory(url, token)

    try:
        # --- Group ----------------------------------------------------------
        group, err = find_group(gql, a.group_name)
        if err:
            log("REFUSED: " + err)
            return 1
        log("group     %s (id %s, default_assignation=%s)" % (group["name"], group["id"], group.get("default_assignation")))
        if group.get("default_assignation"):
            log("  ANOMALY   group %r is itself a default-assignation group" % group["name"])

        # --- Existing user --------------------------------------------------
        exact, near = find_users(gql, a.name)
        if exact or near:
            if near and not exact:
                log("RESULT: no exact match, but a near match exists (spelling differs); not creating a duplicate")
            elif len(exact) > 1:
                log("RESULT: %d users named %r exist; not creating another" % (len(exact), a.name))
            else:
                log("RESULT: user already present; no change made")
            anomalies = sum(describe_user(u, log, a.group_name) for u in exact + near)
            return 2 if anomalies else 0

        # --- Create (or show what would be created) ---------------------------
        payload = {
            "name": a.name,
            "user_service_account": True,
            "prevent_default_groups": True,
            "groups": [group["id"]],
        }
        if not a.apply:
            log("RESULT: user missing; DRY RUN, userAdd input that would be sent:")
            log(json.dumps({"input": payload}, indent=2))
            return 0
        created = gql(M_USER_ADD, {"i": payload}).get("userAdd") or {}
        if not created.get("id"):
            log("ERROR: userAdd returned no id")
            return 1
        log("RESULT: created %s (id %s, user_service_account=%s)" % (
            created.get("name"), created["id"], created.get("user_service_account")))
        exact, _ = find_users(gql, a.name)
        anomalies = sum(describe_user(u, log, a.group_name) for u in exact)
        log("Copy the API token from the OpenCTI UI (Settings > Security > Users > %s)." % a.name)
        return 2 if anomalies else 0
    except RuntimeError as e:
        log("ERROR: %s" % e)
        return 1


if __name__ == "__main__":
    sys.exit(run())
