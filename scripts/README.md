# scripts/

One-off maintenance and migration scripts that operate against the live OpenCTI
API. These are **not** connectors — they are run by hand, against a persistent
graph, and every one defaults to a non-destructive dry run.

## migrate_report_author_type.py

Generic backfill tool that brings already-ingested **Report containers** in line
with a connector's current convention:

| Field          | Before          | After                            |
|----------------|-----------------|----------------------------------|
| `report_types` | (any)           | `--report-type` (default `observable-feed`) |
| `created_by`   | `--old-author`  | `--new-author`                   |

Connector-agnostic: point it at any feed via `--old-author` / `--new-author` /
`--name-prefix`.

Properties:

- **Dry-run by default.** Prints the plan and exits. `--apply` performs writes.
- **Idempotent.** Reports already at the target state are skipped.
- **Non-destructive.** Edits two fields on Report SDOs only. Creates no
  relationships, deletes nothing, and leaves the old author identity in place
  (orphaned, not removed).
- **Auditable / reversible.** In `--apply` mode it writes a JSONL journal of the
  prior `(report_types, created_by)` of every report it changes, before changing
  it, so the operation can be reconstructed or reverted.
- **Targeted.** Selects reports by authoring identity (old or new author), then
  applies the `--name-prefix` guard so it cannot touch unrelated reports.
- **Reports only.** Observables and other SDOs authored by `--old-author` are
  **not** re-authored (see "Scope" below).

### Environment

| Variable                          | Purpose                                              |
|-----------------------------------|-----------------------------------------------------|
| `OPENCTI_URL` or `OPENCTI_BASE_URL` | OpenCTI base URL. On the Docker network this is usually `http://opencti:8080`. Both names are accepted because the repo-wide URL/BASE_URL naming is still an open decision. |
| `OPENCTI_TOKEN`                   | API token with write access.                        |

### Invocations

**ThreatFox** (`[C]ThreatFox` → `ThreatFox`):

```
python migrate_report_author_type.py \
  --old-author "[C]ThreatFox" --new-author "ThreatFox" \
  --name-prefix "Threat Fox Feed"
```

**URLHaus** (`abuse.ch` → `URLHaus`):

```
python migrate_report_author_type.py \
  --old-author "abuse.ch" --new-author "URLHaus" \
  --name-prefix "URLHaus Feed"
```

Both default `--report-type` to `observable-feed`. Add `--apply` to write.

> URLHaus note: `abuse.ch` may author reports for more than one abuse.ch feed,
> so the `--name-prefix "URLHaus Feed"` guard is what scopes the run to URLHaus.
> Keep it.

### Running inside the OpenCTI Docker network

The script needs network reachability to the `opencti` service and a token. The
simplest self-contained way is a throwaway `python:3.11-slim` container attached
to the OpenCTI compose network, with `scripts/` mounted in.

First find the network name:

```bash
docker network ls | grep opencti
```

**Dry run first** (always) — URLHaus example:

```bash
docker run --rm -it \
  --network <opencti_network> \
  -e OPENCTI_URL="http://opencti:8080" \
  -e OPENCTI_TOKEN="<token>" \
  -v "$(pwd)/scripts:/scripts" \
  python:3.11-slim \
  sh -c "pip install -q -r /scripts/requirements.txt && \
         python /scripts/migrate_report_author_type.py \
           --old-author 'abuse.ch' --new-author 'URLHaus' \
           --name-prefix 'URLHaus Feed'"
```

Review the planned changes, then **apply** by appending `--apply` to the
`python` command. The journal is written into the mounted `scripts/` directory
(override with `--journal /scripts/<name>.jsonl`). Keep it until you have
confirmed the migration.

### Scope: reports only

This script fixes **existing Report containers**. It does not re-author
observables or other SDOs, and it does not change connector behavior. After
running it:

- The connector must also be updated/redeployed so **new** reports use the new
  author and type (ThreatFox and URLHaus connectors already are).
- Connectors that stamp `created_by` on every object (e.g. URLHaus) will leave
  pre-existing observables authored by the old identity. Remapping those is a
  larger, separate operation not covered here.

## wire_crucible_classify.py

Wires Crucible Collector report-type classification into the OpenCTI VM's
`docker-compose.override.yml` for a list of connector services: sets
`CRUCIBLE_COLLECTOR_URL` (and optionally `CRUCIBLE_CLASSIFY_TIMEOUT`) and mounts
the shared `microservices/` package read-only at `/microservices`.

- **Dry run by default.** `--apply` writes, after saving a timestamped `.bak`.
- **Round-trip YAML** (ruamel.yaml): never string substitution. Comments and
  key order survive; indentation is normalised to one style.
- **Idempotent and non-destructive.** Only those keys change; services missing
  from the file are reported and skipped. Validate afterwards with
  `docker compose config -q`.

```bash
python3 wire_crucible_classify.py --file docker-compose.override.yml \
    --collector-url http://<collector-host>:8004 \
    --microservices-path ./connectors/microservices \
    --services <service> [<service> ...]          # add --apply to write
```

## preflight.py

Static pre-ship checker for one connector folder. Standard library only.

```
python scripts/preflight.py connectors/<dir> [--runtime] [--all]
```

One `PASS` / `WARN` / `FAIL` line per check, with `file:line` details (10 per
check unless `--all`). Exit status 1 if any check fails.

| # | Check | Fails when |
|---|-------|-----------|
| 1 | Compiles | A `.py` file has a syntax error |
| 2 | Required files | `main.py` (or `src/main.py`), `config.yml`, `Dockerfile`, `docker-compose.yml`, `requirements.txt` or `README.md` is missing (no `CONNECTOR_SCOPE.md` = WARN) |
| 3 | config.yml keys | `connector.id/type/name/scope` or `opencti.url` is missing (`OPENCTI_BASE_URL` = WARN) |
| 4 | Env parity | The code reads a variable that `docker-compose.yml` does not declare (declared but unread = WARN). Reads through `get_config_variable`, `os.environ`, `os.getenv` and small wrapper functions all count, in every `.py` file. Names read by pycti and by `connectors/microservices` are counted too. |
| 5 | Dedup | A Report is created without a `stix_id` / `id` (an id not traceable to `uuid5` / `generate_id` = WARN) |
| 6 | Playwright traps | Playwright connectors only: `page.pdf(timeout=...)`, `threading.Thread`, `display_header_footer` not False, wrong base image, `playwright install` before `pip install` |
| 7 | PDF rules | Never fails: WARN when file markings, dropped PDF links or link-free descriptions cannot be shown statically |
| 8 | No archive crawl | A crawler has no 7-day gate (`is_fresh` or a `*MAX_AGE*` setting of 7) |
| 9 | Dry-run gate | Never fails: WARN when a writing connector has no `<PREFIX>_DRY_RUN` |
| 10 | Relationships | A traced `(source, relationship, target)` is not in `Data_Model_Acceptable_Relationships.csv` (untraceable = WARN) |
| 11 | Hygiene | Private IPs, email addresses, token-shaped strings or attribution strings appear in any file |
| 12 | Non-ASCII | Never fails: WARN for non-ASCII in `.py`, `.yml`, `Dockerfile` |

Token-shaped means: a literal of 16+ characters assigned to a name containing
token, key, secret or password; a known token prefix (`ghp_`, `sk-`, ...); or a
UUID on a line that mentions a token or key. A bare UUID that is not a STIX id
is a WARN.

`--runtime` builds the image and runs one cycle with `<PREFIX>_DRY_RUN=true`.
Without a reachable Docker it prints `RUNTIME: DEFERRED TO DEPLOY HOST`.

**Exemptions** live in `scripts/preflight_exemptions.txt`, one per line with a
required reason:

```
<connector_dir> [<check>[:word,word]]   # reason
```

A line with only the folder name exempts check 8. For check 11, `:word,word`
allows only those words. Exempted findings still print, as WARN.

## provision_service_account.py

Creates a connector's OpenCTI service account. Standard library only, so it
runs on the OpenCTI host without pycti.

```
OPENCTI_URL=... OPENCTI_ADMIN_TOKEN=... \
python3 scripts/provision_service_account.py --name "[C] <Source>" \
    [--group-name Connectors] [--apply --checkpoint-taken] [--log-file PATH]
```

- **Dry run by default.** Prints the exact `userAdd` input and sends nothing.
- **Refuses** a name that does not start with `[C] `, a missing `OPENCTI_URL` /
  `OPENCTI_ADMIN_TOKEN`, and `--apply` without `--checkpoint-taken` (your
  statement that an OpenCTI restore point exists).
- **Group by name.** Resolved at runtime; no match or several matches = refuse.
- **Existing users are never changed.** The account is looked up by exact name
  and by the spelling without the space (`[C]Source`). If found, the script
  reports its service-account flag, groups and any default-assignation group,
  flags anomalies (exit status 2), and stops.
- **Creates** with `user_service_account: true`, `prevent_default_groups: true`
  and the one group. No email, no password, no `account_status`.
- **Never requests or prints the account's API token.** Copy it from the
  OpenCTI UI.
- Every action is logged with a UTC timestamp to `provision_service_account.log`
  (git-ignored).
