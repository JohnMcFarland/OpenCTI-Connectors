# Obsidian Export connector

Exports an OpenCTI container (a Report, a Case or a Grouping) as one Markdown note shaped for
[Obsidian](https://obsidian.md): YAML frontmatter, a metadata callout, one section per entity
type with `[[wikilinks]]`, relationships written as sentences, and an observables table. The
note is attached to the container's Data tab as an export file.

- Source: the OpenCTI platform itself (read only).
- Connector type: `INTERNAL_EXPORT_FILE`, scope `text/markdown`. It runs when an analyst asks
  for an export; there is no schedule.
- Output: one `.md` file per export job, on the exported entity.

## Expected utility

- **Analyst use:**
  - take a report or case into a personal or team Obsidian vault for notes, writing and linking
    across cases;
  - read a container's whole graph as prose ("X uses Y") instead of a graph view;
  - keep an offline, plain-text copy of what a container asserted at a given time.
- **Why wikilinks:** entity names become `[[links]]`, so notes exported from different
  containers connect in Obsidian through the entities they share.
- **What it is not:** not a STIX or CSV export, and not a round trip. The note cannot be
  imported back into OpenCTI.

## Design philosophy

- **Read only.** The connector only reads the graph and writes an export file. It never changes
  entities or relationships.
- **The note reflects the container.** Every contained object and every relationship between
  two contained objects is rendered. Relationships to entities outside the container are left
  out, so the note says what the container asserts and nothing more.
- **Prose for entities, a table for observables.** Relationships between entities read best as
  sentences. Dozens of IP addresses read best as a table, so observables go into one.
- **Each edge once.** A relationship is written under its source entity only, never repeated
  under the target.
- **Type-specific reads with a fallback.** Known entity types are read with their own API calls,
  which return richer fields. Unknown types fall back to a generic read, so new OpenCTI types do
  not break the export.
- **A partial note beats no note.** A failed read of one entity is logged and skipped. Only a
  container that cannot be read fails the job.
- **The marking text states only what is there.** The note's `tlp` is the container's own TLP
  marking. When the container has none, it says `none` rather than inventing a level, so the
  note never claims a handling decision nobody made. The file itself carries the markings
  chosen in the export dialog.
- **An incomplete note says so.** When objects are left out at `EXPORT_MAX_OBJECTS`, the note
  carries `truncated: true` and a warning callout, not only a log line.

## What it does

When an export job arrives, the connector:

1. Takes the file name OpenCTI suggests and forces the `.md` extension.
2. Reads the container: Report, Case-Incident, Case-Rfi, Case-Rft or Grouping (any other type is
   read generically).
3. Takes its contained objects, capped at `EXPORT_MAX_OBJECTS` (500); the rest are left out with
   a warning in the log and in the note (see step 6).
4. Reads each contained object in full. Indicators are skipped. Observables are skipped when
   `EXPORT_INCLUDE_OBSERVABLES` is `false`.
5. Reads the relationships of those objects (two queries, by source and by target), and keeps
   only those with both ends in the container.
6. Builds the note:
   - frontmatter: `opencti_id`, `title`, `container_type`, `report_type`, `author`,
     `published`, `ingested` (the export date), `tlp`, `confidence`, `status`, `labels`,
     `external_ref`, and `folder` (`Reports` for a Report, `Cases` otherwise); `tlp` is the
     container's TLP marking or `none`; `truncated: true` is added when objects were left out;
   - an `[!info]` callout with author, published date, TLP, confidence, type, status and source
     link;
   - when objects were left out, a `[!warning] Incomplete export` callout giving the
     container's object count and the cap;
   - the description;
   - one section per entity type, in a fixed order (threat actors, intrusion sets, campaigns,
     malware, tools, attack patterns, infrastructure, vulnerabilities, channels, narratives,
     identities, locations, incidents, courses of action, malware analyses), then any other type;
     each entity is a `### [[Name]]` heading with a short context line (for example the ATT&CK
     ID or CVSS score) and its outgoing relationships as sentences, with the relationship
     description in italics (cut at 300 characters);
   - an observables table: type, value (in italics) and outgoing relationships;
   - a footer with the export time.
7. Uploads the file to the entity's export files with the job's markings, and closes the work
   item.

## What it creates in OpenCTI

| Item | Details |
|---|---|
| Export file | `<suggested name>.md`, MIME type `text/markdown`, on the exported entity's Data tab |
| File markings | The markings chosen in the export dialog |
| Work item | Progress messages, then "Obsidian note exported: <file>" or "Export failed: <error>" |

Nothing else is created or changed.

## Errors and retries

| Situation | What happens |
|---|---|
| Container cannot be read | The job fails: the work item is closed in error and the error is logged. |
| One contained object cannot be read | Logged as a warning; it is left out of the note. |
| A type-specific read is missing in this pycti version | Falls back to the generic read. |
| Relationship queries fail | Logged as an error; the note is built without relationship sentences. |
| More objects than `EXPORT_MAX_OBJECTS` | The extra objects are left out; a warning is logged, and the note carries `truncated: true` and an "Incomplete export" callout. |
| Upload fails | The job fails and the work item is closed in error. |

There are no automatic retries. Run the export again.

## Settings

The connector reads environment variables only (there is no `config.yml`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token. Use a dedicated service account, not the admin token. |
| `CONNECTOR_ID` | - | A UUID, generated once and kept stable |
| `CONNECTOR_NAME` | `Obsidian Export` | Name shown in the export dialog |
| `CONNECTOR_SCOPE` | `text/markdown` | The MIME type it offers; keep it |
| `CONNECTOR_LOG_LEVEL` | `INFO` | |
| `EXPORT_MAX_OBJECTS` | `500` | Contained objects read per container |
| `EXPORT_INCLUDE_OBSERVABLES` | `true` | `false` leaves observables out of the note |

The connector type is fixed in the code as `INTERNAL_EXPORT_FILE`.

## Deploying

1. Create a `docker-compose.override.yml` (never committed) next to `docker-compose.yml` with
   `OPENCTI_URL`, `OPENCTI_TOKEN` and a new `CONNECTOR_ID`.
2. Build and start:
   `docker compose -f docker-compose.yml -f docker-compose.override.yml up -d --build`.
3. In OpenCTI, open a Report, use the export button and choose `text/markdown`.

## Expected volume

- **Per export:** one container read, up to 500 object reads (one per contained object), two
  relationship queries, and one file upload.
- **Run time** grows with the number of contained objects, since each is read separately.
- **Idle:** nothing. The connector only listens for export jobs.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Obsidian Export.
   - *Expect:* active.
2. **Offered.** Open a Report and use the export button.
   - *Expect:* `text/markdown` is in the format list.

### The export is right

3. **File arrives.** Export a small Report.
   - *Expect:* a `.md` file in the Report's Data tab and a completed work item.
4. **Frontmatter.** Open the file.
   - *Expect:* `opencti_id` matches the Report, `title`, `author`, `published` and `tlp` match
     the Report's fields (`tlp: none` for a Report with no TLP marking), and `folder: Reports`.
5. **Entities and relationships.** Compare with the Report's graph.
   - *Expect:* every contained entity under its type heading, and one sentence per relationship
     between contained entities, for example `[[APT X]] uses [[Malware Y]].`
6. **Observables.** For a Report with observables:
   - *Expect:* an "Observables" table with type and value. With
     `EXPORT_INCLUDE_OBSERVABLES=false`, no table.
7. **In Obsidian.** Put the file into a vault.
   - *Expect:* the callout and table render, and the wikilinks resolve to notes of the same name.

### Nothing is wrong or extra

8. **Outside entities.** Pick a contained entity that also has relationships to entities outside
   the Report.
   - *Expect:* those relationships are not in the note.
9. **Read only.** After an export:
   - *Expect:* the Report and its objects are unchanged (check the history tab).

### What failure looks like

| Symptom | Likely cause |
|---|---|
| `text/markdown` not offered | Connector not running, or `CONNECTOR_SCOPE` changed |
| Work item "Export failed: Container not found" | The account cannot read that container, or the type is not supported |
| Note has entities but no relationship sentences | The relationship queries failed (check the log) |
| Entities missing in a large Report | The 500-object cap; raise `EXPORT_MAX_OBJECTS` |
| Wikilinks point to the wrong note | Two entities share a name; Obsidian links by name |

## Known limitations

- The relationship queries fetch every relationship of every contained object across the
  platform, then keep the internal ones. A container holding widely linked entities (a country,
  a sector) makes these queries large and slow.
- Wikilinks use the entity name only. Different entities with the same name merge in Obsidian,
  and characters Obsidian forbids in links are removed.
- The order of observable types in the table can differ between exports.
- Groupings are filed under `folder: Cases` like the Case types.
- The `tlp` frontmatter shows only the first TLP marking; other markings (for example PAP) are
  not listed in the note.

## Tests

Offline unit tests (mocked OpenCTI, no network) are in `tests/`:

```
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider tests
```

They cover the `tlp` value with and without a TLP marking and the truncation notice. Check an
export by hand as described under Analyst checks.
