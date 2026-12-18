# Gridwatch connector

Imports official statistics publications on crime connected to migration in the US and Europe
into OpenCTI: statistical reports, data releases, monthly updates and press or news releases
from government statistics offices, ministries and agencies. Each new publication becomes one
Report with a PDF attached: the publisher's own PDF when there is one, otherwise a rendered
copy of the page.

- Source: many publishers, one profile each in `sources.yml` (feeds, listing pages, sitemaps,
  PDF pages, watched data pages and a public dataset API). Public, no accounts needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every hour by default.
- Output: Report containers only (no entities, observables or relationships), each authored
  by its publisher's Organization.
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** the enabled profiles in `sources.yml`:

  | Profile | Publisher | Kind | What it brings |
  |---|---|---|---|
  | `bra` | Brottsforebyggande radet (Sweden) | sitemap | Reports and news filtered for migration terms |
  | `dst` | Danmarks Statistik | listing | Crime releases and "Indvandrere i Danmark" |
  | `ssmsi_bases` | SSMSI (French Interior Ministry statistics) | datagouv | Yearly release of recorded-crime bases on data.gouv.fr |
  | `europol` | Europol | feed | Newsroom items on smuggling, trafficking and document fraud |
  | `frontex` | Frontex | feed | News releases on irregular crossings, smuggling, returns |
  | `texas_dps` | Texas Department of Public Safety | watched_page | Criminal illegal noncitizen data page, one Report per update |
  | `ice` | U.S. Immigration and Customs Enforcement | feed | News releases from three ICE feeds |
  | `cbp` | U.S. Customs and Border Protection | listing | National media releases, including monthly operational updates |
  | `ussc` | United States Sentencing Commission | pdf_on_page | Quick Facts PDFs on immigration offenses |
  | `uk_home_office` | Home Office | feed | Immigration and migration official statistics |
  | `cbs` | Centraal Bureau voor de Statistiek | feed | Releases on crime by migration background |

  Three profiles are present but disabled because the sites refuse automated clients:
  `bka_zuwanderung` (Bundeskriminalamt), `ssmsi` (Interstats) and `bmi_pmk` (German Interior
  Ministry).
- **Analyst use:** keeps a dated, citable record of official figures and statements as they
  are published. This is useful for:
  - finding the latest official numbers on a topic, with the publisher's own document;
  - timelines of releases (for example each monthly border update);
  - sourcing finished products with an official URL and a preserved copy.
- **What it is not:** no figures are extracted as structured data, and no entities are made.
  The publications are for reading, search and citation.

## Design philosophy

- **One publication, one Report, by its publisher.** Each Report is authored by the
  publisher's Organization (the profile `name`), not by the connector, so filters and source
  reliability work per publisher.
- **The publisher's PDF beats a rendering.** When the publication is a PDF, or its page links
  the main PDF (`pdf_link_selector`), that PDF is attached as is. Only otherwise is the page
  body rendered.
- **Profiles are data, not code.** Each publisher is a profile in `sources.yml`, mounted
  read-only. Adding, disabling or tuning a profile is an edit and a restart, never a rebuild.
  An invalid profile is reported at start and left out; the others still load.
- **One kind of discovery per site shape.** Six discovery kinds cover the publishers:
  - `feed`: an RSS or Atom feed;
  - `listing`: an HTML list page, read with CSS selectors or a link regex;
  - `sitemap`: a sitemap or sitemap index (gzip allowed), dated from the URL or `<lastmod>`;
  - `pdf_on_page`: PDF links on a page, each one a publication, dated by `Last-Modified`;
  - `watched_page`: a page updated in place; its stated "data as of" date marks each update;
  - `datagouv`: a data.gouv.fr dataset, read through its public API, one Report per release.
- **An updated page is a new publication.** For `watched_page` and `datagouv`, the Report id
  comes from the page URL plus `#YYYY-MM-DD` of the update, so each update gets its own Report.
- **Keyword filters fold accents.** `include` keeps an item when any term occurs in its title,
  summary or URL; `exclude` drops it. Matching ignores case and accents, so ASCII terms match
  German, Swedish, Danish, French and Dutch spellings.
- **Dates in many languages.** ISO 8601, numeric European dates and day-month-year with month
  names in English, German, French, Dutch, Danish and Swedish are read.
- **Downloads stay on the publisher's hosts.** A publisher PDF is fetched only over http(s),
  only from hosts in the profile's `allowed_hosts` (checked again on every redirect, followed by
  hand), up to `GRIDWATCH_PDF_MAX_MB`, and only if the body starts with `%PDF`.
- **One failing publisher never stops the rest.** A profile that fails discovery is logged and
  skipped for that poll.
- **Kit first.** The shared kit handles the freshness gate, the Report id, rendering, the
  marking, classification, the cap, the run loop and dry runs.

## What it does

On every poll the connector:

1. For each enabled profile, runs its discovery over every profile URL and removes duplicates.
2. Keeps the items that pass the profile's `include` and `exclude` terms.
3. Dates undated items: from the PDF's `Last-Modified` header for PDFs, or from the page
   (published-time meta tags, JSON-LD, `<time>`) when `date_from_page` is set. Then keeps the
   newest `max_items` per profile (20 by default).
4. Skips the following (kit rules):
   - items with no date or older than `CONNECTOR_MAX_AGE_DAYS` (7 days);
   - items already in OpenCTI.
5. For each remaining item:
   - a PDF publication keeps its discovery fields;
   - any other publication page is loaded (or reused from discovery) for its title, summary,
     body (`content_selectors` minus `strip_selectors`, or embedded JSON with
     `body_json_key`) and main PDF link.
6. Attaches the publisher PDF if it passes the download rules. Otherwise sends the body to the
   shared `pdf-renderer`; a body under 200 characters falls back to the summary.
7. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds before
   the next item.
8. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 1 hour by default.

At startup it logs the enabled profiles and any invalid ones.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The publication title (for `watched_page` and `datagouv`: the title plus "(data as of YYYY-MM-DD)") |
| Published | The publication date found by discovery or on the page (UTC) |
| Description | The feed or listing summary, else the page description, else the title. At most 2,000 characters. |
| Author | Organization named after the profile's publisher, with the profile `description` |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External references | The publication URL; also the publisher PDF URL when one was attached and it differs |
| File | `gridwatch-<profile>-<slug>.pdf`: the publisher's PDF, or the rendered page |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, publication URL)`; for `watched_page` and `datagouv`, the URL plus `#YYYY-MM-DD` |

For a `datagouv` release, the PDF is rendered from a generated page: the dataset description,
publisher, release date, frequency and the list of files with format, size and date.

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| A profile's discovery fails (network, HTTP error, parse error) | Logged with the profile id; the other profiles still run. |
| Every profile fails | The poll is skipped; the next poll tries again. |
| A profile in `sources.yml` is invalid | Logged at start ("Profile disabled") and left out; the others load. |
| The publication page cannot be loaded | The Report is written from the summary. |
| Publisher PDF refused (host, size, not a PDF, HTTP status, too many redirects) | Logged; the page is rendered instead. |
| PDF renderer down or busy | The run stops at that item and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That item is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Classify jobs wait in `/state/classify-queue`, which survives restarts. |
| TLP marking not found at start | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector. `REPORT_AUTHOR_NAME` is not used: the author comes from each profile.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Gridwatch`, `gridwatch` | |
| `CONNECTOR_POLL_INTERVAL` | `3600` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between items and between page lookups |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts when it falls back |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `GRIDWATCH_SOURCES_FILE` | `sources.yml` | Profile file, relative to `main.py` or absolute |
| `GRIDWATCH_ONLY` | empty | Comma-separated profile ids to run; empty = all enabled |
| `GRIDWATCH_PDF_MAX_MB` | `50` | Publisher PDF size cap (a bad or non-positive value means 50) |
| `GRIDWATCH_HTTP_TIMEOUT` | `60` | Seconds per source request |

### Profile keys

Required: `name`, `kind`, `urls`, `allowed_hosts` (every URL must be on an allowed host).
Optional: `description`, `language`, `enabled` (default true), `include`, `exclude`,
`max_items` (default 20), `date_from_page`, `content_selectors` (default `article`, `main`,
`#content`, `body`), `strip_selectors`, `body_json_key`, `pdf_link_selector`.

Kind-specific keys:

- `listing`: `item_selector`, `link_selector`, `link_re`, `date_selector`, `date_attr`,
  `summary_selector` (needs `item_selector` or `link_re`);
- `sitemap`: `link_re` (required), `url_date_re`;
- `pdf_on_page`: `pdf_link_re` (required);
- `watched_page`: `update_date_re` (required, one capture group for the date), `title`;
- `datagouv`: the URL must be a `https://www.data.gouv.fr/datasets/<slug>` page.

Unknown keys make the profile invalid.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices`, mounts `sources.yml` read-only and
   mounts `./state` for the classify queue. The `pdf-renderer` service must be on the same
   Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. To add a profile, edit `sources.yml`, check it with
   `GRIDWATCH_ONLY=<id> python main.py --dry-run`, then restart the container.
5. Memory limit: 512 MB.

## Expected volume

- **Each poll:** one discovery request per profile URL (11 enabled profiles, 16 discovery URLs
  as shipped; a sitemap index adds up to 5 child sitemaps), plus page or `Last-Modified`
  lookups for undated items. At most `max_items` items per profile are considered (20 by
  default; 40 for `ice`, 1 for `ssmsi_bases`).
- **Writes:** only publications from the last 7 days that are not yet in OpenCTI. Official
  statistics are published at low rates, so most polls write nothing or a few Reports.
- **First run:** publications from the last 7 days.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Gridwatch.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one "Gridwatch poll" work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, "N profile(s) enabled from ..."; per poll, "Fetched N items; profiles:
     bra=kept/found, dst=..." and a "Run complete" line.
   - *Problems:* "Profile disabled" at start, `<profile>=error (...)` in the profile counts.

### The data is right

4. **Fresh publications arrive.** Pick a publication from the last week on one enabled
   publisher's site that matches its filter (for example a Frontex news release on irregular
   crossings). Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the author is the publisher (for example "Frontex"), not "Gridwatch"; the
     published date is the publication's date; the marking is TLP:CLEAR; the external
     reference is the publication URL.
6. **PDF.** Open the attached file.
   - *Expect:* the publisher's own PDF when the publication has one (and a second external
     reference to it), otherwise the rendered page body.
7. **Filters.** Find an off-topic item in a filtered feed (for example a Frontex recruitment
   notice).
   - *Expect:* no Report for it.
8. **Watched page.** After the Texas DPS page changes its "data as of" date:
   - *Expect:* a new Report "Texas Criminal Illegal Noncitizen Data (data as of YYYY-MM-DD)".

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work writes no Reports for publications already imported.
10. **One Organization per publisher.** Search Organizations for a publisher name.
    - *Expect:* one Organization, no Organization named "Gridwatch".
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| One profile shows `error` every poll | The publisher site changed, moved or now refuses automated clients |
| A profile reports `0/N` for a long time | Its include terms no longer match, or the items are undated and dropped by the freshness gate |
| Rendered pages where a publisher PDF was expected | `pdf_link_selector` no longer matches, or the PDF host is not in `allowed_hosts` |
| Summary-only PDFs | The page could not be loaded, or the content selectors no longer match |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: publications older than 7 days at first run are never imported.
- Yearly or quarterly releases are imported only if the connector is running within 7 days of
  their publication.
- `pdf_on_page` items are dated by the PDF's `Last-Modified` header, which can change when a
  file is re-uploaded without a new edition.
- A page that cannot be loaded is written from its summary and is not retried later, because
  the Report then exists.
- For sitemap profiles, a page title found on the page replaces the discovery title; for other
  kinds, the discovery title wins.
- Some publisher sites refuse automated clients; those profiles are disabled in
  `sources.yml`.
- The comment block at the top of `sources.yml` lists five kinds and does not mention
  `datagouv`.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the sources, writes nothing
```

The tests cover:

- loading the shipped `sources.yml` and reporting invalid profiles while keeping the rest;
- accent folding and the keyword filter;
- dates in all supported forms;
- the host allow-list;
- parsing feeds, listing pages (by selector and by link regex), sitemaps (index and gzip),
  PDF pages and PDF link titles;
- the live filters dropping off-topic items;
- the watched-page update id;
- page extraction with an embedded JSON body and a PDF link;
- the publisher PDF download rules (allow-list, redirects, size cap);
- isolation of a failing profile;
- a run end to end with per-publisher authors;
- a refused publisher PDF falling back to rendering;
- the first profile taking the kit's author;
- the data.gouv.fr URL rule, release item and undated release.

The test module imports a `FakeHelper` from `microservices/test_report_connector.py`, which is
not in the published `microservices/` folder, so the module does not load until the kit's test
module is published.
