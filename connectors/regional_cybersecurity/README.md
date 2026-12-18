# Regional Cybersecurity connector

Imports advisories, alerts and news from 31 national and regional cybersecurity agencies and
CERTs into OpenCTI. It reads their public RSS and Atom feeds, plus two scraped sites (ENISA and
CERT-In). Each advisory becomes one Report, authored by the agency that published it, with a
rendered PDF of the live advisory page attached.

- Source: public agency feeds and pages, no account needed (the full list is in `sources.py`).
- Connector type: `EXTERNAL_IMPORT`. Runs every 6 hours by default.
- Output: Report containers only (no entities, observables or relationships), one author
  Organization per agency.
- A self-contained connector (`main.py`, `sources.py`, `scrapers.py`). It uses the shared
  `microservices/` package for the PDF client and the report-type classifier, but not the
  connector kit.

## Expected utility

- **Coverage:** official government and CERT reporting across regions:
  - North America: CISA, CERT/CC, the Canadian Centre for Cyber Security;
  - Europe: NCSC UK, CERT-EU, ENISA and national CERTs of France, Germany, Poland, Austria,
    Switzerland, Belgium, the Nordics, the Baltics, Italy, Slovenia, Croatia and Bulgaria;
  - Asia-Pacific: the Australian Cyber Security Centre, JPCERT/CC, KrCERT/CC, TWCERT/CC,
    ThaiCERT, GovCERT.HK, CERT-In;
  - others: CERT-UA, CERT.br and FIRST.
- **Analyst use:**
  - one place to see what each national agency warned about, and when;
  - regional context: which vulnerabilities and campaigns a given country's CERT is flagging;
  - authoritative sources to cite in products, with a preserved copy of each advisory.
- **What it is not:** no indicators, CVE objects or vulnerability records. Advisories are
  stored as documents; CVE numbers and indicators stay in the text and the PDF. Some feeds
  are in the agency's own language (for example KrCERT/CC and part of TWCERT/CC).

## Design philosophy

- **One advisory, one Report, authored by the agency.** Each agency gets its own Organization
  identity, so Reports can be filtered by publisher and by country.
- **Feeds first, scrapers only where needed.** Most agencies publish a feed. ENISA and CERT-In
  do not offer a usable one, so they have small scrapers: the ENISA sitemap's
  `/publications/` URLs, and the CERT-In advisory and vulnerability-note listings for the
  current and two previous years.
- **Sources are data.** Agencies are listed in `sources.py`. Adding or removing one is a list
  change, and `REGIONAL_CYBERSECURITY_ENABLED_SOURCES` picks a subset at deploy time.
- **Live-page PDF.** Every Report carries the live advisory page rendered by the shared
  `pdf-renderer` service in its generic (readability) mode, so one approach works across 31
  different sites. A native PDF offered by the agency is not attached.
- **Render before writing.** The PDF is rendered before anything is written. If the renderer
  is unavailable, nothing is created and the advisory is tried again next run.
- **Dedup by URL.** An advisory counts as imported when a Report carries an External Reference
  with its URL. A reference with no Report (for example left by a failed Report write) does
  not count, so the advisory is tried again. A URL seen earlier in the same run is also
  skipped.
- **Dated or skipped.** An item with no date in the feed, the listing or the page is skipped,
  not stamped with the import time.
- **Bounded runs.** At most `REGIONAL_CYBERSECURITY_MAX_PER_SOURCE` new Reports per source per
  run, so one agency's large feed cannot crowd out the others. Scraped sources also stop after
  5 already-imported items in a row, so their long archives are not walked every run.
- **Visible per-source health.** After each run the connector writes a per-source summary
  (state, counts, last run, last new Report) to its OpenCTI connector state, so a silent
  source can be spotted without reading logs.
- **Official sources rank high.** Confidence defaults to 85 and the report type to
  `industry-alert`, reflecting that these are first-party government advisories.

## What it does

On every run the connector:

1. Opens a work record.
2. For each enabled source, in the order of `sources.py`:
   - **Feed sources:** fetches each feed and, for each entry with a link, skips it if its URL
     was seen this run or a Report already carries its URL as External Reference. An entry
     with no published or updated date is skipped. Otherwise it takes the entry title, date
     and summary (cut to 500 characters).
   - **Scraped sources:** lists candidate URLs (ENISA: sitemap, newest lastmod first; CERT-In:
     listing pages for three years), skips already-imported URLs and stops after 5 in a row.
     For each new URL it fetches the page to fill in a missing title, summary and date; a URL
     still without a date is skipped.
   - Renders the live page through `pdf-renderer`, with the agency name and date in the byline
     and `REGIONAL_CYBERSECURITY_PDF_RENDER_TIMEOUT` as the render timeout.
   - Asks the classifier service for a report type (see Settings).
   - Creates the External Reference and the Report (with an explicit id from its name and
     date), then attaches the PDF as `<slug>-live.pdf`.
   - Waits `REGIONAL_CYBERSECURITY_REQUEST_DELAY` seconds, and stops the source at
     `REGIONAL_CYBERSECURITY_MAX_PER_SOURCE` new Reports.
3. Closes the work with totals, writes the per-source summary to the connector state, then
   sleeps `REGIONAL_CYBERSECURITY_POLL_INTERVAL` seconds (6 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed or listing title; for scraped items without one, the page `h1` or `<title>`; else "Untitled Advisory" |
| Published | The feed's published or updated date; for ENISA the sitemap lastmod or the page's publish date; for CERT-In the listing date. An item with none is skipped. |
| Description | The feed summary, or for scraped items the page description, cut to 500 characters |
| Author | One Organization per agency (for example "Cybersecurity and Infrastructure Security Agency", "CERT-EU") |
| Marking | The source's own `tlp` in `sources.py` when set, else `REGIONAL_CYBERSECURITY_TLP` (TLP:CLEAR), on the Report and on the file |
| Confidence | 85 |
| External reference | The advisory URL, source = the agency name |
| File | `<url slug>-live.pdf` |
| Report type | From the classifier service when `CRUCIBLE_COLLECTOR_URL` is set; otherwise, or on error, `industry-alert` |

No labels, entities, observables or relationships are created. Reports are written with
`update=True` and an explicit id, `Report.generate_id(name, published)`: the same name-and-date
id OpenCTI derives, so Reports written before keep their ids and a retried write updates the
same Report.

## Errors and retries

| Situation | What happens |
|---|---|
| A feed or listing page cannot be fetched | Logged; that feed gives no entries this run; the next run tries again. |
| PDF renderer unavailable | That advisory fails before any write and is counted as an error; the run goes on; the next run retries it. |
| Renderer reached but no usable content | The Report is created without a PDF and a warning is logged. |
| Report or reference write fails | Counted as an error for the source. A reference written without its Report does not count as imported, so the next run retries the advisory. |
| No date for an item | Logged as a warning and counted as skipped; nothing is written. |
| Classifier error or timeout | The Report gets the default type. |
| Unknown scraper name in `sources.py` | Logged; that source is counted as one error. |
| TLP marking not found at start | The connector refuses to start. |
| Report type cannot be registered at start | A warning only. |
| Per-source state cannot be written | A warning only. |
| Any other error during a run | The traceback is logged; the next run starts as normal. |

## Settings

Environment variables override `config.yml`. An empty variable falls back to the default.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Regional Cybersecurity`, `regional-cybersecurity` | Connector name and scope |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `REGIONAL_CYBERSECURITY_POLL_INTERVAL` | `21600` | Seconds between runs |
| `REGIONAL_CYBERSECURITY_REQUEST_DELAY` | `2` | Seconds between requests and between written advisories |
| `REGIONAL_CYBERSECURITY_CONFIDENCE` | `85` | |
| `REGIONAL_CYBERSECURITY_REPORT_TYPE` | `industry-alert` | Default report type |
| `REGIONAL_CYBERSECURITY_TLP` | `TLP:CLEAR` | |
| `REGIONAL_CYBERSECURITY_MAX_PER_SOURCE` | `20` | New Reports per source per run; 0 = no limit |
| `REGIONAL_CYBERSECURITY_PDF_RENDER_TIMEOUT` | `120` | Seconds per render, passed to the renderer |
| `REGIONAL_CYBERSECURITY_ENABLED_SOURCES` | empty = all | Comma-separated source keys, for example `cisa,ncsc_uk,cert_eu` |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only, no call made |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

Source keys: `cisa`, `ncsc_uk`, `cccs`, `acsc`, `cert_eu`, `jpcert`, `ncsc_fi`, `cert_pl`,
`cert_at`, `govcert_ch`, `cert_be`, `cert_lv`, `govcert_hk`, `enisa`, `cert_in`, `cert_fr`,
`cert_bund`, `cert_se`, `cfcs_dk`, `csirt_it`, `si_cert`, `cert_hr`, `govcert_bg`, `cert_ee`,
`cert_cc`, `cert_br`, `first`, `cert_ua`, `krcert`, `twcert`, `thaicert`.

## Deploying

1. Put the folder next to the shared `microservices/` folder. The shipped
   `docker-compose.yml` mounts it read-only at `/microservices`; the connector does not start
   without it. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. For a first test, set `REGIONAL_CYBERSECURITY_ENABLED_SOURCES` to two or three keys and
   `REGIONAL_CYBERSECURITY_MAX_PER_SOURCE=3`. Check the results, then widen.

## Expected volume

- **Each run:** at most `MAX_PER_SOURCE` (20) new Reports per enabled source, so at most about
  620 across all 31 sources. After the first runs, only advisories published since the
  previous run are new.
- **First runs:** there is no age limit. Each run imports up to 20 items per source from
  whatever its feed holds, and scraped sources keep backfilling their archives (ENISA
  publications, three years of CERT-In) 20 at a time until 5 already-imported items in a row
  are met.
- **Load on the sites and platform:** every feed is fetched each run, and every feed entry
  costs one External Reference lookup, plus one Report lookup when the reference exists.
  CERT-In costs several listing-page requests per run.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Regional Cybersecurity.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "Regional Cybersecurity run" per poll interval, with "Complete: X ingested,
     Y already present, Z errors".
3. **Per-source health.** Read the connector's state (`regional_status`).
   - *Expect:* each enabled source with `state: ok`, a recent `last_run`, and a `last_report`
     that is not months old for busy agencies such as CISA or CERT-FR.
4. **Log.** Read `docker logs <container>`.
   - *Expect:* "[<key>] <label>: N entries" and "[<key>] Done: ..." per source.
   - *Problems:* repeated "HTTP GET failed" for one source (feed moved), or every source
     failing (network or renderer).

### The data is right

5. **Fresh advisories arrive.** Pick a recent CISA advisory that is at least one poll interval
   old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report, authored by "Cybersecurity and Infrastructure Security
     Agency".
6. **Report fields.**
   - *Expect:* the published date matches the advisory, the marking is TLP:CLEAR, the
     confidence is 85, and the external reference is the advisory URL.
7. **PDF.** Open the attached file.
   - *Expect:* the advisory text, readable, with the agency and date in the header.
8. **Scraped sources.** Check a recent ENISA publication and a CERT-In advisory.
   - *Expect:* one Report each, with a sensible title and date.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next run reports earlier advisories as "already present".
10. **One per URL.** Search one advisory title.
    - *Expect:* exactly one Report from this connector.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start with an import error | `microservices/` is not mounted |
| One source always shows 0 entries | Its feed URL moved or now blocks the client |
| Many errors across all sources | `pdf-renderer` unreachable |
| Reports without PDFs for one agency | Its pages render no readable article (generic extraction) |
| Advisories dated at the import time | The feed or page carries no usable date |
| Old ENISA publications appear as new | The sitemap lastmod is an edit date, used when the page has no publish date |

## Known limitations

- There is no freshness gate. First runs backfill whatever each feed and scraper exposes.
  Items with no date are skipped, so an agency that never dates its items is never imported.
- ENISA dates come from the sitemap `lastmod` (an edit date) unless the page shows a publish
  date, so some ENISA Reports carry a later date than the real publication.
- An advisory URL already carried by a Report of any other connector is never imported here.
  If the Report lookup itself fails, an existing External Reference counts as imported.
- The Report id comes from the title and published date. Two advisories with the same title
  and published date are merged into one Report.
- The classifier is sent only the summary (at most 500 characters), not the advisory text.
- A renderer outage does not stop the run: every new advisory is tried and counted as an
  error.
- For scraped sources, the page is fetched once for metadata and loaded again by the renderer.
- Dependencies other than `pycti` are not pinned in `requirements.txt`.
- No dry-run mode.

## Tests

```
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider -q test_unit.py test_main.py
```

Both files are offline (no network). `test_main.py` covers the run logic with OpenCTI and the
renderer mocked: dedup needs a Report carrying the reference (a lone reference is retried, a
failed lookup counts as imported), the explicit Report id, the render timeout passed, the
per-source marking, and undated feed and scraped items skipped.

`test_unit.py` covers the helper functions:

- the source registry (unique snake_case keys, every source has a feed or a known scraper,
  no empty feed URLs);
- page title extraction (h1 first, `<title>` with site suffixes removed, default title);
- description extraction (Drupal field, meta tags, first long paragraph, 500-character cut);
- finding a direct PDF link on a page;
- page enrichment (title, summary, ENISA date, PDF link);
- the CERT-In listing date pattern;
- PDF file names from URLs;
- published-date parsing, including no date (None);
- summary truncation;
- the per-source limit (0 = no limit).
