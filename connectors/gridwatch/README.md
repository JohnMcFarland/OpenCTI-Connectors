# Gridwatch OpenCTI Connector

External-import connector that collects official statistics publications on
crime connected to migration in the US and Europe into OpenCTI as Report
containers: one Report per new publication (statistical report, release,
monthly update, press or news release), each with a PDF attached.

Sources are profiles in `sources.yml`, one per publisher. Each Report is
authored by its publisher's Organization (for example "Bundeskriminalamt" or
"Danmarks Statistik"), not by the connector.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit applies the freshness gate and the cap, makes the deterministic Report id,
renders PDFs through the shared `pdf-renderer`, sets the marking, queues the
report-type classification and runs the poll loop and the dry run.
`main.py` holds the multi-source parts and `sources.py` the profile loader and
parsers.

- **Discovery kinds** (per profile):
  - `feed`: RSS or Atom feed.
  - `listing`: an HTML list page; links and dates come from CSS selectors
    (`item_selector`, `link_selector`, `date_selector`, `summary_selector`) or,
    without `item_selector`, from links matching `link_re` dated by the text
    around them.
  - `sitemap`: a sitemap or sitemap index (gzip allowed); URLs matching
    `link_re`, dated from the URL (`url_date_re`) or `<lastmod>`.
  - `pdf_on_page`: PDF links on a page matching `pdf_link_re`; each PDF is one
    publication, dated by its `Last-Modified` header.
  - `watched_page`: a page that is updated in place. `update_date_re` finds the
    stated data date ("between June 1, 2011, and November 30, 2026"); the latest
    one is the update date. One Report per update: the Report id comes from
    `URL + "#" + YYYY-MM-DD`.
- **Filters.** `include` keeps an item when any term occurs in its title,
  summary or URL; `exclude` drops it. Matching folds accents and case, so ASCII
  terms match German, Swedish, Danish, French and Dutch spellings.
- **Dates.** ISO 8601, `30.11.2026`, `Dec 04 2026`, `November 30, 2026`, and
  day-month-year with month names in English, German, French, Dutch, Danish
  and Swedish. With `date_from_page: true`, items the discovery could not date
  are dated from the page (published-time meta tags, JSON-LD, `<time>`).
- **Body.** The page is loaded and the body taken from `content_selectors`
  (default `article`, `main`, `#content`, `body`) minus `strip_selectors`, or
  from embedded JSON (`body_json_key`) for script-rendered pages. A body under
  200 characters falls back to the summary (kit rule).
- **Publisher PDFs.** When the publication is itself a PDF, or its page links
  the main PDF (`pdf_link_selector`), that PDF is downloaded and attached
  instead of a rendered one: http(s) only, only hosts in the profile's
  `allowed_hosts` (also for every redirect, followed by hand), at most
  `GRIDWATCH_PDF_MAX_MB`, and the body must start with `%PDF`. A refused PDF
  falls back to rendering the page body or summary.
- **Isolation.** A profile that fails (network, HTTP error, parse error) is
  logged and skipped; the other profiles still run. An invalid profile in
  `sources.yml` is logged at start and left out.
- **Forward-only.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7), and
  undated items, are skipped. There is no backfill.

## Sources

| Profile | Publisher | Kind | Discovery URL | Filter |
|---|---|---|---|---|
| `bka_zuwanderung` | Bundeskriminalamt | pdf_on_page | bka.de Lagebild "Kriminalitaet im Kontext von Zuwanderung" page | PDF links containing "zuwanderung" |
| `bra` | Brottsforebyggande radet | sitemap | `bra.se/sitemapindex.xml` (reports and news archive) | migration terms (sv) |
| `dst` | Danmarks Statistik | listing | publications by subject: Kriminalitet, Befolkning | crime terms, "Indvandrere i Danmark" |
| `ssmsi` | SSMSI (French Interior Ministry) | listing | `interieur.gouv.fr/Interstats/Actualites` | all |
| `europol` | Europol | feed | `europol.europa.eu/cms/api/rss/news` (undated; dated from page) | migrant smuggling, THB, document fraud |
| `frontex` | Frontex | feed | news-release Atom feed | irregular migration, smuggling, operations |
| `texas_dps` | Texas Department of Public Safety | watched_page | Texas criminal illegal noncitizen data page | n/a |
| `ice` | U.S. Immigration and Customs Enforcement | feed | ICE RSS: Enforcement and Removal, Human Smuggling/Trafficking, Document and Benefit Fraud | all |
| `cbp` | U.S. Customs and Border Protection | listing | national media releases | monthly update, encounters, smuggling |
| `ussc` | United States Sentencing Commission | pdf_on_page | Quick Facts: illegal reentry, alien smuggling, non-U.S. citizens | Quick Facts PDFs |
| `uk_home_office` | Home Office | feed | gov.uk research-and-statistics Atom (Home Office, published statistics) | immigration terms |
| `cbs` | Centraal Bureau voor de Statistiek | feed | CBS RSS "Veiligheid en recht" | migration background terms (nl) |
| `bmi_pmk` | Bundesministerium des Innern | pdf_on_page | BMI "Politisch motivierte Kriminalitaet" page | PDF links containing "pmk" |

Some publisher sites refuse requests from some networks or from non-browser
clients (bka.de, bmi.bund.de, interieur.gouv.fr). Those profiles log a
discovery error per poll and the other profiles are not affected.

### Adding a profile

Add an entry under `profiles:` in `sources.yml` and restart the container (the
file is mounted read-only; no rebuild). Required keys: `name`, `kind`, `urls`,
`allowed_hosts`. Check it without OpenCTI:

```
GRIDWATCH_ONLY=<new_id> python main.py --dry-run
```

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, publication URL)`; for a watched page, the URL
  plus `#YYYY-MM-DD` of the update. An existing Report is skipped before
  anything is downloaded or rendered (`update=False`).
- **Name:** the publication title. **Published:** the publication date.
- **Description:** the feed or listing summary, else the page description
  (at most 2,000 characters).
- **Author:** the profile's publisher Organization (`name`, `description`),
  created once and cached. **Marking:** TLP:CLEAR on the Report and file.
  **Confidence:** 50.
- **External References:** the publication URL; the publisher PDF URL when one
  was attached.
- **File:** `gridwatch-<profile>-<slug>.pdf`: the publisher's PDF, or the page
  rendered by `pdf-renderer`.
- **Report type:** written as `open-source-reporting`, then set by the shared
  background classify worker when `CRUCIBLE_COLLECTOR_URL` is set (see the kit
  README). The service account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. The connector-kit settings have the same names in every kit
connector. The Report author comes from each profile, so `REPORT_AUTHOR_NAME`
is not used.

| Variable | Default | Description |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | (none) | Platform URL and the token of the service account "[C] Gridwatch". |
| `CONNECTOR_ID` | (none) | Unique connector ID (`uuidgen`). |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Gridwatch`, `gridwatch` | Connector name and scope. |
| `CONNECTOR_POLL_INTERVAL` | `3600` | Seconds between polls. |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between items and between page lookups during discovery. |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = unlimited, 3 for a bounded test. |
| `CONNECTOR_DRY_RUN` | `false` | `true`: print what would be written; write nothing. |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate. |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service. |
| `PDF_RENDER_TIMEOUT` | `120` | Render timeout in seconds. |
| `REPORT_CONFIDENCE` | `50` | OpenCTI confidence. |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first. |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and file. |
| `CRUCIBLE_COLLECTOR_URL` | (empty) | Classifier service base URL; empty = default type only. |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier falls back. |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume). |
| `GRIDWATCH_SOURCES_FILE` | `sources.yml` | Profile registry, relative to `main.py` or absolute. |
| `GRIDWATCH_ONLY` | (empty) | Comma-separated profile ids to run; empty = all enabled. |
| `GRIDWATCH_PDF_MAX_MB` | `50` | Size cap for publisher PDFs. |
| `GRIDWATCH_HTTP_TIMEOUT` | `60` | Seconds per source request (pages, feeds, PDFs). |

## Failure handling

- **Profile discovery error:** logged with the profile id; the other profiles
  run. When every profile fails, the cycle is skipped.
- **Page not loadable:** the Report is written from the summary.
- **Publisher PDF refused** (host, size, type, HTTP status): logged; the page
  is rendered instead.
- **pdf-renderer unavailable:** the run stops at that item; the next poll
  retries. **Renderer refusal (403/422):** the item is skipped.

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the sources, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host; the `pdf-renderer` service must be
  reachable on the same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies
  `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it
  to `0`.
