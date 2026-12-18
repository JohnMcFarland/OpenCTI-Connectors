# Johns Hopkins Public Health OpenCTI Connector

External-import connector that ingests news articles from the
[Johns Hopkins Bloomberg School of Public Health](https://publichealth.jhu.edu)
into OpenCTI as Reports, one per article, each with a PDF attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **Discovery.** `/sitemap.xml` and its sub-sitemaps, read with a plain HTTP
  client, else with the browser. In scope: `/{year}/...` and `/{center}/{year}/...`.
- **Article pages need a browser.** They are opened in headless Chromium, in a
  child process with a hard time limit (`browser_fetch.py`), so a stuck browser
  cannot stop the poll loop. The browser only fetches; the shared
  `pdf-renderer` makes the PDF from the article body (`POST /render/html`).
- **Only recent pages are opened:** those whose sitemap `lastmod` and URL year
  can be inside `CONNECTOR_MAX_AGE_DAYS` (default 7), at most 50 per run.
- **Freshness gate.** The date comes from the page. An article with no date is
  skipped, never stamped with the run time.
- **Promotion filter.** The publisher's own event, recruitment and sales posts
  are skipped by title (`JOHNS_HOPKINS_PUBLIC_HEALTH_PROMO_EXCLUDE`).

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`, the same as the earlier version
  of this connector, so articles already in OpenCTI are recognised and skipped.
- **Author:** "Johns Hopkins Bloomberg School of Public Health". **Marking:** TLP:CLEAR on the Report and its files.
  **Confidence:** 50.
- **External Reference:** the article URL ("Source article on publichealth.jhu.edu").
- **File:** `jhsph-<slug>.pdf`.
- **Report type:** written as `open-source-reporting`, then set by the kit's
  background worker when `CRUCIBLE_COLLECTOR_URL` is set. The connector's
  account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **Bot protection refuses the sitemap or every page:** nothing tries to get
  past it. The run is recorded in OpenCTI as a work item **in error** with the
  reason; the next poll tries again. The site has answered with a bot-protection
  challenge, so check that work item first when no Reports arrive.
- **One page unreadable:** logged and skipped; the next poll retries it.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped.

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. The connector-kit settings (`CONNECTOR_*`, `PDF_*`, `REPORT_*`,
`CLASSIFY_*`, `CRUCIBLE_COLLECTOR_URL`) have the same names in every kit
connector and are listed with their defaults in `docker-compose.yml`. Earlier
versions used `JOHNS_HOPKINS_PUBLIC_HEALTH_*` names for poll interval, delay, cap, confidence, type,
TLP and author; those names are no longer read.

| Variable | Default | Description |
|---|---|---|
| `JOHNS_HOPKINS_PUBLIC_HEALTH_BASE_URL` | `https://publichealth.jhu.edu` | Site root. |
| `JOHNS_HOPKINS_PUBLIC_HEALTH_RENDER_RETRIES` | `3` | Navigation tries per page. |
| `JOHNS_HOPKINS_PUBLIC_HEALTH_PLAYWRIGHT_NAV_TIMEOUT` | `60000` | Browser navigation timeout in milliseconds. |
| `JOHNS_HOPKINS_PUBLIC_HEALTH_PROMO_EXCLUDE` | see `docker-compose.yml` | Title regex of promotion posts; `off` = rule off. |

## Running and tests

```
python -m pytest -q test_main.py      # offline
python main.py --dry-run              # reads the site, writes nothing
```

## Deployment

- The connector folder sits next to the shared `microservices/` folder in the
  compose project of the OpenCTI host; the `pdf-renderer` service must be on the
  same Docker network.
- A local `docker-compose.override.yml` (never committed) supplies `OPENCTI_URL`,
  `OPENCTI_TOKEN`, `CONNECTOR_ID` and `CRUCIBLE_COLLECTOR_URL`.
- Start with `CONNECTOR_MAX_REPORTS=3`, check the Reports and PDFs, then set it to `0`.
