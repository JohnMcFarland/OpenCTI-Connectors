# NATO CCDCOE OpenCTI Connector

External-import connector that ingests news, publications and the national
strategy database of the [NATO CCDCOE](https://ccdcoe.org) into OpenCTI as
Reports, one per page, with PDFs attached.

## How it works

Built on the shared connector kit (`microservices/report_connector.py`): the
kit writes the Reports, makes and attaches the PDF, sets the report type in the
background, applies the freshness gate and the cap, and runs the poll loop.
`main.py` holds only the site-specific parts.

- **Three listings,** read with a plain HTTP client (the site renders its pages on
  the server, so no browser is needed): `/news/{year}`, `/library/publications`
  and `/library/strategy-and-governance` (one Report per country section).
- **Freshness gate.** Items older than `CONNECTOR_MAX_AGE_DAYS` (default 7) and
  undated items are skipped. Publications are dated only to the month (from the
  PDF's upload path) and strategies only to the year; they count as fresh until
  the gate's days have passed after that month or year ends. The Report's date
  is the first day of that month or year.
- **Promotion filter.** The Centre's own calls for papers, registration and
  recruitment news posts are skipped by title (`CCDCOE_PROMO_EXCLUDE`).
- **Body.** Read from the detail page, only for fresh items not yet in OpenCTI.
- **PDF.** The shared `pdf-renderer` makes it from that body (`POST /render/html`).
- **Publisher PDF.** A publication's own PDF is downloaded and attached as a
  second file.

## Report shape

- **ID:** `uuid5(NAMESPACE_URL, article URL)`, the same as the earlier version
  of this connector, so articles already in OpenCTI are recognised and skipped.
- **Author:** "NATO CCDCOE". **Marking:** TLP:CLEAR on the Report and its files.
  **Confidence:** 75.
- **External Reference:** the article URL ("Source page on ccdcoe.org").
- **Files:** `nato-ccdcoe-<slug>.pdf`, plus the publisher's PDF under its own name.
- **Report type:** written as `open-source-reporting`, then set by the kit's
  background worker when `CRUCIBLE_COLLECTOR_URL` is set. The connector's
  account needs the right to update Reports.
- **No labels, entities, observables or relationships.**

## Failure handling

- **One listing unreadable:** logged; the others are still processed.
- **Detail page unreadable:** the item is skipped; the next poll retries it.
- **Publisher PDF not downloadable (or over 50 MB):** the Report is written
  without it and the failure is logged; it is not retried.
- **pdf-renderer unavailable or busy:** the run stops at that item and writes
  nothing for it; the next poll retries it.
- **Renderer refuses the content (HTTP 403/422):** the item is logged and skipped, unless
  the publisher's PDF can be attached in place of the rendered page.

## Configuration

Environment variables (in `docker-compose.override.yml`) take precedence over
`config.yml`. The connector-kit settings (`CONNECTOR_*`, `PDF_*`, `REPORT_*`,
`CLASSIFY_*`, `CRUCIBLE_COLLECTOR_URL`) have the same names in every kit
connector and are listed with their defaults in `docker-compose.yml`. Earlier
versions used `CCDCOE_*` names for poll interval, delay, cap, confidence, type,
TLP and author; those names are no longer read.

| Variable | Default | Description |
|---|---|---|
| `CCDCOE_BASE_URL` | `https://ccdcoe.org` | Site root. |
| `CCDCOE_RENDER_RETRIES` | `3` | Download tries for a publisher PDF. |
| `CCDCOE_PROMO_EXCLUDE` | see `docker-compose.yml` | Title regex of promotion posts; `off` = rule off. |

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
