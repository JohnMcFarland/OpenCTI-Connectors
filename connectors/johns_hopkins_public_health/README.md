# Johns Hopkins Public Health connector

Imports new news articles from the [Johns Hopkins Bloomberg School of Public Health](https://publichealth.jhu.edu)
into OpenCTI. Each article becomes one Report with a PDF of the article attached.

- Source: the school's public sitemap (`/sitemap.xml` and its sub-sitemaps) and the article
  pages, loaded in a headless browser. No account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** news and expert commentary from a leading public health school: outbreaks and
  infectious disease, health security, vaccines, environmental health, gun violence, drug
  policy and health policy. Articles from the school's centers are included.
- **Analyst use:**
  - expert context on health threats and policy;
  - timelines ("when did public health experts start warning about this?");
  - citable sources, with a preserved copy of the article.
- **What it is not:** no structured data and no indicators. The school's events, admissions and
  fundraising posts are skipped.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It adds no
  labels, entities or relationships. Topics from the page go into the description.
- **Discover through the sitemap.** The site has no usable feed. The sitemap lists every article
  with a `lastmod`, so the connector can pick the pages worth opening without crawling.
- **Open only what can be new.** A page is opened only when its `lastmod` and the year in its URL
  both fall inside the freshness window, and at most 50 pages a run, newest change first. This
  keeps browser load low.
- **A browser only where needed.** The sitemap is read with a plain HTTP client first. Article
  pages need a browser, so they are loaded in headless Chromium in a child process with a hard
  time limit. A stuck browser is ended and cannot stop the poll loop. The browser only fetches;
  the shared `pdf-renderer` makes the PDF from the cleaned article body.
- **Never work around bot protection.** A challenge page or HTTP 401/403/429/503 ends the
  browser run. When nothing could be read, the run is recorded in OpenCTI as a work item in
  error, so a blocked source does not look like an idle one.
- **Real dates only.** The date comes from the page (JSON-LD `datePublished`, the page's publish
  field, or meta tags). The sitemap `lastmod` is not used as a date, because an edit to an old
  article changes it. An article with no date is skipped.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI is
  skipped before any PDF is made.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, the cap, the run
  loop and dry runs. This connector holds only what is specific to the site.

## What it does

On every run the connector:

1. Reads `/sitemap.xml` and its sub-sitemaps on the same host (up to 3 levels). If a plain read
   fails, it switches to the browser for the rest of the sitemap.
2. Keeps article URLs (`/{year}/...` or `/{center}/{year}/...`) whose `lastmod` and URL year can
   be inside `CONNECTOR_MAX_AGE_DAYS`. Pages without a `lastmod` are left out.
3. Opens up to 50 of them in headless Chromium, newest change first, with
   `CONNECTOR_REQUEST_DELAY` seconds between pages. A page that redirects to another site is
   treated as unreadable.
4. Parses each page: title, date, summary and topics from JSON-LD or the page fields, and the
   article body with navigation, share, tag and related-content blocks removed.
5. Skips unreadable pages, promotion posts (`JOHNS_HOPKINS_PUBLIC_HEALTH_PROMO_EXCLUDE`), stale
   or undated articles, pages with no body, and articles already in OpenCTI.
6. Sends the body HTML to the `pdf-renderer` (`/render/html`), writes the Report with the PDF
   attached and queues the report-type job. Waits `CONNECTOR_REQUEST_DELAY` seconds between
   items.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, 24 hours by default.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page headline, without the site suffix |
| Published | The article date from the page (UTC) |
| Description | `[<topics>] <summary>`, at most 2,000 characters |
| Author | Organization "Johns Hopkins Bloomberg School of Public Health" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL ("Source article on publichealth.jhu.edu") |
| File | `jhsph-<slug>.pdf`. When the body has under 200 characters of text, the PDF holds the summary and a note. |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Bot protection refuses the sitemap, or every page | Nothing tries to get past it. The run is a work item in error with the reason; the next run tries again. |
| The sitemap lists no article URLs | Same: a work item in error. |
| Part of the sitemap unreadable | Logged; the parts read are used. |
| One page unreadable | Logged and skipped; the next run retries it while it is fresh. |
| Browser hangs | The child process is ended at its time limit; pages finished before that are kept. |
| pdf-renderer down or busy | The run stops at that article and writes nothing for it; the next run retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Jobs wait in `/state/classify-queue`, which survives restarts. |
| Invalid promotion regex | The connector refuses to start. |
| TLP marking not found | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Johns Hopkins Public Health`, `johns_hopkins_public_health` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between runs |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between page loads and between items |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also decides which pages are opened |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Johns Hopkins Bloomberg School of Public Health` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `JOHNS_HOPKINS_PUBLIC_HEALTH_BASE_URL` | `https://publichealth.jhu.edu` | Site root |
| `JOHNS_HOPKINS_PUBLIC_HEALTH_PLAYWRIGHT_NAV_TIMEOUT` | `60000` | Browser navigation timeout, in milliseconds |
| `JOHNS_HOPKINS_PUBLIC_HEALTH_RENDER_RETRIES` | `3` | Navigation tries per page |
| `JOHNS_HOPKINS_PUBLIC_HEALTH_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive title regex of promotion posts; `off` turns it off |

Older versions read `JOHNS_HOPKINS_PUBLIC_HEALTH_*` names for the poll interval, delay, cap,
confidence, type, TLP and author. These are ignored now; use the kit names.

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's account needs the right
   to update Reports, for the report-type step.
3. The image is based on the Playwright image and includes Chromium. Keep the `playwright` pip
   version equal to the image tag.
4. The compose file sets `init: true` (reaps leftover browser processes) and a 2 GB memory
   limit, because Chromium runs in the container.
5. Start with `CONNECTOR_MAX_REPORTS=3` and check the results, then set it to `0`.

## Expected volume

- **Each run:** at most 50 article pages opened; only those changed inside the 7-day window.
- **New Reports:** the articles published in the last day or so; typically a handful.
- **First run:** only articles from the last 7 days.
- **Load on the site:** the sitemap files, then up to 50 browser page loads, 3 seconds apart, once
  a day. Pages are opened before the dedup check, so recently changed pages are reopened every
  run while they stay inside the window.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Johns Hopkins Public Health.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one work per day, completed. A work in error names the reason (for example bot
     protection).
3. **Log.** Read `docker logs opencti-connector-johns-hopkins-public-health`.
   - *Expect:* "Fetched N items; sitemap articles: ..., pages opened: ..., pages failed: ..." and
     a "Run complete" line.

### The data is right

4. **Fresh articles arrive.** Open the newest article on publichealth.jhu.edu that is at least a
   day old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the published date matches the article's date, the author is the school, the
     marking is TLP:CLEAR, and the description starts with the topics in brackets.
6. **PDF.** Open the attached file.
   - *Expect:* the full article body without navigation, share buttons or related stories. A PDF
     with only the summary and "Article body not available from source." means the body was not
     found.
7. **Promotions skipped.** Find a "save the date" or "register now" post.
   - *Expect:* no Report for it.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* the next run counts imported articles as "already present" and writes none.
9. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Daily works in error with "refused by the site's bot protection" | The site blocks the browser from this host |
| Works complete but "pages failed" equals "pages opened" | Navigation timeouts; raise the navigation timeout or check the network |
| Reports with summary-only PDFs | The page layout changed (content selectors) |
| Articles skipped as undated | The page no longer carries JSON-LD or a publish date |
| Container restarts or is killed | Memory: Chromium needs the 2 GB limit |

## Known limitations

- No archive backfill: articles older than 7 days at first run are never imported.
- At most 50 pages are opened per run. On a day with more recent changes, the oldest changes
  wait, and may age out of the window.
- Pages without a `lastmod` in the sitemap are never opened.
- An old article that is edited is reopened, then skipped as stale. Its new content is not
  imported.
- Bot protection can stop the connector entirely; it does not try to get past it.
- On the first run after a start, Reports already present with only the default type are queued
  for classification again.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live site, writes nothing
```

The tests cover:

- date parsing, and that the Report id is the same as before;
- a run that writes one Report, and an article already present that is not rendered;
- a blocked source and all pages failing, both recorded as works in error;
- an empty sitemap (an error) versus no new articles (not an error);
- sitemap indexes and bad XML, and the switch from a plain read to the browser;
- the skip reasons and an off-site redirect;
- the browser child process: page loading, the time limit, failures and reading its output;
- the scope and freshness window;
- page parsing from JSON-LD, and that an undated page stays undated.
