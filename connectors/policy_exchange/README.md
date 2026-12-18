# Policy Exchange connector

Imports new publications from [Policy Exchange](https://policyexchange.org.uk), a UK
centre-right think tank, into OpenCTI. Only publications on immigration, crime, policing,
extremism and security are kept by default. Each publication becomes one Report with a PDF of
the publication page attached.

- Source: the site's publications sitemap (`/publications-sitemap.xml`) and each publication
  page, public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs every 12 hours by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** UK policy proposals and research on immigration and asylum, small-boat
  crossings, borders, crime, policing, prisons and sentencing, terrorism, extremism and
  Islamism, grooming gangs and national security.
- **Analyst use:** keeps a searchable, dated record of what this think tank argued and when.
  This is useful for:
  - background on UK policy debates and the positions put forward in them;
  - timelines ("when was this proposal first made?");
  - sourcing finished products with a citable URL, a preserved copy of the summary, and a
    link to the full report PDF.
- **Why a PDF:** pages change or disappear. The attached PDF is the publication page as it
  stood when imported.
- **What it is not:** no indicators and no structured threat data. It is open-source policy
  reporting from an advocacy organization, for reading, search and citation.

## Design philosophy

- **One publication, one Report.** The Report is a container for the source document. It
  does not interpret it or add labels, entities or relationships of its own.
- **The sitemap, because the feeds are empty.** The site's RSS feed and its WordPress REST
  API carry only a few legacy posts; publications are a separate content type that only the
  sitemap lists.
- **The sitemap date bounds the work.** Only entries whose `lastmod` falls inside the
  freshness window are loaded. A publication cannot be published after it was last modified,
  so older entries are never fetched. No cursor is kept; the Report id check makes
  re-reading the window safe.
- **A topic filter, not the whole think tank.** Most of the output is outside the
  collection focus (economics, energy, education). A publication is kept when its title or
  subtitle matches the scope regex, or its text matches it at least 3 times. `off` keeps
  everything.
- **Promotions are not publications.** Events, podcasts, vacancies and fundraising notices
  are skipped by a title and URL rule.
- **The summary in the PDF, the full report by link.** The page's summary text is rendered
  to PDF. The full report PDF stays on the publisher's site and is linked as a second
  External Reference.
- **An honest User-Agent.** The site's edge drops some browser-like agents; a plain client
  name is accepted.
- **Bad settings fail closed.** An invalid regex stops the connector at start with a clear
  message.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to the source.

## What it does

On every poll the connector:

1. Fetches each sitemap in `POLICY_EXCHANGE_SITEMAP_URLS` and merges the entries.
2. Loads every publication page whose `lastmod` is inside the window
   (`CONNECTOR_MAX_AGE_DAYS`, 7 days by default), `CONNECTOR_REQUEST_DELAY` seconds apart. An
   entry without a usable `lastmod` is loaded too. From each page it reads:
   - the title and subtitle (page headings, else the Open Graph title);
   - the publication date (the date shown on the page, else JSON-LD `datePublished`);
   - the body (the page's text blocks before the "Related" block);
   - the first link to a `.pdf` file (the full report).
3. Drops pages outside the topic scope (`POLICY_EXCHANGE_SCOPE_REGEX`).
4. Skips the following:
   - pages that failed to load (retried next poll) or have no title;
   - promotions matching `POLICY_EXCHANGE_PROMO_EXCLUDE` (on the title and URL path);
   - publications with no date or a date older than the window;
   - publications already in OpenCTI (looked up by Report id).
5. For each remaining publication, it sends the body HTML to the shared `pdf-renderer`
   service (`POST /render/html`). A body under 200 characters is replaced by the summary
   with the note "Article body not available from source."
6. Writes the Report with the PDF attached, queues it for the report-type classifier (when
   configured), then waits `CONNECTOR_REQUEST_DELAY` seconds.
7. Sleeps `CONNECTOR_POLL_INTERVAL` seconds, which is 12 hours by default.

Each poll is one OpenCTI work item, "Policy Exchange poll".

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The page title, then `: <subtitle>` when there is one |
| Published | The date shown on the page, else JSON-LD `datePublished` (UTC) |
| Description | The first 600 characters of the body text, else the Open Graph description |
| Author | Organization "Policy Exchange" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External references | The publication URL; the full report PDF when the page links one |
| File | `policy-exchange-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, publication URL)`: one Report per publication, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| One sitemap unreachable or unparseable | Logged; the other sitemaps are used. |
| Every sitemap unreachable | The poll is skipped; the next poll tries again. |
| A publication page fails to load (network error or non-200) | Skipped this poll with the reason logged; loaded again next poll while it is in the window. |
| PDF renderer down or busy | The run stops at that publication and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That publication is logged and skipped. |
| Classifier service down or erroring | The Report keeps `open-source-reporting`. The job waits in `/state/classify-queue` (survives restarts) and is retried every 5 minutes. |
| Invalid scope or promotion regex | The connector refuses to start and says why. |
| TLP marking not found at startup | The connector refuses to start. |
| Sitemap unreachable at startup | Logged; the connector starts anyway. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Policy Exchange`, `policy_exchange` | |
| `CONNECTOR_POLL_INTERVAL` | `43200` | Seconds between polls (12 hours) |
| `CONNECTOR_REQUEST_DELAY` | `2` | Seconds between page loads and between items |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, and the sitemap window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Policy Exchange` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Tries when the classifier answers with its own fallback, 30 minutes apart |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `POLICY_EXCHANGE_SITEMAP_URLS` | `https://policyexchange.org.uk/publications-sitemap.xml` | Sitemaps, comma-separated |
| `POLICY_EXCHANGE_SCOPE_REGEX` | see `config.yml` | Case-insensitive topic regex; `off` keeps every publication |
| `POLICY_EXCHANGE_SCOPE_MIN_BODY_HITS` | `3` | Body matches that put a publication in scope without a title match |
| `POLICY_EXCHANGE_PROMO_EXCLUDE` | see `config.yml` | Case-insensitive regex on title and URL path; `off` turns it off |
| `POLICY_EXCHANGE_USER_AGENT` | an identifying client name | User-Agent for all requests |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network. `docker-compose.yml` mounts
   `microservices/` read-only and `./state` for the classify queue.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** one sitemap request, then one page request for every publication modified
  in the last 7 days, in scope or not, imported or not.
- **Rate:** the think tank publishes a few pieces a week, and the topic filter keeps a part
  of them, so most polls write zero to a few Reports.
- **First run:** only publications from the last 7 days.
- **Load on the site:** the sitemap plus a handful of page requests every 12 hours, 2 seconds
  apart.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Policy Exchange.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs opencti-connector-policy-exchange`.
   - *Expect:* at startup "Sitemap reachable at ...: N entries"; per poll a line "N sitemap
     entries, M inside the 7-day window loaded, K in topic scope" and a "Run complete" line.
   - *Problems:* repeated "Failed to read sitemap" or "publication page unavailable".

### The data is right

4. **In-scope publications arrive.** Find a publication from the last week on
   policyexchange.org.uk whose title is about crime, immigration or security. Search its title
   under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the name is the title and subtitle, the published date matches the page, the
     author is "Policy Exchange", the marking is TLP:CLEAR.
   - Two external references when the page offers a report download: the page and the PDF.
6. **PDF.** Open the attached file.
   - *Expect:* the publication's summary text, without the related-publications grid.
7. **Out-of-scope skipped.** Find a recent publication on, for example, energy or education.
   - *Expect:* no Report for it (unless its text mentions the scope terms 3 or more times).
8. **Promotions skipped.** Find a recent event or podcast page.
   - *Expect:* no Report for it.
9. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

10. **Re-run.** Restart the container.
    - *Expect:* the next work writes no Reports for publications already imported.
11. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI. It still loads
      the sitemap and the pages in the window.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Works complete with "0 sitemap entries" | Sitemap URL moved or blocked |
| Entries loaded but every page "unavailable" | The site's edge is refusing the User-Agent |
| Pages loaded but none in scope for weeks | The page layout changed and the body or title is no longer found |
| Reports with summary-only PDFs | The page's text blocks changed markup (`elementor-widget` types) |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- The PDF holds the page's summary, not the full report. The full report is only linked.
- Every poll reloads every page modified inside the window, including those already
  imported, because scope is decided from the page before the dedup check.
- Pages outside the topic scope are dropped silently; they are not counted in the run line's
  "skipped" figure.
- No archive backfill: publications older than 7 days at first run are never imported.
- Only the first `.pdf` link on the page is taken as the full report; a page with several
  downloads may link the wrong one.
- The scope regex is English keyword matching. It misses publications that discuss the
  topics in other words, and can admit ones that only mention them.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live site, writes nothing
```

The tests cover:

- sitemap parsing and the `lastmod` window;
- publication page parsing (title, subtitle, date, body, PDF link);
- the topic scope filter;
- the promotion filter;
- page loading inside the window, with scope applied;
- the article built from a page and the skip reasons;
- one item end to end. This test imports a kit test helper
  (`microservices/test_report_connector.py`) that is not in the published `microservices/`
  folder, so it fails until that file is added. The other six tests pass.
