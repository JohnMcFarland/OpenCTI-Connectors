# Microsoft Security Research connector

Imports research posts from the [Microsoft Security
Blog](https://www.microsoft.com/en-us/security/blog/content-type/research/) into OpenCTI. Each
post becomes one Report with a PDF of the live article page attached.

- Source: the blog's WordPress REST API (`/wp-json/wp/v2/posts`), filtered to the "Research"
  content type. Public, no API key.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables, labels or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:** Microsoft Threat Intelligence research: named threat actors and their campaigns,
  malware and tooling, exploited vulnerabilities, and detection and hardening guidance. Only the
  Research content type is read, not product or marketing posts.
- **Analyst use:** primary vendor reporting on state and criminal actors, with Microsoft's actor
  names, for actor profiles, campaign timelines and citable sources.
- **Why a PDF:** blog posts are updated and restructured over time. The attached PDF is the post
  as it stood when imported.
- **What it is not:** no indicators, no actor or malware entities and no ATT&CK mapping.
  Indicators listed in a post stay in the PDF; extraction, if wanted, is left to enrichment
  downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not
  interpret the article or add labels, entities or relationships of its own.
- **One source surface.** The REST API filters research posts on the server (taxonomy
  `content-type`, term 3663) and carries the title, excerpt, dates and body. So the list costs
  one request a day, not a page crawl.
- **Read only the window.** Each poll reads only research posts published inside the freshness
  window, plus one day of margin because the API's `after` filter is in site-local time. Older
  posts could never pass the gate, so no cursor is kept; re-reading the window is safe because
  of the Report id check.
- **The live page for the PDF.** The PDF is the renderer's print of the live post (post body,
  falling back to `main`), with the in-article table of contents removed, because the page shows
  figures and formatting the REST body does not.
- **Idempotent.** The Report id is derived from the article URL. An article already in OpenCTI
  is skipped before any PDF is made, so re-runs neither duplicate nor re-render.
- **The poll never waits on the classifier.** Reports are written with the default type. A
  background worker asks the classifier service later and replaces the type. Jobs are files on a
  volume, so they survive restarts.
- **Kit first.** The shared kit handles everything common to Report connectors: writing, PDFs,
  report type, freshness, caps, the run loop and dry runs. This connector holds only what is
  specific to the source, so fixes in the kit reach every kit connector at once.

## What it does

On every poll the connector:

1. Reads the REST API for research posts published since `CONNECTOR_MAX_AGE_DAYS` + 1 days ago,
   oldest first, `MICROSOFT_SECURITY_RESEARCH_PER_PAGE` per request, `CONNECTOR_REQUEST_DELAY`
   seconds between pages. A failure on the first page skips the poll; a later page failure keeps
   the pages already read.
2. Skips posts with no link, no usable date (`date_gmt`, else `modified_gmt`; years before 2000
   count as undated), or a date older than `CONNECTOR_MAX_AGE_DAYS`, and posts already in
   OpenCTI.
3. For each remaining post, sends its URL to the shared `pdf-renderer` service, which loads and
   prints the live page.
4. Writes the Report with the PDF attached and queues a classify job with the post body as text.
   Then waits `CONNECTOR_REQUEST_DELAY` seconds.
5. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (24 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The post title (the URL when empty) |
| Published | `date_gmt` (else `modified_gmt`), UTC |
| Description | The post excerpt as plain text, at most 2,000 characters |
| Author | Organization "Microsoft Security Research" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The article URL (source name "Microsoft Security Research", description "Source article on the Microsoft Security Blog") |
| File | `msft-research-<slug>.pdf`, where the slug is the last URL path segment |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, article URL)`: one Report per article, forever |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| REST error on the first page | The poll is skipped; the next poll tries again. |
| REST error on a later page | The posts already read are used. |
| HTTP 400 past the last page | Treated as the end of the list. |
| REST endpoint down at startup | Logged as an error; the connector still starts and retries each poll. |
| PDF renderer down or busy | The run stops at that article and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That article is logged and skipped for this run. No Report exists, so the next poll tries it again while it is inside the window. |
| An OpenCTI error while writing | The run's work is closed in error. The loop carries on at the next poll. |
| Classifier service down or erroring | The Report keeps `open-source-reporting`. The job waits in `/state/classify-queue` and is retried after 5 minutes. |
| Classifier answers with a fallback | Retried 30 minutes later, up to `CLASSIFY_RETRIES` times, then the default type stays. |
| Connector account cannot update Reports | The classify worker is not started; jobs stay queued. The log says so at startup. |
| TLP marking not found at startup | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. The kit settings have the same names in every kit
connector. `CONNECTOR_MAX_AGE_DAYS` is read from the environment only.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Microsoft Security Research` |  |
| `CONNECTOR_SCOPE` | `microsoft_security_research` |  |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls (24 hours) |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between articles and between REST pages |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written, once per poll interval, and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate, and the REST date window |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` |  |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first, and kept when the classifier has no answer |
| `REPORT_TLP` | `TLP:CLEAR` | Marking on the Report and on the file |
| `REPORT_AUTHOR_NAME` | `Microsoft Security Research` | Author Organization |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier tries when it answers with a fallback |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder (on the `./state` volume) |
| `MICROSOFT_SECURITY_RESEARCH_BASE_URL` | `https://www.microsoft.com/en-us/security/blog` | Blog root |
| `MICROSOFT_SECURITY_RESEARCH_CONTENT_TYPE_ID` | `3663` | WordPress `content-type` term id for "Research" |
| `MICROSOFT_SECURITY_RESEARCH_PER_PAGE` | `100` | Posts per REST request; values outside 1..100 become 100 |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   compose file mounts it read-only at `/microservices` (required) and mounts `./state` for the
   classify queue. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`,
   `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's account needs the
   right to update Reports, for the report-type step.
3. Run `python main.py --dry-run` once to see what would be written. Then start with
   `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to `0`.
4. Memory limit: 512 MB.

## Expected volume

- **Each poll:** the research posts of the last 8 days, normally one REST request. Only posts
  not yet in OpenCTI are rendered.
- **Per week:** a handful of Reports, the blog's research output.
- **First run:** posts from the last 7 days only.
- **Load on the site:** one REST request per poll (more only past 100 posts in the window), plus
  one renderer page load per new post.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Microsoft Security Research.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "Microsoft Security Research poll" work per poll interval, completed with a
     line such as "Run complete: N created ..., M already present, K stale/undated, 0 refused by
     renderer".
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at startup, "REST endpoint reachable: N research posts (content-type=3663);
     window 7 days"; each poll, a "Fetched N items; ..." line with the counts.
   - *Problems:* "REST endpoint ... unreachable", "returned HTTP ...", or "pdf-renderer
     unavailable".

### The data is right

4. **Fresh posts arrive.** Open the newest post under the blog's Research filter that is at
   least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the post's date, the author is
     "Microsoft Security Research", the marking is TLP:CLEAR and the external reference is the
     post URL.
6. **PDF.** Open the attached file.
   - *Expect:* the post body with its figures, without the table of contents block.
7. **Scope.** Find a recent non-research post on the blog (for example a product announcement).
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`, some time after import
     (the worker runs in the background).

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work counts the earlier articles as "already present" and writes no new
     Reports for them.
   - Searching one article title still returns exactly one Report.
10. **Dry run.** Run `python main.py --dry-run`.
   - *Expect:* it lists `WOULD WRITE` or `SKIP (reason)` per item and changes nothing in
     OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Fetched 0 items for weeks | The "Research" term id changed; check the blog's `content-type` taxonomy |
| Works complete, but no new Reports while the blog has new research | Posts dated outside the window, or the REST API returns another shape |
| Reports without the post body in the PDF | The page layout changed (`CONTENT_SELECTORS`), or the site refused the renderer |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: research posts older than the window at first run are never imported.
- Only the Research content type is read. Research published under another type is missed.
- The PDF depends on the renderer loading the live page; the site may refuse non-browser
  clients.
- A post with no `date_gmt` is dated by `modified_gmt`, which can be later than its real
  publication.
- If the PDF upload fails after the Report is created, the Report stays without a PDF. Later
  runs see it as present and do not retry the file.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the REST API, writes nothing
```

The tests cover:

- HTML stripping, the published date, the title and description;
- the default settings and the page-size clamp;
- the window read oldest first across pages, fetch failures, and HTTP 400 past the last page;
- the startup check;
- the article fields and the skip reasons;
- one full run that writes a new post with a live render.
