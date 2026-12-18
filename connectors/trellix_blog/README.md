# Trellix Blog connector

Imports new posts from the [Trellix blog](https://www.trellix.com/blogs/) into OpenCTI. By
default it takes the Research and Platform categories: threat research and detection
engineering. Each post becomes one Report with a PDF of the article attached.

- Source: the Trellix English sitemap (`/en.sitemap.xml`) and each post page. Public, no
  account needed.
- Connector type: `EXTERNAL_IMPORT`. Runs once a day by default.
- Output: Report containers only (no entities, observables or relationships).
- Built on the shared connector kit (`microservices/report_connector.py`).

## Expected utility

- **Coverage:**
  - Research: threat research from the vendor's research team, covering malware families,
    ransomware, threat actors, campaigns and vulnerabilities;
  - Platform: detection-engineering posts on how specific threats are detected.
- **Analyst use:**
  - vendor threat research to read, search and cite, with a preserved copy of the post;
  - background on malware and actor activity, and on how vendors detect it;
  - timelines ("when did a vendor first write about this?").
- **Why a PDF:** vendor blogs are reorganized and posts move or vanish. The attached PDF is
  the post as it stood when imported.
- **What it is not:** no indicators, entities or ATT&CK mapping. Indicators listed in a post
  stay in the PDF text. Extraction, if wanted, is left to a separate processor downstream,
  which keeps this connector purely additive.

## Design philosophy

- **One post, one Report.** The Report is a container for the source document. It adds no
  labels, entities, observables, indicators or relationships.
- **Research, not marketing.** The blog has three content categories. `research` and
  `platform` carry threat and detection content. `perspectives` is mostly corporate: event
  announcements, executive appointments and thought-leadership pieces. It is left out by
  default. Widening the scope is a setting (`TRELLIX_CATEGORIES`), not a code change.
- **The sitemap is the only listing.** The site has no RSS feed and no paginated listing, so
  the English sitemap is the corpus. Post URLs are `/blogs/<category>/<slug>/`; contributor
  pages and index pages do not match. The URL match is case-insensitive because real slugs can
  carry capital letters.
- **Look like a browser.** The site's edge rejects plain HTTP clients, so the sitemap and
  pages are fetched with `curl_cffi` impersonating a desktop Chrome.
- **Use lastmod only to save work.** `<lastmod>` is a CMS edit date, not a publication date: an
  old post edited yesterday carries yesterday's lastmod. It orders the walk (newest first) and
  decides which pages are worth loading, but it is never written to OpenCTI. A post is never
  edited before it is published, so a post whose lastmod is older than the freshness window
  cannot be fresh, and its page is not loaded.
- **Byline date first.** The blog absorbed older McAfee Enterprise and FireEye posts, and that
  migration stamped their `releaseDate` meta tag with the migration date. The date in the
  post's own byline is therefore trusted first and `releaseDate` second. An "Updated" date is
  never taken as the publication date.
- **Read the byline only inside the article.** Every post page has a related-posts carousel
  whose cards carry their own dates. The byline is read only inside the article container, so
  a neighbor's date can never be stamped on the Report.
- **Key on the canonical URL.** A few posts are published under two category paths. The Report
  id is made from the page's `rel=canonical` URL when it is a blog post URL, so such aliases
  collapse into one Report.
- **Recent only.** The kit's freshness gate (7 days) keeps the connector to new posts. There is
  no archive backfill.
- **Polite.** `robots.txt` sets no crawl delay; the connector still waits 3 seconds between
  page loads.
- **Kit first.** The shared kit handles writing, PDFs, report type, freshness, caps, the run
  loop and dry runs. This connector holds only what is specific to Trellix.

## What it does

On every poll the connector:

1. Fetches the sitemap. A network error, a non-200 status, an empty body or malformed XML
   counts as a failed fetch, and the poll is skipped.
2. Keeps the post URLs in the configured categories, one entry per URL, newest lastmod first.
3. For each post whose lastmod falls inside the freshness window plus one day (or has no
   usable lastmod), loads the page, `CONNECTOR_REQUEST_DELAY` seconds apart. A load fails on a
   non-200 status, a missing article container (`.stories-category`) or a missing title, and
   is retried up to `TRELLIX_PAGE_RETRIES` times with a doubling delay (at most 60 seconds).
4. From each loaded page it reads the canonical URL, the title (`og:title`, else the article
   heading), the meta description, the byline date (`p.dateline` inside the article) and the
   `releaseDate` meta tag.
5. Skips the following:
   - posts whose page could not be loaded;
   - posts with no date, or older than `CONNECTOR_MAX_AGE_DAYS` (posts outside the lastmod
     window are skipped here without a page load);
   - posts already in OpenCTI.
6. Sends the article container HTML to the shared `pdf-renderer` service. If it holds under
   200 characters of text, the PDF is made from the title and description with the note
   "Article body not available from source."
7. Writes the Report with the PDF attached, then waits `CONNECTOR_REQUEST_DELAY` seconds.
8. Sleeps `CONNECTOR_POLL_INTERVAL` seconds (24 hours by default).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | `og:title`, else the article heading, else the URL |
| Published | The first byline date not marked "Updated", else the `releaseDate` meta tag (UTC; a byline date is midnight UTC) |
| Description | The meta description (`og:description` as fallback), at most 2,000 characters; may be empty |
| Author | Organization "Trellix" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The canonical post URL |
| File | `trellix-<slug>.pdf` |
| Report type | Written as `open-source-reporting`. When a classifier service is configured (`CRUCIBLE_COLLECTOR_URL`), a background worker then sets a more specific type. |
| Id | `uuid5(NAMESPACE_URL, canonical URL)`: one Report per post, even when the post has two category paths |

No labels, entities, observables, indicators or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Sitemap unreachable, non-200, empty or malformed | The poll is skipped; the next poll tries again. |
| Post page fails (HTTP error, no article container, no title) | Retried up to `TRELLIX_PAGE_RETRIES` times; then skipped for this poll and tried again next poll while it is in the window. |
| Post has no byline date and no `releaseDate` | Skipped as undated; never stamped with the import time. |
| PDF renderer down or busy | The run stops at that post and writes nothing for it; the next poll retries it. |
| Renderer refuses the content (HTTP 403/422) | That post is logged and skipped. |
| Classifier service down | The Report keeps `open-source-reporting`. Jobs wait in `/state/classify-queue`, which survives restarts, and are retried 5 minutes later (30 minutes after a classifier fallback). |
| `TRELLIX_CATEGORIES` resolves to nothing | The connector refuses to start. |

## Settings

Environment variables override `config.yml`. An empty variable falls back to the default.
The kit settings have the same names in every kit connector.

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_POLL_INTERVAL` | `86400` | Seconds between polls |
| `CONNECTOR_REQUEST_DELAY` | `3` | Seconds between page loads and between written posts; also the start of the page retry backoff |
| `CONNECTOR_MAX_REPORTS` | `0` | New Reports per run; 0 = no limit, 3 for a first test |
| `CONNECTOR_DRY_RUN` | `false` | `true` prints what would be written and writes nothing |
| `CONNECTOR_MAX_AGE_DAYS` | `7` | Freshness gate; also sets the lastmod window for page loads |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `PDF_RENDER_TIMEOUT` | `120` | Seconds per render |
| `REPORT_CONFIDENCE` | `50` | |
| `REPORT_TYPE_DEFAULT` | `open-source-reporting` | Type written first |
| `REPORT_TLP` | `TLP:CLEAR` | |
| `REPORT_AUTHOR_NAME` | `Trellix` | |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CLASSIFY_RETRIES` | `3` | Classifier attempts |
| `CLASSIFY_QUEUE_DIR` | `/state/classify-queue` | Classify job folder |
| `TRELLIX_BASE_URL` | `https://www.trellix.com` | Site root |
| `TRELLIX_SITEMAP_URL` | empty = `{base_url}/en.sitemap.xml` | Sitemap URL |
| `TRELLIX_CATEGORIES` | `research,platform` | Comma-separated category slugs; add `perspectives` for corporate content |
| `TRELLIX_PAGE_RETRIES` | `3` | Tries per page load |

## Deploying

1. Put the folder next to the shared `microservices/` folder in the same compose project. The
   `pdf-renderer` service must be on the same Docker network. The compose file mounts
   `../microservices` read-only and `./state` for the classify queue.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`. The connector's
   account needs the right to update Reports, for the report-type step.
3. Start with `CONNECTOR_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it
   to `0`.

## Expected volume

- **Sitemap:** a few hundred in-scope posts (about 360 Research and 90 Platform when the
  connector was written). The whole sitemap is read each poll, but only posts edited in the
  last 8 days are loaded.
- **Each poll:** the posts published in the last 7 days that are not yet in OpenCTI, usually a
  handful or none.
- **First run:** only posts from the last 7 days.
- **Load on the site:** one sitemap request per poll, plus one page request per post edited
  inside the window.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Trellix Blog.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* about one work per poll interval, completed with 0 errors.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, "Sitemap reachable ... N in-scope posts"; per poll, "N in-scope posts
     (categories=research,platform), M pages loaded, K failed" and a "Run complete" line.
   - *Problems:* sitemap errors, or most page loads failing.

### The data is right

4. **Fresh posts arrive.** Open the newest Research post on trellix.com that is at least one
   poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the byline date, the author is
     "Trellix", the marking is TLP:CLEAR and the external reference is the post URL.
6. **PDF.** Open the attached file.
   - *Expect:* the full post text with its title and byline.
7. **Scope.** Find a recent `perspectives` post.
   - *Expect:* no Report for it with the default categories.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next work counts earlier posts as "already present" and writes nothing
     new for them.
10. **Dry run.** Run `python main.py --dry-run`.
    - *Expect:* it lists what it would write and changes nothing in OpenCTI.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Every poll skipped with sitemap errors | The sitemap moved, or the edge now blocks the impersonated client |
| Pages loaded but all failing with "article container absent" | The page layout changed (`ARTICLE_SELECTOR`) |
| "in-scope posts" falls to 0 | The blog URL shape or category slugs changed |
| Posts skipped as undated | The byline markup changed and `releaseDate` is missing |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable; the account lacks the right to update Reports |

## Known limitations

- No archive backfill: posts older than 7 days at first run are never imported.
- Pages inside the window are loaded before the duplicate check, so posts already imported are
  fetched again on every poll while their lastmod stays in the window.
- An old post that was recently edited is loaded each poll and then skipped as stale, which
  costs a page request but writes nothing.
- A post published under two category paths that each name themselves as canonical would give
  two Reports. This needs both categories in scope, which the default scope does not have.
- A byline date has no time of day, so such Reports are published at midnight UTC.
- The whole article container goes into the PDF; nothing inside it is stripped.
- Access depends on browser impersonation. If the site's edge tightens, every load fails.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
python main.py --dry-run              # reads the live sitemap and pages, writes nothing
```

The tests cover:

- sitemap scope (categories, contributor and index pages left out) and newest-first order;
- byline date rules (formats, the "Updated" label, implausible dates);
- the `releaseDate` tag and the date order;
- article page parsing (canonical, title, heading, description, byline inside the article);
- the lastmod window;
- page loads only inside the window, and failed loads;
- a failed sitemap fetch;
- the canonical URL driving the Report id;
- one item end to end.
