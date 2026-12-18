# Dark Web Informer connector

Imports new posts from [Dark Web Informer](https://darkwebinformer.com), a site that reports what threat actors claim on dark web forums, markets and channels (data leaks, data sales, access sales), into OpenCTI. Each public post becomes one Report with a PDF of the live article page attached.

- Source: the Dark Web Informer RSS feed (`https://darkwebinformer.com/feed/`), public, no account needed. Public posts only.
- Connector type: `EXTERNAL_IMPORT`. Polls every 30 minutes by default.
- Output: Report containers only (no entities, observables or relationships).
- A standalone connector. It uses the shared `microservices/` package for the PDF renderer client and the optional report-type classifier, but not the connector kit.

## Expected utility

- **Coverage:** Claims posted by threat actors and reported by the site: databases offered for sale or leaked, initial access offered to buyers, and similar announcements, usually naming the claimed victim organization.
- **Analyst use:** keeps a searchable, dated record of what the source published and when. This is useful for:
  - early warning that an organization, sector or country is named in a leak or sale claim;
  - a dated record of when a claim was first reported;
  - sourcing a finished product with a citable post URL and a preserved copy of the post.
- **Why a PDF:** pages change or disappear. The attached PDF is the page as it stood when imported, so a citation can still be checked later.
- **What it is not:** The posts report claims. They are not verified, and the connector does not verify them. No victim, threat actor or observable is modelled from a claim. It is open-source reporting for reading, search and citation.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not interpret the article or add labels, entities or relationships. Feed categories are never turned into labels.
- **The feed finds, the renderer copies.** The feed lists new items; the shared `pdf-renderer` service loads the live page and prints the article container to PDF. The connector itself never scrapes the article layout.
- **Own hosts only.** Only links on `darkwebinformer.com` and `www.darkwebinformer.com` are accepted from the feed (http is upgraded to https). A malformed or hijacked item cannot make the renderer fetch another site.
- **Real dates only.** `published` is the item's own date. An item with no usable date is skipped, never stamped with the import time.
- **Dedup from the graph, not a state file.** An article counts as imported when an External Reference with its URL exists and some Report cites it. This also catches an article imported under the same URL by another connector, and a reference left behind by a failed write does not block a retry. The Report id is also derived from the URL.
- **Light on Elasticsearch.** Dedup is two batched exact-match queries per poll. A work record is opened only when there is something new, so idle polls write nothing. Each new article is one create call with the PDF attached inline. Full text lives only in the PDF, never in the indexed description.
- **A down renderer is not the article's fault.** A renderer outage stops the poll and the item is retried next poll, without counting against it. A site problem counts, and the item is given up after 5 failed polls.
- **Public posts only.** The site runs on Ghost and has members-only posts. Before rendering, the connector loads the post page and skips the post for good if it shows a members-only paywall (a `gh-post-upgrade-cta` element or a members/paid visibility label). A paywalled page would give a PDF of a teaser, not the post.
- **Match markup, not text.** The theme's stylesheet names the paywall classes on every page, and the related-posts cards under a public post can be members-only. So only element `class` attributes are matched, and only inside the main post, before the related and latest sections.
- **No age limit.** `MAX_AGE_DAYS` is 0: the feed itself only holds recent posts.
- **One template.** This connector shares its code with other standalone feed connectors; only the constants at the top of `main.py` (hosts, containers, hidden blocks, scope rules) and the setting names differ. The template also contains sitemap, listing and JSON discovery modes, which this connector does not use.

## What it does

On every poll the connector:

1. Fetches the feed (or each feed, if several are configured) and parses it as RSS 2.0 or Atom. Broken XML (bare `&`, HTML entities, control characters, bad UTF-8) is repaired before parsing. Links are canonicalized: https, no fragment, no `utm_*` parameters.
2. Applies the scope rules. This connector has no category or title filters and no age limit by default (`DARK_WEB_INFORMER_MAX_AGE_DAYS=0`), so every item is in scope.
3. Looks up which items are already imported (the two batched queries above) and drops them. If nothing is new, the poll ends here and writes nothing.
4. For an item with no usable date or title, loads the article page and reads them from it (meta tags, JSON-LD, `<time>`, `h1`), then re-applies the scope rules. At most 50 such page probes are made per poll.
5. For each new item, it loads the post page once to check for the paywall. A members-only post, or a page that answers HTTP 404 or 410, is skipped for good. Any other page error is a transient failure.
6. Sends the article URL to the `pdf-renderer` service (`POST /render/url`). The service loads the live page, keeps `main#main`, hides related and latest posts, sponsor blocks and labels, calls to action and banners, defangs links and prints the feed title and a byline (the feed author when there is one, the publisher and the date).
7. Writes the Report with the PDF attached. When a classifier is configured, the report type is asked for first (see the Report type row below). Then it waits `DARK_WEB_INFORMER_REQUEST_DELAY` seconds before the next item.
8. Closes the work record with a summary (created, skipped for good, failed and will retry), then sleeps `DARK_WEB_INFORMER_POLL_INTERVAL` seconds.

The feed carries a summary and the author (`dc:creator`).

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title, verbatim; the page title when the feed has none; the URL as a last resort |
| Published | The item's date in UTC: the feed date, else the date on the page |
| Description | The feed summary as plain text, with the WordPress 'The post ... appeared first on ...' line and 'read more' markers removed. When the feed has no summary, the page's meta description. At most 2,000 characters. |
| Author | Organization "Dark Web Informer" (created once at start) |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The canonical article URL, source name "Dark Web Informer" |
| File | `dark_web_informer-rendered-<slug>.pdf`, where the slug is the last descriptive URL segment |
| Report type | `open-source-reporting`, or the classifier's answer when one is configured (`CRUCIBLE_COLLECTOR_URL`). The classifier gets the title, summary, URL and the full article text: the feed's full text when it has one, else the text of the page's article container (one plain page request, made only when the classifier is configured). The article text is never stored on the Report. |
| Id | `uuid5(NAMESPACE_URL, canonical URL)`, created with `update=False` |

No labels, entities, observables, relationships or sightings are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Every feed unreachable or unparseable | The poll is skipped; the next poll tries again. |
| One of several feeds fails | The others are used. The in-memory skip and failure lists are left as they are this poll. |
| The External Reference lookup fails | The whole poll is skipped, so nothing can be duplicated. |
| The citing-Report lookup fails | Every matching reference counts as imported (no duplicates; an orphaned reference waits a poll). |
| Renderer down, busy, timed out, 5xx, or a non-PDF answer | Retried `DARK_WEB_INFORMER_RENDER_RETRIES` times with doubling backoff (starting at the request delay, at most 30 seconds). Then the poll stops; the remaining items are retried next poll and nothing is counted against them. |
| The site fails for that page (navigation failure, HTTP 408/425/429/5xx from the site, a bot challenge) | Transient: retried on later polls while the item is in the feed, up to 5 polls, then given up. |
| Renderer finds no usable article (HTTP 403/422), or the PDF is over 25 MB | The Report is created without a PDF and a warning is logged. |
| No usable date, even on the page | Skipped for good (for the life of the process). |
| Page probe for a date or title fails | Transient (counted towards the 5 polls). |
| Paywall check: members-only post, or page HTTP 404/410 | Skipped for good. Other page errors are transient. |
| Any other error on one item | Logged; counted as transient; the poll goes on. |
| Classifier down, slow or wrong answer | The Report gets `open-source-reporting` and a warning is logged. The type is not retried later. |
| The TLP marking cannot be found | The connector refuses to start. |
| None of the feed items was already imported | A warning: posts may have dropped off the feed between polls. |

A work record that had any failure, or a renderer outage, is closed in error.

## Settings

Environment variables override `config.yml` (keys under `dark_web_informer:`, same names in lower case without the prefix).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME` | `Dark Web Informer` | |
| `CONNECTOR_SCOPE` | `dark_web_informer` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `DARK_WEB_INFORMER_FEED_URL` | `https://darkwebinformer.com/feed/` | Feed URL; several may be given, comma-separated |
| `DARK_WEB_INFORMER_POLL_INTERVAL` | `1800` | Seconds between polls |
| `DARK_WEB_INFORMER_REQUEST_DELAY` | `3` | Seconds after each new Report and each page probe; also the first renderer-retry wait |
| `DARK_WEB_INFORMER_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `DARK_WEB_INFORMER_MAX_AGE_DAYS` | `0` | Skip items older than this many days; 0 = no limit |
| `DARK_WEB_INFORMER_RENDER_RETRIES` | `3` | Render attempts per item while the renderer is unavailable |
| `DARK_WEB_INFORMER_PDF_RENDER_TIMEOUT` | `120` | Seconds per render, enforced by the renderer |
| `DARK_WEB_INFORMER_CONFIDENCE` | `50` | |
| `DARK_WEB_INFORMER_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `DARK_WEB_INFORMER_TLP` | `TLP:CLEAR` | |
| `DARK_WEB_INFORMER_AUTHOR_NAME` | `Dark Web Informer` | |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

A setting left empty falls back to its default.

## Deploying

1. Put the folder next to the shared `microservices/` folder. The compose file mounts it read-only at `/microservices`; the connector does not start without it. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Build and start: `docker compose up -d --build`. Start with `DARK_WEB_INFORMER_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to `0`.

## Expected volume

- **Each poll:** the feed's newest items. The code sets no cap of its own and the feed size is set by the publisher.
- **First run:** there is no age limit, so every public post still in the feed is imported.
- **Load on the site:** one feed request per poll, plus one page request per new post (the paywall check) and the renderer's page load.
- **Idle polls:** write nothing to OpenCTI, not even a work record.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Dark Web Informer.
   - *Expect:* active, with "last seen" within the poll interval.
2. **Runs complete.** Open the connector's works.
   - *Expect:* one "Dark Web Informer feed poll" work for each poll that found something new, completed. No work on a quiet poll is normal.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* at start, the author and marking lines and the report-type source (classifier URL or standalone). After a poll with new items: `Feed returned N items, M new: X created, Y skipped permanently, Z failed (will retry)`.
   - *Problems:* repeated `Failed to fetch feed`, `Dedup lookup failed` or `pdf-renderer unavailable`.

### The data is right

4. **Fresh articles arrive.** Take the newest item on the site that is at least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the item's date, the author is "Dark Web Informer", the marking is TLP:CLEAR and the external reference is the article URL without tracking parameters.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, with the title and byline on top and without the hidden page blocks.
   - A Report without a PDF means the renderer found no usable article; check the log for `No PDF for <url>`.
7. **Members-only posts skipped.** Find a post on the site marked for members.
   - *Expect:* no Report for it, and a log line `Skipping <url> permanently: members-only post`.
8. **Report type.** With a classifier configured, check a Report from the last day.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next poll creates nothing for articles already imported. Searching one article title still returns exactly one Report.
10. **One reference per URL.** Search the article URL under Analyses > External references.
   - *Expect:* one reference, cited by one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| No new Reports for days while the site publishes | Container stopped, feed URL changed, or the feed format changed (check the log) |
| Works closed in error every poll | pdf-renderer unreachable, or the site is blocking the renderer |
| Reports without a PDF | The article container selector no longer matches the page layout |
| The scroll-off warning on most polls | Poll interval too long for the feed size |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |
| Public posts skipped as members-only | Theme markup changed; the paywall pattern matches too much |

## Known limitations

- No backfill beyond what the feed holds at the first run.
- Only the feed is read. Items that never appear in it are missed, and items can drop off a short feed between polls during an outage.
- Skip and failure memory is held in memory. A restart forgets it, so items given up on are tried again.
- A Report created without a PDF is never re-rendered: dedup skips it from then on.
- The report type is asked for once, at write time. If the classifier is down, the Report keeps the default type for good.
- Written dates without a time zone are read as UTC.
- There is no dry-run mode.
- Members-only posts are never imported, even if the claim in them matters.
- Paywall detection depends on the Ghost theme's class names (`gh-post-upgrade-cta`, `c-visibility-label--members/paid/tiers`, `c-post`, `c-section--related/latest`). A theme change can let paywalled posts through or block public ones.
- The paywall check page is not reused: when the feed has no summary, or the classifier needs the page text, the page is requested a second time.
- With no age limit, a first run imports the whole feed, whatever the age of its posts.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The tests use a saved copy of the feed (and, for some sites, of an article page) in `tests/`. They cover:

- feed formats: RSS and Atom, several feeds merged, one failed feed, all feeds failed;
- scope: tracking parameters, XML repair, categories, URL and title exclusions, the age limit;
- the site's own scope switches and its saved feed sample;
- helpers: Report ids, dates, text clean-up, link canonicalization, file names;
- dates, titles and discovery: written and relative dates, page dates and titles, the page-probe cap, and the unused sitemap, listing and JSON modes;
- dedup by External Reference URL, including orphaned references and failed lookups;
- rendering: the call to the renderer, retries, refusals and non-PDF answers;
- the description and the page meta description fallback;
- item outcomes: inline PDF, undated items, renderer down, site failures, Reports without a PDF;
- start-up references (author, marking, vocabulary);
- classification: which text is sent, standalone mode, text never stored;
- the poll loop: idle polls, the cap, giving up after 5 polls, renderer outages, the scroll-off warning, a moving feed;
- members-only detection: stylesheet mentions alone are not a paywall, paywall elements are found, members cards in the related section are ignored, a saved public post passes, a members post is skipped before rendering, a page error is transient and a dead page is permanent.
