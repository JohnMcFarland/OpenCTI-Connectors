# AhnLab ASEC connector

Imports new articles from [AhnLab ASEC](https://asec.ahnlab.com/en/), the AhnLab Security Intelligence Center, AhnLab's malware analysis and threat research team in South Korea, into OpenCTI. Each article becomes one Report with a PDF of the live article page attached.

- Source: the AhnLab ASEC RSS feed (`https://asec.ahnlab.com/en/feed/`), public, no account needed.
- Connector type: `EXTERNAL_IMPORT`. Polls the feed every hour by default.
- Output: Report containers only (no entities, observables or relationships).
- Not built on the shared connector kit. It uses the shared `microservices/` package for the PDF renderer client and, when configured, the report-type classifier.

## Expected utility

- **Coverage:** malware analysis and threat research from a Korean vendor: infostealers, ransomware, phishing and malware distribution campaigns, attacks on Korean organizations, and activity attributed to North Korea-linked groups. Many posts end with an IOC section.
- **Analyst use:** keeps a searchable, dated record of what was published and when. This is useful for:
  - technical context on malware families and campaigns, often seen first in Korea;
  - the IOC sections, kept in the PDF, for a downstream extractor or a manual check;
  - timelines and citable sourcing for finished products.
- **Why a PDF:** pages change or disappear. The attached PDF is the article as it stood when imported, so a citation can still be checked later.
- **What it is not:** no indicators and no structured threat data. It is open-source reporting for reading, search and citation. Entity extraction, if wanted, is left to enrichment downstream.

## Design philosophy

- **One article, one Report.** The Report is a container for the source document. It does not interpret the article or add labels, entities or relationships. Feed categories are not written as labels, because labels are kept for collection requirements.
- **Feed for discovery, the live page for the PDF.** The feed says what is new. The shared `pdf-renderer` service loads the live article in a real browser, keeps the article container and removes page chrome, so the PDF looks like the article and not like the website.
- **Research posts only.** Paid-report teasers and the screenshot-heavy weekly digest are dropped, by category and by title, before any lookup.
- **Recent only.** Items older than 30 days are skipped and there is no archive backfill, so a first run or a restart never floods the platform.
- **The source's own date.** `published` is the article's date from the feed (or, when the feed has none, from the article page). An item with no usable date is skipped, never stamped with the ingestion time.
- **Graph-driven dedup, no state file.** An article counts as ingested when an External Reference with its URL exists and some Report cites it. This also avoids duplicating an article that another connector already imported under the same URL. A reference left behind by a failed write does not count, so the article is retried.
- **Light on Elasticsearch.** Dedup is at most two batched exact-match queries per poll. An idle poll writes nothing, not even a work record. Each new article is one `report.create` with the PDF attached inline. Full text lives only in the PDF, never in the indexed description.
- **Failures are split.** A renderer outage is nobody's fault: the poll stops and every item waits for the next poll, without counting against it. A failure of one article is retried on later polls, up to 5 polls, then given up.
- **Safe links only.** Only links on the publisher's host are accepted from the feed (`http` is upgraded to `https`), so a malformed or hijacked item cannot make the renderer fetch another site. Tracking parameters (`utm_*`) and fragments are removed; everything else in the URL is kept byte for byte so it still matches earlier References.

## What it does

On every poll the connector:

1. Fetches each configured feed (`AHNLAB_ASEC_FEED_URL`, comma-separated; RSS 2.0 or Atom) and merges the items, deduplicated by link. A feed with invalid XML (bare `&`, HTML entities, control characters, bad UTF-8) is repaired and parsed again.
2. Keeps only links on `asec.ahnlab.com` (upgraded to `https`), then applies the scope rules:
   - items in the feed category `Private` are skipped. They are public teasers for paid reports and carry little content.
   - titles starting with `Ransom & Dark Web Issues` are skipped. These weekly digests are mostly screenshots.
   - items older than `AHNLAB_ASEC_MAX_AGE_DAYS` (30) are skipped.
3. Looks up which remaining links are already in OpenCTI (two batched queries: External References by URL, then the Reports citing them) and drops those.
4. For a new item with no date or title in the feed, fetches the article page once and reads them from its metadata (at most 50 such pages per poll; the rest wait). The scope rules are applied again with that date.
5. Sends the article URL to the `pdf-renderer` service, which loads the live page, keeps the article container (`.entry-content`, then `.ck-content`, then `article.post-content`) and removes the subscription call-to-action, the "more" link box, the tag footer and the decorative hero image.
6. Picks the report type (see below) and writes the Report with the PDF attached, then waits `AHNLAB_ASEC_REQUEST_DELAY` seconds (3 by default) before the next item.
7. Closes the work record with a summary and sleeps `AHNLAB_ASEC_POLL_INTERVAL` seconds (3600, 60 minutes).

When `CRUCIBLE_COLLECTOR_URL` is set, step 6 sends the title, summary, URL and full article text to a report-type classifier service and waits for the answer (timeout `CRUCIBLE_CLASSIFY_TIMEOUT`, 30 seconds). The text is the feed's full text when the feed has it, otherwise the article page's text from one plain request. The text is sent only to the classifier; it is not stored on the Report. On any classifier error the Report gets `open-source-reporting`.

## What it creates in OpenCTI

| Field | Value |
|---|---|
| Name | The feed title; the page title when the feed has none; the URL as a last resort |
| Published | The article's date (UTC), from the feed or the article page |
| Description | The feed summary as plain text, with any WordPress "The post ... appeared first on ..." line removed, at most 2,000 characters. When the feed has no summary, the page's meta description. |
| Author | Organization "ASEC" |
| Marking | TLP:CLEAR, on the Report and on the file |
| Confidence | 50 |
| External reference | The canonical article URL, "Source article on AhnLab ASEC" |
| File | `ahnlab_asec-rendered-<slug>.pdf`, where the slug is `ahnlab_asec-` followed by the numeric post id from the URL. Not attached when the PDF is over 25 MB or the renderer found no article. |
| Report type | The classifier's answer when one is configured, else `open-source-reporting` |
| Id | `uuid5(NAMESPACE_URL, article URL)` |

No labels, entities, observables or relationships are created.

## Errors and retries

| Situation | What happens |
|---|---|
| Every feed unreachable or unparseable | The poll is skipped and nothing is written; the next poll tries again. |
| One of several feeds fails | The others are processed. |
| Dedup lookup (External References) fails | The whole poll is skipped, so nothing can be duplicated. |
| Dedup lookup (citing Reports) fails | Every matching reference counts as ingested (never duplicate). |
| PDF renderer down, busy, timed out or returning a non-PDF | Retried `AHNLAB_ASEC_RENDER_RETRIES` times (3) with a doubling wait (starting at the request delay, capped at 30 s). Then the poll stops; the remaining items are retried next poll and are not counted against. The work record is marked in error. |
| The site fails for the renderer (navigation failure, HTTP 408/425/429/5xx, bot challenge) | Transient: nothing is written; retried on later polls, up to 5 consecutive polls, then given up. |
| Renderer finds no usable article (other 403/422), or PDF over 25 MB | The Report is created without a PDF and a warning is logged. |
| No usable date in the feed or on the page | Skipped for the life of the process, never stamped with the ingestion time. |
| Article page request fails (for a missing date or title) | Transient; retried next poll. |
| Any other error on one item (for example an OpenCTI write error) | Logged; the item is retried on later polls (up to 5). Other items go on. |
| Classifier unset, unreachable or slow | The Report gets `open-source-reporting`; a warning names the source, title and error. It is not retried later. |
| No item in a poll was already ingested | A warning says posts may have scrolled off the feed between polls. |
| TLP marking not found at startup | The connector refuses to start. |

## Settings

Environment variables override `config.yml` (section `ahnlab_asec`).

| Variable | Default | Meaning |
|---|---|---|
| `OPENCTI_URL`, `OPENCTI_TOKEN` | - | Platform address and the connector account's token |
| `CONNECTOR_ID` | - | A UUID, generated once |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `AhnLab ASEC`, `ahnlab_asec` | |
| `CONNECTOR_LOG_LEVEL` | `info` | |
| `AHNLAB_ASEC_FEED_URL` | `https://asec.ahnlab.com/en/feed/` | One or more feed URLs, comma-separated |
| `AHNLAB_ASEC_POLL_INTERVAL` | `3600` | Seconds between polls |
| `AHNLAB_ASEC_REQUEST_DELAY` | `3` | Seconds between articles and page probes; base of the render retry wait |
| `AHNLAB_ASEC_MAX_REPORTS` | `0` | New Reports per poll; 0 = no limit, 3 for a first test |
| `AHNLAB_ASEC_MAX_AGE_DAYS` | `30` | Skip items older than this; 0 = no limit |
| `AHNLAB_ASEC_RENDER_RETRIES` | `3` | Render attempts while the renderer is unavailable |
| `AHNLAB_ASEC_PDF_RENDER_TIMEOUT` | `120` | Seconds per render, enforced by the renderer |
| `AHNLAB_ASEC_CONFIDENCE` | `50` | |
| `AHNLAB_ASEC_REPORT_TYPE` | `open-source-reporting` | Default report type |
| `AHNLAB_ASEC_TLP` | `TLP:CLEAR` | Must exist on the platform |
| `AHNLAB_ASEC_AUTHOR_NAME` | `ASEC` | Author Organization name |
| `PDF_RENDERER_URL` | `http://pdf-renderer:8000` | The shared PDF service |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = default type only |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call |

These settings use connector-specific names, not the shared kit names (`CONNECTOR_POLL_INTERVAL`, `REPORT_TLP` and so on), and `CONNECTOR_MAX_AGE_DAYS` is not read.

## Deploying

1. Put the folder next to the shared `microservices/` folder. `docker-compose.yml` mounts it read-only at `/microservices`; the connector does not start without it. The `pdf-renderer` service must be on the same Docker network.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`, `OPENCTI_TOKEN`, `CONNECTOR_ID` and, if used, `CRUCIBLE_COLLECTOR_URL`.
3. Start with `AHNLAB_ASEC_MAX_REPORTS=3` and check the results (see Analyst checks). Then set it to `0`.
4. The image is `python:3.11-slim-bookworm` with no browser; rendering happens in the shared service.

## Expected volume

- **The feed:** when the connector was written, the English feed carried 30 posts (about 5 weeks) with a short excerpt only. Its author field is always the same team account, so it is not printed on the PDF byline.
- **Each poll:** at most the feed's items. Usually only the posts published since the previous poll are new, so a typical poll writes zero to a few Reports. An idle poll writes nothing.
- **First run:** every in-scope item in the feed from the last 30 days.
- **Load on the site:** one feed request per poll, one renderer page load per new article, and a plain page request only when a date, title, summary or classifier text is missing.
- **Site note:** Article URLs end in a numeric post id (`/en/<id>/`), so the PDF is named after that id.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > AhnLab ASEC.
   - *Expect:* active, with "last seen" recent.
2. **Works.** Open the connector's works.
   - *Expect:* a "AhnLab ASEC feed poll" work only for polls that had new items, completed. Idle polls make no work.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* "Feed returned N items, M new: ... created" lines.
   - *Problems:* repeated "Failed to fetch feed", "Dedup lookup failed" or "pdf-renderer unavailable".

### The data is right

4. **Fresh articles arrive.** Take an in-scope article from the site that is at least one poll interval old. Search its title under Analyses > Reports.
   - *Expect:* exactly one Report.
5. **Report fields.**
   - *Expect:* the title matches, the published date is the article's date, the author is "ASEC", the marking is TLP:CLEAR and the external reference is the article URL.
6. **PDF.** Open the attached file.
   - *Expect:* the article text, readable, with a title and byline header and without ads, promos or navigation.
   - A Report without a file means the renderer found no article; the log says why.
7. **Scope rules.** Find a `Private` post or a `Ransom & Dark Web Issues` digest in the feed.
   - *Expect:* no Report for it.
8. **Report type.** With a classifier configured, check a recent Report.
   - *Expect:* a specific type rather than only `open-source-reporting`.

### Nothing is duplicated

9. **Re-run.** Restart the container.
   - *Expect:* the next poll writes no Reports for articles already imported, and makes no work if nothing else is new.
10. **One URL, one Report.** Search one article URL under the External References.
   - *Expect:* one reference, cited by exactly one Report.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container restarting | Missing `microservices/` mount, or the TLP marking not found |
| No works for days while the site publishes | Feed unreachable or format changed, or every item out of scope |
| Works in error, "pdf-renderer unavailable" | Renderer down or overloaded |
| Many Reports without a PDF | The article container selector no longer matches the site layout |
| "posts may have scrolled off the feed" warning | More posts than the feed holds between two polls; shorten the poll interval |
| Every Report stays `open-source-reporting` | Classifier URL empty or unreachable |

## Known limitations

- No archive backfill: articles older than 30 days at first run, or no longer in the feed, are never imported.
- If more posts appear between two polls than the feed holds, the extra posts are missed. The connector warns when this may have happened.
- The report type is chosen once, inside the poll. A classifier failure leaves `open-source-reporting` for good; there is no background retry.
- The "skip permanently" and retry counters are kept in memory only. A restart clears them, so undated items are looked at again.
- Not built on the shared connector kit, so kit fixes do not reach it and its setting names differ from the kit's.
- The code also holds sitemap, listing and JSON discovery modes from a shared template. This connector uses the feed mode only.
- The feed has only an excerpt, so the classifier text comes from one plain request for the article page. If that request fails, the classifier sees only the excerpt.
- IOCs stay inside the PDF. Nothing is extracted into observables.
- With the id-based file name, the prefix appears twice (`ahnlab_asec-rendered-ahnlab_asec-<id>.pdf`). This is cosmetic.

## Tests

```
python -m pytest -q test_main.py      # offline; no network
```

The 117 tests cover:

- RSS and Atom parsing, including the saved real feed sample (`tests/feed_sample.xml`);
- XML repair (bare ampersands, HTML entities, control characters, bad UTF-8);
- date parsing (RFC 2822, ISO 8601, written and relative dates);
- link canonicalization, allowed hosts and tracking-parameter removal;
- the scope rules (category allow, deny and keep, URL and title exclusions, age limit);
- several feeds merged, and one or all feeds failing;
- undated or untitled items read from the article page, and the per-poll probe cap;
- the two batched dedup queries, orphan references and query failures;
- the renderer client: selectors, byline, retries, backoff cap, non-PDF answers, site failures and validation errors;
- Report creation: one call with the PDF inline, no PDF when the renderer finds nothing or the PDF is too big;
- the description and classifier text (feed text, page text, fallbacks; text never stored on the Report);
- the poll loop: idle polls, the cap, one bad item, giving up after 5 polls, renderer outages, the scroll-off warning and a moving feed;
- the sitemap, listing, JSON and redirect modes of the shared template code.
