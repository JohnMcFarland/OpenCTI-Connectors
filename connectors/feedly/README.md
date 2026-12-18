# Feedly connector

Imports articles from Feedly streams (feeds, folders, boards or tags of a Feedly team account)
into OpenCTI as Report containers. Each article becomes one Report, authored by its publisher,
with a PDF of the article page attached.

**Status:** Kept but turned off.

- Source: the Feedly API, through the `feedly-client` library's STIX download
  (`StixIoCDownloader`). Needs a Feedly API key.
- Connector type: `EXTERNAL_IMPORT`. Runs every 60 minutes by default.
- Output: Reports and publisher Organization identities only. Every other object Feedly sends
  (indicators, observables, threat entities) is dropped.

## Expected utility

- **Coverage:** whatever the configured streams hold. A stream can mix many publishers, so one
  connector can cover sources that have no connector of their own.
- **Analyst use:**
  - a searchable, dated record of articles from many publishers;
  - each Report is authored by the article's publisher, so analysts can filter by source;
  - a preserved PDF of the article page for later citation checks.
- **What it is not:** no indicators and no structured threat data, even though Feedly can supply
  them. The connector keeps the reporting and leaves extraction to enrichment downstream.

## Design philosophy

- **Reports only.** Feedly's machine-extracted entities and IOCs are dropped, and the Reports'
  object lists are pruned to match. The article is kept as a container for reading and
  citation, and extraction is left to enrichment that can be tuned and reviewed separately.
- **The publisher is the author.** Each Report gets an Organization named after the source of its
  first External Reference, so analysts can filter by publisher. The Organization id is
  derived from the name, so one publisher is one Organization across runs.
- **No automatic labels.** Feedly's labels are removed, so labels stay available for analysts'
  own use.
- **The text goes into `content`.** Feedly's article summary (Markdown) is converted to HTML and
  stored as the Report content. The description is set to the article title.
- **One marking and confidence for everything.** The configured TLP marking and confidence are
  applied to every object in the bundle (confidence only to non-observable objects that lack
  one).
- **Re-send is safe, re-render is not done.** The bundle is always sent, since OpenCTI merges by
  STIX id. Before that, each Report id is checked in the graph, and PDFs are made only for
  Reports that were not there before.
- **Per-stream state.** Each stream remembers the newest article date it has imported (for tag
  streams, the last run time). A new stream is backfilled for `days_to_back_fill` days.

## What it does

The connector runs once at start, then every `interval` minutes. For each stream id:

1. Opens a work item, "Start <stream id> @ <time>".
2. Downloads every article newer than the stream's saved date (or `days_to_back_fill` days for a
   new stream) as a STIX bundle.
3. Reshapes the bundle:
   - Report summary -> HTML `content`; description = title;
   - author Organization from the first External Reference's source name;
   - labels removed;
   - every object except Reports, identities, marking and extension definitions removed;
   - marking and confidence applied.
4. Checks which Reports already exist in OpenCTI.
5. Sets the report type of the new Reports from the classifier service, or
   `open-source-reporting`. Reports already in OpenCTI are not classified again, and their
   type is left out of the bundle, so the type they were created with is kept.
6. Sends the bundle to OpenCTI.
7. For each new Report (when `attach_pdf` is on):
   - takes the first External Reference URL that is not a feedly.com link;
   - downloads the article page and renders it locally to PDF with WeasyPrint;
   - waits for the Report to appear (up to 12 tries, 5 seconds apart, by STIX id only);
   - attaches the PDF with the configured marking on the file, unless it is larger than
     `pdf_max_mb`.
8. Saves the stream state and closes the work item.

In run-and-terminate mode (when the OpenCTI helper is set to run once), it processes the streams
once and exits.

## What it creates in OpenCTI

| Object | Details |
|---|---|
| Report | From Feedly: name, published date, External References (the Feedly and article links). Content = the summary as HTML; description = the title. Type from the classifier, else `open-source-reporting`, set once when the Report is new. No labels. |
| Organization | One per publisher, `identity--uuid5(NAMESPACE_DNS, "feedly:source:<name>")`, set as the Report's author |
| Marking | `FEEDLY_MARKING` (TLP:CLEAR by default) on every object |
| Confidence | `FEEDLY_CONFIDENCE` (50) on every non-observable object that has none |
| File | `<report name>.pdf` (sanitized, at most 120 characters), marked with `FEEDLY_MARKING` |

Not created: Indicators, observables, Malware, Threat Actors, relationships or any other object
Feedly supplies.

## Errors and retries

| Situation | What happens |
|---|---|
| OpenCTI not reachable at start | Retries every 30 seconds, 10 times, then stops. |
| Any error in a stream run | The work item is closed in error; the stream state is not advanced, so the next run tries the same window again. Other streams are still processed. |
| Report existence check fails | The Report is treated as new, so a PDF may be made for it again. |
| Article page fetch or PDF render fails | Logged; that Report keeps no PDF. It is not retried later. |
| PDF larger than `pdf_max_mb` | Not attached. |
| Report not visible after 12 tries | Treated as pre-existing; no PDF. |
| Classifier error or timeout | `open-source-reporting`. |
| `FEEDLY_MARKING` not found in OpenCTI when a PDF is uploaded | Logged; that Report keeps no PDF (it is never uploaded unmarked). |
| Unknown `FEEDLY_MARKING` value | The connector refuses to start. |

## Settings

Settings are layered, highest priority first: environment variables, then a `.env` file in the
connector folder if present, then `config.yml` if present (see `config.yml.sample`). A value
missing from one source is taken from the next. Empty environment variables count as unset.

| Variable (`config.yml` key) | Default | Meaning |
|---|---|---|
| `OPENCTI_URL` (`opencti.url`), `OPENCTI_TOKEN` (`opencti.token`) | - | Platform address and the connector account's token |
| `CONNECTOR_ID` (`connector.id`) | `feedly--ChangeMe` | Set a real UUID |
| `CONNECTOR_NAME`, `CONNECTOR_SCOPE` | `Feedly`, `feedly` | |
| `CONNECTOR_LOG_LEVEL` | `error` | |
| `FEEDLY_API_KEY` (`feedly.api_key`) | - | Feedly API key (required) |
| `FEEDLY_STREAM_IDS` | empty | Comma-separated Feedly stream ids; nothing is fetched when empty |
| `FEEDLY_INTERVAL` | `60` | **Minutes** between runs |
| `FEEDLY_DAYS_TO_BACK_FILL` | `7` | Days fetched for a stream with no saved state |
| `FEEDLY_MARKING` | `TLP:CLEAR` | One of TLP:CLEAR, TLP:WHITE, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, TLP:RED |
| `FEEDLY_CONFIDENCE` | `50` | 0-100 |
| `FEEDLY_ATTACH_PDF` | `true` | Make and attach a PDF for new Reports |
| `FEEDLY_PDF_TIMEOUT` | `30` | Seconds to download the article page |
| `FEEDLY_PDF_RENDER_TIMEOUT` | `120` | Seconds WeasyPrint may spend on one PDF |
| `FEEDLY_PDF_MAX_MB` | `12` | Larger PDFs are discarded |
| `FEEDLY_PDF_USER_AGENT` | `Mozilla/5.0 (compatible; Feedly-OpenCTI/1.0)` | User-Agent for the article download |
| `CRUCIBLE_COLLECTOR_URL` | empty | Base URL of a report-type classifier service; empty = `open-source-reporting` (environment only) |
| `CRUCIBLE_CLASSIFY_TIMEOUT` | `30` | Seconds per classifier call (environment only) |

## Deploying

1. Get a Feedly API key for a team account and collect the stream ids to follow.
2. Create a `docker-compose.override.yml` (never committed) with `OPENCTI_URL`,
   `OPENCTI_TOKEN`, `CONNECTOR_ID`, `FEEDLY_API_KEY`, `FEEDLY_STREAM_IDS` and, if used,
   `CRUCIBLE_COLLECTOR_URL`. A `config.yml` (from `config.yml.sample`) or `.env` also works;
   environment variables override both.
3. Build the image from this folder (`docker compose build`). The Dockerfile installs
   WeasyPrint's system libraries.
4. Keep the shared `microservices/` folder next to this one. The code imports the classifier
   helper and the PDF function from three levels above its own file, which is `/` in the image
   (the connector runs from `/app`); `docker-compose.yml` mounts `../microservices` read-only at
   `/microservices`.
5. Start the container and check the first run.

## Expected volume

- **Per run:** every new article in every configured stream since the last run. There is no
  cap.
- **New stream:** `FEEDLY_DAYS_TO_BACK_FILL` days of articles at once.
- **Per new Report:** one article page download, one local PDF render, and up to 12 lookups
  while waiting for the Report to appear.
- **Classifier:** called once for each new Report; Reports already in OpenCTI are not sent to
  it.

## Analyst checks

### It runs

1. **Registered.** Data > Ingestion > Connectors > Feedly.
   - *Expect:* active, with "last seen" within the interval.
2. **Runs complete.** Open the works.
   - *Expect:* one "Start <stream> @ ..." work per stream per interval, closed with "Finished".
3. **Log.** Read the container log.
   - *Expect:* "Fetching stream <id>", "Found N new reports" and "Attached PDF ..." lines.

### The data is right

4. **Spot-check an article.** Pick a recent article from a configured stream in Feedly and
   search its title under Analyses > Reports.
   - *Expect:* one Report, authored by the publisher Organization, with the configured marking
     and no labels.
5. **Content.** Open the Report's content tab.
   - *Expect:* the article summary as formatted text; the description is the title.
6. **PDF.** Open the attached file.
   - *Expect:* the article page as a PDF, carrying the configured marking. It can include site navigation, because the page is
     rendered as downloaded.
7. **Nothing else imported.**
   - *Expect:* no Indicators, observables or threat entities from this connector.

### Nothing is duplicated

8. **Re-run.** Restart the container.
   - *Expect:* no second Report for an article already imported, and no second PDF.
9. **Same publisher.** Check two articles from the same site.
   - *Expect:* one shared author Organization.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Container exits at start | Missing API key or OpenCTI settings, an unknown marking, or `microservices/` not mounted at `/microservices` |
| Works fail for one stream | Wrong stream id or no access to it with this key |
| Reports without PDFs | Article page blocked or slow, WeasyPrint timeout, the Report not visible in time, or the marking not found in OpenCTI |

## Known limitations

- PDFs are rendered locally with the older WeasyPrint path. The whole downloaded page is
  rendered, without the cleaning, link defanging and byline of the shared `pdf-renderer`
  service, and JavaScript-built pages come out empty or partial. Moving to the shared service
  is outside these fixes.
- A failed PDF is never retried.
- A Report found only after its STIX id was re-derived by OpenCTI (for example a title with
  unusual Unicode) is not found by the lookup and gets no PDF. There is no lookup by name.
- Duplicates are checked by Feedly's STIX id only. An article also imported by a single-source
  connector in this repository becomes a second Report; those connectors skip URLs that are
  already cited, but this one does not.
- Tag streams are tracked by run time, other streams by the newest article date. An article
  added to a stream with an older date than the saved one is not imported.

## Tests

```
python -m pytest -q test_main.py      # offline; Feedly, OpenCTI and HTTP mocked
```

The tests cover the duplicate check before the classifier, the default report type, the
Report lookup by STIX id only, the PDF file marking, the bundle reshaping, the
`microservices/` mount and import path, and the layering of environment variables, `.env` and
`config.yml`. Libraries that are only in the image (`feedly-client`, Markdown,
`connectors-sdk`) are replaced by stand-ins when missing.

For a live check, set one stream id and `FEEDLY_DAYS_TO_BACK_FILL=1`, run it once, and follow
the Analyst checks above.
