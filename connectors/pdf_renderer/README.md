# pdf-renderer service

A shared internal HTTP service that turns an article into a clean, defanged PDF. Connectors
send it either the article HTML or the article URL and get back `application/pdf`. It is not a
connector: it writes nothing to OpenCTI and has no OpenCTI account.

- Interface: HTTP on port 8000 (`GET /health`, `POST /render/html`, `POST /render/url`).
- Runs as one long-lived container on the same Docker network as the connectors. No published
  port is needed.
- Built on FastAPI, WeasyPrint (HTML to PDF) and Playwright with Chromium (live pages).

## Who uses it

- Every report-style connector that attaches a PDF to its Reports, through the shared client
  `microservices/make_pdf.py` (`render_html_pdf`, `render_live_pdf`, `attach_pdf`). The client
  finds the service at `PDF_RENDERER_URL`, by default `http://pdf-renderer:8000`.
- Kit connectors (`microservices/report_connector.py`) use `/render/html` with the article HTML
  they already have, or `/render/url` when `RENDER_MODE = "url"`.
- Self-contained connectors that render the live page use `/render/url` with site-specific
  selectors, or `"generic"` for multi-publisher sources.

## Design philosophy

- **One pipeline for every PDF.** Without a shared service, each connector would carry its own
  browser and its own PDF quirks. One service means one look, one set of fixes and no browser
  in the connector images. The steps are always the same: extract the article, strip noise, fix lazy
  images, drop a duplicate title, defang links, add a title and byline header and PDF
  metadata, then render with WeasyPrint.
- **Defanged and inert.** Every PDF is safe to open and forward. Links are unwrapped, so
  nothing is clickable, and every URL in the text is defanged (`hxxps://example[.]com/...`),
  including the source URL in the byline. Bare domains without a scheme are left alone,
  because in prose they are too often version numbers or abbreviations.
- **SSRF guard on every fetch.** The service loads pages and images for untrusted URLs, so
  every outbound request (page navigation, browser sub-requests, redirects, images) must be
  http or https to a host whose every address is public. Single-label names (Docker service
  names), private ranges, loopback, link-local and cloud metadata addresses are refused.
  Redirects are re-checked hop by hop, and the final page URL is checked again.
- **Killable workers.** Each render runs in its own worker process. A render that passes its
  timeout is killed outright, so a hung WeasyPrint or Chromium can never leak memory or block
  the service. Workers fork from a preloaded server process, so startup per job stays cheap.
- **Bounded concurrency.** At most `PDF_RENDERER_WORKERS` renders run at once. A caller that
  cannot get a slot within its timeout gets "busy" (503) rather than queuing forever.
- **Clear status codes.** Callers must tell "the service is down or busy" apart from "this
  page has no article". Service problems are 5xx; content problems are 422 and a blocked URL
  is 403. A site that fails to load, answers with an HTTP error or shows a bot challenge is
  reported as 422, because retrying the service will not fix the page.
- **Generic extraction is readability, not guesswork.** For multi-publisher sources, the
  `"generic"` mode uses a Reader View style extraction (`readability-lxml`), because guessed
  selector lists matched page chrome in practice.
- **Consistent output.** Fixed fonts (Liberation, DejaVu), A4 pages and one stylesheet, so
  every PDF looks the same whatever the source.

## What it does

### `POST /render/html`

The caller supplies the HTML.

| Field | Default | Meaning |
|---|---|---|
| `title` | required | Document title, printed as the heading |
| `html` | required | Article HTML, at most 5 MB |
| `source_url` | `""` | Article URL: the base for relative images, and printed (defanged) in the byline |
| `byline` | none | `author`, `publisher`, `published`; printed as "By author \| publisher \| date \| source" |
| `selectors` | none | none = use the whole input as the body; `"generic"` = readability extraction; a list = first matching CSS selector |
| `strip` | `[]` | Extra CSS selectors to remove |
| `headers` | `{}` | Extra request headers for image fetches |
| `connector` | `""` | Caller name, written into the PDF metadata and the log |
| `min_chars` | `0` | Fail with 422 if the extracted text is shorter |
| `timeout` | `PDF_RENDERER_TIMEOUT` | Seconds for this render |

### `POST /render/url`

The service loads the page in headless Chromium, then runs the same pipeline on the rendered
DOM. It takes the same fields as `/render/html` (with `url` in place of `html`), plus
`nav_timeout_ms` (default 60000). Here `selectors` defaults to `"generic"` and `min_chars` to
200.

For a URL render the service:

1. Checks the URL against the SSRF policy.
2. Opens a fresh browser context (1280x1600 viewport, a desktop Chrome User-Agent unless the
   caller sends one). Images, media and fonts are not loaded in the browser; every other
   sub-request is checked against the SSRF policy.
3. Navigates and waits for the DOM, then up to 15 seconds for the network to go idle.
4. Refuses an HTTP error page, a redirect to a blocked host, or a bot-challenge page.
5. Scrolls the page to trigger lazy loading, takes the DOM and runs the HTML pipeline.

### The pipeline

1. Extract the article body (see `selectors`).
2. Remove HTML comments and the default noise list (scripts, styles, frames, forms, buttons,
   navigation, headers, footers, asides, newsletter, ad, share, related, comment, author-bio,
   breadcrumb and cookie blocks), plus the caller's `strip` list.
3. Promote lazy image sources (`data-src` and similar) and drop `srcset`.
4. Remove `h1` and `h2` headings that repeat the title.
5. Unwrap every link and defang every URL in the text.
6. Check `min_chars`.
7. Wrap the body with the title, the byline and PDF metadata (author, generator with the
   connector name, creation time, defanged source URL).
8. Render with WeasyPrint. Images are fetched through the SSRF guard, at most 10 MB each, 10
   seconds each, 3 redirects; an image that fails is skipped.

### `GET /health`

Returns `{"status": "ok", "version": ..., "workers": ...}`. The container health check calls it
every 60 seconds.

## Status codes

| Code | Meaning | What a caller should do |
|---|---|---|
| 200 | The PDF | Attach it |
| 403 | The URL is blocked by the SSRF policy | Treat as no usable content |
| 413 | The HTML is over 5 MB | Treat as no usable content (see Known limitations) |
| 422 | No usable content: no selector matched, readability found nothing, text under `min_chars`, navigation failed, an HTTP error page, or a bot challenge. The detail says which. | Write the Report without a PDF, or retry later for a site failure |
| 422 (validation list) | The request itself is malformed (FastAPI validation) | Fix the caller |
| 503 | Busy: no worker slot within the timeout | Retry later |
| 504 | The render passed its timeout and was killed | Retry later |
| 500 | Any other failure | Retry later |

The shared client maps 403 and 422 to `ContentUnavailable`, and everything else, including a
connection failure, to `RendererUnavailable`. It waits for the render timeout plus 30 seconds.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `PDF_RENDERER_WORKERS` | `2` | Renders allowed at once |
| `PDF_RENDERER_TIMEOUT` | `120` | Default seconds per render, when the caller sends none |

The service listens on `0.0.0.0:8000` (set in `serve.py`). Connectors set `PDF_RENDERER_URL` to
reach it.

## Deploying

1. Build the image from this folder. It is based on the Playwright Python image (Chromium
   included) with the WeasyPrint libraries and fonts added.
2. Run it as a service named `pdf-renderer` on the connectors' Docker network, with
   `restart: always`. There is no compose file in this folder; add the service to the compose
   project that holds the connectors.
3. Do not publish port 8000 outside the Docker network. The service has no authentication.
4. Size memory for `PDF_RENDERER_WORKERS` Chromium and WeasyPrint processes at once.

## Expected load

- One request per new article from each connector that attaches PDFs. Idle connectors send
  nothing.
- At most `PDF_RENDERER_WORKERS` renders run at once. A URL render costs one Chromium page load
  plus the image fetches; an HTML render costs only the image fetches.

## Checks

### It runs

1. **Health.** `docker exec <container> python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/health').read())"`.
   - *Expect:* `{"status": "ok", "version": "1.0.0", "workers": 2}`.
2. **Container health.** `docker ps`.
   - *Expect:* the container shows as healthy.
3. **Log.** Read `docker logs <container>`.
   - *Expect:* one line per render: `ok html connector=<name> ...` or `ok url ...` with the time
     and size.
   - *Problems:* many `busy` or `timeout` lines.

### The output is right

4. **Smoke test.** Run `docker exec <container> python smoke.py`.
   - *Expect:* `SUMMARY n/n passed`. The PDFs are written to `/tmp/smoke/` in the container.
5. **A real PDF.** Open a PDF attached by any connector.
   - *Expect:* the title once at the top, a byline with a defanged source URL, the article text,
     no clickable links and no navigation or share blocks.

### Nothing unsafe is fetched

6. **SSRF.** The smoke test sends an internal service URL and a metadata address.
   - *Expect:* both are refused with 403.

### What failure looks like

| Symptom | Likely cause |
|---|---|
| Connectors log "pdf-renderer unavailable" | The container is down, not on the same network, or every slot is busy |
| Many 504s | Pages too heavy for the timeout, or too few workers for the load |
| Many 422 "navigation failed" or "bot challenge" for one site | The site blocks headless browsers |
| PDFs without images | Image hosts unreachable, too large, or resolving to non-public addresses |
| Every request 500 | Chromium or WeasyPrint libraries broken in the image |

## Known limitations

- No authentication. Anything on the Docker network can ask it to fetch public URLs.
- The shared client treats a 413 (HTML over 5 MB) as "renderer unavailable", not as "no usable
  content". A kit connector therefore stops its run at such an article and meets it again on
  every poll.
- The bot-challenge check looks only at the page title for a few known phrases.
- A host that resolves to any non-public address is refused, even if it also has public ones.
- A caller waiting for a slot can use up its whole timeout before the render starts.
- Fonts, images and media are not loaded in the browser. A page that builds its article text
  from a web font icon set or a canvas may render incomplete.

## Tests

```
docker exec <container> python smoke.py
```

There are no offline unit tests in this folder. `smoke.py` runs against the live service inside
the container and makes one public page fetch. It checks:

- the health endpoint;
- an HTML render: links defanged, no link annotations, the title printed once, noise stripped,
  the byline present, an internal image skipped;
- a 422 when no selector matches;
- a 403 for an internal service URL and for a metadata address;
- a live URL render through Chromium with no live links in the text.
