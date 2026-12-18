"""
Browser page loads in a child process.

fetch_pages() starts this file as a separate Python process that opens each
URL in headless Chromium and writes one JSON line per page. The child has a
hard time limit: a browser that stops responding is ended instead of holding
the connector's poll loop forever. Pages finished before that are kept.

The browser only loads pages. A bot-protection page (HTTP 401/403/429/503 or
a challenge interstitial) is reported as "blocked" and ends the run; nothing
tries to get past it.
"""

import json
import os
import subprocess
import sys
import tempfile
import time

BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
CHALLENGE_MARKERS = ("just a moment", "attention required", "cf-browser-verification")
BLOCK_STATUSES = (401, 403, 429, 503)
SETTLE_MS = 2000            # wait after the page is idle, for script-drawn content
START_SECONDS = 60          # time allowed for the browser to start


def is_challenge(*texts):
    """Input: page texts. Process: look for a challenge marker in each. Output: bool."""
    return any(marker in (text or "").lower() for text in texts for marker in CHALLENGE_MARKERS)


def fetch_pages(urls, nav_timeout_ms=60000, retries=3, delay=3, raw=False, time_limit=None):
    """
    Input:  URLs; navigation timeout (ms); tries per page; seconds between
            pages; raw (True: the response body as sent, for XML); time_limit
            in seconds (None: worked out from the other values).
    Process: run the child process and read what it wrote.
    Output: (pages, error). pages maps URL -> {"final_url", "html"} or
            {"error"}; error is "" or the reason the child ended early.
    """
    if not urls:
        return {}, ""
    limit = time_limit or (START_SECONDS + len(urls) * (
        retries * nav_timeout_ms / 1000 + delay * 2 ** retries + 60))
    job = {"urls": list(urls), "nav_timeout_ms": nav_timeout_ms, "retries": retries,
           "delay": delay, "raw": raw}
    error, pages = "", {}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        job_file = os.path.join(folder, "job.json")
        job["out"] = os.path.join(folder, "pages.jsonl")
        with open(job_file, "w", encoding="utf-8") as handle:
            json.dump(job, handle)
        # Output goes to a file, not a pipe: a left-over browser holding a
        # pipe open would block this process after the child has been ended.
        with open(os.path.join(folder, "err.txt"), "w+b") as err:
            try:
                code = subprocess.run(
                    [sys.executable, os.path.abspath(__file__), job_file],
                    stdin=subprocess.DEVNULL, stdout=err, stderr=err, timeout=limit).returncode
                if code:
                    err.seek(0)
                    lines = err.read().decode("utf-8", "replace").strip().splitlines()
                    error = f"browser process failed: {lines[-1][:300] if lines else code}"
            except subprocess.TimeoutExpired:
                error = f"browser process ended after {int(limit)} seconds without finishing"
        if os.path.exists(job["out"]):
            with open(job["out"], encoding="utf-8") as handle:
                for line in handle:
                    try:
                        record = json.loads(line)
                    except ValueError:
                        continue            # half-written last line
                    pages[record.pop("url")] = record
    return pages, error


def load_page(browser, url, job):
    """
    Input:  Playwright browser, URL, job dict.
    Process: open the URL in a fresh context, retrying navigation errors with
             a growing wait; check for bot protection; read the page.
    Output: {"final_url", "html"}, or {"error"} ("blocked" for bot protection).
    """
    context = browser.new_context(viewport={"width": 1280, "height": 1024}, user_agent=BROWSER_UA)
    try:
        page = context.new_page()
        page.set_default_timeout(job["nav_timeout_ms"])
        for attempt in range(1, job["retries"] + 1):
            try:
                response = page.goto(url, wait_until="networkidle", timeout=job["nav_timeout_ms"])
                break
            except Exception as exc:  # noqa: BLE001 - retried, then reported
                if attempt == job["retries"]:
                    return {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
                time.sleep(job["delay"] * 2 ** (attempt - 1))
        status = response.status if response is not None else 200
        if status in BLOCK_STATUSES:
            return {"error": "blocked"}
        if status >= 400:
            return {"error": f"HTTP {status}"}
        if job["raw"]:
            body = response.text() if response is not None else ""
            return {"error": "blocked"} if is_challenge(body[:2000]) else {"final_url": page.url, "html": body}
        if is_challenge(page.title(), page.inner_text("body")[:2000]):
            return {"error": "blocked"}
        page.wait_for_timeout(SETTLE_MS)
        return {"final_url": page.url, "html": page.content()}
    finally:
        context.close()


def child(job):
    """
    Input:  job dict from fetch_pages.
    Process: load each URL; write one JSON line per page as it finishes; stop
             at the first blocked page.
    Output: exit code 0.
    """
    from playwright.sync_api import sync_playwright  # only needed in the child

    with sync_playwright() as pw, open(job["out"], "w", encoding="utf-8") as out:
        browser = pw.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        for number, url in enumerate(job["urls"]):
            if number:
                time.sleep(job["delay"])
            try:
                record = load_page(browser, url, job)
            except Exception as exc:  # noqa: BLE001 - one page only
                record = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}
            out.write(json.dumps({"url": url, **record}) + "\n")
            out.flush()
            if record.get("error") == "blocked":
                break
        browser.close()
    return 0


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as job_handle:
        sys.exit(child(json.load(job_handle)))
