"""Anthropic publications connector for OpenCTI (CONNECTOR-ANTHROPIC-V1).

Ingests Anthropic's research, threat-intelligence reports, news, system
cards, transformer-circuits.pub, the Alignment Science Blog and governance
documents as container-only Reports (author Anthropic, TLP:CLEAR). Each
Report carries the page and its linked paper.

Run modes:
  python main.py                      connector (poll loop)
  python main.py --dry-run [--backfill] [--limit N]
                                      discover and date only; no OpenCTI,
                                      no renders; prints what it would write

Backfill: set ANTHROPIC_BACKFILL=true for the first start. The first poll
then reads the full catalogue with the freshness gate off and records
"backfill_completed" in the connector state; later polls are forward-only.

Targets pycti==6.9.13 and the classic OpenCTIConnectorHelper. ASCII only.
"""

import argparse
import os
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
# microservices: mounted at /microservices in the container (parent of /app);
# in the repo it is connectors/microservices (two levels up from src/).
for _p in (os.path.join(HERE, ".."), os.path.join(HERE, "..", "..")):
    if os.path.isdir(os.path.join(_p, "microservices")) and _p not in sys.path:
        sys.path.insert(0, _p)

from anthropic_conn.config import load_settings          # noqa: E402
from anthropic_conn.connector import AnthropicConnector, NoContent, RendererDown  # noqa: E402
from anthropic_conn.http import Fetcher                   # noqa: E402


def make_services(helper, settings):
    """
    Input:  OpenCTIConnectorHelper (None in dry run); settings.
    Process: wire the shared microservices: PDF renderer and freshness gate
             (CONNECTOR_MAX_AGE_DAYS, set to 30 in the compose file). The
             report type is no longer asked for inline: see start_classify.
    Output: (renderer, fresh) callables.
    """
    from microservices.freshness import is_fresh
    if helper is None:
        return None, is_fresh
    from microservices import make_pdf

    def renderer(url, title, byline):
        """Render one URL via pdf-renderer, mapping its errors."""
        try:
            return make_pdf.render_live_pdf(url, title, "Anthropic", byline=byline)
        except make_pdf.RendererUnavailable as exc:
            raise RendererDown(str(exc))
        except make_pdf.ContentUnavailable as exc:
            raise NoContent(str(exc))
    return renderer, is_fresh


def start_classify(helper, api, settings, author_id, log):
    """
    Input:  helper (state); pycti client; settings; author id; log.
    Process: async classification:
             - no CRUCIBLE_COLLECTOR_URL: nothing starts, the default type stays;
             - open the file queue on the /state volume;
             - check this account may update Reports; without that right the
               worker does not start, but jobs are still queued for later;
             - once only (state key classify_seeded): queue the Reports
               already written with the default type;
             - start the one background worker.
    Output: (queue or None, worker or None).
    """
    from anthropic_conn.classify_queue import ClassifyQueue, ClassifyWorker, can_update, seed_from_opencti

    url = os.environ.get("CRUCIBLE_COLLECTOR_URL", "").strip()
    if not url:
        log("info", "classify: CRUCIBLE_COLLECTOR_URL not set; Reports keep the default type")
        return None, None
    queue = ClassifyQueue(settings.classify_queue_dir, settings.report_type, settings.classify_retries)
    state = helper.get_state() or {}
    if not state.get("classify_seeded"):
        seed_from_opencti(queue, api, author_id, log)
        state["classify_seeded"] = datetime.now(timezone.utc).isoformat()
        helper.set_state(state)
    try:
        ok, names = can_update(api)
    except Exception as exc:
        ok, names = False, [f"check failed: {type(exc).__name__}: {exc}"]
    if not ok:
        log("error", "classify: this account cannot update Reports (needs KNOWLEDGE_KNUPDATE); "
                     f"worker NOT started, jobs stay queued. capabilities={names}")
        return queue, None
    worker = ClassifyWorker(queue, api, url, log)
    worker.start()
    log("info", f"classify: worker started, {len(queue.jobs())} job(s) queued, Collector {url}")
    return queue, worker


def console_log(level, msg):
    """Dry-run logger: one line per message on stdout."""
    print(f"{datetime.now(timezone.utc).strftime('%H:%M:%S')} {level.upper():7s} {msg}", flush=True)


def dry_run(args):
    """
    Input:  parsed argv (--backfill, --limit).
    Process: discover and date every enabled surface against the live sites;
             nothing is written and nothing is rendered.
    Output: exit code 0.
    """
    settings = load_settings(os.path.join(HERE, "config.yml"), dry_run=True)
    fetcher = Fetcher(settings.user_agent, settings.request_delay)
    _r, fresh = make_services(None, settings)
    conn = AnthropicConnector(settings, fetcher, console_log, fresh=fresh)
    totals = conn.poll(backfill=args.backfill, limit_per_surface=args.limit)
    console_log("info", "DRY RUN totals: " + ", ".join(f"{k}={v}" for k, v in totals.items() if k != "per_surface"))
    return 0


def run_connector():
    """
    Input:  environment (OPENCTI_URL, OPENCTI_TOKEN, CONNECTOR_*, ANTHROPIC_*).
    Process: start the helper, resolve author and marking (refuse to start
             without them), then poll forever: backfill once when asked,
             forward-only afterwards; one OpenCTI work per poll.
    Output: never returns under normal operation.
    """
    import yaml
    from pycti import OpenCTIConnectorHelper

    path = os.path.join(HERE, "config.yml")
    config = {}
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            config = yaml.safe_load(fh) or {}
    helper = OpenCTIConnectorHelper(config)
    settings = load_settings(path)
    logger = helper.connector_logger

    def log(level, msg):
        getattr(logger, {"warning": "warning", "error": "error"}.get(level, "info"))(msg)

    api = helper.api
    author = api.identity.create(type="Organization", name=settings.author_name,
                                 description=settings.author_description)
    marking = api.marking_definition.read(filters={
        "mode": "and", "filters": [{"key": "definition", "values": [settings.tlp]}], "filterGroups": []})
    if not author or not marking:
        raise RuntimeError("author Organization or marking could not be resolved; refusing to start")
    renderer, fresh = make_services(helper, settings)
    fetcher = Fetcher(settings.user_agent, settings.request_delay)
    log("info", f"Anthropic connector started: surfaces={','.join(settings.surfaces)} "
                f"poll={settings.poll_interval}s backfill_requested={settings.backfill}")
    queue, worker = start_classify(helper, api, settings, author["id"], log)
    conn = AnthropicConnector(settings, fetcher, log, api=api, renderer=renderer,
                              enqueue=queue.enqueue if queue else None, fresh=fresh,
                              author_id=author["id"], marking_id=marking["id"])

    while True:
        state = helper.get_state() or {}
        backfill = settings.backfill and not state.get("backfill_completed")
        name = "Anthropic backfill" if backfill else "Anthropic poll"
        work_id = api.work.initiate_work(helper.connect_id, name)
        started = time.time()
        try:
            totals = conn.poll(backfill=backfill)
            summary = ", ".join(f"{k}={v}" for k, v in totals.items() if k != "per_surface")
            log("info", f"{name} done in {int(time.time() - started)}s: {summary}")
            if backfill and not totals.get("renderer-down"):
                state["backfill_completed"] = datetime.now(timezone.utc).isoformat()
            state["last_run"] = datetime.now(timezone.utc).isoformat()
            helper.set_state(state)
            api.work.to_processed(work_id, f"{name}: {summary}")
        except Exception as exc:  # keep the loop alive; the next poll retries
            log("error", f"{name} failed: {type(exc).__name__}: {exc}")
            api.work.to_processed(work_id, f"{name} failed: {exc}", in_error=True)
        if queue is not None:
            log("info", f"classify queue: {len(queue.jobs())} pending, "
                        f"{worker.done_count if worker else 0} done since start"
                        + ("" if worker else " (worker not running)"))
        time.sleep(settings.poll_interval)


def main():
    """Entry point: --dry-run for the live discovery check, else the connector."""
    ap = argparse.ArgumentParser(description="Anthropic publications connector")
    ap.add_argument("--dry-run", action="store_true", help="discover and date only; write nothing")
    ap.add_argument("--backfill", action="store_true", help="with --dry-run: full catalogue")
    ap.add_argument("--limit", type=int, default=0, help="with --dry-run: items per surface")
    args = ap.parse_args()
    if args.dry_run:
        return dry_run(args)
    run_connector()
    return 0


if __name__ == "__main__":
    sys.exit(main())
