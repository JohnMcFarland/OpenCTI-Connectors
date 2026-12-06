"""Settings for the Anthropic connector.

Every value is read from an environment variable first, then config.yml,
then the default below. Secrets (OPENCTI_TOKEN, CONNECTOR_ID) only ever come
from the environment (docker-compose.override.yml); config.yml holds empty
placeholders. ASCII only.
"""

import os
from dataclasses import dataclass, field

try:  # PyYAML is in requirements.txt; tests run without config.yml anyway
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

# The seven surfaces, in processing order. Threat intelligence first, so a
# threat report reached from both the hub and /news is written once, early.
ALL_SURFACES = (
    "threat_intelligence",
    "research",
    "news",
    "system_cards",
    "transformer_circuits",
    "alignment",
    "governance",
)


def _yaml_config(path):
    """
    Input:  path to config.yml (may not exist).
    Process: load it as YAML when PyYAML and the file are present.
    Output: dict (empty when there is no file or it is empty).
    """
    if yaml is None or not path or not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _lookup(env_name, yaml_cfg, yaml_path, default):
    """
    Input:  env_name, e.g. "ANTHROPIC_POLL_INTERVAL"; yaml_cfg, the loaded
            config.yml; yaml_path, e.g. ("anthropic", "poll_interval");
            default value.
    Process: environment wins; a non-empty config.yml value comes next.
    Output: the raw value (string or YAML type), or default.
    """
    raw = os.environ.get(env_name)
    if raw is not None and raw != "":
        return raw
    node = yaml_cfg
    for key in yaml_path:
        node = node.get(key) if isinstance(node, dict) else None
    if node not in (None, ""):
        return node
    return default


def _as_int(value, default):
    """
    Input:  value of any type; default int.
    Process: int() it; a bad value falls back to default.
    Output: int.
    """
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_bool(value):
    """
    Input:  value of any type.
    Process: "true/1/yes/on" (any case) and True are true.
    Output: bool.
    """
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes", "on")


@dataclass
class Settings:
    """All tunables in one object (see load_settings for the sources)."""
    surfaces: tuple = ALL_SURFACES
    poll_interval: int = 21600          # seconds between polls (6 h)
    request_delay: float = 3.0          # seconds between requests to one host
    backfill: bool = False              # one-time full back catalogue
    max_reports: int = 0                # per poll; 0 = unlimited
    page_pdf_max_mb: int = 25           # rendered page cap (repo norm)
    paper_pdf_max_mb: int = 100         # paper / document PDF cap (D3b)
    confidence: int = 50
    tlp: str = "TLP:CLEAR"
    report_type: str = "open-source-reporting"
    classify_retries: int = 3           # tries when the Collector itself falls back
    classify_queue_dir: str = "/state/classify-queue"   # on the /state volume
    author_name: str = "Anthropic"
    author_description: str = (
        "Anthropic PBC - US AI developer (Claude models). Publishes research on "
        "alignment, interpretability, frontier-risk red teaming, economics and "
        "societal impacts of AI, threat-intelligence reports on misuse of its "
        "models, system cards and policy documents."
    )
    user_agent: str = "Mozilla/5.0 (compatible; OpenCTI-Anthropic-Connector/1.0)"
    dry_run: bool = False
    extra: dict = field(default_factory=dict)


def load_settings(config_path=None, dry_run=False):
    """
    Input:  config_path to config.yml (optional); dry_run flag from argv.
    Process: read every tunable (env, then config.yml, then default);
             ANTHROPIC_SURFACES is a comma list; unknown names are ignored.
    Output: Settings.
    """
    cfg = _yaml_config(config_path)
    s = Settings()
    raw_surfaces = _lookup("ANTHROPIC_SURFACES", cfg, ("anthropic", "surfaces"), "")
    if isinstance(raw_surfaces, (list, tuple)):
        names = [str(n).strip() for n in raw_surfaces]
    else:
        names = [n.strip() for n in str(raw_surfaces).split(",") if n.strip()]
    if names:
        s.surfaces = tuple(n for n in ALL_SURFACES if n in names)
    s.poll_interval = _as_int(_lookup("ANTHROPIC_POLL_INTERVAL", cfg, ("anthropic", "poll_interval"), s.poll_interval), s.poll_interval)
    try:
        s.request_delay = float(_lookup("ANTHROPIC_REQUEST_DELAY", cfg, ("anthropic", "request_delay"), s.request_delay))
    except (TypeError, ValueError):
        pass
    s.backfill = _as_bool(_lookup("ANTHROPIC_BACKFILL", cfg, ("anthropic", "backfill"), False))
    s.max_reports = _as_int(_lookup("ANTHROPIC_MAX_REPORTS", cfg, ("anthropic", "max_reports"), 0), 0)
    s.page_pdf_max_mb = _as_int(_lookup("ANTHROPIC_PAGE_PDF_MAX_MB", cfg, ("anthropic", "page_pdf_max_mb"), 25), 25)
    s.paper_pdf_max_mb = _as_int(_lookup("ANTHROPIC_PAPER_PDF_MAX_MB", cfg, ("anthropic", "paper_pdf_max_mb"), 100), 100)
    s.confidence = _as_int(_lookup("ANTHROPIC_CONFIDENCE", cfg, ("anthropic", "confidence"), 50), 50)
    s.tlp = str(_lookup("ANTHROPIC_TLP", cfg, ("anthropic", "tlp"), s.tlp))
    s.report_type = str(_lookup("ANTHROPIC_REPORT_TYPE", cfg, ("anthropic", "report_type"), s.report_type))
    s.classify_retries = max(1, _as_int(_lookup("ANTHROPIC_CLASSIFY_RETRIES", cfg, ("anthropic", "classify_retries"), 3), 3))
    s.classify_queue_dir = str(_lookup("ANTHROPIC_CLASSIFY_QUEUE_DIR", cfg, ("anthropic", "classify_queue_dir"), s.classify_queue_dir))
    s.author_name = str(_lookup("ANTHROPIC_AUTHOR_NAME", cfg, ("anthropic", "author_name"), s.author_name))
    s.dry_run = bool(dry_run)
    return s
