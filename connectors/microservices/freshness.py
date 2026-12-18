"""Shared freshness gate: forward-only ingestion for crawling connectors.

is_fresh(published) -> (ok, reason).
Max age from CONNECTOR_MAX_AGE_DAYS (default 7), or the max_age_days argument
(the connector kit passes its config.yml value). 0, negative or invalid values
mean the default, so a typo never turns the gate off.
Missing or unparseable dates are rejected ("undated"); connectors must not
stamp them with ingestion time.
"""
import os
from datetime import datetime, timedelta, timezone

DEFAULT_MAX_AGE_DAYS = 7


def parse_max_age_days(value):
    """
    Input:  a max-age setting (int, str or None).
    Process: a positive integer is kept; 0, negative, empty, boolean or
             invalid values fall back to the default, so a typo never turns
             the gate off.
    Output: int number of days (always 1 or more).
    """
    if value is None or isinstance(value, bool):
        return DEFAULT_MAX_AGE_DAYS
    try:
        v = int(str(value).strip())
    except ValueError:
        return DEFAULT_MAX_AGE_DAYS
    return v if v > 0 else DEFAULT_MAX_AGE_DAYS


def _max_age_days():
    """
    Input:  none (reads CONNECTOR_MAX_AGE_DAYS).
    Process: parse_max_age_days on the setting.
    Output: int number of days.
    """
    return parse_max_age_days(os.environ.get("CONNECTOR_MAX_AGE_DAYS", DEFAULT_MAX_AGE_DAYS))


def is_fresh(published, now=None, max_age_days=None):
    """
    Input:  published (datetime or ISO 8601 string; naive means UTC), an
            optional now, and an optional max age in days (None = the
            environment value).
    Process: reject missing or unparseable dates as undated; reject dates
             older than the max age.
    Output: (True, "fresh") or (False, reason).
    """
    dt = published if isinstance(published, datetime) else None
    if dt is None and isinstance(published, str) and published.strip():
        try:
            dt = datetime.fromisoformat(published.strip().replace("Z", "+00:00"))
        except ValueError:
            dt = None
    if dt is None:
        return False, "undated"
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    days = _max_age_days() if max_age_days is None else parse_max_age_days(max_age_days)
    limit = timedelta(days=days)
    if (now or datetime.now(timezone.utc)) - dt > limit:
        return False, "stale (published %s, older than %d days)" % (dt.date().isoformat(), limit.days)
    return True, "fresh"
