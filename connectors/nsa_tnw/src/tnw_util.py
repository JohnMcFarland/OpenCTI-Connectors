"""Small helpers shared by the NSA The Next Wave connector modules.

Kept in their own module so connector.py and opencti_publish.py can both
import them without importing each other.
"""

from datetime import datetime, timezone


def _utc_now_iso() -> str:
    """Return the current time as an ISO-8601 UTC string.

    Input:  none.
    Process: reads the clock in UTC.
    Output: ISO-8601 string with a +00:00 offset.
    """
    return datetime.now(timezone.utc).isoformat()
