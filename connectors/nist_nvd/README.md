# NIST NVD connector

Imports CVEs from the NIST National Vulnerability Database (API 2.0) into OpenCTI.

- Every `CVE_INTERVAL` hours (default 4, minimum 2 as NVD asks) it asks NVD for every CVE
  modified since the last successful run, in windows of at most 120 days and pages of 2,000.
- Each page becomes one Report, "NVD CVEs - <window> (page startIndex=N, count=M)", holding the
  page's Vulnerabilities (CVSS fields set), the Software named in their CPE configurations, and
  Software related-to Vulnerability relationships. Ids are deterministic, so re-runs update.
- Each run is an OpenCTI work item closed with its totals, or in error.
- The saved state is the end of the last successful run; a failed run is retried at the next
  interval from the same point, so nothing is skipped.
- CVSS: v3.x, v4.0 and v2 scores each go to their own OpenCTI fields. `CVE_REFILL_FROM` (a date)
  makes one extra pass that resends CVEs with no CVSS 3 score from that date; it runs once per value.
- The first run with no state looks back `CVE_INITIAL_LOOKBACK_DAYS` (default 1825).

Settings: `docker-compose.yml`. Tests: `python -m pytest src` (no network).
