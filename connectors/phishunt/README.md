# phishunt.io connector

Imports the free phishunt.io feed of active suspected phishing sites (about 800
at a time, CC0 1.0).

- One `observable-feed` Report per UTC day, `phishunt.io Phishing Feed YYYY-MM-DD`,
  holding everything the feed listed that day. TLP:CLEAR, author phishunt.io.
- Per site: a Url, its host (Domain-Name or IP address), and Url related-to host.
  No Indicators.
- Listings are suspicions, not verdicts. Score follows the feed's verdict:
  critical 90, high 80, medium 60, low 40, noise 20, none 50.
- A page on a whole shared platform (docs.google.com and similar) is written as a
  Url only, so the platform itself is not scored as phishing.
- The feed's IP addresses are not imported: most are CDN addresses.

Dry run (writes nothing): `python main.py --dry-run`. Settings: `docker-compose.yml`.
