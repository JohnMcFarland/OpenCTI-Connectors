"""Anthropic publications connector package (CONNECTOR-ANTHROPIC-V1).

Modules:
  config    - settings from environment variables, then config.yml, then defaults
  http      - polite HTTP fetcher (per-host delay, size caps)
  parse     - HTML helpers: links, meta tags, team, canonical URLs
  dates     - publication dates from meta tags, page text and PDF text
  papers    - the paper rule (which link is the paper, what to store)
  surfaces  - discovery for the seven Anthropic surfaces
  report    - Report id, description and the OpenCTI write
  connector - the poll loop that ties the above together

ASCII only.
"""
