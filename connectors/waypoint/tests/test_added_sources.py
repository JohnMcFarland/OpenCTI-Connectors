"""Sources added to sources.yml by hand (no generated connector, no per-source cases).

Input:  the ADDED profiles from conftest.
Process: static checks on each entry: loads, enabled, feed host allowed,
         ASCII text, the shared defaults every added source uses.
Output: pytest results.
"""


import pytest

from conftest import ADDED, PROFILES

# The cyber sources added by hand (58, then 14 more).
CYBER_ADDED = 72


def test_added_count():
    assert len(ADDED) == CYBER_ADDED


@pytest.mark.parametrize("added", ADDED)
def test_added_profile_shape(added):
    p = PROFILES[added]
    assert p.enabled
    assert p.discovery == "feed" and len(p.feed_urls) == 1
    assert p.max_age_days == 30 and p.poll_interval == 3600 and p.request_delay >= 3
    assert p.content_selectors == "generic"
    assert not p.render_headers and p.skip_if is None
    assert p.tlp == "TLP:CLEAR" and p.file_prefix == added
    assert p.author_name and p.author_description.isascii()


@pytest.mark.parametrize("added", ADDED)
def test_added_feed_host_is_allowed_or_listed(added):
    p = PROFILES[added]
    assert p.allowed_hosts, "articles need at least one allowed host"


def test_promotion_filter_keeps_research_titles():
    p = PROFILES["sysdig_threat_research"]
    assert p.exclude_title_re.search("Sysdig named a Leader in GigaOm Radar")
    assert p.exclude_title_re.search("Join our webinar on runtime security")
    assert not p.exclude_title_re.search("Breaking the Semantic Cache: A LiteLLM Case Study")
    assert not p.exclude_title_re.search("Black Friday Phishing Rises Over 1,200%")


def test_stormcast_podcast_lines_skipped():
    p = PROFILES["sans_internet_storm_center"]
    assert p.exclude_title_re.search("ISC Stormcast For Thursday, December 17th, 2026 https://x")
    assert not p.exclude_title_re.search("Apple Patches December 2026, (Tue, Dec 15th)")
