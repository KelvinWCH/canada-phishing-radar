from datetime import timedelta

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from phishing_radar.site.published_candidate import PublishedCandidateSelector
from phishing_radar.site.regulator_warning_links import RegulatorWarningLinks
from tests.examples.site_snapshot_examples import (
    COMBO_ID,
    FEED_ID,
    OLDER_WARNING,
    RECENT_WARNING,
    SUBDOMAIN_ID,
    THRESHOLDS,
    TODAY,
    build_site_snapshot,
)
from tests.fakes.fake_candidate_assessor import FakeCandidateAssessor

CANDIDATES = [
    published.candidate
    for published in PublishedCandidateSelector(THRESHOLDS, FakeCandidateAssessor()).select(
        build_site_snapshot()
    )
]


def make_warning(slug: str, *named: str, days_ago: int = 0) -> RegulatorWarning:
    return RegulatorWarning(
        regulator="OSC",
        kind=RegulatorWarningKind.INVESTOR_ALERT,
        title=f"Warning {slug}",
        published_on=TODAY - timedelta(days=days_ago),
        url=Url.parse(f"https://regulator.example/{slug}"),
        named_domain_names=frozenset(DomainName(name) for name in named),
    )


def test_a_warning_names_a_candidate_its_parent_or_a_subdomain_of_it() -> None:
    exact = make_warning("exact", "mapleridgebank-login.test")
    parent = make_warning("parent", "secure-portal.test")
    subdomain = make_warning("subdomain", "www.polarpay-verify.example.com")
    unrelated = make_warning("unrelated", "example.org", "other.test", "login-mapleridgebank.test")

    links = RegulatorWarningLinks([exact, parent, subdomain, unrelated], CANDIDATES)

    assert links.find_candidate_ids(exact.warning_id) == [COMBO_ID]
    assert links.find_candidate_ids(parent.warning_id) == [SUBDOMAIN_ID]
    assert links.find_candidate_ids(subdomain.warning_id) == [FEED_ID]
    assert links.find_candidate_ids(unrelated.warning_id) == []


def test_warnings_are_newest_first_and_listed_once() -> None:
    links = RegulatorWarningLinks([OLDER_WARNING, RECENT_WARNING, OLDER_WARNING], CANDIDATES)

    assert [warning.warning_id for warning in links.warnings] == [
        RECENT_WARNING.warning_id,
        OLDER_WARNING.warning_id,
    ]
    assert links.find_warning_ids(FEED_ID) == [OLDER_WARNING.warning_id]


def test_a_candidate_lists_the_newest_warning_first() -> None:
    old = make_warning("old", "mapleridgebank-login.test", days_ago=9)
    new = make_warning("new", "www.mapleridgebank-login.test", days_ago=1)

    links = RegulatorWarningLinks([old, new], CANDIDATES)

    assert links.find_warning_ids(COMBO_ID) == [new.warning_id, old.warning_id]
    assert links.find_warning_ids(CandidateId("000000000000")) == []
    assert links.find_candidate_ids("unknown") == []
