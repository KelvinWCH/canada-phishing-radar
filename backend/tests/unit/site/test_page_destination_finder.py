from datetime import UTC, datetime
from typing import Final

import pytest

from phishing_radar.brands.models.brand import Brand, BrandCategory, BrandId
from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import PageRecord
from phishing_radar.evidence.models.page_destination_kind import PageDestinationKind
from phishing_radar.evidence.models.redirect_step import RedirectMethod, RedirectStep
from phishing_radar.site import contract
from phishing_radar.site.page_destination_finder import PageDestinationFinder
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder

CANDIDATE_NAME: Final = DomainName("www.examplebankservices.test")
BRAND: Final = Brand(
    id=BrandId("example-bank"),
    display_name="Example Bank",
    category=BrandCategory.BANK,
    official_domain_names=frozenset({DomainName("examplebank.test")}),
    keywords=frozenset({"examplebank"}),
)


def find_destination(final_url: str | None) -> contract.PageDestinationFacts | None:
    page = PageRecord(
        candidate_id=candidate_id_for(CANDIDATE_NAME),
        captured_at=datetime(2026, 12, 10, 19, 58, tzinfo=UTC),
        title=None,
        final_url=None if final_url is None else Url.parse(final_url),
        has_login_form=False,
    )
    return PageDestinationFinder(FakeRegistrableDomainNameFinder()).find(CANDIDATE_NAME, BRAND, page)


@pytest.mark.parametrize(
    ("final_url", "kind", "display_host"),
    [
        (
            "https://www.examplebankservices.test/",
            PageDestinationKind.OWN_SITE,
            "www[.]examplebankservices[.]test",
        ),
        ("https://examplebankservices.test/fr/", PageDestinationKind.OWN_SITE, "examplebankservices[.]test"),
        (
            "https://login.examplebankservices.test/",
            PageDestinationKind.OWN_SITE,
            "login[.]examplebankservices[.]test",
        ),
        (
            "https://www.examplebank.test/en/personal",
            PageDestinationKind.BRAND_SITE,
            "www[.]examplebank[.]test",
        ),
        ("https://examplebank.test/", PageDestinationKind.BRAND_SITE, "examplebank[.]test"),
        ("https://parking.example.com/lander", PageDestinationKind.OTHER_SITE, "parking[.]example[.]com"),
        (
            "https://examplebank.test.example.com/",
            PageDestinationKind.OTHER_SITE,
            "examplebank[.]test[.]example[.]com",
        ),
        ("http://198.51.100.7/login", PageDestinationKind.OTHER_SITE, "198[.]51[.]100[.]7"),
    ],
)
def test_the_destination_says_whose_site_the_page_ended_on(
    final_url: str, kind: PageDestinationKind, display_host: str
) -> None:
    assert find_destination(final_url) == contract.PageDestinationFacts(kind=kind, display_host=display_host)


def test_only_the_host_is_published_never_the_path_or_query() -> None:
    destination = find_destination("https://www.examplebank.test/signin?next=https://evil.example.com/")

    assert destination is not None
    assert destination.display_host == "www[.]examplebank[.]test"


def test_a_page_with_no_recorded_final_address_has_no_destination() -> None:
    assert find_destination(None) is None


def test_find_redirects_says_whose_site_each_step_led_to_in_order() -> None:
    finder = PageDestinationFinder(FakeRegistrableDomainNameFinder())
    steps = (
        RedirectStep(
            domain_name=DomainName("examplebankservices.test"), method=RedirectMethod.HTTP, http_status=301
        ),
        RedirectStep(
            domain_name=DomainName("tracker.example.net"), method=RedirectMethod.HTTP, http_status=302
        ),
        RedirectStep(
            domain_name=DomainName("www.examplebank.test"), method=RedirectMethod.PAGE, http_status=None
        ),
    )

    redirects = finder.find_redirects(CANDIDATE_NAME, BRAND, steps)

    assert redirects == [
        contract.RedirectStepFacts(
            kind=PageDestinationKind.OWN_SITE,
            display_host="examplebankservices[.]test",
            method=RedirectMethod.HTTP,
            http_status=301,
        ),
        contract.RedirectStepFacts(
            kind=PageDestinationKind.OTHER_SITE,
            display_host="tracker[.]example[.]net",
            method=RedirectMethod.HTTP,
            http_status=302,
        ),
        contract.RedirectStepFacts(
            kind=PageDestinationKind.BRAND_SITE,
            display_host="www[.]examplebank[.]test",
            method=RedirectMethod.PAGE,
            http_status=None,
        ),
    ]


def test_find_redirects_keeps_unknown_redirects_unknown_and_none_empty() -> None:
    finder = PageDestinationFinder(FakeRegistrableDomainNameFinder())

    assert finder.find_redirects(CANDIDATE_NAME, BRAND, None) is None
    assert finder.find_redirects(CANDIDATE_NAME, BRAND, ()) == []
