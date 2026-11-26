import dataclasses
from datetime import timedelta

import pytest

from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from phishing_radar.evidence.models.evidence import PageRecord
from phishing_radar.evidence.models.page_destination_kind import PageDestinationKind
from phishing_radar.evidence.models.redirect_step import RedirectMethod
from phishing_radar.evidence.models.site_builder import SiteBuilder, SiteBuilderClue, SiteBuilderKind
from phishing_radar.site import contract
from phishing_radar.site.evidence_facts import (
    build_certificate_facts,
    build_default_page_facts,
    build_hosting_facts,
    build_page_facts,
    build_registration_facts,
    build_urlscan_result_link,
)
from tests.examples.site_snapshot_examples import COMBO_ID, NOW, TODAY

RESULT_PATH = "/result/00000000-0000-4000-8000-000000000001/"


@pytest.mark.parametrize(
    ("raw_url", "expected"),
    [
        (f"https://urlscan.io{RESULT_PATH}", f"https://urlscan.io{RESULT_PATH}"),
        (f"https://urlscan.io{RESULT_PATH.rstrip('/')}", f"https://urlscan.io{RESULT_PATH.rstrip('/')}"),
        (f"http://urlscan.io{RESULT_PATH}", None),
        (f"https://urlscan.io:8443{RESULT_PATH}", None),
        (f"https://urlscan.io{RESULT_PATH}?next=https://login.example.test", None),
        ("https://urlscan.io/search/#login.example.test", None),
        (f"https://urlscan.io.example.test{RESULT_PATH}", None),
        (f"https://login.example.test{RESULT_PATH}", None),
    ],
)
def test_only_https_urlscan_result_pages_become_links(raw_url: str, expected: str | None) -> None:
    assert build_urlscan_result_link(Url.parse(raw_url)) == expected


def test_missing_evidence_gives_missing_facts() -> None:
    assert build_urlscan_result_link(None) is None
    assert build_registration_facts(None, TODAY) is None
    assert build_hosting_facts(None) is None
    assert build_certificate_facts(None) is None
    assert build_page_facts(None, None, None) is None


def _page(title: str | None, final_url: str | None = None) -> PageRecord:
    return PageRecord(
        candidate_id=COMBO_ID,
        captured_at=NOW - timedelta(minutes=5),
        title=title,
        final_url=None if final_url is None else Url.parse(final_url),
        has_login_form=False,
    )


@pytest.mark.parametrize(
    ("title", "final_url", "expected"),
    [
        (
            "Welcome to nginx!",
            None,
            contract.DefaultPageFacts(kind=DefaultPageKind.SERVER_DEFAULT, product_name="nginx"),
        ),
        (
            "mapleridge-bank1.test",
            "https://sedo.com/search/details/?domain=mapleridge-bank1.test",
            contract.DefaultPageFacts(kind=DefaultPageKind.PARKED, product_name="Sedo"),
        ),
        ("Sign in | Maple Ridge Bank", "https://mapleridge-bank1.test/", None),
        (None, None, None),
    ],
)
def test_default_page_facts_come_from_the_title_and_the_site_the_page_ended_on(
    title: str | None, final_url: str | None, expected: contract.DefaultPageFacts | None
) -> None:
    assert build_default_page_facts(_page(title, final_url)) == expected


def test_default_page_facts_fall_back_to_what_the_brand_matcher_saw_in_the_screenshot() -> None:
    parking_page = DefaultPage(kind=DefaultPageKind.PARKED, product_name="ParkLogic")
    redirecting = dataclasses.replace(_page("Redirecting..."), visual_default_page=parking_page)
    nginx_by_title = dataclasses.replace(_page("Welcome to nginx!"), visual_default_page=parking_page)

    assert build_default_page_facts(redirecting) == contract.DefaultPageFacts(
        kind=DefaultPageKind.PARKED, product_name="ParkLogic", from_screenshot=True
    )
    assert build_default_page_facts(nginx_by_title) == contract.DefaultPageFacts(
        kind=DefaultPageKind.SERVER_DEFAULT, product_name="nginx"
    )


def test_page_facts_publish_the_default_page_builders_and_redirects() -> None:
    builders = [
        contract.SiteBuilderFacts(
            builder=SiteBuilder.LOVABLE, kind=SiteBuilderKind.APP_BUILDER, clue=SiteBuilderClue.PAGE_CODE
        )
    ]
    redirects = [
        contract.RedirectStepFacts(
            kind=PageDestinationKind.BRAND_SITE,
            display_host="www[.]mapleridgebank[.]test",
            method=RedirectMethod.HTTP,
            http_status=301,
        )
    ]

    facts = build_page_facts(
        _page("Welcome to nginx!"), None, None, site_builders=builders, redirects=redirects
    )

    assert facts is not None
    assert facts.default_page == contract.DefaultPageFacts(
        kind=DefaultPageKind.SERVER_DEFAULT, product_name="nginx"
    )
    assert facts.site_builders == builders
    assert facts.redirects == redirects


def test_page_facts_keep_unknown_redirects_apart_from_none() -> None:
    unknown = build_page_facts(_page("Sign in"), None, None)
    direct = build_page_facts(_page("Sign in"), None, None, redirects=[])

    assert unknown is not None
    assert direct is not None
    assert unknown.redirects is None
    assert direct.redirects == []
    assert unknown.default_page is None
    assert unknown.site_builders == []
