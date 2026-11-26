from datetime import UTC, datetime
from typing import Final

from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import (
    Evidence,
    PageCodeRecord,
    PageRecord,
    PageVisitRecord,
    parse_capture_id,
)
from phishing_radar.evidence.models.page_destination_kind import PageDestinationKind
from phishing_radar.evidence.models.site_builder import SiteBuilder, SiteBuilderClue, SiteBuilderKind
from phishing_radar.site import contract
from phishing_radar.site.site_builder_finder import SiteBuilderFinder

CANDIDATE_ID: Final = candidate_id_for(DomainName("examplebank-login.test"))
CAPTURED_AT: Final = datetime(2026, 12, 9, 4, 0, 20, tzinfo=UTC)
CAPTURE_ID: Final = parse_capture_id("0123456789abcdef")


def _evidence(
    *,
    title: str | None = "Example Bank | Sign In",
    final_url: str = "https://examplebank-login.test/",
    loaded_from: frozenset[str] = frozenset(),
    marks: frozenset[SiteBuilder] | None = None,
) -> Evidence:
    page = PageRecord(
        candidate_id=CANDIDATE_ID,
        captured_at=CAPTURED_AT,
        title=title,
        final_url=Url.parse(final_url),
        has_login_form=True,
        capture_id=CAPTURE_ID,
    )
    return Evidence(
        candidate_id=CANDIDATE_ID,
        page=page,
        page_code=PageCodeRecord(
            candidate_id=CANDIDATE_ID,
            capture_id=CAPTURE_ID,
            captured_at=CAPTURED_AT,
            signs=frozenset(),
            loaded_from_domain_names=frozenset(DomainName(name) for name in loaded_from),
        ),
        page_visit=PageVisitRecord(
            candidate_id=CANDIDATE_ID,
            capture_id=CAPTURE_ID,
            captured_at=CAPTURED_AT,
            redirect_steps=(),
            site_builders=marks,
        ),
    )


def _destination(kind: PageDestinationKind) -> contract.PageDestinationFacts:
    return contract.PageDestinationFacts(kind=kind, display_host="examplebank-login[.]test")


def _found(
    evidence: Evidence, kind: PageDestinationKind = PageDestinationKind.OWN_SITE
) -> list[tuple[SiteBuilder, SiteBuilderClue]]:
    return [(facts.builder, facts.clue) for facts in SiteBuilderFinder().find(evidence, _destination(kind))]


def test_each_clue_names_its_builder_once_with_the_most_telling_clue() -> None:
    evidence = _evidence(
        title="Vite + React + TS",
        final_url="https://examplebank-login.lovable.app/",
        loaded_from=frozenset({"static.parastorage.com", "cdn.gpteng.co"}),
        marks=frozenset({SiteBuilder.LOVABLE}),
    )

    assert _found(evidence) == [
        (SiteBuilder.LOVABLE, SiteBuilderClue.PAGE_CODE),
        (SiteBuilder.WIX, SiteBuilderClue.LOADED_FILES),
        (SiteBuilder.VITE_STARTER, SiteBuilderClue.TITLE),
    ]


def test_a_builders_address_or_a_starters_unchanged_title_is_enough() -> None:
    assert _found(_evidence(final_url="https://bank-help.webflow.io/")) == [
        (SiteBuilder.WEBFLOW, SiteBuilderClue.ADDRESS)
    ]
    assert _found(_evidence(title="  Create   Next App ")) == [
        (SiteBuilder.NEXT_STARTER, SiteBuilderClue.TITLE)
    ]


def test_facts_carry_each_builders_kind() -> None:
    (facts,) = SiteBuilderFinder().find(
        _evidence(title="Artifact | Gumloop"), _destination(PageDestinationKind.OWN_SITE)
    )

    assert facts == contract.SiteBuilderFacts(
        builder=SiteBuilder.GUMLOOP, kind=SiteBuilderKind.APP_BUILDER, clue=SiteBuilderClue.TITLE
    )


def test_a_page_that_ended_on_the_brands_site_or_shows_nothing_has_no_builders() -> None:
    marked = _evidence(marks=frozenset({SiteBuilder.WORDPRESS}))

    assert _found(marked, PageDestinationKind.BRAND_SITE) == []
    assert (
        _found(_evidence(final_url="https://notwixsite.com/", loaded_from=frozenset({"cdn.example.net"})))
        == []
    )
    assert SiteBuilderFinder().find(Evidence(candidate_id=CANDIDATE_ID), None) == []
