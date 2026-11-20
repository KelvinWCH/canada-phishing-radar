from datetime import UTC, datetime, timedelta, timezone

import pytest

from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.models.evidence import Evidence, PageRecord, PageVisitRecord, parse_capture_id
from phishing_radar.evidence.models.redirect_step import MAX_REDIRECT_STEPS, RedirectMethod, RedirectStep
from phishing_radar.evidence.models.site_builder import SiteBuilder, SiteBuilderKind

CANDIDATE_ID = candidate_id_for(DomainName("examplebank-login.test"))
CAPTURED_AT = datetime(2026, 12, 9, 4, 0, 20, tzinfo=UTC)
STEP = RedirectStep(domain_name=DomainName("www.example.com"), method=RedirectMethod.HTTP, http_status=301)


def _visit(
    *, captured_at: datetime = CAPTURED_AT, steps: tuple[RedirectStep, ...] | None = (STEP,)
) -> PageVisitRecord:
    return PageVisitRecord(
        candidate_id=CANDIDATE_ID,
        capture_id=parse_capture_id("0123456789abcdef"),
        captured_at=captured_at,
        redirect_steps=steps,
        site_builders=frozenset({SiteBuilder.V0}),
    )


@pytest.mark.parametrize(
    ("method", "http_status"),
    [
        (RedirectMethod.HTTP, None),
        (RedirectMethod.HTTP, 200),
        (RedirectMethod.HTTP, 304),
        (RedirectMethod.PAGE, 302),
    ],
)
def test_a_redirect_step_needs_a_redirect_status_exactly_when_the_server_made_it(
    method: RedirectMethod, http_status: int | None
) -> None:
    with pytest.raises(InvalidValueError):
        RedirectStep(domain_name=DomainName("www.example.com"), method=method, http_status=http_status)


def test_a_page_visit_holds_at_most_ten_steps_and_a_utc_time() -> None:
    assert len(_visit(steps=(STEP,) * MAX_REDIRECT_STEPS).redirect_steps or ()) == MAX_REDIRECT_STEPS
    with pytest.raises(InvalidValueError):
        _visit(steps=(STEP,) * (MAX_REDIRECT_STEPS + 1))
    with pytest.raises(InvalidValueError):
        _visit(captured_at=CAPTURED_AT.astimezone(timezone(timedelta(hours=-5))))


def test_evidence_takes_a_page_visit_only_from_the_same_capture_as_its_page() -> None:
    page = PageRecord(
        candidate_id=CANDIDATE_ID, captured_at=CAPTURED_AT, title=None, final_url=None, has_login_form=None
    )

    assert Evidence(candidate_id=CANDIDATE_ID, page=page, page_visit=_visit()).page_visit == _visit()
    with pytest.raises(InvalidValueError):
        Evidence(candidate_id=CANDIDATE_ID, page_visit=_visit())
    with pytest.raises(InvalidValueError):
        Evidence(
            candidate_id=CANDIDATE_ID,
            page=page,
            page_visit=_visit(captured_at=CAPTURED_AT + timedelta(seconds=1)),
        )


def test_every_site_builder_has_a_kind() -> None:
    assert {builder.kind for builder in SiteBuilder} == set(SiteBuilderKind)
    assert SiteBuilder.LOVABLE.kind is SiteBuilderKind.APP_BUILDER
    assert SiteBuilder.WIX.kind is SiteBuilderKind.SITE_BUILDER
    assert SiteBuilder.NEXT_STARTER.kind is SiteBuilderKind.STARTER_TEMPLATE
