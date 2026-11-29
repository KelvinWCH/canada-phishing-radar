import pytest

from phishing_radar.assessments.models.assessment import (
    MAX_DETAIL_LENGTH,
    Assessment,
    AssessmentOutcome,
    AssessmentReason,
    AssessmentReasonKind,
)
from phishing_radar.common.models.errors import InvalidValueError

NEW = AssessmentReason(kind=AssessmentReasonKind.NEWLY_REGISTERED, detail="Registered on 2026-12-09")
FEED = AssessmentReason(kind=AssessmentReasonKind.REPORTED_BY_FEED, detail="Listed by Phishunt")
OLD = AssessmentReason(kind=AssessmentReasonKind.LONG_REGISTERED, detail="Registered on 2018-08-04")
SUBDOMAIN = AssessmentReason(
    kind=AssessmentReasonKind.BRAND_ONLY_IN_SUBDOMAIN, detail="The brand appears only in a subdomain"
)
NOT_CAPTURED = AssessmentReason(kind=AssessmentReasonKind.NOT_CAPTURED, detail="No page capture yet")


def test_every_kind_points_to_an_outcome_and_kinds_are_grouped_in_outcome_order() -> None:
    outcomes = [kind.points_to for kind in AssessmentReasonKind]

    assert outcomes == sorted(outcomes, key=list(AssessmentOutcome).index)
    assert set(outcomes) == set(AssessmentOutcome)


@pytest.mark.parametrize(
    ("kind", "outcome"),
    [
        (AssessmentReasonKind.REPORTED_BY_FEED, AssessmentOutcome.PHISHING_SIGNS),
        (AssessmentReasonKind.PHISHING_WARNING_PAGE, AssessmentOutcome.PHISHING_SIGNS),
        (AssessmentReasonKind.BRAND_ONLY_IN_SUBDOMAIN, AssessmentOutcome.PROBABLY_LEGITIMATE),
        (AssessmentReasonKind.PAGE_NAMES_ITS_SITE, AssessmentOutcome.PROBABLY_LEGITIMATE),
        (AssessmentReasonKind.LURE_WORD_BESIDE_BRAND, AssessmentOutcome.UNCLEAR),
        (AssessmentReasonKind.NOT_CAPTURED, AssessmentOutcome.UNCLEAR),
    ],
)
def test_a_reason_points_to_the_outcome_of_its_kind(
    kind: AssessmentReasonKind, outcome: AssessmentOutcome
) -> None:
    assert AssessmentReason(kind=kind, detail="A fact").points_to is outcome


@pytest.mark.parametrize("detail", ["", "   ", "x" * (MAX_DETAIL_LENGTH + 1)])
def test_a_reason_needs_a_detail_of_reasonable_length(detail: str) -> None:
    with pytest.raises(InvalidValueError):
        AssessmentReason(kind=AssessmentReasonKind.NOT_CAPTURED, detail=detail)


def test_an_assessment_accepts_reasons_in_order_with_a_matching_outcome() -> None:
    phishing = Assessment(
        outcome=AssessmentOutcome.PHISHING_SIGNS, reasons=(FEED, NEW, SUBDOMAIN, NOT_CAPTURED)
    )
    legitimate = Assessment(outcome=AssessmentOutcome.PROBABLY_LEGITIMATE, reasons=(SUBDOMAIN, OLD))
    unclear = Assessment(outcome=AssessmentOutcome.UNCLEAR, reasons=(SUBDOMAIN, NOT_CAPTURED))

    assert phishing.has_reason(AssessmentReasonKind.NEWLY_REGISTERED)
    assert not legitimate.has_reason(AssessmentReasonKind.NEWLY_REGISTERED)
    assert unclear.outcome is AssessmentOutcome.UNCLEAR
    assert Assessment(outcome=AssessmentOutcome.UNCLEAR, reasons=()).reasons == ()


def test_an_assessment_lists_each_kind_once() -> None:
    with pytest.raises(InvalidValueError, match="at most once"):
        Assessment(outcome=AssessmentOutcome.PHISHING_SIGNS, reasons=(NEW, NEW))


@pytest.mark.parametrize(
    "reasons",
    [(SUBDOMAIN, NEW), (NOT_CAPTURED, SUBDOMAIN), (NEW, NOT_CAPTURED, OLD)],
)
def test_an_assessment_lists_phishing_signs_then_legitimacy_signs_then_notes(
    reasons: tuple[AssessmentReason, ...],
) -> None:
    with pytest.raises(InvalidValueError, match="phishing signs, then legitimacy signs, then notes"):
        Assessment(outcome=AssessmentOutcome.PHISHING_SIGNS, reasons=reasons)


@pytest.mark.parametrize(
    ("outcome", "reasons"),
    [
        (AssessmentOutcome.PHISHING_SIGNS, (SUBDOMAIN, OLD)),
        (AssessmentOutcome.UNCLEAR, (NEW,)),
        (AssessmentOutcome.PROBABLY_LEGITIMATE, (NEW, OLD)),
        (AssessmentOutcome.PROBABLY_LEGITIMATE, (NOT_CAPTURED,)),
        (AssessmentOutcome.PROBABLY_LEGITIMATE, ()),
    ],
)
def test_an_assessment_rejects_an_outcome_its_reasons_do_not_allow(
    outcome: AssessmentOutcome, reasons: tuple[AssessmentReason, ...]
) -> None:
    with pytest.raises(InvalidValueError):
        Assessment(outcome=outcome, reasons=reasons)
