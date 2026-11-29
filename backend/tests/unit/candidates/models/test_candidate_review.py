from datetime import date

import pytest

from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.candidates.models.candidate_review import (
    MAX_NOTE_LENGTH,
    MAX_REVIEWER_LENGTH,
    CandidateReview,
    ReviewFinding,
    ReviewVerdict,
)
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

NAME = DomainName("examplebank-login.test")


def make_review(note: str = "Registered the day we saw it", reviewer: str = "A. Reviewer") -> CandidateReview:
    return CandidateReview(
        domain_name=NAME,
        verdict=ReviewVerdict.REAL_LOOKALIKE,
        note=note,
        reviewer=reviewer,
        reviewed_on=date(2026, 12, 9),
    )


def test_a_review_carries_the_id_of_its_candidate() -> None:
    assert make_review().candidate_id == candidate_id_for(NAME)


@pytest.mark.parametrize("note", ["", "   ", "x" * (MAX_NOTE_LENGTH + 1)])
def test_a_note_must_say_something_in_one_sentence(note: str) -> None:
    with pytest.raises(InvalidValueError):
        make_review(note=note)


@pytest.mark.parametrize("reviewer", ["", "  ", "x" * (MAX_REVIEWER_LENGTH + 1)])
def test_a_review_must_name_its_reviewer(reviewer: str) -> None:
    with pytest.raises(InvalidValueError):
        make_review(reviewer=reviewer)


def test_verdicts_are_real_lookalike_false_alarm_and_undetermined() -> None:
    assert [verdict.value for verdict in ReviewVerdict] == ["real_lookalike", "false_alarm", "undetermined"]


@pytest.mark.parametrize(
    ("finding", "verdict"),
    [
        (ReviewFinding.IMPERSONATION, ReviewVerdict.REAL_LOOKALIKE),
        (ReviewFinding.SQUAT, ReviewVerdict.REAL_LOOKALIKE),
        (ReviewFinding.BRAND_OWN, ReviewVerdict.FALSE_ALARM),
        (ReviewFinding.CATCH_ALL, ReviewVerdict.FALSE_ALARM),
    ],
)
def test_finding_belongs_to_one_verdict(finding: ReviewFinding, verdict: ReviewVerdict) -> None:
    assert finding.verdict is verdict


@pytest.mark.parametrize(
    ("verdict", "finding"),
    [
        (ReviewVerdict.FALSE_ALARM, ReviewFinding.IMPERSONATION),
        (ReviewVerdict.REAL_LOOKALIKE, ReviewFinding.UNRELATED_OWNER),
        (ReviewVerdict.UNDETERMINED, ReviewFinding.SQUAT),
    ],
)
def test_review_rejects_a_finding_of_another_verdict(verdict: ReviewVerdict, finding: ReviewFinding) -> None:
    with pytest.raises(InvalidValueError):
        CandidateReview(
            domain_name=DomainName.parse("examplebank-login.test"),
            verdict=verdict,
            note="A note",
            reviewer="A. Reviewer",
            reviewed_on=date(2026, 12, 11),
            finding=finding,
        )
