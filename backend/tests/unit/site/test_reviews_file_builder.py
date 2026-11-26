from dataclasses import replace
from datetime import date, timedelta
from typing import Final

from phishing_radar.candidates.models.candidate_review import CandidateReview, ReviewFinding, ReviewVerdict
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.models.combined_score import CombinedScore, ScoreSignal, ScoreSignalKind
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.site.published_candidate import PublishedCandidate
from phishing_radar.site.publishing_window import PublishingWindow
from phishing_radar.site.reviews_file_builder import REVIEWER_LABEL, ReviewsFileBuilder
from tests.examples.fictional_brands import FICTIONAL_PUBLIC_SUFFIX_LIST_TEXT
from tests.examples.site_snapshot_examples import COMBO, MAPLE, MODEL_VERSION, NOW
from tests.fakes.fake_candidate_assessor import DEFAULT_FAKE_ASSESSMENT
from tests.fakes.in_memory_candidate_review_log import InMemoryCandidateReviewLog

WINDOW: Final = PublishingWindow(NOW)
SUFFIXES: Final = PublicSuffixList.parse(FICTIONAL_PUBLIC_SUFFIX_LIST_TEXT)


def review(
    name: str, finding: ReviewFinding | None, *, reviewed_on: date = date(2026, 12, 9)
) -> CandidateReview:
    return CandidateReview(
        domain_name=DomainName(name),
        verdict=finding.verdict if finding else ReviewVerdict.UNDETERMINED,
        note="Checked against the stored evidence.",
        reviewer="A. Reviewer",
        reviewed_on=reviewed_on,
        finding=finding,
    )


def published(
    name: str,
    level: RiskLevel,
    *,
    name_level: RiskLevel | None = None,
    days_ago: int = 0,
    sources: frozenset[SightingSource] = frozenset({SightingSource.CERTIFICATE_STREAM}),
) -> PublishedCandidate:
    domain_name = DomainName(name)
    candidate = replace(
        COMBO,
        domain_name=domain_name,
        lookalike_match=replace(COMBO.lookalike_match, domain_name=domain_name),
        first_seen_at=NOW - timedelta(days=days_ago),
        last_seen_at=NOW,
        sources=sources,
    )
    return PublishedCandidate(
        candidate_id=candidate.candidate_id,
        candidate=candidate,
        brand=MAPLE,
        risk_score=0.9 if level is RiskLevel.HIGH else 0.1,
        risk_level=level,
        name_score=0.9 if (name_level or level) is RiskLevel.HIGH else 0.1,
        name_level=name_level or level,
        reasons=(),
        evidence=None,
        assessment=DEFAULT_FAKE_ASSESSMENT,
        combined_score=None,
    )


def build(
    reviews: list[CandidateReview],
    candidates: list[PublishedCandidate],
    fine_tuning: contract.ReviewsFineTuning | None = None,
) -> contract.ReviewsFile | None:
    builder = ReviewsFileBuilder(
        review_log=InMemoryCandidateReviewLog(reviews),
        registrable_domain_name_finder=SUFFIXES,
        fine_tuning=fine_tuning,
    )
    return builder.build(candidates, WINDOW, MODEL_VERSION)


REVIEWS: Final = [
    review("mapleridgebank-login.test", ReviewFinding.IMPERSONATION),
    review("www.mapleridgebank-group.test", ReviewFinding.BRAND_OWN, reviewed_on=date(2026, 12, 11)),
    review("careers.mapleridgebank-group.test", ReviewFinding.BRAND_OWN),
    review("mapleridgebank-park.example", ReviewFinding.UNRELATED_OWNER),
    review("shop.mapleridge-bank.test", ReviewFinding.SQUAT),
    review("mail.mapleridge-bank.test", None),
]


def test_no_file_while_the_log_holds_no_reviews() -> None:
    assert build([], [published("mapleridgebank-login.test", RiskLevel.HIGH)]) is None


def test_verdicts_count_names_and_registrable_domain_names() -> None:
    reviews_file = build(REVIEWS, [])
    assert reviews_file is not None

    assert reviews_file.names == contract.ReviewVerdictCounts(real_lookalike=2, false_alarm=3, undetermined=1)
    assert reviews_file.registrable_domain_names == contract.ReviewVerdictCounts(
        real_lookalike=2, false_alarm=2, undetermined=0
    )
    assert (reviews_file.first_reviewed_on, reviews_file.last_reviewed_on) == (
        date(2026, 12, 9),
        date(2026, 12, 11),
    )
    assert reviews_file.reviewers == [REVIEWER_LABEL]
    assert reviews_file.model_version == MODEL_VERSION


def test_the_file_never_names_a_reviewer_whatever_the_log_says() -> None:
    reviews = [
        *REVIEWS,
        replace(
            review("mapleridgebank-help.test", ReviewFinding.IMPERSONATION), reviewer="Jo Example, by tool"
        ),
    ]

    reviews_file = build(reviews, [published("mapleridgebank-help.test", RiskLevel.HIGH)])

    assert reviews_file is not None
    assert reviews_file.reviewers == ["Checked by hand against the stored evidence"]
    published_text = reviews_file.model_dump_json()
    assert "A. Reviewer" not in published_text
    assert "Jo Example" not in published_text


def test_findings_list_real_lookalikes_first_then_the_most_common() -> None:
    reviews_file = build(REVIEWS, [])
    assert reviews_file is not None

    assert [
        (count.finding, count.verdict, count.names, count.registrable_domain_names)
        for count in reviews_file.findings
    ] == [
        (ReviewFinding.IMPERSONATION, "real_lookalike", 1, 1),
        (ReviewFinding.SQUAT, "real_lookalike", 1, 1),
        (ReviewFinding.BRAND_OWN, "false_alarm", 2, 1),
        (ReviewFinding.UNRELATED_OWNER, "false_alarm", 1, 1),
    ]


def test_levels_sort_only_the_reviewed_names_still_published() -> None:
    candidates = [
        published("mapleridgebank-login.test", RiskLevel.HIGH),
        published("www.mapleridgebank-group.test", RiskLevel.HIGH),
        published("mapleridgebank-park.example", RiskLevel.LOW),
        published("not-reviewed-mapleridgebank.test", RiskLevel.HIGH),
    ]

    reviews_file = build(REVIEWS, candidates)

    assert reviews_file is not None
    assert reviews_file.published_names == 3
    expected = [
        contract.ReviewLevelCount(
            risk_level=RiskLevel.HIGH,
            verdicts=contract.ReviewVerdictCounts(real_lookalike=1, false_alarm=1, undetermined=0),
        ),
        contract.ReviewLevelCount(
            risk_level=RiskLevel.LOW,
            verdicts=contract.ReviewVerdictCounts(real_lookalike=0, false_alarm=1, undetermined=0),
        ),
    ]
    assert reviews_file.published_levels == expected
    assert reviews_file.name_levels == expected
    assert reviews_file.is_score_combined is False


def test_published_levels_follow_the_published_level_and_name_levels_the_name_level() -> None:
    combined = CombinedScore(
        name_score=0.9,
        signals=(ScoreSignal(kind=ScoreSignalKind.LONG_REGISTERED, push=-1.0, detail="Registered in 2015"),),
    )
    candidates = [
        replace(published("mapleridgebank-login.test", RiskLevel.HIGH), combined_score=combined),
        replace(
            published("www.mapleridgebank-group.test", RiskLevel.MEDIUM, name_level=RiskLevel.HIGH),
            combined_score=combined,
        ),
    ]

    reviews_file = build(REVIEWS, candidates)

    assert reviews_file is not None
    dumped = reviews_file.model_dump(mode="json")
    assert "levels" not in dumped
    assert dumped["is_score_combined"] is True
    assert dumped["published_levels"] == [
        {"risk_level": "high", "verdicts": {"real_lookalike": 1, "false_alarm": 0, "undetermined": 0}},
        {"risk_level": "medium", "verdicts": {"real_lookalike": 0, "false_alarm": 1, "undetermined": 0}},
    ]
    assert dumped["name_levels"] == [
        {"risk_level": "high", "verdicts": {"real_lookalike": 1, "false_alarm": 1, "undetermined": 0}},
    ]


def test_days_count_candidates_by_first_seen_day_with_backfill_and_verdicts() -> None:
    backfill_only = frozenset({SightingSource.CERTIFICATE_BACKFILL})
    candidates = [
        published("mapleridgebank-login.test", RiskLevel.HIGH, days_ago=12, sources=backfill_only),
        published("mapleridgebank-park.example", RiskLevel.LOW, days_ago=12),
        published("not-reviewed-mapleridgebank.test", RiskLevel.HIGH, days_ago=12, sources=backfill_only),
        published("www.mapleridgebank-group.test", RiskLevel.HIGH),
    ]

    reviews_file = build(REVIEWS, candidates)

    assert reviews_file is not None
    days = reviews_file.days
    assert len(days) == 30
    assert days[-1].date == NOW.date()
    early = next(day for day in days if day.date == NOW.date() - timedelta(days=12))
    assert (early.candidates, early.certificate_backfill_candidates) == (3, 2)
    assert early.verdicts == contract.ReviewVerdictCounts(real_lookalike=1, false_alarm=1, undetermined=0)
    assert days[-1].verdicts.false_alarm == 1
    assert sum(day.candidates for day in days) == 4


def test_the_fine_tuning_checks_pass_through() -> None:
    counts = contract.ConfusionCounts(
        true_positives=1, false_positives=0, false_negatives=1, true_negatives=2
    )
    check = contract.LiveModelCheck(
        model_version="risk-model-v1",
        names=4,
        real_lookalike_names=2,
        pr_auc=0.8,
        roc_auc=0.75,
        high=counts,
        high_or_medium=counts,
        registrable_domain_names=4,
        real_lookalike_registrable_domain_names=2,
        high_by_registrable_domain=counts,
        high_or_medium_by_registrable_domain=counts,
    )
    fine_tuning = contract.ReviewsFineTuning(
        base_model_version="risk-model-v1",
        model_version="risk-model-v2",
        reviewed_names=4,
        left_out_names=1,
        left_out_findings=[ReviewFinding.BRAND_OWN],
        real_lookalike_names=2,
        ordinary_names=10,
        replay_rows=20,
        boosting_rounds=200,
        fold_count=5,
        out_of_fold=contract.LiveModelComparison(
            held_out="Every reviewed name", base=check, fine_tuned=check
        ),
        holdout=None,
    )

    reviews_file = build(REVIEWS, [], fine_tuning)

    assert reviews_file is not None
    assert reviews_file.fine_tuning == fine_tuning
