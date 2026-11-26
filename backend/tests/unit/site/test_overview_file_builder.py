from collections.abc import Sequence
from dataclasses import replace
from datetime import timedelta

import pytest

from phishing_radar.assessments.models.assessment import AssessmentOutcome
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site.certificate_stream_statistics import CertificateStreamStatistics
from phishing_radar.site.overview_file_builder import OverviewFileBuilder
from phishing_radar.site.published_candidate import PublishedCandidate
from phishing_radar.site.publishing_window import PublishingWindow
from phishing_radar.site.reported_url_index import ReportedUrlIndex
from tests.examples.site_snapshot_examples import COMBO, MAPLE, NOW, POLAR
from tests.fakes.fake_candidate_assessor import DEFAULT_FAKE_ASSESSMENT

WINDOW = PublishingWindow(NOW)
BUILDER = OverviewFileBuilder(
    window=WINDOW,
    brands=[POLAR, MAPLE, POLAR],
    reported_urls=ReportedUrlIndex([]),
    stream=CertificateStreamStatistics(stream_minutes=[], certificates=[], generated_at=NOW),
)


def published(
    score: float,
    level: RiskLevel = RiskLevel.LOW,
    minutes_ago: int = 0,
    name: str = "mapleridgebank-login.test",
) -> PublishedCandidate:
    domain_name = DomainName(name)
    candidate = replace(
        COMBO,
        domain_name=domain_name,
        lookalike_match=replace(COMBO.lookalike_match, domain_name=domain_name),
        first_seen_at=NOW - timedelta(minutes=minutes_ago),
        last_seen_at=NOW,
    )
    return PublishedCandidate(
        candidate_id=candidate.candidate_id,
        candidate=candidate,
        brand=MAPLE,
        risk_score=score,
        risk_level=level,
        name_score=score,
        name_level=level,
        reasons=(),
        evidence=None,
        assessment=DEFAULT_FAKE_ASSESSMENT,
        combined_score=None,
    )


def all_unclear(candidates: Sequence[PublishedCandidate]) -> dict[CandidateId, AssessmentOutcome]:
    return {candidate.candidate_id: AssessmentOutcome.UNCLEAR for candidate in candidates}


@pytest.mark.parametrize(
    ("score", "bucket_index"),
    [(0.0, 0), (0.0499, 0), (0.05, 1), (0.5, 10), (0.9499, 18), (0.95, 19), (1.0, 19)],
)
def test_each_bucket_holds_its_start_but_not_its_end_except_the_last(score: float, bucket_index: int) -> None:
    candidates = [published(score)]

    histogram = BUILDER.build(candidates, 0, all_unclear(candidates)).score_histogram

    assert [index for index, bucket in enumerate(histogram) if bucket.candidates] == [bucket_index]


def test_brands_are_listed_once_each_and_newest_high_is_capped_at_ten() -> None:
    candidates = [published(0.9, RiskLevel.HIGH, minutes_ago=index) for index in range(12)]

    file = BUILDER.build(candidates, 0, all_unclear(candidates))

    assert [count.brand_id for count in file.by_brand] == [MAPLE.id, POLAR.id]
    assert len(file.newest_high) == 10


def test_totals_count_each_outcome_and_newest_high_leaves_out_probably_legitimate() -> None:
    outcome_by_name = {
        "mapleridgebank-login.test": AssessmentOutcome.PHISHING_SIGNS,
        "mapleridgebank.vendor.test": AssessmentOutcome.PROBABLY_LEGITIMATE,
        "mapleridgebank-verify.test": AssessmentOutcome.UNCLEAR,
        "mapleridgebank-secure.test": AssessmentOutcome.PHISHING_SIGNS,
    }
    candidates = [
        published(0.9, RiskLevel.HIGH, minutes_ago=index, name=name)
        for index, name in enumerate(outcome_by_name)
    ]
    outcome_by_candidate_id = {
        candidate.candidate_id: outcome
        for candidate, outcome in zip(candidates, outcome_by_name.values(), strict=True)
    }

    file = BUILDER.build(candidates, 0, outcome_by_candidate_id)

    assert (file.totals.phishing_signs, file.totals.probably_legitimate, file.totals.unclear) == (2, 1, 1)
    assert [(summary.display_domain_name, summary.assessment_outcome) for summary in file.newest_high] == [
        ("mapleridgebank-login[.]test", AssessmentOutcome.PHISHING_SIGNS),
        ("mapleridgebank-verify[.]test", AssessmentOutcome.UNCLEAR),
        ("mapleridgebank-secure[.]test", AssessmentOutcome.PHISHING_SIGNS),
    ]
