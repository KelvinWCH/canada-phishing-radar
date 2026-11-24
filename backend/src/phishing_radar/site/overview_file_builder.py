import bisect
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from datetime import date
from typing import Final

from phishing_radar.assessments.models.assessment import AssessmentOutcome
from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.site.certificate_stream_statistics import CertificateStreamStatistics
from phishing_radar.site.defanged_text import defang_domain_name
from phishing_radar.site.published_candidate import (
    PublishedCandidate,
    count_at_level,
    find_highest_per_registrable_domain_name,
)
from phishing_radar.site.publishing_window import PublishingWindow
from phishing_radar.site.reported_url_index import ReportedUrlIndex

BUCKET_EDGE_DECIMALS: Final = 4
BUCKET_STARTS: Final = tuple(
    round(index / contract.SCORE_BUCKET_COUNT, BUCKET_EDGE_DECIMALS)
    for index in range(contract.SCORE_BUCKET_COUNT)
)


class OverviewFileBuilder:
    """Counts published candidates for the overview page."""

    def __init__(
        self,
        *,
        window: PublishingWindow,
        brands: Sequence[Brand],
        reported_urls: ReportedUrlIndex,
        stream: CertificateStreamStatistics,
    ) -> None:
        self._window = window
        self._brands = sorted({brand.id: brand for brand in brands}.values(), key=lambda brand: brand.id)
        self._reported_urls = reported_urls
        self._stream = stream

    def build(
        self,
        candidates: Sequence[PublishedCandidate],
        campaign_count: int,
        outcome_by_candidate_id: Mapping[CandidateId, AssessmentOutcome],
    ) -> contract.OverviewFile:
        return contract.OverviewFile(
            generated_at=self._window.generated_at,
            window_days=contract.WINDOW_DAYS,
            totals=self._totals(candidates, campaign_count, outcome_by_candidate_id),
            daily=self._daily_counts(candidates),
            by_brand=self._brand_counts(candidates),
            by_match_kind=_match_kind_counts(candidates),
            by_source=_source_counts(candidates),
            by_tld=_tld_counts(candidates),
            score_histogram=_score_histogram(candidates),
            newest_high=_newest_high(candidates, outcome_by_candidate_id),
        )

    def _totals(
        self,
        candidates: Sequence[PublishedCandidate],
        campaign_count: int,
        outcome_by_candidate_id: Mapping[CandidateId, AssessmentOutcome],
    ) -> contract.OverviewTotals:
        new = [candidate for candidate in candidates if self._is_new(candidate)]
        count_by_outcome = Counter(
            outcome_by_candidate_id[candidate.candidate_id] for candidate in candidates
        )
        return contract.OverviewTotals(
            candidates=len(candidates),
            high=count_at_level(candidates, RiskLevel.HIGH),
            medium=count_at_level(candidates, RiskLevel.MEDIUM),
            low=count_at_level(candidates, RiskLevel.LOW),
            phishing_signs=count_by_outcome[AssessmentOutcome.PHISHING_SIGNS],
            probably_legitimate=count_by_outcome[AssessmentOutcome.PROBABLY_LEGITIMATE],
            unclear=count_by_outcome[AssessmentOutcome.UNCLEAR],
            new_24h=len(new),
            high_24h=count_at_level(new, RiskLevel.HIGH),
            brands_targeted=len({candidate.brand.id for candidate in candidates}),
            campaigns=campaign_count,
            reported_urls_24h=self._reported_urls.count_since(self._window.day_ago),
            certificates_24h=self._stream.count_since(self._window.day_ago),
            by_registrable_domain_name=_registrable_domain_name_counts(candidates),
        )

    def _daily_counts(self, candidates: Sequence[PublishedCandidate]) -> list[contract.DailyCount]:
        new_by_date: defaultdict[date, list[PublishedCandidate]] = defaultdict(list)
        for candidate in candidates:
            new_by_date[candidate.candidate.first_seen_at.date()].append(candidate)
        return [self._daily_count(day, new_by_date.get(day, [])) for day in self._window.dates]

    def _daily_count(self, day: date, new: Sequence[PublishedCandidate]) -> contract.DailyCount:
        return contract.DailyCount(
            date=day,
            candidates=len(new),
            high=count_at_level(new, RiskLevel.HIGH),
            medium=count_at_level(new, RiskLevel.MEDIUM),
            low=count_at_level(new, RiskLevel.LOW),
            reported_urls=self._reported_urls.count_on(day),
            certificates=self._stream.count_on(day),
        )

    def _brand_counts(self, candidates: Sequence[PublishedCandidate]) -> list[contract.BrandCount]:
        candidates_by_brand_id: defaultdict[str, list[PublishedCandidate]] = defaultdict(list)
        for candidate in candidates:
            candidates_by_brand_id[candidate.brand.id].append(candidate)
        counts = [
            contract.BrandCount(
                brand_id=brand.id,
                display_name=brand.display_name,
                candidates=len(candidates_by_brand_id[brand.id]),
                high=count_at_level(candidates_by_brand_id[brand.id], RiskLevel.HIGH),
                new_24h=sum(1 for candidate in candidates_by_brand_id[brand.id] if self._is_new(candidate)),
            )
            for brand in self._brands
        ]
        return sorted(counts, key=lambda count: -count.candidates)

    def _is_new(self, candidate: PublishedCandidate) -> bool:
        return self._window.is_within_last_day(candidate.candidate.first_seen_at)


def _registrable_domain_name_counts(
    candidates: Sequence[PublishedCandidate],
) -> contract.RegistrableDomainNameCounts | None:
    highest = find_highest_per_registrable_domain_name(candidates)
    if highest is None:
        return None
    return contract.RegistrableDomainNameCounts(
        registrable_domain_names=len(highest),
        high=count_at_level(highest, RiskLevel.HIGH),
        medium=count_at_level(highest, RiskLevel.MEDIUM),
        low=count_at_level(highest, RiskLevel.LOW),
    )


def _match_kind_counts(candidates: Sequence[PublishedCandidate]) -> list[contract.MatchKindCount]:
    count_by_kind = Counter(candidate.candidate.lookalike_match.match_kind for candidate in candidates)
    counts = [contract.MatchKindCount(match_kind=kind, candidates=count_by_kind[kind]) for kind in MatchKind]
    return sorted(counts, key=lambda count: -count.candidates)


def _source_counts(candidates: Sequence[PublishedCandidate]) -> list[contract.SourceCount]:
    count_by_source = Counter(source for candidate in candidates for source in candidate.candidate.sources)
    counts = [
        contract.SourceCount(source=source, candidates=count_by_source[source]) for source in SightingSource
    ]
    return sorted(counts, key=lambda count: -count.candidates)


def _tld_counts(candidates: Sequence[PublishedCandidate]) -> list[contract.TldCount]:
    count_by_tld = Counter(_top_level_domain(candidate.candidate.domain_name) for candidate in candidates)
    ranked = sorted(count_by_tld.items(), key=lambda item: (-item[1], item[0]))[: contract.MAX_TLDS]
    return [contract.TldCount(tld=tld, candidates=count) for tld, count in ranked]


def _top_level_domain(domain_name: DomainName) -> str:
    return domain_name.unicode_form.rsplit(".", 1)[-1]


def _score_histogram(candidates: Sequence[PublishedCandidate]) -> list[contract.ScoreBucket]:
    counts = [0] * contract.SCORE_BUCKET_COUNT
    for candidate in candidates:
        counts[_bucket_index(candidate.risk_score)] += 1
    bucket_ends = (*BUCKET_STARTS[1:], 1.0)
    return [
        contract.ScoreBucket(bucket_start=start, bucket_end=end, candidates=count)
        for start, end, count in zip(BUCKET_STARTS, bucket_ends, counts, strict=True)
    ]


def _bucket_index(score: float) -> int:
    return min(bisect.bisect_right(BUCKET_STARTS, score) - 1, contract.SCORE_BUCKET_COUNT - 1)


def _newest_high(
    candidates: Sequence[PublishedCandidate], outcome_by_candidate_id: Mapping[CandidateId, AssessmentOutcome]
) -> list[contract.CandidateSummary]:
    high = [
        candidate
        for candidate in candidates
        if candidate.risk_level is RiskLevel.HIGH
        and outcome_by_candidate_id[candidate.candidate_id] is not AssessmentOutcome.PROBABLY_LEGITIMATE
    ]
    newest = sorted(high, key=lambda item: (-item.candidate.first_seen_at.timestamp(), item.candidate_id))
    return [
        _summary(candidate, outcome_by_candidate_id[candidate.candidate_id])
        for candidate in newest[: contract.MAX_NEWEST_HIGH]
    ]


def _summary(published: PublishedCandidate, outcome: AssessmentOutcome) -> contract.CandidateSummary:
    candidate = published.candidate
    return contract.CandidateSummary(
        candidate_id=published.candidate_id,
        display_domain_name=defang_domain_name(candidate.domain_name),
        brand_id=published.brand.id,
        brand_display_name=published.brand.display_name,
        match_kind=candidate.lookalike_match.match_kind,
        risk_score=published.risk_score,
        risk_level=published.risk_level,
        assessment_outcome=outcome,
        first_seen_at=candidate.first_seen_at,
    )
