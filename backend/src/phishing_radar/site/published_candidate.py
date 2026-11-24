from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from phishing_radar.assessments.interfaces.candidate_assessor import CandidateAssessor
from phishing_radar.assessments.models.assessment import Assessment
from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.combined_score import AssessedCandidate, CombinedScore
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore, RiskThresholds, ScoreReason
from phishing_radar.site.contract import MAX_REASONS
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.regulator_warning_links import RegulatorWarningLinks

SCORE_DECIMALS: Final = 4


@dataclass(frozen=True, slots=True, kw_only=True)
class PublishedCandidate:
    """A candidate as the site shows it."""

    candidate_id: CandidateId
    candidate: Candidate
    brand: Brand
    risk_score: float
    risk_level: RiskLevel
    name_score: float
    name_level: RiskLevel
    reasons: tuple[ScoreReason, ...]
    evidence: Evidence | None
    assessment: Assessment
    combined_score: CombinedScore | None
    registrable_domain_name: DomainName | None = None


class PublishedCandidateSelector:
    """Picks the candidates the site shows, assesses them and fixes their published scores and levels."""

    def __init__(
        self,
        thresholds: RiskThresholds,
        assessor: CandidateAssessor,
        score_combiner: ScoreCombiner | None = None,
        registrable_name_finder: RegistrableDomainNameFinder | None = None,
    ) -> None:
        self._thresholds = thresholds
        self._assessor = assessor
        self._score_combiner = score_combiner
        self._registrable_name_finder = registrable_name_finder

    def select(self, snapshot: SiteSnapshot) -> list[PublishedCandidate]:
        brand_by_id = {brand.id: brand for brand in snapshot.brands}
        shown: list[tuple[Candidate, Brand, RiskScore]] = []
        for candidate in _one_per_candidate_id(snapshot.candidates):
            risk_score = snapshot.risk_score_by_candidate_id.get(candidate.candidate_id)
            brand = brand_by_id.get(candidate.lookalike_match.brand_id)
            if risk_score is not None and brand is not None:
                shown.append((candidate, brand, risk_score))
        warning_links = RegulatorWarningLinks(
            snapshot.regulator_warnings, (candidate for candidate, _, _ in shown)
        )
        assessed_candidates = [
            self._assess(candidate, brand, risk_score, snapshot, warning_links)
            for candidate, brand, risk_score in shown
        ]
        combined_score_by_id = self._combine(assessed_candidates, snapshot)
        published = [
            self._publish(assessed, risk_score, combined_score_by_id.get(assessed.candidate_id))
            for assessed, (_, _, risk_score) in zip(assessed_candidates, shown, strict=True)
        ]
        return sorted(published, key=lambda item: (-item.risk_score, item.candidate_id))

    def _assess(
        self,
        candidate: Candidate,
        brand: Brand,
        risk_score: RiskScore,
        snapshot: SiteSnapshot,
        warning_links: RegulatorWarningLinks,
    ) -> AssessedCandidate:
        evidence = snapshot.evidence_by_candidate_id.get(candidate.candidate_id)
        assessment = self._assessor.assess(
            candidate,
            brand,
            evidence,
            is_named_in_regulator_warning=bool(warning_links.find_warning_ids(candidate.candidate_id)),
        )
        return AssessedCandidate(
            candidate=candidate,
            brand=brand,
            name_score=round(risk_score.value, SCORE_DECIMALS),
            assessment=assessment,
            evidence=evidence,
        )

    def _combine(
        self, assessed_candidates: list[AssessedCandidate], snapshot: SiteSnapshot
    ) -> dict[CandidateId, CombinedScore]:
        if self._score_combiner is None:
            return {}
        shared_signals = [signal for campaign in snapshot.campaigns for signal in campaign.shared_signals]
        return self._score_combiner.combine(assessed_candidates, shared_signals)

    def _publish(
        self, assessed: AssessedCandidate, risk_score: RiskScore, combined_score: CombinedScore | None
    ) -> PublishedCandidate:
        name_score = assessed.name_score
        name_level = self._thresholds.level_for(risk_score.value)
        if combined_score is None or self._score_combiner is None:
            score, level = name_score, name_level
        else:
            score = round(combined_score.value, SCORE_DECIMALS)
            level = self._score_combiner.thresholds.level_for(score)
        return PublishedCandidate(
            candidate_id=assessed.candidate_id,
            candidate=assessed.candidate,
            brand=assessed.brand,
            risk_score=score,
            risk_level=level,
            name_score=name_score,
            name_level=name_level,
            reasons=_largest_reasons(risk_score.reasons),
            evidence=assessed.evidence,
            assessment=assessed.assessment,
            combined_score=combined_score,
            registrable_domain_name=self._find_registrable_domain_name(assessed.candidate.domain_name),
        )

    def _find_registrable_domain_name(self, domain_name: DomainName) -> DomainName | None:
        if self._registrable_name_finder is None:
            return None
        return self._registrable_name_finder.find_registrable_domain_name(domain_name) or domain_name


def count_at_level(candidates: Iterable[PublishedCandidate], level: RiskLevel) -> int:
    """How many of ``candidates`` are at ``level``."""
    return sum(1 for candidate in candidates if candidate.risk_level is level)


def find_highest_per_registrable_domain_name(
    candidates: Iterable[PublishedCandidate],
) -> list[PublishedCandidate] | None:
    """Each registrable domain name's highest-scoring candidate, or ``None`` when one carries no such name."""
    highest_by_name: dict[DomainName, PublishedCandidate] = {}
    for candidate in candidates:
        if candidate.registrable_domain_name is None:
            return None
        current = highest_by_name.get(candidate.registrable_domain_name)
        if current is None or candidate.risk_score > current.risk_score:
            highest_by_name[candidate.registrable_domain_name] = candidate
    return list(highest_by_name.values())


def _one_per_candidate_id(candidates: Iterable[Candidate]) -> list[Candidate]:
    candidate_by_id: dict[CandidateId, Candidate] = {}
    for candidate in candidates:
        current = candidate_by_id.get(candidate.candidate_id)
        if current is None or _recency(candidate) > _recency(current):
            candidate_by_id[candidate.candidate_id] = candidate
    return list(candidate_by_id.values())


def _recency(candidate: Candidate) -> tuple[float, int]:
    return candidate.last_seen_at.timestamp(), candidate.sighting_count


def _largest_reasons(reasons: Iterable[ScoreReason]) -> tuple[ScoreReason, ...]:
    ranked = sorted(reasons, key=lambda reason: (-abs(reason.contribution), reason.feature))
    return tuple(ranked[:MAX_REASONS])
