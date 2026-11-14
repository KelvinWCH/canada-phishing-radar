from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Final, override

from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.models.risk_score import RiskScore, RiskThresholds, ScoreReason
from phishing_radar.scoring.models.score_breakdown import ContributionScale, ScoreBreakdown
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures, RiskFeatureValues

RULES_MODEL_VERSION: Final = "rules-v1"
BASE_SCORE: Final = 0.05
MAX_REASON_COUNT: Final = 5
POINTS_DECIMALS: Final = 4
RULE_THRESHOLDS: Final = RiskThresholds(high=0.7, medium=0.45)

LONG_NAME_LENGTH: Final = 30
DEEP_LABEL_COUNT: Final = 4
POINTS_PER_PHISHING_WORD: Final = 0.1
MAX_PHISHING_WORD_POINTS: Final = 0.3
POINTS_PER_EXTRA_HYPHEN: Final = 0.05
MAX_HYPHEN_POINTS: Final = 0.15


@dataclass(frozen=True, slots=True, kw_only=True)
class _Rule:
    feature: RiskFeature
    award_points: Callable[[RiskFeatureValues], float]


_RULES: Final[tuple[_Rule, ...]] = (
    _Rule(
        feature=RiskFeature.BRAND_WITH_PHISHING_WORD,
        award_points=lambda values: 0.35 if values.has_brand_with_phishing_word else 0.0,
    ),
    _Rule(
        feature=RiskFeature.DISGUISED_BRAND_WORD,
        award_points=lambda values: 0.25 if values.is_brand_word_disguised else 0.0,
    ),
    _Rule(
        feature=RiskFeature.BRAND_SIMILARITY,
        award_points=lambda values: 0.1 if values.brand_word is not None else 0.0,
    ),
    _Rule(
        feature=RiskFeature.BRAND_IN_SUBDOMAIN,
        award_points=lambda values: 0.1 if values.is_brand_in_subdomain else 0.0,
    ),
    _Rule(
        feature=RiskFeature.LOOKALIKE_LETTERS,
        award_points=lambda values: 0.15 if values.lookalike_letter_count else 0.0,
    ),
    _Rule(
        feature=RiskFeature.MIXED_SCRIPTS,
        award_points=lambda values: 0.15 if values.has_mixed_scripts else 0.0,
    ),
    _Rule(
        feature=RiskFeature.FREE_HOSTING_SUFFIX,
        award_points=lambda values: 0.15 if values.is_free_hosting else 0.0,
    ),
    _Rule(
        feature=RiskFeature.PHISHING_WORD_COUNT,
        award_points=lambda values: min(
            MAX_PHISHING_WORD_POINTS, POINTS_PER_PHISHING_WORD * len(values.phishing_words)
        ),
    ),
    _Rule(
        feature=RiskFeature.HYPHEN_COUNT,
        award_points=lambda values: min(
            MAX_HYPHEN_POINTS, POINTS_PER_EXTRA_HYPHEN * max(0, values.hyphen_count - 1)
        ),
    ),
    _Rule(
        feature=RiskFeature.CHARACTER_SUBSTITUTIONS,
        award_points=lambda values: 0.1 if values.character_substitution_count else 0.0,
    ),
    _Rule(
        feature=RiskFeature.LABEL_COUNT,
        award_points=lambda values: 0.1 if values.label_count >= DEEP_LABEL_COUNT else 0.0,
    ),
    _Rule(
        feature=RiskFeature.NAME_LENGTH,
        award_points=lambda values: 0.05 if values.name_length > LONG_NAME_LENGTH else 0.0,
    ),
)


class RuleBasedRiskModel(RiskModel):
    """Adds up points for warning signs in a candidate's domain name, from a base of 0.05, capped at 1."""

    def __init__(self, risk_features: RiskFeatures, clock: Clock) -> None:
        self._risk_features = risk_features
        self._clock = clock

    @property
    @override
    def model_version(self) -> str:
        return RULES_MODEL_VERSION

    @override
    def score(self, candidates: Sequence[Candidate], evidence: Sequence[Evidence]) -> list[RiskScore]:
        if len(candidates) != len(evidence):
            raise InvalidValueError("score() needs one evidence entry per candidate")
        scored_at = self._clock.now()
        scores: list[RiskScore] = []
        for candidate in candidates:
            values = self._risk_features.compute(candidate.domain_name)
            value = self.compute_rule_score(values)
            scores.append(
                RiskScore(
                    candidate_id=candidate.candidate_id,
                    value=value,
                    level=RULE_THRESHOLDS.level_for(value),
                    reasons=self.find_reasons(values),
                    model_version=RULES_MODEL_VERSION,
                    scored_at=scored_at,
                )
            )
        return scores

    @override
    def score_domain_names(self, domain_names: Sequence[DomainName]) -> list[float]:
        return [
            self.compute_rule_score(self._risk_features.compute(domain_name)) for domain_name in domain_names
        ]

    def compute_rule_score(self, values: RiskFeatureValues) -> float:
        return round(
            min(1.0, BASE_SCORE + sum(rule.award_points(values) for rule in _RULES)), POINTS_DECIMALS
        )

    @override
    def explain(self, domain_name: DomainName) -> ScoreBreakdown:
        values = self._risk_features.compute(domain_name)
        points_by_feature = {
            rule.feature: round(rule.award_points(values), POINTS_DECIMALS) for rule in _RULES
        }
        reasons = tuple(
            ScoreReason(
                feature=feature.value,
                label=values.describe(feature),
                contribution=points_by_feature.get(feature, 0.0),
            )
            for feature in RiskFeature
        )
        score = self.compute_rule_score(values)
        return ScoreBreakdown(
            model_version=RULES_MODEL_VERSION,
            scale=ContributionScale.SCORE_POINTS,
            base_value=BASE_SCORE,
            reasons=reasons,
            raw_value=round(BASE_SCORE + sum(points_by_feature.values()), POINTS_DECIMALS),
            uncalibrated_score=score,
            score=score,
            spans=self._risk_features.locate(domain_name, values),
        )

    def find_reasons(self, values: RiskFeatureValues) -> tuple[ScoreReason, ...]:
        points_by_rule = [(rule, round(rule.award_points(values), POINTS_DECIMALS)) for rule in _RULES]
        fired = sorted(
            ((rule, points) for rule, points in points_by_rule if points > 0),
            key=lambda pair: pair[1],
            reverse=True,
        )
        return tuple(
            ScoreReason(feature=rule.feature.value, label=values.describe(rule.feature), contribution=points)
            for rule, points in fired[:MAX_REASON_COUNT]
        )
