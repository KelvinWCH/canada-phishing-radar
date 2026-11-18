from collections.abc import Mapping, Sequence
from typing import Final, override

from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.models.risk_score import RiskScore, RiskThresholds, ScoreReason
from phishing_radar.scoring.models.score_breakdown import ContributionScale, NameSpan, ScoreBreakdown

FAKE_MODEL_VERSION: Final = "fake-model-v1"
FAKE_THRESHOLDS: Final = RiskThresholds(high=0.8, medium=0.5)
DEFAULT_FAKE_SCORE: Final = 0.6
FAKE_REASON_CONTRIBUTION: Final = 0.2


class FakeRiskModel(RiskModel):
    """Gives each candidate the score in ``score_by_domain_name`` (default 0.6), with one reason."""

    def __init__(self, clock: Clock, *, score_by_domain_name: Mapping[str, float] | None = None) -> None:
        self._clock = clock
        self.score_by_domain_name = dict(score_by_domain_name or {})
        self.scored_evidence: list[Evidence] = []
        self.explained_domain_names: list[DomainName] = []
        self.scored_domain_name_batches: list[list[DomainName]] = []

    @property
    @override
    def model_version(self) -> str:
        return FAKE_MODEL_VERSION

    @override
    def score(self, candidates: Sequence[Candidate], evidence: Sequence[Evidence]) -> list[RiskScore]:
        self.scored_evidence.extend(evidence)
        risk_scores: list[RiskScore] = []
        for candidate in candidates:
            value = self.score_by_domain_name.get(str(candidate.domain_name), DEFAULT_FAKE_SCORE)
            risk_scores.append(
                RiskScore(
                    candidate_id=candidate.candidate_id,
                    value=value,
                    level=FAKE_THRESHOLDS.level_for(value),
                    reasons=(
                        ScoreReason(feature="brand_similarity", label="Looks like a brand", contribution=0.2),
                    ),
                    model_version=FAKE_MODEL_VERSION,
                    scored_at=self._clock.now(),
                )
            )
        return risk_scores

    @override
    def explain(self, domain_name: DomainName) -> ScoreBreakdown:
        self.explained_domain_names.append(domain_name)
        value = self.score_by_domain_name.get(str(domain_name), DEFAULT_FAKE_SCORE)
        first_label_length = len(domain_name.unicode_form.split(".")[0])
        return ScoreBreakdown(
            model_version=FAKE_MODEL_VERSION,
            scale=ContributionScale.SCORE_POINTS,
            base_value=value - FAKE_REASON_CONTRIBUTION,
            reasons=(
                ScoreReason(
                    feature="brand_similarity",
                    label="Looks like a brand",
                    contribution=FAKE_REASON_CONTRIBUTION,
                ),
                ScoreReason(feature="name_length", label="Name length", contribution=0.0),
            ),
            raw_value=value,
            uncalibrated_score=value,
            score=value,
            spans=(NameSpan(feature="brand_similarity", start=0, end=first_label_length),),
        )

    @override
    def score_domain_names(self, domain_names: Sequence[DomainName]) -> list[float]:
        self.scored_domain_name_batches.append(list(domain_names))
        return [self.score_by_domain_name.get(str(name), DEFAULT_FAKE_SCORE) for name in domain_names]
