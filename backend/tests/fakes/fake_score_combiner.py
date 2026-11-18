from collections.abc import Iterable, Mapping, Sequence
from typing import Final, override

from phishing_radar.campaigns.models.campaign import SharedSignal
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.combined_score import (
    AssessedCandidate,
    CombinedScore,
    ScoreSignal,
    ScoreSignalKind,
)
from phishing_radar.scoring.models.risk_score import RiskThresholds

FAKE_COMBINED_THRESHOLDS: Final = RiskThresholds(high=0.5, medium=0.05)
FAKE_PUSH_BY_KIND: Final = {
    kind: (1.0 + index / 10) * (1 if index < len(ScoreSignalKind) // 2 else -1)
    for index, kind in enumerate(ScoreSignalKind)
}


def make_fake_signal(kind: ScoreSignalKind, detail: str | None = None) -> ScoreSignal:
    """A signal of ``kind`` with the fake's push for it."""
    return ScoreSignal(kind=kind, push=FAKE_PUSH_BY_KIND[kind], detail=detail or f"Fact: {kind.value}")


class FakeScoreCombiner(ScoreCombiner):
    """Gives each candidate the signals in ``signals_by_domain_name``, else ``default_signals``."""

    def __init__(
        self,
        signals_by_domain_name: Mapping[DomainName, Sequence[ScoreSignal]] | None = None,
        thresholds: RiskThresholds = FAKE_COMBINED_THRESHOLDS,
        default_signals: Sequence[ScoreSignal] = (),
    ) -> None:
        self._signals_by_domain_name = dict(signals_by_domain_name or {})
        self._thresholds = thresholds
        self._default_signals = tuple(default_signals)
        self.assessed_candidates: list[AssessedCandidate] = []
        self.shared_signals: list[SharedSignal] = []

    @property
    @override
    def thresholds(self) -> RiskThresholds:
        return self._thresholds

    @property
    @override
    def push_by_kind(self) -> Mapping[ScoreSignalKind, float]:
        return dict(FAKE_PUSH_BY_KIND)

    @override
    def combine(
        self, assessed_candidates: Sequence[AssessedCandidate], shared_signals: Iterable[SharedSignal]
    ) -> dict[CandidateId, CombinedScore]:
        self.assessed_candidates.extend(assessed_candidates)
        self.shared_signals.extend(shared_signals)
        return {
            assessed.candidate_id: CombinedScore(
                name_score=assessed.name_score,
                signals=tuple(
                    self._signals_by_domain_name.get(assessed.candidate.domain_name, self._default_signals)
                ),
            )
            for assessed in assessed_candidates
        }
