from collections import Counter
from collections.abc import Iterable
from datetime import datetime

from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.combined_score import NAME_LOG_ODDS_LIMIT, CombinedScore, ScoreSignalKind
from phishing_radar.site import contract


class CombinedScoreFileBuilder:
    """Describes how ``score_combiner`` is set up, and counts the published candidates showing each signal."""

    def __init__(self, generated_at: datetime, score_combiner: ScoreCombiner) -> None:
        self._generated_at = generated_at
        self._score_combiner = score_combiner

    def build(self, combined_scores: Iterable[CombinedScore]) -> contract.CombinedScoreFile:
        count_by_kind = Counter(
            signal.kind for combined_score in combined_scores for signal in combined_score.signals
        )
        thresholds = self._score_combiner.thresholds
        push_by_kind = self._score_combiner.push_by_kind
        return contract.CombinedScoreFile(
            generated_at=self._generated_at,
            thresholds=contract.Thresholds(high=thresholds.high, medium=thresholds.medium),
            name_log_odds_limit=NAME_LOG_ODDS_LIMIT,
            signals=[
                contract.ScoreSignalSummary(
                    kind=kind, push=push_by_kind[kind], candidates=count_by_kind[kind]
                )
                for kind in ScoreSignalKind
            ],
        )
