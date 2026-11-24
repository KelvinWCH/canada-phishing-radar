from typing import Final

from phishing_radar.scoring.models.combined_score import CombinedScore
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.site.defanged_free_text import defang_free_text

START_DECIMALS: Final = 4


def defang_combined_score(
    combined_score: CombinedScore, name_level: RiskLevel
) -> contract.CombinedScoreRecord:
    """The combined score's contract record with the name model's level, signals in order."""
    return contract.CombinedScoreRecord(
        name_score=combined_score.name_score,
        name_level=name_level,
        start_log_odds=round(combined_score.start, START_DECIMALS),
        signals=[
            contract.ScoreSignalRecord(
                kind=signal.kind, push=signal.push, detail=defang_free_text(signal.detail)
            )
            for signal in combined_score.signals
        ],
    )
