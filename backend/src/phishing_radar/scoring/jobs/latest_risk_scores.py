from collections.abc import Iterable

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.scoring.models.risk_score import RiskScore


def find_latest_risk_scores(risk_scores: Iterable[RiskScore]) -> dict[CandidateId, RiskScore]:
    """The newest score of each candidate; of two equally new scores, the one saved later wins."""
    latest_by_candidate_id: dict[CandidateId, RiskScore] = {}
    for risk_score in risk_scores:
        current = latest_by_candidate_id.get(risk_score.candidate_id)
        if current is None or risk_score.scored_at >= current.scored_at:
            latest_by_candidate_id[risk_score.candidate_id] = risk_score
    return latest_by_candidate_id


def find_risk_score_histories(risk_scores: Iterable[RiskScore]) -> dict[CandidateId, tuple[RiskScore, ...]]:
    """Every score of each candidate, oldest first; equally old scores keep the order they were saved in."""
    history_by_candidate_id: dict[CandidateId, list[RiskScore]] = {}
    for risk_score in risk_scores:
        history_by_candidate_id.setdefault(risk_score.candidate_id, []).append(risk_score)
    return {
        candidate_id: tuple(sorted(history, key=lambda risk_score: risk_score.scored_at))
        for candidate_id, history in history_by_candidate_id.items()
    }
