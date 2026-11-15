import logging
from collections.abc import Sequence
from dataclasses import replace

from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.certificates.models.live_activity import LiveActivity
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.models.risk_score import RiskScore

logger = logging.getLogger(__name__)


class LookalikeSightingScorer:
    """Gives each of a live activity's newest sightings the risk model's score for its name."""

    def __init__(self, risk_model: RiskModel) -> None:
        self._risk_model = risk_model
        self._risk_score_by_domain_name: dict[DomainName, RiskScore] = {}
        self._is_failing = False

    def score(self, activity: LiveActivity) -> LiveActivity:
        newest_domain_names = {item.sighting.domain_name for item in activity.newest_sightings}
        self._risk_score_by_domain_name = {
            domain_name: risk_score
            for domain_name, risk_score in self._risk_score_by_domain_name.items()
            if domain_name in newest_domain_names
        }
        unscored = [
            item
            for item in activity.newest_sightings
            if item.sighting.domain_name not in self._risk_score_by_domain_name
        ]
        if unscored:
            self._score_unscored(unscored)
        return replace(
            activity,
            newest_sightings=tuple(
                replace(item, risk_score=self._risk_score_by_domain_name.get(item.sighting.domain_name))
                for item in activity.newest_sightings
            ),
        )

    def _score_unscored(self, lookalike_sightings: Sequence[LookalikeSighting]) -> None:
        candidates = [_candidate_for(item) for item in lookalike_sightings]
        try:
            risk_scores = self._risk_model.score(
                candidates, [Evidence(candidate_id=candidate.candidate_id) for candidate in candidates]
            )
        except Exception as error:
            if not self._is_failing:
                logger.warning("could not score the live sightings, publishing them without: %s", error)
            self._is_failing = True
            return
        if self._is_failing:
            logger.info("scoring the live sightings again")
        self._is_failing = False
        for candidate, risk_score in zip(candidates, risk_scores, strict=True):
            self._risk_score_by_domain_name[candidate.domain_name] = risk_score


def _candidate_for(lookalike_sighting: LookalikeSighting) -> Candidate:
    sighting = lookalike_sighting.sighting
    return Candidate(
        domain_name=sighting.domain_name,
        lookalike_match=lookalike_sighting.lookalike_match,
        first_seen_at=sighting.seen_at,
        last_seen_at=sighting.seen_at,
        sources=frozenset({sighting.source}),
        sighting_count=1,
    )
