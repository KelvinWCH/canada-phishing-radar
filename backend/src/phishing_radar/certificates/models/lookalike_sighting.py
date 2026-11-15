from dataclasses import dataclass

from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.candidates.models.sighting import Sighting
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch
from phishing_radar.scoring.models.risk_score import RiskScore


@dataclass(frozen=True, slots=True, kw_only=True)
class LookalikeSighting:
    """A sighting of a domain name, and the match that made the lookalike filter flag it."""

    sighting: Sighting
    lookalike_match: LookalikeMatch
    risk_score: RiskScore | None = None

    def __post_init__(self) -> None:
        if self.lookalike_match.domain_name != self.sighting.domain_name:
            raise InvalidValueError("a lookalike sighting's match must be for the sighted domain name")
        if self.risk_score is not None and self.risk_score.candidate_id != candidate_id_for(
            self.sighting.domain_name
        ):
            raise InvalidValueError("a lookalike sighting's score must be for the sighted domain name")
