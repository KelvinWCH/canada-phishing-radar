import dataclasses
from collections.abc import Sequence
from typing import override

from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.candidates.models.sighting import CERTIFICATE_LOG_SOURCES
from phishing_radar.lookalikes.interfaces.lookalike_detector import LookalikeDetector


class RecheckedCandidateStore(CandidateStore):
    """Wraps a candidate store and rechecks every candidate it reads against the current lookalike rules."""

    def __init__(self, candidates: CandidateStore, detector: LookalikeDetector) -> None:
        self._candidates = candidates
        self._detector = detector

    @override
    def save(self, candidates: Sequence[Candidate]) -> None:
        self._candidates.save(candidates)

    @override
    def find_all(self) -> list[Candidate]:
        rechecked = (self._recheck(candidate) for candidate in self._candidates.find_all())
        return [candidate for candidate in rechecked if candidate is not None]

    @override
    def find_by_id(self, candidate_id: CandidateId) -> Candidate | None:
        candidate = self._candidates.find_by_id(candidate_id)
        return None if candidate is None else self._recheck(candidate)

    def _recheck(self, candidate: Candidate) -> Candidate | None:
        if not candidate.sources <= CERTIFICATE_LOG_SOURCES:
            return candidate
        current_match = self._detector.detect_certificate_name(candidate.domain_name)
        if current_match is None:
            return None
        if current_match == candidate.lookalike_match:
            return candidate
        return dataclasses.replace(candidate, lookalike_match=current_match)
