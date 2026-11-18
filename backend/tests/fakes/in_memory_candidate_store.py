from collections.abc import Sequence
from dataclasses import replace
from typing import override

from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.candidate import Candidate, CandidateId


class InMemoryCandidateStore(CandidateStore):
    """Merges repeated candidates the way the real store does."""

    def __init__(self) -> None:
        self._candidate_by_id: dict[CandidateId, Candidate] = {}

    @override
    def save(self, candidates: Sequence[Candidate]) -> None:
        for candidate in candidates:
            existing = self._candidate_by_id.get(candidate.candidate_id)
            self._candidate_by_id[candidate.candidate_id] = (
                candidate if existing is None else _merge(existing, candidate)
            )

    @override
    def find_all(self) -> list[Candidate]:
        return sorted(
            self._candidate_by_id.values(), key=lambda candidate: candidate.last_seen_at, reverse=True
        )

    @override
    def find_by_id(self, candidate_id: CandidateId) -> Candidate | None:
        return self._candidate_by_id.get(candidate_id)


def _merge(existing: Candidate, newer: Candidate) -> Candidate:
    latest = newer if newer.last_seen_at >= existing.last_seen_at else existing
    return replace(
        existing,
        lookalike_match=latest.lookalike_match,
        first_seen_at=min(existing.first_seen_at, newer.first_seen_at),
        last_seen_at=max(existing.last_seen_at, newer.last_seen_at),
        sources=existing.sources | newer.sources,
        sighting_count=existing.sighting_count + newer.sighting_count,
    )
