import dataclasses
from datetime import UTC, datetime
from typing import Final

from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.lookalikes.jobs.rechecked_candidate_store import RecheckedCandidateStore
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from tests.examples.candidate_examples import make_candidate
from tests.fakes.fake_lookalike_detector import FakeLookalikeDetector
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore

SEEN_AT: Final = datetime(2026, 12, 9, 6, 0, tzinfo=UTC)


def _store_holding(*candidates: Candidate) -> tuple[RecheckedCandidateStore, FakeLookalikeDetector]:
    underneath = InMemoryCandidateStore()
    underneath.save(candidates)
    detector = FakeLookalikeDetector()
    return RecheckedCandidateStore(underneath, detector), detector


def _with_match_kind(candidate: Candidate, match_kind: MatchKind) -> Candidate:
    match = dataclasses.replace(candidate.lookalike_match, match_kind=match_kind)
    return dataclasses.replace(candidate, lookalike_match=match)


def test_find_all_leaves_out_candidates_the_current_rules_no_longer_flag() -> None:
    still_flagged = make_candidate("examplebank-login.test", last_seen_at=SEEN_AT)
    no_longer_flagged = make_candidate("secure-login.test", last_seen_at=SEEN_AT)
    store, _ = _store_holding(still_flagged, no_longer_flagged)

    assert store.find_all() == [still_flagged]


def test_find_all_reads_a_candidate_with_its_current_match() -> None:
    saved = _with_match_kind(make_candidate("examplebank-login.test", last_seen_at=SEEN_AT), MatchKind.TYPO)
    store, _ = _store_holding(saved)

    [candidate] = store.find_all()

    assert candidate.lookalike_match.match_kind is MatchKind.COMBO
    assert dataclasses.replace(candidate, lookalike_match=saved.lookalike_match) == saved


def test_candidates_a_feed_reported_are_kept_as_saved_without_asking_the_rules() -> None:
    by_target = dataclasses.replace(
        _with_match_kind(make_candidate("secure-login.test", last_seen_at=SEEN_AT), MatchKind.FEED_TARGET),
        sources=frozenset({SightingSource.PHISHUNT}),
    )
    by_name = dataclasses.replace(
        make_candidate("account-login.test", last_seen_at=SEEN_AT),
        sources=frozenset({SightingSource.CERTIFICATE_STREAM, SightingSource.OPENPHISH}),
    )
    store, detector = _store_holding(by_target, by_name)

    assert store.find_all() == [by_target, by_name]
    assert detector.certificate_name_count == 0


def test_find_by_id_rechecks_the_candidate_too() -> None:
    still_flagged = make_candidate("examplebank-login.test", last_seen_at=SEEN_AT)
    no_longer_flagged = make_candidate("secure-login.test", last_seen_at=SEEN_AT)
    store, _ = _store_holding(still_flagged, no_longer_flagged)

    assert store.find_by_id(still_flagged.candidate_id) == still_flagged
    assert store.find_by_id(no_longer_flagged.candidate_id) is None


def test_save_goes_to_the_store_underneath() -> None:
    underneath = InMemoryCandidateStore()
    store = RecheckedCandidateStore(underneath, FakeLookalikeDetector())
    candidate = make_candidate("examplebank-login.test", last_seen_at=SEEN_AT)

    store.save([candidate])

    assert underneath.find_all() == [candidate]
