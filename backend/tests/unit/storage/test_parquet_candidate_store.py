import dataclasses
import tempfile
import time
from collections import Counter
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Final

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import Candidate, candidate_id_for
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.storage.candidate_codec import CANDIDATES_TABLE, CandidateCodec
from phishing_radar.storage.parquet_candidate_store import ParquetCandidateStore
from phishing_radar.storage.parquet_table import ParquetTable
from tests.fakes.fake_clock import FakeClock
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore
from tests.unit.storage.record_strategies import candidates

SEEN_AT: Final = datetime(2026, 12, 7, 14, 0, tzinfo=UTC)
LOGIN_NAME: Final = DomainName("login.examplebank-secure.test")
OTHER_NAME: Final = DomainName("examp1ebank.test")
CERTIFICATE_STREAM_ONLY: Final = frozenset({SightingSource.CERTIFICATE_STREAM})
FEW_DOMAIN_NAMES: Final = st.sampled_from(
    [
        LOGIN_NAME,
        OTHER_NAME,
        DomainName.parse("exämplebank.test"),
        DomainName("secure.examplebank.example.com"),
    ]
)


def _observation(
    *,
    domain_name: DomainName = LOGIN_NAME,
    last_seen_at: datetime = SEEN_AT,
    sources: frozenset[SightingSource] = CERTIFICATE_STREAM_ONLY,
    sighting_count: int = 1,
    matched_text: str = "examplebank",
) -> Candidate:
    return Candidate(
        domain_name=domain_name,
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=BrandId("example-bank"),
            match_kind=MatchKind.COMBO,
            matched_text=matched_text,
            similarity_ratio=0.875,
        ),
        first_seen_at=min(SEEN_AT, last_seen_at),
        last_seen_at=last_seen_at,
        sources=sources,
        sighting_count=sighting_count,
    )


def _store(data_folder: Path, clock: FakeClock) -> ParquetCandidateStore:
    return ParquetCandidateStore(data_folder=data_folder, clock=clock)


def test_an_empty_store_has_no_candidates(tmp_path: Path) -> None:
    store = _store(tmp_path, FakeClock())

    assert store.find_all() == []
    assert store.find_by_id(candidate_id_for(LOGIN_NAME)) is None


def test_a_candidate_saved_once_comes_back_unchanged(tmp_path: Path) -> None:
    candidate = dataclasses.replace(
        _observation(sources=frozenset(SightingSource), sighting_count=7),
        first_seen_at=SEEN_AT - timedelta(days=2),
    )
    store = _store(tmp_path, FakeClock())
    store.save([candidate])

    assert store.find_all() == [candidate]
    assert store.find_by_id(candidate.candidate_id) == candidate


def test_observations_of_one_domain_name_merge_into_one_candidate(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    newest = dataclasses.replace(
        _observation(
            last_seen_at=SEEN_AT + timedelta(days=1),
            sources=frozenset({SightingSource.OPENPHISH}),
            sighting_count=3,
            matched_text="newest",
        ),
        first_seen_at=SEEN_AT - timedelta(hours=5),
    )
    observations = [
        _observation(last_seen_at=SEEN_AT + timedelta(hours=1), sighting_count=2, matched_text="first"),
        newest,
        dataclasses.replace(
            _observation(
                last_seen_at=SEEN_AT + timedelta(hours=2),
                sources=frozenset({SightingSource.PHISHUNT, SightingSource.CERTIFICATE_STREAM}),
                sighting_count=4,
                matched_text="older",
            ),
            first_seen_at=SEEN_AT + timedelta(minutes=1),
        ),
    ]
    for observation in observations:
        store.save([observation])
        clock.advance(1)

    merged = Candidate(
        domain_name=LOGIN_NAME,
        lookalike_match=newest.lookalike_match,
        first_seen_at=SEEN_AT - timedelta(hours=5),
        last_seen_at=SEEN_AT + timedelta(days=1),
        sources=frozenset(
            {SightingSource.CERTIFICATE_STREAM, SightingSource.OPENPHISH, SightingSource.PHISHUNT}
        ),
        sighting_count=9,
    )
    assert store.find_all() == [merged]
    assert store.find_by_id(merged.candidate_id) == merged


def test_when_last_seen_times_tie_the_match_saved_last_wins(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    store.save([_observation(matched_text="first")])
    clock.advance(0.001)
    store.save([_observation(matched_text="second"), _observation(matched_text="third")])

    [after_two_saves] = store.find_all()
    clock.advance(0.001)
    store.save([_observation(matched_text="fourth")])
    [after_three_saves] = store.find_all()

    assert after_two_saves.lookalike_match.matched_text == "third"
    assert after_three_saves.lookalike_match.matched_text == "fourth"
    assert after_three_saves.sighting_count == 4


def test_find_all_lists_the_most_recently_seen_candidates_first(tmp_path: Path) -> None:
    names = [
        DomainName("b-examplebank.test"),
        DomainName("a-examplebank.test"),
        DomainName("c-examplebank.test"),
    ]
    store = _store(tmp_path, FakeClock())
    store.save(
        [
            _observation(domain_name=names[0]),
            _observation(domain_name=names[1]),
            _observation(domain_name=names[2], last_seen_at=SEEN_AT + timedelta(hours=1)),
        ]
    )

    assert [candidate.domain_name for candidate in store.find_all()] == [names[2], names[1], names[0]]


def test_find_by_id_returns_only_the_candidate_asked_for(tmp_path: Path) -> None:
    store = _store(tmp_path, FakeClock())
    store.save([_observation(), _observation(domain_name=OTHER_NAME, sighting_count=5)])

    found = store.find_by_id(candidate_id_for(OTHER_NAME))

    assert found == _observation(domain_name=OTHER_NAME, sighting_count=5)
    assert store.find_by_id(candidate_id_for(DomainName("unseen.example.com"))) is None


def test_compaction_does_not_change_the_merged_candidates(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    for hours in range(0, 48, 6):
        for domain_name in (LOGIN_NAME, OTHER_NAME):
            store.save(
                [
                    _observation(
                        domain_name=domain_name,
                        last_seen_at=SEEN_AT + timedelta(hours=hours),
                        matched_text=f"t{hours}",
                    )
                ]
            )
            clock.advance(1)
    before = store.find_all()

    assert store.compact(date(2026, 12, 7)) == 4
    assert store.compact_finished_days() == 8
    assert store.find_all() == before
    assert [candidate.sighting_count for candidate in before] == [8, 8]


def test_a_candidate_whose_stored_rows_break_a_rule_is_skipped(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    store.save([_observation()])
    bad_row = {
        **CandidateCodec().encode(_observation(domain_name=OTHER_NAME)),
        "candidate_id": "000000000000",
    }
    ParquetTable(CANDIDATES_TABLE, data_folder=tmp_path, clock=clock).append(SEEN_AT.date(), [bad_row])

    assert store.find_all() == [_observation()]
    assert store.skipped_row_count == 1


@settings(max_examples=20, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    saves=st.lists(st.lists(candidates(domain_names=FEW_DOMAIN_NAMES), max_size=4), min_size=1, max_size=4)
)
def test_merging_gives_the_same_candidates_as_the_in_memory_store(
    saves: list[list[Candidate]], tmp_path: Path
) -> None:
    clock = FakeClock()
    store = _store(Path(tempfile.mkdtemp(dir=tmp_path)), clock)
    in_memory_store = InMemoryCandidateStore()
    for candidates_to_save in saves:
        store.save(candidates_to_save)
        in_memory_store.save(candidates_to_save)
        clock.advance(0.000001)

    found = store.find_all()

    assert Counter(found) == Counter(in_memory_store.find_all())
    assert [candidate.last_seen_at for candidate in found] == sorted(
        (candidate.last_seen_at for candidate in found), reverse=True
    )
    for candidate in found:
        assert store.find_by_id(candidate.candidate_id) == candidate


def test_merged_reads_stay_fast_with_a_hundred_thousand_observations(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    first_observations = [
        _observation(
            domain_name=DomainName(f"login{index}.examplebank.test"), sources=frozenset(SightingSource)
        )
        for index in range(1_000)
    ]
    for save_index in range(100):
        last_seen_at = SEEN_AT + timedelta(minutes=save_index)
        store.save(
            [dataclasses.replace(candidate, last_seen_at=last_seen_at) for candidate in first_observations]
        )
        clock.advance(1)

    started_at = time.perf_counter()
    found = store.find_all()
    found_all_at = time.perf_counter()
    found_one = store.find_by_id(first_observations[0].candidate_id)
    found_one_at = time.perf_counter()

    assert len(found) == 1_000
    assert {candidate.sighting_count for candidate in found} == {100}
    assert found_one is not None
    assert found_one.last_seen_at == SEEN_AT + timedelta(minutes=99)
    assert found_all_at - started_at < 2.0
    assert found_one_at - found_all_at < 1.0
