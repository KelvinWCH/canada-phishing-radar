from datetime import UTC, datetime, timedelta

import pytest

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_http_client import FakeHttpClient
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore
from tests.fakes.in_memory_record_store import InMemoryRecordStore

START = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
NAME = DomainName("examplebank-login.test")


def _candidate(seen_at: datetime, source: SightingSource) -> Candidate:
    match = LookalikeMatch(
        domain_name=NAME,
        brand_id=BrandId("example-bank"),
        match_kind=MatchKind.COMBO,
        matched_text="examplebank",
        similarity_ratio=1.0,
    )
    return Candidate(
        domain_name=NAME,
        lookalike_match=match,
        first_seen_at=seen_at,
        last_seen_at=seen_at,
        sources=frozenset({source}),
        sighting_count=1,
    )


def test_fake_clock_advances() -> None:
    clock = FakeClock(START)
    clock.advance(90)

    assert clock.now() == START + timedelta(seconds=90)


def test_fake_http_client_serves_canned_bodies_and_records_requests() -> None:
    client = FakeHttpClient()
    client.add_response("https://feed.example.com/feed.txt", b"hello")

    response = client.get(Url.parse("https://feed.example.com/feed.txt"), max_bytes=10)

    assert response.body == b"hello"
    assert client.requested_urls == ["https://feed.example.com/feed.txt"]
    with pytest.raises(SourceUnavailableError):
        client.get(Url.parse("https://feed.example.com/other.txt"), max_bytes=10)


def test_in_memory_record_store_filters_by_time() -> None:
    store = InMemoryRecordStore[Sighting](lambda sighting: sighting.seen_at)
    early = Sighting(domain_name=NAME, source=SightingSource.PHISHUNT, seen_at=START)
    late = Sighting(domain_name=NAME, source=SightingSource.PHISHUNT, seen_at=START + timedelta(hours=1))
    store.save([late, early])

    assert store.find_all() == [early, late]
    assert store.find_since(START + timedelta(minutes=1)) == [late]


def test_in_memory_candidate_store_merges_repeats() -> None:
    store = InMemoryCandidateStore()
    store.save([_candidate(START + timedelta(hours=2), SightingSource.PHISHUNT)])
    store.save([_candidate(START, SightingSource.CERTIFICATE_STREAM)])

    (merged,) = store.find_all()

    assert merged.first_seen_at == START
    assert merged.last_seen_at == START + timedelta(hours=2)
    assert merged.sources == {SightingSource.PHISHUNT, SightingSource.CERTIFICATE_STREAM}
    assert merged.sighting_count == 2
    assert store.find_by_id(merged.candidate_id) == merged
