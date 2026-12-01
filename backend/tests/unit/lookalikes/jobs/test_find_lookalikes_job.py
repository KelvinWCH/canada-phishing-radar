from datetime import timedelta

from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.lookalikes.jobs.find_lookalikes_job import BACKFILL_DAYS, FindLookalikesJob
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_lookalike_detector import FAKE_BRAND_TARGET_TEXT, FakeLookalikeDetector
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore
from tests.fakes.in_memory_record_store import InMemoryRecordStore


class _Setup:
    def __init__(self) -> None:
        self.clock = FakeClock()
        self.reported_urls: InMemoryRecordStore[ReportedUrl] = InMemoryRecordStore(
            lambda record: record.seen_at
        )
        self.sightings: InMemoryRecordStore[Sighting] = InMemoryRecordStore(lambda record: record.seen_at)
        self.candidates = InMemoryCandidateStore()
        self.detector = FakeLookalikeDetector()
        self.job = FindLookalikesJob(
            reported_url_store=self.reported_urls,
            detector=self.detector,
            candidate_store=self.candidates,
            sighting_store=self.sightings,
            clock=self.clock,
        )

    def report(
        self, url: str, source: SightingSource = SightingSource.PHISHUNT, target_text: str | None = None
    ) -> None:
        self.reported_urls.save(
            [
                ReportedUrl(
                    url=Url.parse(url), source=source, seen_at=self.clock.now(), target_text=target_text
                )
            ]
        )

    def only_candidate(self) -> Candidate:
        (candidate,) = self.candidates.find_all()
        return candidate


def test_lookalike_names_become_candidates_and_sightings() -> None:
    setup = _Setup()
    setup.report("https://examplebank-login.test/verify")
    setup.report("https://harmless.example.com/")

    outcome = setup.job.run(last_success_at=None)

    assert outcome.item_count == 1
    assert outcome.message == "2 reported URLs checked"
    candidate = setup.only_candidate()
    assert str(candidate.domain_name) == "examplebank-login.test"
    assert candidate.lookalike_match.match_kind is MatchKind.COMBO
    (sighting,) = setup.sightings.find_all()
    assert sighting.url == Url.parse("https://examplebank-login.test/verify")
    assert sighting.source is SightingSource.PHISHUNT


def test_urls_with_bare_ip_addresses_are_skipped() -> None:
    setup = _Setup()
    setup.report("http://192.0.2.10/examplebank/login")

    assert setup.job.run(last_success_at=None).item_count == 0
    assert setup.detector.detect_count == 0


def test_feed_target_matches_names_that_do_not_look_like_the_brand() -> None:
    setup = _Setup()
    setup.report("https://unrelated-name.test/", SightingSource.PHISHTANK, target_text=FAKE_BRAND_TARGET_TEXT)
    setup.report("https://another-name.test/", SightingSource.PHISHTANK, target_text="Other Company")

    setup.job.run(last_success_at=None)

    candidate = setup.only_candidate()
    assert str(candidate.domain_name) == "unrelated-name.test"
    assert candidate.lookalike_match.match_kind is MatchKind.FEED_TARGET


def test_repeats_in_one_run_merge_into_one_candidate_per_name() -> None:
    setup = _Setup()
    setup.report("https://examplebank-login.test/a", SightingSource.PHISHUNT)
    setup.report("https://examplebank-login.test/b", SightingSource.PHISHUNT)
    first_seen_at = setup.clock.now()
    setup.clock.advance(60)
    setup.report("https://examplebank-login.test/c", SightingSource.OPENPHISH)

    setup.job.run(last_success_at=None)

    candidate = setup.only_candidate()
    assert candidate.sources == frozenset({SightingSource.PHISHUNT, SightingSource.OPENPHISH})
    assert candidate.sighting_count == 2
    assert candidate.first_seen_at == first_seen_at
    assert candidate.last_seen_at == first_seen_at + timedelta(seconds=60)
    assert len(setup.sightings.find_all()) == 2
    assert setup.detector.detect_count == 1


def test_reads_only_urls_stored_since_the_last_success() -> None:
    setup = _Setup()
    setup.report("https://examplebank-old.test/")
    setup.clock.advance(3600)
    last_success_at = setup.clock.now()
    setup.report("https://examplebank-new.test/")

    setup.job.run(last_success_at=last_success_at)

    assert str(setup.only_candidate().domain_name) == "examplebank-new.test"


def test_first_run_reads_back_the_backfill_window_only() -> None:
    setup = _Setup()
    setup.report("https://examplebank-too-old.test/")
    setup.clock.advance(3600)
    setup.report("https://examplebank-recent.test/")
    setup.clock.advance(timedelta(days=BACKFILL_DAYS).total_seconds())

    setup.job.run(last_success_at=None)

    assert str(setup.only_candidate().domain_name) == "examplebank-recent.test"


def test_job_name_is_find_lookalikes() -> None:
    assert _Setup().job.name == "find-lookalikes"
