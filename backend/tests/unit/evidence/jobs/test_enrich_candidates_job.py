from datetime import date, timedelta

import pytest

from phishing_radar.common.models.errors import PhishingRadarError, RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.job_run import SourceFetch, SourceState
from phishing_radar.evidence.jobs.enrich_candidates_job import (
    EMPTY_PAGE_SCAN_RECHECK_HOURS,
    EMPTY_REGISTRATION_RECHECK_DAYS,
    FAILED_LOOKUP_RETRY_HOURS,
    MAX_PAGE_SCAN_SEARCHES_PER_RUN,
    MAX_REGISTRATION_LOOKUPS_PER_RUN,
    CandidateLookups,
    EnrichCandidatesJob,
    EnrichmentStores,
)
from phishing_radar.evidence.models.evidence import HostingRecord, PageRecord, RegistrationRecord
from tests.examples.candidate_examples import make_candidate
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_page_scan_search import FakePageScanSearch
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder
from tests.fakes.fake_registration_lookup import FakeRegistrationLookup
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore
from tests.fakes.in_memory_record_store import InMemoryRecordStore

HOUR_SECONDS = 3600.0


class _Setup:
    def __init__(
        self,
        *,
        registered_on_by_domain_name: dict[str, date] | None = None,
        registration_errors: dict[str, PhishingRadarError] | None = None,
        title_by_domain_name: dict[str, str] | None = None,
        page_scan_errors: dict[str, PhishingRadarError] | None = None,
    ) -> None:
        self.clock = FakeClock()
        self.stores = EnrichmentStores(
            candidates=InMemoryCandidateStore(),
            registrations=InMemoryRecordStore[RegistrationRecord](lambda record: record.checked_at),
            hostings=InMemoryRecordStore[HostingRecord](lambda record: record.checked_at),
            pages=InMemoryRecordStore[PageRecord](lambda record: record.captured_at),
            source_fetches=InMemoryRecordStore[SourceFetch](lambda record: record.fetched_at),
        )
        self.registration_lookup = FakeRegistrationLookup(
            self.clock,
            registered_on_by_domain_name=registered_on_by_domain_name,
            error_by_domain_name=registration_errors,
        )
        self.page_scan_search = FakePageScanSearch(
            scanned_at=self.clock.now() - timedelta(days=20),
            title_by_domain_name=title_by_domain_name,
            error_by_domain_name=page_scan_errors,
        )
        self.job = EnrichCandidatesJob(
            stores=self.stores,
            lookups=CandidateLookups(
                registrations=self.registration_lookup,
                page_scans=self.page_scan_search,
                registrable_name_finder=FakeRegistrableDomainNameFinder(),
            ),
            clock=self.clock,
        )

    def add_candidates(self, *names: str) -> None:
        self.stores.candidates.save([make_candidate(name, last_seen_at=self.clock.now()) for name in names])

    def fetch_states(self) -> dict[str, SourceState]:
        return {fetch.source_id: fetch.state for fetch in self.stores.source_fetches.find_all()}


def test_looks_up_each_registrable_name_once_and_saves_what_it_found() -> None:
    setup = _Setup(
        registered_on_by_domain_name={"examplebank-help.test": date(2026, 12, 1)},
        title_by_domain_name={"login.examplebank-help.test": "Sign in"},
    )
    setup.add_candidates("login.examplebank-help.test", "www.examplebank-help.test", "examplebank-none.test")

    outcome = setup.job.run(last_success_at=None)

    assert sorted(setup.registration_lookup.asked_domain_names) == [
        "examplebank-help.test",
        "examplebank-none.test",
    ]
    registrations = {str(record.domain_name): record for record in setup.stores.registrations.find_all()}
    assert registrations["examplebank-help.test"].registered_on == date(2026, 12, 1)
    assert registrations["examplebank-none.test"].registered_on is None
    assert [page.title for page in setup.stores.pages.find_all()] == ["Sign in"]
    assert len(setup.stores.hostings.find_all()) == 3
    assert setup.fetch_states() == {"rdap": SourceState.OK, "urlscan": SourceState.OK}
    assert outcome.message == "RDAP 1 of 2, urlscan 1 of 3"


def test_nothing_is_looked_up_again_on_the_next_run() -> None:
    setup = _Setup(
        registered_on_by_domain_name={"examplebank-help.test": date(2026, 12, 1)},
        title_by_domain_name={"examplebank-help.test": "Sign in"},
    )
    setup.add_candidates("examplebank-help.test", "examplebank-none.test")
    setup.job.run(last_success_at=None)
    setup.clock.advance(HOUR_SECONDS)

    outcome = setup.job.run(last_success_at=None)

    assert outcome.item_count == 0
    assert len(setup.registration_lookup.asked_domain_names) == 2
    assert len(setup.page_scan_search.asked_domain_names) == 2


def test_empty_results_are_checked_again_later() -> None:
    setup = _Setup()
    setup.add_candidates("examplebank-none.test")
    setup.job.run(last_success_at=None)

    setup.clock.advance(EMPTY_PAGE_SCAN_RECHECK_HOURS * HOUR_SECONDS)
    setup.stores.candidates.save([make_candidate("examplebank-none.test", last_seen_at=setup.clock.now())])
    setup.job.run(last_success_at=None)
    setup.clock.advance((EMPTY_REGISTRATION_RECHECK_DAYS * 24 + 1) * HOUR_SECONDS)
    setup.job.run(last_success_at=None)

    assert setup.registration_lookup.asked_domain_names == ["examplebank-none.test"] * 2
    assert setup.page_scan_search.asked_domain_names == ["examplebank-none.test"] * 2


def test_each_run_stays_within_its_lookup_limits_newest_candidates_first() -> None:
    setup = _Setup()
    for number in range(MAX_REGISTRATION_LOOKUPS_PER_RUN + 5):
        setup.stores.candidates.save(
            [
                make_candidate(
                    f"examplebank-{number}.test", last_seen_at=setup.clock.now() + timedelta(minutes=number)
                )
            ]
        )

    setup.job.run(last_success_at=None)

    assert len(setup.registration_lookup.asked_domain_names) == MAX_REGISTRATION_LOOKUPS_PER_RUN
    newest = f"examplebank-{MAX_REGISTRATION_LOOKUPS_PER_RUN + 4}.test"
    assert setup.page_scan_search.asked_domain_names[0] == newest
    assert len(setup.page_scan_search.asked_domain_names) == MAX_PAGE_SCAN_SEARCHES_PER_RUN


def test_a_rate_limit_stops_that_lookup_for_the_run() -> None:
    setup = _Setup(
        registration_errors={"examplebank-a.test": RateLimitedError("RDAP server answered HTTP 429")}
    )
    setup.stores.candidates.save(
        [
            make_candidate("examplebank-a.test", last_seen_at=setup.clock.now() + timedelta(minutes=1)),
            make_candidate("examplebank-b.test", last_seen_at=setup.clock.now()),
        ]
    )

    setup.job.run(last_success_at=None)

    assert setup.registration_lookup.asked_domain_names == ["examplebank-a.test"]
    assert setup.fetch_states()["rdap"] is SourceState.FAILED
    assert setup.fetch_states()["urlscan"] is SourceState.OK


def test_a_failed_name_waits_before_it_is_tried_again() -> None:
    setup = _Setup(
        registration_errors={"examplebank-a.test": SourceUnavailableError("RDAP server answered HTTP 503")}
    )
    setup.add_candidates("examplebank-a.test")
    setup.job.run(last_success_at=None)

    setup.clock.advance(HOUR_SECONDS)
    setup.job.run(last_success_at=None)
    setup.clock.advance(FAILED_LOOKUP_RETRY_HOURS * HOUR_SECONDS)
    with pytest.raises(SourceUnavailableError):
        setup.job.run(last_success_at=None)

    assert setup.registration_lookup.asked_domain_names == ["examplebank-a.test"] * 2


def test_the_job_fails_when_every_lookup_failed_and_defangs_the_reason() -> None:
    error = SourceUnavailableError("lookup of examplebank-a.test failed")
    setup = _Setup(
        registration_errors={"examplebank-a.test": error}, page_scan_errors={"examplebank-a.test": error}
    )
    setup.add_candidates("examplebank-a.test")

    with pytest.raises(SourceUnavailableError):
        setup.job.run(last_success_at=None)

    messages = [fetch.message or "" for fetch in setup.stores.source_fetches.find_all()]
    assert messages
    assert all("examplebank-a[.]test" in message for message in messages)
    assert all("examplebank-a.test" not in message for message in messages)
