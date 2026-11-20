from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, override

from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.jobs.failure_description import describe_failure
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import PhishingRadarError, RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.job_run import JobOutcome, SourceFetch, SourceState
from phishing_radar.evidence.interfaces.page_scan_search import PageScanSearch
from phishing_radar.evidence.interfaces.registration_lookup import RegistrationLookup
from phishing_radar.evidence.models.evidence import HostingRecord, PageRecord, RegistrationRecord
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.storage.interfaces.record_store import RecordStore

ENRICH_CANDIDATES_JOB_NAME: Final = "enrich-candidates"
RDAP_SOURCE_ID: Final = "rdap"
URLSCAN_SOURCE_ID: Final = "urlscan"
MAX_REGISTRATION_LOOKUPS_PER_RUN: Final = 40
MAX_PAGE_SCAN_SEARCHES_PER_RUN: Final = 4
EMPTY_REGISTRATION_RECHECK_DAYS: Final = 7
EMPTY_PAGE_SCAN_RECHECK_HOURS: Final = 24
ACTIVE_CANDIDATE_DAYS: Final = 7
FAILED_LOOKUP_RETRY_HOURS: Final = 6


@dataclass(frozen=True, slots=True, kw_only=True)
class EnrichmentStores:
    """The stores enrichment reads candidates from and saves evidence and fetch records to."""

    candidates: CandidateStore
    registrations: RecordStore[RegistrationRecord]
    hostings: RecordStore[HostingRecord]
    pages: RecordStore[PageRecord]
    source_fetches: RecordStore[SourceFetch]


@dataclass(frozen=True, slots=True, kw_only=True)
class CandidateLookups:
    """The lookups enrichment may make about a candidate: RDAP and the urlscan.io search, nothing else."""

    registrations: RegistrationLookup
    page_scans: PageScanSearch
    registrable_name_finder: RegistrableDomainNameFinder


class _LookupTally:
    """What one kind of lookup did in one run."""

    def __init__(self) -> None:
        self.found_count = 0
        self.empty_count = 0
        self.failed_count = 0
        self.last_failure: str | None = None

    @property
    def attempted_count(self) -> int:
        return self.found_count + self.empty_count + self.failed_count

    @property
    def has_only_failures(self) -> bool:
        return self.failed_count > 0 and self.found_count + self.empty_count == 0

    def count_failure(self, error: PhishingRadarError) -> None:
        self.failed_count += 1
        self.last_failure = describe_failure(error)

    def to_source_fetch(self, source_id: str, fetched_at: datetime) -> SourceFetch:
        state = SourceState.FAILED if self.has_only_failures else SourceState.OK
        message = (
            self.last_failure
            if self.has_only_failures
            else f"{self.found_count} found, {self.empty_count} with nothing, {self.failed_count} failed"
        )
        return SourceFetch(
            source_id=source_id,
            state=state,
            fetched_at=fetched_at,
            item_count=self.found_count + self.empty_count,
            skipped_line_count=0,
            message=message,
        )


class EnrichCandidatesJob(Job):
    """Gathers registration and page facts about candidates, newest candidates first, within limits."""

    def __init__(self, *, stores: EnrichmentStores, lookups: CandidateLookups, clock: Clock) -> None:
        self._stores = stores
        self._lookups = lookups
        self._clock = clock
        self._retry_after_by_domain_name: dict[DomainName, datetime] = {}
        self._retry_after_by_candidate_id: dict[CandidateId, datetime] = {}

    @property
    @override
    def name(self) -> str:
        return ENRICH_CANDIDATES_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        candidates = self._stores.candidates.find_all()
        registration_tally = self._look_up_registrations(candidates)
        page_scan_tally = self._search_page_scans(candidates)
        fetched_at = self._clock.now()
        fetches = [
            tally.to_source_fetch(source_id, fetched_at)
            for source_id, tally in (
                (RDAP_SOURCE_ID, registration_tally),
                (URLSCAN_SOURCE_ID, page_scan_tally),
            )
            if tally.attempted_count > 0
        ]
        self._stores.source_fetches.save(fetches)
        if fetches and all(fetch.state is SourceState.FAILED for fetch in fetches):
            raise SourceUnavailableError("every RDAP and urlscan.io lookup in this run failed")
        return JobOutcome(
            item_count=registration_tally.attempted_count + page_scan_tally.attempted_count,
            message=(
                f"RDAP {registration_tally.found_count} of {registration_tally.attempted_count}, "
                f"urlscan {page_scan_tally.found_count} of {page_scan_tally.attempted_count}"
            ),
        )

    def _look_up_registrations(self, candidates: Sequence[Candidate]) -> _LookupTally:
        tally = _LookupTally()
        records: list[RegistrationRecord] = []
        for domain_name in self._find_due_registrable_names(candidates):
            now = self._clock.now()
            try:
                record = self._lookups.registrations.find_registration(domain_name)
            except RateLimitedError as error:
                tally.count_failure(error)
                break
            except PhishingRadarError as error:
                tally.count_failure(error)
                self._retry_after_by_domain_name[domain_name] = now + timedelta(
                    hours=FAILED_LOOKUP_RETRY_HOURS
                )
                continue
            if record is None:
                tally.empty_count += 1
                record = RegistrationRecord(
                    domain_name=domain_name, registered_on=None, registrar_name=None, checked_at=now
                )
            else:
                tally.found_count += 1
            records.append(record)
        self._stores.registrations.save(records)
        return tally

    def _find_due_registrable_names(self, candidates: Sequence[Candidate]) -> list[DomainName]:
        now = self._clock.now()
        newest_by_domain_name: dict[DomainName, RegistrationRecord] = {}
        for record in self._stores.registrations.find_all():
            current = newest_by_domain_name.get(record.domain_name)
            if current is None or record.checked_at >= current.checked_at:
                newest_by_domain_name[record.domain_name] = record
        due: list[DomainName] = []
        for candidate in _newest_first(candidates):
            domain_name = self._lookups.registrable_name_finder.find_registrable_domain_name(
                candidate.domain_name
            )
            if (
                domain_name is None
                or domain_name in due
                or self._is_waiting(self._retry_after_by_domain_name.get(domain_name), now)
            ):
                continue
            newest = newest_by_domain_name.get(domain_name)
            if newest is None or (
                _is_empty_registration(newest)
                and now - newest.checked_at >= timedelta(days=EMPTY_REGISTRATION_RECHECK_DAYS)
            ):
                due.append(domain_name)
            if len(due) == MAX_REGISTRATION_LOOKUPS_PER_RUN:
                break
        return due

    def _search_page_scans(self, candidates: Sequence[Candidate]) -> _LookupTally:
        tally = _LookupTally()
        hostings: list[HostingRecord] = []
        pages: list[PageRecord] = []
        for candidate in self._find_due_page_scan_candidates(candidates):
            now = self._clock.now()
            try:
                evidence = self._lookups.page_scans.find_page_scan(
                    candidate.candidate_id, candidate.domain_name
                )
            except RateLimitedError as error:
                tally.count_failure(error)
                break
            except PhishingRadarError as error:
                tally.count_failure(error)
                self._retry_after_by_candidate_id[candidate.candidate_id] = now + timedelta(
                    hours=FAILED_LOOKUP_RETRY_HOURS
                )
                continue
            if evidence is None or evidence.page is None:
                tally.empty_count += 1
                hostings.append(_empty_hosting(candidate.candidate_id, now))
                continue
            tally.found_count += 1
            pages.append(evidence.page)
            if evidence.hosting is not None:
                hostings.append(evidence.hosting)
        self._stores.hostings.save(hostings)
        self._stores.pages.save(pages)
        return tally

    def _find_due_page_scan_candidates(self, candidates: Sequence[Candidate]) -> list[Candidate]:
        now = self._clock.now()
        scanned_candidate_ids = {
            page.candidate_id for page in self._stores.pages.find_all() if page.urlscan_result_url is not None
        }
        last_empty_search_at_by_candidate_id: dict[CandidateId, datetime] = {}
        searched_candidate_ids: set[CandidateId] = set()
        for hosting in self._stores.hostings.find_all():
            searched_candidate_ids.add(hosting.candidate_id)
            if _is_empty_hosting(hosting):
                current = last_empty_search_at_by_candidate_id.get(hosting.candidate_id)
                if current is None or hosting.checked_at > current:
                    last_empty_search_at_by_candidate_id[hosting.candidate_id] = hosting.checked_at
        never_searched: list[Candidate] = []
        due_again: list[Candidate] = []
        for candidate in _newest_first(candidates):
            candidate_id = candidate.candidate_id
            if candidate_id in scanned_candidate_ids or self._is_waiting(
                self._retry_after_by_candidate_id.get(candidate_id), now
            ):
                continue
            last_empty_search_at = last_empty_search_at_by_candidate_id.get(candidate_id)
            if candidate_id not in searched_candidate_ids:
                never_searched.append(candidate)
            elif (
                last_empty_search_at is not None
                and now - last_empty_search_at >= timedelta(hours=EMPTY_PAGE_SCAN_RECHECK_HOURS)
                and now - candidate.last_seen_at <= timedelta(days=ACTIVE_CANDIDATE_DAYS)
            ):
                due_again.append(candidate)
        return [*never_searched, *due_again][:MAX_PAGE_SCAN_SEARCHES_PER_RUN]

    @staticmethod
    def _is_waiting(retry_after: datetime | None, now: datetime) -> bool:
        return retry_after is not None and now < retry_after


def _newest_first(candidates: Sequence[Candidate]) -> list[Candidate]:
    return sorted(candidates, key=lambda candidate: candidate.last_seen_at, reverse=True)


def _is_empty_registration(record: RegistrationRecord) -> bool:
    return record.registered_on is None and record.registrar_name is None


def _empty_hosting(candidate_id: CandidateId, checked_at: datetime) -> HostingRecord:
    return HostingRecord(
        candidate_id=candidate_id, ip=None, asn=None, asn_name=None, country_code=None, checked_at=checked_at
    )


def _is_empty_hosting(record: HostingRecord) -> bool:
    return (
        record.ip is None and record.asn is None and record.asn_name is None and record.country_code is None
    )
