import logging
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Final, override

from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.job_run import JobOutcome
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.lookalikes.interfaces.lookalike_detector import LookalikeDetector
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch
from phishing_radar.storage.interfaces.record_store import RecordStore

FIND_LOOKALIKES_JOB_NAME: Final = "find-lookalikes"
BACKFILL_DAYS: Final = 30

logger = logging.getLogger(__name__)


class FindLookalikesJob(Job):
    """Turns reported URLs whose domain names imitate a brand into sightings and candidates."""

    def __init__(
        self,
        *,
        reported_url_store: RecordStore[ReportedUrl],
        detector: LookalikeDetector,
        candidate_store: CandidateStore,
        sighting_store: RecordStore[Sighting],
        clock: Clock,
    ) -> None:
        self._reported_url_store = reported_url_store
        self._detector = detector
        self._candidate_store = candidate_store
        self._sighting_store = sighting_store
        self._clock = clock

    @property
    @override
    def name(self) -> str:
        return FIND_LOOKALIKES_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        since = (
            last_success_at
            if last_success_at is not None
            else self._clock.now() - timedelta(days=BACKFILL_DAYS)
        )
        reported_urls = self._reported_url_store.find_since(since)
        match_by_domain_name: dict[DomainName, LookalikeMatch | None] = {}
        sightings: dict[tuple[DomainName, SightingSource, datetime], Sighting] = {}
        latest_match_by_domain_name: dict[DomainName, LookalikeMatch] = {}
        for reported_url in reported_urls:
            sighting = reported_url.to_sighting()
            if sighting is None:
                continue
            match = self._match(sighting.domain_name, reported_url, match_by_domain_name)
            if match is None:
                continue
            latest_match_by_domain_name[sighting.domain_name] = match
            sightings.setdefault((sighting.domain_name, sighting.source, sighting.seen_at), sighting)
        candidates = _merge_into_candidates(list(sightings.values()), latest_match_by_domain_name)
        self._sighting_store.save(list(sightings.values()))
        self._candidate_store.save(candidates)
        logger.info("%d reported URLs checked, %d lookalike names", len(reported_urls), len(candidates))
        return JobOutcome(item_count=len(candidates), message=f"{len(reported_urls)} reported URLs checked")

    def _match(
        self,
        domain_name: DomainName,
        reported_url: ReportedUrl,
        match_by_domain_name: dict[DomainName, LookalikeMatch | None],
    ) -> LookalikeMatch | None:
        if domain_name not in match_by_domain_name:
            match_by_domain_name[domain_name] = self._detector.detect(domain_name)
        match = match_by_domain_name[domain_name]
        if match is None and reported_url.target_text is not None:
            match = self._detector.detect_feed_target(domain_name, reported_url.target_text)
        return match


def _merge_into_candidates(
    sightings: Sequence[Sighting], latest_match_by_domain_name: dict[DomainName, LookalikeMatch]
) -> list[Candidate]:
    sightings_by_domain_name: dict[DomainName, list[Sighting]] = {}
    for sighting in sightings:
        sightings_by_domain_name.setdefault(sighting.domain_name, []).append(sighting)
    return [
        Candidate(
            domain_name=domain_name,
            lookalike_match=latest_match_by_domain_name[domain_name],
            first_seen_at=min(sighting.seen_at for sighting in named_sightings),
            last_seen_at=max(sighting.seen_at for sighting in named_sightings),
            sources=frozenset(sighting.source for sighting in named_sightings),
            sighting_count=len(named_sightings),
        )
        for domain_name, named_sightings in sightings_by_domain_name.items()
    ]
