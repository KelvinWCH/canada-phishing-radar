import logging
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.interfaces.certificate_stream import CertificateStream
from phishing_radar.certificates.interfaces.live_activity_publisher import LiveActivityPublisher
from phishing_radar.certificates.jobs.certificate_name_sampler import CertificateNameSampler
from phishing_radar.certificates.jobs.live_activity_tally import LiveActivityTally
from phishing_radar.certificates.jobs.lookalike_sighting_scorer import LookalikeSightingScorer
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.certificates.models.certificate_stream_minute import (
    CertificateStreamMinute,
    minute_start_of,
)
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.job_run import SourceFetch, SourceState
from phishing_radar.lookalikes.interfaces.lookalike_detector import LookalikeDetector
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.storage.interfaces.record_store import RecordStore

FLUSH_INTERVAL_SECONDS: Final = 300.0
LIVE_ACTIVITY_INTERVAL_SECONDS: Final = 10.0
MAX_BATCH_SIZE: Final = 1000
MAX_WAIT_SECONDS: Final = 5.0

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class CertificateWatchStores:
    """Where the watcher keeps lookalike certificates, sightings, candidates, minute counts and fetches."""

    certificates: RecordStore[Certificate]
    sightings: RecordStore[Sighting]
    candidates: CandidateStore
    stream_minutes: RecordStore[CertificateStreamMinute]
    source_fetches: RecordStore[SourceFetch]
    certificate_name_samples: RecordStore[CertificateNameSample]


class WatchCertificatesJob:
    """Reads certificates in batches and saves what it found every ``FLUSH_INTERVAL_SECONDS``."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        stream: CertificateStream,
        detector: LookalikeDetector,
        registrable_name_finder: RegistrableDomainNameFinder,
        stores: CertificateWatchStores,
        live_activity_publisher: LiveActivityPublisher,
        risk_model: RiskModel,
        clock: Clock,
    ) -> None:
        self._stream = stream
        self._detector = detector
        self._stores = stores
        self._live_activity_publisher = live_activity_publisher
        self._clock = clock
        self._live_activity_tally = LiveActivityTally(watching_since=clock.now())
        self._lookalike_sighting_scorer = LookalikeSightingScorer(risk_model)
        self._certificate_name_sampler = CertificateNameSampler(registrable_name_finder)
        self._is_live_activity_failing = False
        self._certificate_count_by_minute: Counter[datetime] = Counter()
        self._candidate_certificate_count_by_minute: Counter[datetime] = Counter()
        self._pending_certificates: list[Certificate] = []
        self._pending_sightings: list[Sighting] = []
        self._pending_match_by_domain_name: dict[DomainName, LookalikeMatch] = {}
        self._pending_certificate_name_samples: list[CertificateNameSample] = []

    def watch(self, *, should_stop: Callable[[], bool]) -> None:
        next_live_activity_at = self._clock.now()
        next_flush_at = next_live_activity_at + timedelta(seconds=FLUSH_INTERVAL_SECONDS)
        try:
            for batch in self._stream.read_batches(
                max_batch_size=MAX_BATCH_SIZE, max_wait_seconds=MAX_WAIT_SECONDS
            ):
                self._check(batch)
                now = self._clock.now()
                if now >= next_live_activity_at:
                    self._publish_live_activity(now)
                    next_live_activity_at = now + timedelta(seconds=LIVE_ACTIVITY_INTERVAL_SECONDS)
                if now >= next_flush_at:
                    certificate_count, lookalike_count = self._flush(now, include_current_minute=False)
                    self._record_fetch(
                        now, certificate_count=certificate_count, lookalike_count=lookalike_count
                    )
                    next_flush_at = now + timedelta(seconds=FLUSH_INTERVAL_SECONDS)
                if should_stop():
                    break
        finally:
            self._flush(self._clock.now(), include_current_minute=True)
            self._stream.close()

    def _check(self, certificates: Sequence[Certificate]) -> None:
        for certificate in certificates:
            minute_start = minute_start_of(certificate.seen_at)
            self._certificate_count_by_minute[minute_start] += 1
            lookalike_sightings = self._find_lookalikes(certificate)
            self._live_activity_tally.count_certificate(certificate.seen_at, lookalike_sightings)
            self._sample_unflagged_names(certificate, lookalike_sightings)
            if not lookalike_sightings:
                continue
            self._candidate_certificate_count_by_minute[minute_start] += 1
            self._pending_certificates.append(certificate)
            for lookalike_sighting in lookalike_sightings:
                match = lookalike_sighting.lookalike_match
                self._pending_match_by_domain_name[match.domain_name] = match
                self._pending_sightings.append(lookalike_sighting.sighting)

    def _find_lookalikes(self, certificate: Certificate) -> list[LookalikeSighting]:
        return [
            LookalikeSighting(
                sighting=Sighting(
                    domain_name=match.domain_name,
                    source=SightingSource.CERTIFICATE_STREAM,
                    seen_at=certificate.seen_at,
                ),
                lookalike_match=match,
            )
            for domain_name in sorted(certificate.domain_names, key=str)
            if (match := self._detector.detect_certificate_name(domain_name)) is not None
        ]

    def _sample_unflagged_names(
        self, certificate: Certificate, lookalike_sightings: Sequence[LookalikeSighting]
    ) -> None:
        flagged_domain_names = {
            lookalike_sighting.sighting.domain_name for lookalike_sighting in lookalike_sightings
        }
        for domain_name in sorted(certificate.domain_names, key=str):
            if domain_name in flagged_domain_names:
                continue
            certificate_name_sample = self._certificate_name_sampler.sample(
                domain_name, seen_at=certificate.seen_at
            )
            if certificate_name_sample is not None:
                self._pending_certificate_name_samples.append(certificate_name_sample)

    def _publish_live_activity(self, now: datetime) -> None:
        try:
            activity = self._lookalike_sighting_scorer.score(self._live_activity_tally.build_activity(now))
            self._live_activity_publisher.publish(activity)
        except OSError as error:
            if not self._is_live_activity_failing:
                logger.warning("could not publish the live activity, will keep trying: %s", error)
            self._is_live_activity_failing = True
            return
        if self._is_live_activity_failing:
            logger.info("publishing the live activity again")
        self._is_live_activity_failing = False

    def _flush(self, now: datetime, *, include_current_minute: bool) -> tuple[int, int]:
        current_minute = minute_start_of(now)
        finished_minutes = sorted(
            minute_start
            for minute_start in self._certificate_count_by_minute
            if include_current_minute or minute_start < current_minute
        )
        stream_minutes = [
            CertificateStreamMinute(
                minute_start=minute_start,
                certificate_count=self._certificate_count_by_minute.pop(minute_start),
                candidate_certificate_count=self._candidate_certificate_count_by_minute.pop(minute_start, 0),
            )
            for minute_start in finished_minutes
        ]
        candidates = self._merge_pending_candidates()
        self._stores.certificates.save(self._pending_certificates)
        self._stores.sightings.save(self._pending_sightings)
        self._stores.candidates.save(candidates)
        self._stores.stream_minutes.save(stream_minutes)
        self._pending_certificates = []
        self._pending_sightings = []
        self._pending_match_by_domain_name = {}
        certificate_name_sample_count = self._save_certificate_name_samples()
        certificate_count = sum(minute.certificate_count for minute in stream_minutes)
        logger.info(
            "%d certificates in %d minutes, %d lookalike names, %d certificate name samples",
            certificate_count,
            len(stream_minutes),
            len(candidates),
            certificate_name_sample_count,
        )
        return certificate_count, len(candidates)

    def _save_certificate_name_samples(self) -> int:
        certificate_name_samples = self._pending_certificate_name_samples
        self._pending_certificate_name_samples = []
        try:
            self._stores.certificate_name_samples.save(certificate_name_samples)
        except Exception as error:
            logger.warning(
                "could not save %d certificate name samples, dropped them: %s",
                len(certificate_name_samples),
                error,
            )
            return 0
        return len(certificate_name_samples)

    def _record_fetch(self, now: datetime, *, certificate_count: int, lookalike_count: int) -> None:
        is_live = certificate_count > 0
        fetch = SourceFetch(
            source_id=SightingSource.CERTIFICATE_STREAM.value,
            state=SourceState.OK if is_live else SourceState.FAILED,
            fetched_at=now,
            item_count=certificate_count,
            skipped_line_count=0,
            message=f"lookalike names: {lookalike_count}"
            if is_live
            else "no certificates since the last save",
        )
        self._stores.source_fetches.save([fetch])

    def _merge_pending_candidates(self) -> list[Candidate]:
        seen_ats_by_domain_name: dict[DomainName, list[datetime]] = {}
        for sighting in self._pending_sightings:
            seen_ats_by_domain_name.setdefault(sighting.domain_name, []).append(sighting.seen_at)
        return [
            Candidate(
                domain_name=domain_name,
                lookalike_match=self._pending_match_by_domain_name[domain_name],
                first_seen_at=min(seen_ats),
                last_seen_at=max(seen_ats),
                sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
                sighting_count=len(seen_ats),
            )
            for domain_name, seen_ats in seen_ats_by_domain_name.items()
        ]
