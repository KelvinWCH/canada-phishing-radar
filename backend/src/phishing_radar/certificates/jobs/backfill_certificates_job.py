import logging
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from itertools import batched
from typing import Final, override

from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.interfaces.certificate_log import CertificateLog, CertificateLogTile
from phishing_radar.certificates.jobs.certificate_name_sampler import CertificateNameSampler
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.jobs.failure_description import describe_failure
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, PhishingRadarError, SourceUnavailableError
from phishing_radar.common.models.job_run import MAX_MESSAGE_LENGTH, JobOutcome, SourceFetch, SourceState
from phishing_radar.common.models.validation import require_utc
from phishing_radar.lookalikes.interfaces.lookalike_detector import LookalikeDetector
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch
from phishing_radar.storage.interfaces.record_store import RecordStore

TILES_PER_SAVE: Final = 200
DEFAULT_WORKER_COUNT: Final = 8
logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class CertificateBackfillStores:
    """Where the backfill keeps lookalike certificates, sightings, candidates, name samples and fetches."""

    certificates: RecordStore[Certificate]
    sightings: RecordStore[Sighting]
    candidates: CandidateStore
    certificate_name_samples: RecordStore[CertificateNameSample]
    source_fetches: RecordStore[SourceFetch]


@dataclass(frozen=True, slots=True, kw_only=True)
class CertificateBackfillPlan:
    """Which past entries to read: those logged from ``started_at`` to ``ended_at``, a tile in ``tile_step``.

    Reading every tile of a busy log for two weeks would mean hundreds of gigabytes, so the backfill reads
    an even sample of tiles. Each tile is about one second of the log, so the sample spreads over the window.
    ``tile_offset`` starts each step that many tiles in: a second run over the same window and step with
    another offset reads only tiles the first one skipped, so the two together make a denser even sample
    without a sighting counted twice.
    """

    started_at: datetime
    ended_at: datetime
    tile_step: int
    tile_offset: int = 0

    def __post_init__(self) -> None:
        require_utc(self.started_at, field_name="started_at")
        require_utc(self.ended_at, field_name="ended_at")
        if self.ended_at <= self.started_at:
            raise ConfigurationError("a backfill must end after it starts")
        if self.tile_step < 1:
            raise ConfigurationError("tile_step must be at least 1")
        if not 0 <= self.tile_offset < self.tile_step:
            raise ConfigurationError("tile_offset must be at least 0 and less than tile_step")


@dataclass(slots=True)
class _Tally:
    tile_count: int = 0
    failed_tile_count: int = 0
    certificate_count: int = 0
    lookalike_name_count: int = 0


class BackfillCertificatesJob(Job):
    """Checks the names on a sample of past certificates against the lookalike rules, like the watcher."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        logs: Sequence[CertificateLog],
        plan: CertificateBackfillPlan,
        detector: LookalikeDetector,
        registrable_name_finder: RegistrableDomainNameFinder,
        stores: CertificateBackfillStores,
        clock: Clock,
        worker_count: int = DEFAULT_WORKER_COUNT,
    ) -> None:
        self._logs = logs
        self._plan = plan
        self._detector = detector
        self._stores = stores
        self._clock = clock
        self._worker_count = worker_count
        self._sampler = CertificateNameSampler(registrable_name_finder)

    @property
    @override
    def name(self) -> str:
        return "backfill-certificates"

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        tallies: list[_Tally] = []
        failed_log_names: list[str] = []
        for log in self._logs:
            tally = self._backfill_or_record_failure(log)
            if tally is None:
                failed_log_names.append(log.log_name)
            else:
                tallies.append(tally)
        if self._logs and not tallies:
            raise SourceUnavailableError(f"every log failed: {', '.join(failed_log_names)}")
        lookalike_name_count = sum(tally.lookalike_name_count for tally in tallies)
        offset_text = f" (offset {self._plan.tile_offset})" if self._plan.tile_offset else ""
        message = (
            f"{sum(tally.tile_count for tally in tallies)} tiles "
            f"({sum(tally.failed_tile_count for tally in tallies)} failed), "
            f"{sum(tally.certificate_count for tally in tallies)} certificates, one tile in "
            f"{self._plan.tile_step}{offset_text} from {self._plan.started_at:%Y-%m-%d %H:%M} "
            f"to {self._plan.ended_at:%Y-%m-%d %H:%M} UTC"
        )
        if failed_log_names:
            message += f"; {len(failed_log_names)} of {len(self._logs)} logs failed"
        return JobOutcome(item_count=lookalike_name_count, message=message)

    def _backfill_or_record_failure(self, log: CertificateLog) -> _Tally | None:
        try:
            return self._backfill(log)
        except Exception as error:
            logger.exception("%s: backfill failed", log.log_name)
            self._stores.source_fetches.save(
                [
                    SourceFetch(
                        source_id=SightingSource.CERTIFICATE_BACKFILL.value,
                        state=SourceState.FAILED,
                        fetched_at=self._clock.now(),
                        item_count=0,
                        skipped_line_count=0,
                        message=f"{log.log_name}: {describe_failure(error)}"[:MAX_MESSAGE_LENGTH],
                    )
                ]
            )
            return None

    def _backfill(self, log: CertificateLog) -> _Tally:
        first_tile_index = self._find_first_tile_at(log, self._plan.started_at)
        end_tile_index = self._find_first_tile_at(log, self._plan.ended_at)
        tile_indexes = range(first_tile_index + self._plan.tile_offset, end_tile_index, self._plan.tile_step)
        logger.info(
            "%s: reading %d tiles from %d to %d",
            log.log_name,
            len(tile_indexes),
            first_tile_index,
            end_tile_index,
        )
        tally = _Tally()
        pending = _PendingFindings()
        for tile in self._read_tiles(log, tile_indexes, tally):
            tally.tile_count += 1
            tally.certificate_count += len(tile.certificates)
            for certificate in tile.certificates:
                self._check(certificate, pending)
            if tally.tile_count % TILES_PER_SAVE == 0:
                tally.lookalike_name_count += self._save(pending)
                pending = _PendingFindings()
                logger.info("%s: %d of %d tiles read", log.log_name, tally.tile_count, len(tile_indexes))
        tally.lookalike_name_count += self._save(pending)
        self._record_fetch(log, tally)
        return tally

    def _find_first_tile_at(self, log: CertificateLog, moment: datetime) -> int:
        low, high = 0, log.find_full_tile_count()
        while low < high:
            middle = (low + high) // 2
            if log.read_tile(middle).first_logged_at < moment:
                low = middle + 1
            else:
                high = middle
        return low

    def _read_tiles(
        self, log: CertificateLog, tile_indexes: range, tally: _Tally
    ) -> Iterator[CertificateLogTile]:
        read_or_none = partial(_read_or_none, log)
        with ThreadPoolExecutor(max_workers=self._worker_count) as executor:
            for chunk in batched(tile_indexes, self._worker_count * 4):
                for tile in executor.map(read_or_none, chunk):
                    if tile is None:
                        tally.failed_tile_count += 1
                    else:
                        yield tile

    def _check(self, certificate: Certificate, pending: "_PendingFindings") -> None:
        is_lookalike = False
        for domain_name in sorted(certificate.domain_names, key=str):
            match = self._detector.detect_certificate_name(domain_name)
            if match is None:
                sample = self._sampler.sample(domain_name, seen_at=certificate.seen_at)
                if sample is not None:
                    pending.certificate_name_samples.append(sample)
                continue
            is_lookalike = True
            pending.match_by_domain_name[domain_name] = match
            pending.sightings.append(
                Sighting(
                    domain_name=domain_name,
                    source=SightingSource.CERTIFICATE_BACKFILL,
                    seen_at=certificate.seen_at,
                )
            )
        if is_lookalike:
            pending.certificates.append(certificate)

    def _save(self, pending: "_PendingFindings") -> int:
        candidates = pending.merge_candidates()
        self._stores.certificates.save(pending.certificates)
        self._stores.sightings.save(pending.sightings)
        self._stores.candidates.save(candidates)
        self._stores.certificate_name_samples.save(pending.certificate_name_samples)
        return len(candidates)

    def _record_fetch(self, log: CertificateLog, tally: _Tally) -> None:
        is_ok = tally.tile_count > 0
        self._stores.source_fetches.save(
            [
                SourceFetch(
                    source_id=SightingSource.CERTIFICATE_BACKFILL.value,
                    state=SourceState.OK if is_ok else SourceState.FAILED,
                    fetched_at=self._clock.now(),
                    item_count=tally.certificate_count,
                    skipped_line_count=tally.failed_tile_count,
                    message=f"{log.log_name}: {tally.tile_count} tiles, "
                    f"{tally.lookalike_name_count} lookalike names",
                )
            ]
        )


class _PendingFindings:
    """What the backfill found since its last save."""

    def __init__(self) -> None:
        self.certificates: list[Certificate] = []
        self.sightings: list[Sighting] = []
        self.match_by_domain_name: dict[DomainName, LookalikeMatch] = {}
        self.certificate_name_samples: list[CertificateNameSample] = []

    def merge_candidates(self) -> list[Candidate]:
        seen_ats_by_domain_name: dict[DomainName, list[datetime]] = {}
        for sighting in self.sightings:
            seen_ats_by_domain_name.setdefault(sighting.domain_name, []).append(sighting.seen_at)
        return [
            Candidate(
                domain_name=domain_name,
                lookalike_match=self.match_by_domain_name[domain_name],
                first_seen_at=min(seen_ats),
                last_seen_at=max(seen_ats),
                sources=frozenset({SightingSource.CERTIFICATE_BACKFILL}),
                sighting_count=len(seen_ats),
            )
            for domain_name, seen_ats in seen_ats_by_domain_name.items()
        ]


def _read_or_none(log: CertificateLog, tile_index: int) -> CertificateLogTile | None:
    try:
        return log.read_tile(tile_index)
    except PhishingRadarError as error:
        logger.warning("%s: skipped tile %d: %s", log.log_name, tile_index, error)
        return None
