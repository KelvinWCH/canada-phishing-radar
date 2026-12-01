from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import override

import pytest

from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.interfaces.certificate_log import CertificateLog, CertificateLogTile
from phishing_radar.certificates.jobs.backfill_certificates_job import (
    BackfillCertificatesJob,
    CertificateBackfillPlan,
    CertificateBackfillStores,
)
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, SourceUnavailableError
from phishing_radar.common.models.job_run import SourceFetch, SourceState
from tests.fakes.fake_certificate_log import FakeCertificateLog, NamesForTile
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_lookalike_detector import FakeLookalikeDetector
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore
from tests.fakes.in_memory_record_store import InMemoryRecordStore

LOG_START = datetime(2026, 11, 20, tzinfo=UTC)
PICKED_NAME = "site182.test"


def _names(tile_index: int) -> list[str]:
    return [f"examplebank-login{tile_index}.test", f"ordinary{tile_index}.test", PICKED_NAME]


class _Setup:
    def __init__(self) -> None:
        self.clock = FakeClock()
        self.stores = CertificateBackfillStores(
            certificates=InMemoryRecordStore[Certificate](lambda record: record.seen_at),
            sightings=InMemoryRecordStore[Sighting](lambda record: record.seen_at),
            candidates=InMemoryCandidateStore(),
            certificate_name_samples=InMemoryRecordStore[CertificateNameSample](
                lambda record: record.seen_at
            ),
            source_fetches=InMemoryRecordStore[SourceFetch](lambda record: record.fetched_at),
        )

    def run(
        self,
        log: FakeCertificateLog,
        *,
        started_at: datetime,
        ended_at: datetime,
        tile_step: int,
        tile_offset: int = 0,
    ) -> str | None:
        return self.run_logs(
            [log], started_at=started_at, ended_at=ended_at, tile_step=tile_step, tile_offset=tile_offset
        )

    def run_logs(
        self,
        logs: Sequence[CertificateLog],
        *,
        started_at: datetime,
        ended_at: datetime,
        tile_step: int,
        tile_offset: int = 0,
    ) -> str | None:
        job = BackfillCertificatesJob(
            logs=logs,
            plan=CertificateBackfillPlan(
                started_at=started_at, ended_at=ended_at, tile_step=tile_step, tile_offset=tile_offset
            ),
            detector=FakeLookalikeDetector(),
            registrable_name_finder=FakeRegistrableDomainNameFinder(),
            stores=self.stores,
            clock=self.clock,
            worker_count=2,
        )
        outcome = job.run(last_success_at=None)
        return outcome.message


class _FailingLog(CertificateLog):
    """A log that can't say how many tiles it holds, failing with ``error``."""

    def __init__(self, error: Exception) -> None:
        self._error = error

    @property
    @override
    def log_name(self) -> str:
        return "Failing Log"

    @override
    def find_full_tile_count(self) -> int:
        raise self._error

    @override
    def read_tile(self, tile_index: int) -> CertificateLogTile:
        raise self._error


def _log(
    names_for_tile: NamesForTile = _names, failing_tile_indexes: frozenset[int] = frozenset()
) -> FakeCertificateLog:
    return FakeCertificateLog(
        first_logged_at=LOG_START,
        tile_count=1000,
        names_for_tile=names_for_tile,
        failing_tile_indexes=failing_tile_indexes,
    )


def test_run_reads_every_nth_tile_logged_within_the_window() -> None:
    setup = _Setup()
    log = _log()

    setup.run(
        log,
        started_at=LOG_START + timedelta(seconds=100),
        ended_at=LOG_START + timedelta(seconds=130),
        tile_step=10,
    )

    sightings = setup.stores.sightings.find_all()
    assert sorted(str(sighting.domain_name) for sighting in sightings) == [
        "examplebank-login100.test",
        "examplebank-login110.test",
        "examplebank-login120.test",
    ]


def test_run_with_an_offset_reads_only_the_tiles_a_run_without_it_skipped() -> None:
    started_at, ended_at = LOG_START + timedelta(seconds=100), LOG_START + timedelta(seconds=140)
    first, second = _Setup(), _Setup()

    first.run(_log(), started_at=started_at, ended_at=ended_at, tile_step=20)
    message = second.run(_log(), started_at=started_at, ended_at=ended_at, tile_step=20, tile_offset=10)

    def lookalike_names(setup: _Setup) -> list[str]:
        return sorted(str(sighting.domain_name) for sighting in setup.stores.sightings.find_all())

    assert lookalike_names(first) == ["examplebank-login100.test", "examplebank-login120.test"]
    assert lookalike_names(second) == ["examplebank-login110.test", "examplebank-login130.test"]
    assert message is not None
    assert "one tile in 20 (offset 10)" in message


def test_run_saves_backfill_candidates_first_seen_when_the_log_added_them() -> None:
    setup = _Setup()

    setup.run(
        _log(),
        started_at=LOG_START + timedelta(seconds=100),
        ended_at=LOG_START + timedelta(seconds=101),
        tile_step=1,
    )

    [candidate] = setup.stores.candidates.find_all()
    assert candidate.domain_name == DomainName.parse("examplebank-login100.test")
    assert candidate.sources == {SightingSource.CERTIFICATE_BACKFILL}
    assert candidate.first_seen_at == LOG_START + timedelta(seconds=100)
    [certificate] = setup.stores.certificates.find_all()
    assert certificate.domain_names == {candidate.domain_name}
    assert {sighting.source for sighting in setup.stores.sightings.find_all()} == {
        SightingSource.CERTIFICATE_BACKFILL
    }


def test_run_samples_unflagged_names_as_legitimate_examples() -> None:
    setup = _Setup()

    setup.run(
        _log(),
        started_at=LOG_START + timedelta(seconds=100),
        ended_at=LOG_START + timedelta(seconds=103),
        tile_step=1,
    )

    samples = setup.stores.certificate_name_samples.find_all()
    assert [str(sample.domain_name) for sample in samples] == [PICKED_NAME] * 3


def test_run_skips_and_counts_tiles_that_fail_to_load() -> None:
    setup = _Setup()

    message = setup.run(
        _log(failing_tile_indexes=frozenset({101})),
        started_at=LOG_START + timedelta(seconds=100),
        ended_at=LOG_START + timedelta(seconds=103),
        tile_step=1,
    )

    assert message is not None
    assert message.startswith("2 tiles (1 failed), 6 certificates")
    assert len(setup.stores.candidates.find_all()) == 2


def test_run_records_one_source_fetch_per_log() -> None:
    setup = _Setup()

    setup.run(
        _log(),
        started_at=LOG_START + timedelta(seconds=10),
        ended_at=LOG_START + timedelta(seconds=12),
        tile_step=1,
    )

    [fetch] = setup.stores.source_fetches.find_all()
    assert fetch.source_id == SightingSource.CERTIFICATE_BACKFILL.value
    assert fetch.state is SourceState.OK
    assert fetch.item_count == 6
    assert fetch.message == "Example Log: 2 tiles, 2 lookalike names"


def test_run_records_a_failed_fetch_when_the_window_holds_no_tile() -> None:
    setup = _Setup()

    setup.run(
        _log(),
        started_at=LOG_START + timedelta(days=30),
        ended_at=LOG_START + timedelta(days=31),
        tile_step=1,
    )

    [fetch] = setup.stores.source_fetches.find_all()
    assert fetch.state is SourceState.FAILED
    assert setup.stores.candidates.find_all() == []


@pytest.mark.parametrize(
    "error", [SourceUnavailableError("checkpoint unavailable"), OverflowError("date value out of range")]
)
def test_a_failing_log_is_recorded_and_the_next_log_is_still_read(error: Exception) -> None:
    setup = _Setup()

    message = setup.run_logs(
        [_FailingLog(error), _log()],
        started_at=LOG_START + timedelta(seconds=10),
        ended_at=LOG_START + timedelta(seconds=12),
        tile_step=1,
    )

    assert message is not None
    assert message.startswith("2 tiles (0 failed), 6 certificates")
    assert message.endswith("; 1 of 2 logs failed")
    assert len(setup.stores.candidates.find_all()) == 2
    failed, read = setup.stores.source_fetches.find_all()
    assert failed.state is SourceState.FAILED
    assert failed.message is not None
    assert failed.message.startswith(f"Failing Log: {type(error).__name__}")
    assert read.state is SourceState.OK


def test_run_fails_when_every_log_fails() -> None:
    setup = _Setup()

    with pytest.raises(SourceUnavailableError, match="every log failed: Failing Log"):
        setup.run_logs(
            [_FailingLog(SourceUnavailableError("checkpoint unavailable"))],
            started_at=LOG_START,
            ended_at=LOG_START + timedelta(seconds=2),
            tile_step=1,
        )

    [fetch] = setup.stores.source_fetches.find_all()
    assert fetch.state is SourceState.FAILED


def test_run_finds_the_window_with_few_tile_reads() -> None:
    setup = _Setup()
    log = _log()

    setup.run(
        log,
        started_at=LOG_START + timedelta(seconds=500),
        ended_at=LOG_START + timedelta(seconds=501),
        tile_step=1,
    )

    assert len(log.read_tile_indexes) < 25


@pytest.mark.parametrize(
    ("started_at", "ended_at", "tile_step", "tile_offset"),
    [
        (LOG_START, LOG_START, 1, 0),
        (LOG_START, LOG_START - timedelta(seconds=1), 1, 0),
        (LOG_START, LOG_START + timedelta(days=1), 0, 0),
        (LOG_START, LOG_START + timedelta(days=1), 40, 40),
        (LOG_START, LOG_START + timedelta(days=1), 40, -1),
    ],
)
def test_plan_rejects_an_empty_window_a_step_below_one_or_an_offset_outside_the_step(
    started_at: datetime, ended_at: datetime, tile_step: int, tile_offset: int
) -> None:
    with pytest.raises(ConfigurationError):
        CertificateBackfillPlan(
            started_at=started_at, ended_at=ended_at, tile_step=tile_step, tile_offset=tile_offset
        )
