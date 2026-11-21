from datetime import date

import pytest

from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.job_run import SourceFetch, SourceState
from phishing_radar.common.models.url import Url
from phishing_radar.regulators.jobs.collect_regulator_warnings_job import CollectRegulatorWarningsJob
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_regulator_warning_feed import FakeRegulatorWarningFeed
from tests.fakes.in_memory_record_store import InMemoryRecordStore
from tests.fakes.time_of_regulator_warning import time_of_regulator_warning


def _warning(title: str, path: str) -> RegulatorWarning:
    return RegulatorWarning(
        regulator="OSC",
        kind=RegulatorWarningKind.INVESTOR_WARNING,
        title=title,
        published_on=date(2026, 12, 8),
        url=Url.parse(f"https://regulator.example.com/{path}"),
    )


class _Stores:
    def __init__(self) -> None:
        self.warnings: InMemoryRecordStore[RegulatorWarning] = InMemoryRecordStore(time_of_regulator_warning)
        self.source_fetches: InMemoryRecordStore[SourceFetch] = InMemoryRecordStore(
            lambda record: record.fetched_at
        )


def _job(stores: _Stores, **feed_by_source_id: FakeRegulatorWarningFeed) -> CollectRegulatorWarningsJob:
    return CollectRegulatorWarningsJob(
        feed_by_source_id=feed_by_source_id,
        regulator_warning_store=stores.warnings,
        source_fetch_store=stores.source_fetches,
        clock=FakeClock(),
    )


def test_stores_each_warning_once() -> None:
    stores = _Stores()
    feed = FakeRegulatorWarningFeed([_warning("Example Capital Ltd.", "1"), _warning("Fictional FX", "2")])
    job = _job(stores, osc_investor_warning=feed)

    assert job.run(last_success_at=None).item_count == 2
    feed.warnings.append(_warning("Imaginary Trust", "3"))
    assert job.run(last_success_at=None).item_count == 1
    assert len(stores.warnings.find_all()) == 3


def test_warnings_stored_before_a_restart_are_not_stored_again() -> None:
    stores = _Stores()
    feed = FakeRegulatorWarningFeed([_warning("Example Capital Ltd.", "1")])
    _job(stores, osc_investor_warning=feed).run(last_success_at=None)

    assert _job(stores, osc_investor_warning=feed).run(last_success_at=None).item_count == 0


def test_failing_feed_is_recorded_and_does_not_stop_the_other() -> None:
    stores = _Stores()
    job = _job(
        stores,
        osc_investor_warning=FakeRegulatorWarningFeed(error=SourceUnavailableError("feed down")),
        osc_investor_alert=FakeRegulatorWarningFeed([_warning("Fictional FX", "2")]),
    )

    assert job.run(last_success_at=None).item_count == 1
    states = {fetch.source_id: fetch.state for fetch in stores.source_fetches.find_all()}
    assert states == {"osc_investor_warning": SourceState.FAILED, "osc_investor_alert": SourceState.OK}


def test_job_fails_when_every_feed_fails() -> None:
    stores = _Stores()
    job = _job(
        stores, osc_investor_warning=FakeRegulatorWarningFeed(error=SourceUnavailableError("feed down"))
    )

    with pytest.raises(SourceUnavailableError, match="osc_investor_warning"):
        job.run(last_success_at=None)
